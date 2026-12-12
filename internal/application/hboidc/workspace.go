package hboidc

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// WorkspaceChange is internal to the authorized synchronizer. Membership alone
// never selects a workspace. Previous is the last acknowledged native epoch.
type WorkspaceChange struct {
	Subject, UserID                                  string
	TenantID                                         int32
	BindingRevision, MemberRevision, Previous, Epoch int64
	ValidUntil                                       time.Time
}
type WorkspaceReceipt struct {
	WorkspaceChange
	Changed bool
}

func ReconcileWorkspace(ctx context.Context, db *sql.DB, issuer string, c WorkspaceChange) (WorkspaceReceipt, error) {
	return workspace(ctx, db, issuer, c, false)
}
func ObserveWorkspace(ctx context.Context, db *sql.DB, issuer string, c WorkspaceChange) (WorkspaceReceipt, error) {
	return workspace(ctx, db, issuer, c, true)
}

func workspace(ctx context.Context, db *sql.DB, issuer string, c WorkspaceChange, observe bool) (WorkspaceReceipt, error) {
	var zero WorkspaceReceipt
	if ctx == nil || db == nil || !validText(issuer, 512) || !validText(c.Subject, 255) || len(c.UserID) != 36 || c.TenantID <= 0 || c.BindingRevision <= 0 || c.MemberRevision <= 0 || c.Previous < 0 || c.Epoch <= c.Previous || c.ValidUntil.IsZero() || c.ValidUntil.Year() < 1 || c.ValidUntil.Year() > 9999 || c.ValidUntil.Nanosecond()%1000 != 0 {
		return zero, ErrUnbound
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return zero, err
	}
	defer tx.Rollback()
	// Also serialize against OIDC issuance, identity retirement and member changes.
	var live bool
	err = tx.QueryRowContext(ctx, `SELECT b.revoked_at IS NULL AND b.valid_until >= $5 AND $5>clock_timestamp()
 FROM public.hb_oidc_binding b WHERE b.issuer=$1 AND b.subject=$2
 AND b.native_user_id::text=$3 AND b.revision=$4 FOR UPDATE`, issuer, c.Subject, c.UserID, c.BindingRevision, c.ValidUntil).Scan(&live)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !live) {
		return zero, ErrUnbound
	}
	if err != nil {
		return zero, err
	}
	var prior int64
	err = tx.QueryRowContext(ctx, "SELECT epoch FROM public.hb_workspace_projection WHERE user_id=$1 FOR UPDATE", c.UserID).Scan(&prior)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return zero, err
	}
	changed := prior != c.Epoch
	if changed {
		if observe || prior != c.Previous {
			return zero, ErrUnbound
		}
		if err = c.apply(ctx, tx); err != nil {
			return zero, err
		}
	}
	// Re-read after all effects, including time spent waiting for the audit insert.
	err = tx.QueryRowContext(ctx, `SELECT true FROM public.hb_live_workspace v
 JOIN public.hb_workspace_projection w ON w.user_id=v.user_id
 WHERE w.user_id=$1 AND w.tenant_id=$2 AND w.binding_revision=$3 AND w.member_revision=$4
 AND w.previous=$5 AND w.epoch=$6 AND w.valid_until=$7 FOR SHARE`,
		c.UserID, c.TenantID, c.BindingRevision, c.MemberRevision, c.Previous, c.Epoch, c.ValidUntil).Scan(&live)
	if errors.Is(err, sql.ErrNoRows) {
		return zero, ErrUnbound
	}
	if err != nil {
		return zero, err
	}
	if err = tx.Commit(); err != nil {
		return zero, ErrOutcomeUnknown
	}
	return WorkspaceReceipt{c, changed}, nil
}

func (c WorkspaceChange) apply(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO public.hb_workspace_projection
 (user_id,tenant_id,binding_revision,member_revision,previous,epoch,valid_until)
 VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT (user_id) DO UPDATE SET
 tenant_id=$2,binding_revision=$3,member_revision=$4,previous=$5,epoch=$6,valid_until=$7
 WHERE hb_workspace_projection.epoch=$5`, c.UserID, c.TenantID, c.BindingRevision, c.MemberRevision, c.Previous, c.Epoch, c.ValidUntil)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `UPDATE public.auth_tokens SET is_revoked=true,updated_at=clock_timestamp()
 WHERE user_id=$1 AND NOT is_revoked`, c.UserID)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO public.audit_logs(tenant_id,actor_role,action,target_type,target_user_id,details)
 VALUES ($1,'hb_sync','hb.workspace_selected','tenant_member',$2,
 jsonb_build_object('previous',$3::bigint,'epoch',$4::bigint,'binding_revision',$5::bigint,'member_revision',$6::bigint))`,
		c.TenantID, c.UserID, c.Previous, c.Epoch, c.BindingRevision, c.MemberRevision)
	return err
}
