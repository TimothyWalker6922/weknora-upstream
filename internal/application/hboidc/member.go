package hboidc

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// MemberChange is internal to the trusted synchronization consumer. TenantID
// and Role must come from a currently authorized mapping, never the browser.
type MemberChange struct {
	Subject, UserID, Role               string
	TenantID                            int32
	BindingRevision, Previous, Revision int64
}
type MemberReceipt struct {
	MemberChange
	Changed bool
}

type memberState struct {
	binding, previous, revision int64
	role                        string
	id                          sql.NullInt64
}

// Compare both identity and role so a removed and recreated native row
// cannot be silently adopted, even if its new role happens to match.
func (c MemberChange) read(ctx context.Context, tx *sql.Tx) (memberState, error) {
	var s memberState
	err := tx.QueryRowContext(ctx, `SELECT binding_revision,previous,revision,role,member_id
 FROM public.hb_member_projection WHERE user_id=$1 AND tenant_id=$2 FOR UPDATE`, c.UserID, c.TenantID).Scan(&s.binding, &s.previous, &s.revision, &s.role, &s.id)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return s, err
	}
	var id int64
	var role, status string
	err = tx.QueryRowContext(ctx, `SELECT id,role,status FROM public.tenant_members WHERE user_id=$1 AND tenant_id=$2 AND deleted_at IS NULL FOR UPDATE`, c.UserID, c.TenantID).Scan(&id, &role, &status)
	if errors.Is(err, sql.ErrNoRows) {
		if !s.id.Valid {
			return s, nil
		}
		return s, ErrUnbound
	}
	if err != nil {
		return s, err
	}
	if !s.id.Valid || id != s.id.Int64 || role != s.role || status != "active" {
		return s, ErrUnbound
	}
	return s, nil
}

func (c MemberChange) write(ctx context.Context, tx *sql.Tx, s memberState) error {
	var err error
	id := s.id
	action := "rbac.member_role_changed"
	switch {
	case c.Role == "revoked":
		action = "hb.withdrawal_recorded"
		if id.Valid {
			action = "rbac.member_removed"
			_, err = tx.ExecContext(ctx, `UPDATE public.tenant_members SET deleted_at=clock_timestamp(),updated_at=clock_timestamp() WHERE id=$1`, id.Int64)
			if err != nil {
				return err
			}
			id = sql.NullInt64{}
		}
		_, err = tx.ExecContext(ctx, `UPDATE public.users SET preferences=preferences-'last_active_tenant_id',updated_at=clock_timestamp()
 WHERE id=$1 AND preferences->>'last_active_tenant_id'=$2`, c.UserID, fmt.Sprint(c.TenantID))
	case !id.Valid:
		action = "rbac.member_added"
		err = tx.QueryRowContext(ctx, `INSERT INTO public.tenant_members(user_id,tenant_id,role) VALUES ($1,$2,$3) RETURNING id`, c.UserID, c.TenantID, c.Role).Scan(&id)
	case c.Role != s.role:
		_, err = tx.ExecContext(ctx, `UPDATE public.tenant_members SET role=$1,updated_at=clock_timestamp() WHERE id=$2`, c.Role, id.Int64)
	default:
		action = "hb.membership_confirmed"
	}
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO public.hb_member_projection(user_id,tenant_id,binding_revision,previous,revision,role,member_id)
 VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT (user_id,tenant_id) DO UPDATE SET
 binding_revision=$3,previous=$4,revision=$5,role=$6,member_id=$7 WHERE hb_member_projection.revision=$4`, c.UserID, c.TenantID, c.BindingRevision, c.Previous, c.Revision, c.Role, id)
	if err != nil {
		return err
	}
	if s.role != c.Role {
		_, err = tx.ExecContext(ctx, `UPDATE public.auth_tokens SET is_revoked=true,updated_at=clock_timestamp() WHERE user_id=$1 AND NOT is_revoked`, c.UserID)
		if err != nil {
			return err
		}
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO public.audit_logs(tenant_id,actor_role,action,target_type,target_user_id,details)
 VALUES ($1,'hb_sync',$2,'tenant_member',$3,jsonb_build_object('revision',$4::bigint,'role',$5::text,'previous_role',$6::text,'binding_revision',$7::bigint))`, c.TenantID, action, c.UserID, c.Revision, c.Role, s.role, c.BindingRevision)
	return err
}

func ReconcileMember(ctx context.Context, db *sql.DB, issuer string, c MemberChange) (MemberReceipt, error) {
	return reconcileMember(ctx, db, issuer, c, false)
}

func reconcileMember(ctx context.Context, db *sql.DB, issuer string, c MemberChange, observeOnly bool) (MemberReceipt, error) {
	var zero MemberReceipt
	if ctx == nil || db == nil || !validText(issuer, 512) || !validText(c.Subject, 255) || len(c.UserID) != 36 || c.TenantID <= 0 || c.BindingRevision <= 0 || c.Previous < 0 || c.Revision <= c.Previous ||
		(c.Role != "viewer" && c.Role != "contributor" && c.Role != "revoked") {
		return zero, ErrUnbound
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return zero, err
	}
	defer tx.Rollback()
	r, err := memberInTx(ctx, tx, issuer, c, observeOnly)
	if err != nil {
		return zero, err
	}
	if err = tx.Commit(); err != nil {
		return zero, ErrOutcomeUnknown
	}
	return r, nil
}

func memberInTx(ctx context.Context, tx *sql.Tx, issuer string, c MemberChange, observeOnly bool) (MemberReceipt, error) {
	var zero MemberReceipt
	var err error
	// Serialize with account retirement and all other projections for this user.
	var live bool
	err = tx.QueryRowContext(ctx, `SELECT b.revoked_at IS NULL AND b.valid_until>clock_timestamp()
 AND u.is_active AND u.deleted_at IS NULL AND NOT u.is_system_admin AND NOT u.can_access_all_tenants
 AND COALESCE(t.status,'')='active' AND t.deleted_at IS NULL
 FROM public.hb_oidc_binding b JOIN public.users u ON u.id=b.native_user_id::text
 JOIN public.tenants t ON t.id=$1
 WHERE b.issuer=$2 AND b.subject=$3 AND u.id=$4 AND b.revision=$5 AND u.tenant_id>0 AND u.tenant_id<>t.id
 FOR UPDATE OF b,u FOR SHARE OF t`, c.TenantID, issuer, c.Subject, c.UserID, c.BindingRevision).Scan(&live)
	if errors.Is(err, sql.ErrNoRows) || err == nil && !live && c.Role != "revoked" {
		return zero, ErrUnbound
	}
	if err != nil {
		return zero, err
	}
	s, err := c.read(ctx, tx)
	if err != nil {
		return zero, err
	}
	changed := s.revision != c.Revision
	if changed {
		if observeOnly || s.revision != c.Previous {
			return zero, ErrUnbound
		}
		if err = c.write(ctx, tx, s); err != nil {
			return zero, err
		}
		s, err = c.read(ctx, tx)
		if err != nil {
			return zero, err
		}
	}
	if s.binding != c.BindingRevision || s.previous != c.Previous || s.revision != c.Revision || s.role != c.Role {
		return zero, ErrUnbound
	}
	if c.Role != "revoked" {
		err = tx.QueryRowContext(ctx, `SELECT valid_until>clock_timestamp() FROM public.hb_oidc_binding WHERE issuer=$1 AND subject=$2`, issuer, c.Subject).Scan(&live)
		if err != nil {
			return zero, err
		}
		if !live {
			return zero, ErrUnbound
		}
	}
	return MemberReceipt{c, changed}, nil
}
