package hboidc

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"time"
)

// WorkspaceGrant must come from a current, independently authorized HB
// transition. The issuer and subject never come from the peer request.
type WorkspaceGrant struct {
	Authority context.Context
	Client    [32]byte
	Issuer    string
	Selection WorkspaceChange
	Until     time.Time
}

// NewWorkspaceHandler belongs only on a dedicated, mutually authenticated
// listener. It cannot extend the effective grant or certificate lifetime.
func NewWorkspaceHandler(db *sql.DB, g WorkspaceGrant) (http.Handler, error) {
	c := g.Selection
	identity := Change{Subject: c.Subject, UserID: c.UserID, Revision: c.BindingRevision, ValidUntil: c.ValidUntil}
	if db == nil || g.Authority == nil || g.Authority.Done() == nil || g.Authority.Err() != nil || g.Client == ([32]byte{}) ||
		!identity.valid(g.Issuer) || c.TenantID <= 0 || c.MemberRevision <= 0 || c.Previous < 0 || c.Epoch <= c.Previous ||
		!c.ValidUntil.After(time.Now()) || c.ValidUntil.After(g.Until) {
		return nil, ErrUnbound
	}
	if until, ok := g.Authority.Deadline(); ok && c.ValidUntil.After(until) {
		return nil, ErrUnbound
	}
	expected, err := selectionBody(c)
	if err != nil {
		return nil, err
	}
	return exactCommand(g.Authority, g.Client, g.Until, c.ValidUntil, "/internal/v1/workspace/select", "/internal/v1/workspace/observation", expected, func(ctx context.Context, observe bool) bool {
		receipt, err := workspace(ctx, db, g.Issuer, c, observe)
		return err == nil && receipt.WorkspaceChange == c
	}), nil
}

func selectionBody(c WorkspaceChange) ([]byte, error) {
	return json.Marshal(struct {
		Binding    int64  `json:"bindingRevision,string"`
		Epoch      int64  `json:"epoch,string"`
		Member     int64  `json:"memberRevision,string"`
		Previous   int64  `json:"previous,string"`
		Tenant     int32  `json:"tenantId,string"`
		User       string `json:"userId"`
		ValidUntil string `json:"validUntil"`
	}{c.BindingRevision, c.Epoch, c.MemberRevision, c.Previous, c.TenantID, c.UserID, c.ValidUntil.UTC().Format(time.RFC3339Nano)})
}

// ExpiryGrant is a new, read-only delegation for a historical selection.
// It neither revives the selection nor permits its delivery.
type ExpiryGrant struct {
	Authority context.Context
	Client    [32]byte
	Issuer    string
	Expired   WorkspaceChange
	Until     time.Time
}

func NewExpiryHandler(db *sql.DB, g ExpiryGrant) (http.Handler, error) {
	c := g.Expired
	id := Change{Subject: c.Subject, UserID: c.UserID, Revision: c.BindingRevision, ValidUntil: c.ValidUntil}
	now := time.Now()
	if db == nil || g.Authority == nil || g.Authority.Done() == nil || g.Authority.Err() != nil || g.Client == ([32]byte{}) ||
		!id.valid(g.Issuer) || c.Previous < 0 || c.Epoch <= c.Previous || c.TenantID <= 0 || c.MemberRevision <= 0 ||
		c.ValidUntil.After(now) || !g.Until.After(now) {
		return nil, ErrUnbound
	}
	expected, err := selectionBody(c)
	if err != nil {
		return nil, err
	}
	return exactCommand(g.Authority, g.Client, g.Until, time.Time{},
		"/internal/v1/workspace/expired/unchanged", "/internal/v1/workspace/expired/applied", expected,
		func(ctx context.Context, applied bool) bool { return expiredResult(ctx, db, g.Issuer, c, applied) }), nil
}

// Serialize with the original write, including when it was still waiting
// to commit at the deadline. A later epoch proves neither outcome.
func expiredResult(ctx context.Context, db *sql.DB, issuer string, c WorkspaceChange, applied bool) bool {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return false
	}
	defer tx.Rollback()
	var ok bool
	err = tx.QueryRowContext(ctx, `SELECT revoked_at IS NULL AND valid_until>clock_timestamp()
        AND revision >= $4 AND $5::timestamptz<=clock_timestamp()
        FROM public.hb_oidc_binding WHERE issuer=$1 AND subject=$2 AND native_user_id=$3 FOR UPDATE`,
		issuer, c.Subject, c.UserID, c.BindingRevision, c.ValidUntil).Scan(&ok)
	if err != nil || !ok {
		return false
	}
	err = tx.QueryRowContext(ctx, `SELECT CASE WHEN $8 THEN
          tenant_id=$2 AND binding_revision=$3 AND member_revision=$4 AND previous=$5 AND epoch=$6 AND valid_until=$7
        ELSE epoch=$5 END
        FROM public.hb_workspace_projection WHERE user_id=$1 FOR SHARE`,
		c.UserID, c.TenantID, c.BindingRevision, c.MemberRevision, c.Previous, c.Epoch, c.ValidUntil, applied).Scan(&ok)
	if err == sql.ErrNoRows {
		ok = !applied && c.Previous == 0
	} else if err != nil {
		return false
	}
	if !ok {
		return false
	}
	// A lock wait may have crossed the binding deadline.
	err = tx.QueryRowContext(ctx, `SELECT valid_until>clock_timestamp() FROM public.hb_oidc_binding
        WHERE issuer=$1 AND subject=$2 AND native_user_id=$3`, issuer, c.Subject, c.UserID).Scan(&ok)
	return err == nil && ok && tx.Commit() == nil
}
