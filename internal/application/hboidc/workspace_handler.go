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
	expected, err := json.Marshal(struct {
		Binding    int64  `json:"bindingRevision,string"`
		Epoch      int64  `json:"epoch,string"`
		Member     int64  `json:"memberRevision,string"`
		Previous   int64  `json:"previous,string"`
		Tenant     int32  `json:"tenantId,string"`
		User       string `json:"userId"`
		ValidUntil string `json:"validUntil"`
	}{c.BindingRevision, c.Epoch, c.MemberRevision, c.Previous, c.TenantID, c.UserID, c.ValidUntil.UTC().Format(time.RFC3339Nano)})
	if err != nil {
		return nil, err
	}
	return exactCommand(g.Authority, g.Client, g.Until, c.ValidUntil, "/internal/v1/workspace/select", "/internal/v1/workspace/observation", expected, func(ctx context.Context, observe bool) bool {
		receipt, err := workspace(ctx, db, g.Issuer, c, observe)
		return err == nil && receipt.WorkspaceChange == c
	}), nil
}
