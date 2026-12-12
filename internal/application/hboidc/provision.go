package hboidc

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

// ProvisionGrant is resolved by the trusted service, never by the requester.
// Both the binding and one exact membership must be independently authorized.
type ProvisionGrant struct {
	Authority context.Context
	Client    [32]byte
	Issuer    string
	Binding   Change
	Member    MemberChange
	Until     time.Time
}

func (g ProvisionGrant) valid() bool {
	b, m := g.Binding, g.Member
	return g.Authority != nil && g.Authority.Done() != nil && g.Authority.Err() == nil &&
		b.valid(g.Issuer) && !b.Revoke && b.ValidUntil.After(time.Now()) && !b.ValidUntil.After(g.Until) &&
		m.UserID == b.UserID && m.Subject == b.Subject && m.BindingRevision == b.Revision &&
		m.TenantID > 0 && m.Previous >= 0 && m.Revision > m.Previous && (m.Role == "viewer" || m.Role == "contributor")
}

// The binding must roll back with membership on every failure. Observation
// takes the same row locks but never inserts or changes either projection.
func (g ProvisionGrant) project(ctx context.Context, db *sql.DB, observe bool) error {
	if !g.valid() {
		return ErrUnbound
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := reconcileInTx(ctx, tx, g.Issuer, g.Binding, observe); err != nil {
		return err
	}
	if _, err := memberInTx(ctx, tx, g.Issuer, g.Member, observe); err != nil {
		return err
	}
	if !g.valid() {
		return ErrUnbound
	}
	if err := tx.Commit(); err != nil {
		return ErrOutcomeUnknown
	}
	return nil
}

// NewProvisionHandler belongs on a dedicated, mutually authenticated listener.
func NewProvisionHandler(db *sql.DB, g ProvisionGrant) (http.Handler, error) {
	if db == nil || g.Client == ([32]byte{}) || !g.valid() {
		return nil, ErrUnbound
	}
	until := g.Binding.ValidUntil
	if d, ok := g.Authority.Deadline(); ok && until.After(d) {
		return nil, ErrUnbound
	}
	b, m := g.Binding, g.Member
	body, err := json.Marshal(struct {
		BindingPrevious int64  `json:"bindingPrevious,string"`
		BindingRevision int64  `json:"bindingRevision,string"`
		MemberPrevious  int64  `json:"memberPrevious,string"`
		MemberRevision  int64  `json:"memberRevision,string"`
		Role            string `json:"role"`
		SubjectDigest   string `json:"subjectDigest"`
		Tenant          int32  `json:"tenantId,string"`
		User            string `json:"userId"`
		ValidUntil      string `json:"validUntil"`
	}{b.Previous, b.Revision, m.Previous, m.Revision, m.Role, fmt.Sprintf("%x", sha256.Sum256([]byte(g.Issuer+"\x00"+b.Subject))), m.TenantID, b.UserID, until.UTC().Format(time.RFC3339Nano)})
	if err != nil {
		return nil, err
	}
	return exactCommand(g.Authority, g.Client, until, until, "/internal/v1/provision/apply", "/internal/v1/provision/observation", body, func(ctx context.Context, observe bool) bool {
		return g.project(ctx, db, observe) == nil
	}), nil
}
