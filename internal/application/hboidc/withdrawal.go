package hboidc

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"time"
)

// WithdrawalGrant must be resolved from current trusted authorization. It
// binds one exact command to a service leaf certificate. Neither a client
// certificate alone nor any browser-supplied field can select the operation.
type WithdrawalGrant struct {
	Authority context.Context // cancelled when this exact authorization is withdrawn
	Client    [32]byte
	Issuer    string
	Member    MemberChange
	Until     time.Time
}

// NewWithdrawalHandler is only for a dedicated mTLS listener. It is never
// registered on the native application router. Revoke by cancelling the grant
// context. Resolve current authority on each request before dispatch.
func NewWithdrawalHandler(db *sql.DB, g WithdrawalGrant) (http.Handler, error) {
	c := g.Member
	identity := Change{Subject: c.Subject, UserID: c.UserID, Revision: c.BindingRevision, ValidUntil: g.Until}
	if db == nil || g.Authority == nil || g.Authority.Done() == nil || g.Authority.Err() != nil || g.Client == ([32]byte{}) || !identity.valid(g.Issuer) || !g.Until.After(time.Now()) ||
		c.TenantID <= 0 || c.Role != "revoked" || c.Previous <= 0 || c.Revision <= c.Previous {
		return nil, ErrUnbound
	}
	// Match the canonical generated client body byte for byte. No alternate
	// keys, unknown fields or duplicate claims. Local subject stays private.
	expected, err := json.Marshal(struct {
		Binding  int64  `json:"bindingRevision,string"`
		Previous int64  `json:"previous,string"`
		Revision int64  `json:"revision,string"`
		Tenant   int32  `json:"tenantId,string"`
		User     string `json:"userId"`
	}{c.BindingRevision, c.Previous, c.Revision, c.TenantID, c.UserID})
	if err != nil {
		return nil, err
	}
	return exactCommand(g.Authority, g.Client, g.Until, time.Time{}, "/internal/v1/membership/withdraw", "/internal/v1/membership/observation", expected, func(ctx context.Context, observe bool) bool {
		receipt, err := reconcileMember(ctx, db, g.Issuer, c, observe)
		return err == nil && receipt.MemberChange == c
	}), nil
}

// Shared only by the private service listeners. Each grant authorizes one
// canonical command and its matching readback. No dispatch by request data.
func exactCommand(authority context.Context, client [32]byte, deadline, selectionExpiry time.Time, operation, observation string, expected []byte, run func(context.Context, bool) bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		observe := r.RequestURI == observation
		if r.Method != http.MethodPost || (!observe && r.RequestURI != operation) ||
			r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 ||
			sha256.Sum256(r.TLS.PeerCertificates[0].Raw) != client || len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Type") != "application/json" ||
			len(r.Header.Values("Authorization")) != 0 || len(r.Header.Values("Cookie")) != 0 || r.ContentLength != int64(len(expected)) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		data, err := io.ReadAll(io.LimitReader(r.Body, int64(len(expected)+1)))
		if err != nil || !bytes.Equal(data, expected) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		until := deadline
		for _, cert := range r.TLS.VerifiedChains[0] {
			if cert.NotAfter.Before(until) {
				until = cert.NotAfter
			}
		}
		if !until.After(time.Now()) || selectionExpiry.After(until) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		ctx, cancel := context.WithDeadline(r.Context(), until)
		defer cancel()
		stop := context.AfterFunc(authority, cancel)
		defer stop()
		if authority.Err() != nil {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if !run(ctx, observe) || ctx.Err() != nil || authority.Err() != nil {
			w.WriteHeader(http.StatusConflict)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(expected)
	})
}
