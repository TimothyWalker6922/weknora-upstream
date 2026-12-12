// Package hboidc resolves an already verified ID token against the native
// binding projection. It never accepts profile attributes as identity.
package hboidc

import (
	"context"
	"database/sql"
	"errors"
	"strings"
)

type Binding struct {
	UserID   string
	Revision int64
}

type Reader interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

var ErrUnbound = errors.New("OIDC subject binding unavailable")

func Resolve(ctx context.Context, db Reader, verified map[string]any) (Binding, error) {
	issuer, _ := verified["iss"].(string)
	subject, _ := verified["sub"].(string)
	if issuer == "" || subject == "" || issuer != strings.TrimSpace(issuer) || subject != strings.TrimSpace(subject) {
		return Binding{}, ErrUnbound
	}
	var b Binding
	err := db.QueryRowContext(ctx, `SELECT native_user_id::text, revision
 FROM public.hb_oidc_binding WHERE issuer=$1 AND subject=$2
 AND revoked_at IS NULL AND valid_until > clock_timestamp()`, issuer, subject).Scan(&b.UserID, &b.Revision)
	if errors.Is(err, sql.ErrNoRows) {
		return Binding{}, ErrUnbound
	}
	if err != nil {
		return Binding{}, err
	}
	return b, nil
}
