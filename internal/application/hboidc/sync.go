package hboidc

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
)

// Change is a native projection instruction, never a browser DTO. An authorized
// synchronization caller must resolve the issuer from trusted configuration,
// verify the exact target account and recheck current authority on each call.
type Change struct {
	Subject, UserID    string
	Previous, Revision int64
	ValidUntil         time.Time
	Revoke             bool
}

type Receipt struct {
	Binding
	Revoked, Changed bool
}

var ErrOutcomeUnknown = errors.New("native projection commit unconfirmed; reconcile exact revision")

func validText(s string, max int) bool {
	return s != "" && len(s) <= max && utf8.ValidString(s) && strings.TrimSpace(s) == s && !strings.ContainsAny(s, "\x00\r\n")
}

func (c Change) valid(issuer string) bool {
	if !validText(issuer, 512) || !validText(c.Subject, 255) || len(c.UserID) != 36 || c.Previous < 0 || c.Revision <= c.Previous ||
		c.ValidUntil.IsZero() || c.ValidUntil.Year() > 9999 || c.ValidUntil.Year() < 1 || c.ValidUntil.Nanosecond()%1000 != 0 {
		return false
	}
	u, err := url.Parse(issuer)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || strings.ContainsAny(issuer, "?#") {
		return false
	}
	id, err := uuid.Parse(c.UserID)
	return err == nil && id != uuid.Nil && id.String() == c.UserID
}

const readProjection = `SELECT native_user_id::text, revision, previous_revision, valid_until, revoked_at IS NOT NULL,
 valid_until>clock_timestamp() FROM public.hb_oidc_binding WHERE issuer=$1 AND subject=$2 FOR UPDATE`

// Reconcile serializes one subject in the native database. Exact retries read
// back the committed result without advancing revision or retiring sessions.
// A revocation is terminal; it must also work for disabled accounts.
func Reconcile(ctx context.Context, db *sql.DB, issuer string, c Change) (Receipt, error) {
	if ctx == nil || db == nil || !c.valid(issuer) {
		return Receipt{}, ErrUnbound
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return Receipt{}, err
	}
	defer tx.Rollback()
	r, err := reconcileInTx(ctx, tx, issuer, c, false)
	if err != nil {
		return Receipt{}, err
	}
	if err = tx.Commit(); err != nil {
		return Receipt{}, ErrOutcomeUnknown
	}
	return r, nil
}

func reconcileInTx(ctx context.Context, tx *sql.Tx, issuer string, c Change, observe bool) (Receipt, error) {
	var err error
	var changed bool
	if !observe && c.Previous == 0 {
		// A first observation may already be a withdrawal. The terminal
		// row prevents a delayed enrollment from restoring access.
		result, err := tx.ExecContext(ctx, `INSERT INTO public.hb_oidc_binding(issuer,subject,native_user_id,revision,valid_until,revoked_at)
 VALUES ($1,$2,$3,$4,$5,CASE WHEN $6 THEN clock_timestamp() ELSE NULL END)
 ON CONFLICT DO NOTHING`, issuer, c.Subject, c.UserID, c.Revision, c.ValidUntil, c.Revoke)
		if err != nil {
			return Receipt{}, err
		}
		n, err := result.RowsAffected()
		if err != nil {
			return Receipt{}, err
		}
		changed = n == 1
	}
	var r Receipt
	var expiry time.Time
	var previous sql.NullInt64
	var live bool
	read := func() error {
		err := tx.QueryRowContext(ctx, readProjection, issuer, c.Subject).Scan(&r.UserID, &r.Revision, &previous, &expiry, &r.Revoked, &live)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrUnbound
		}
		if err != nil {
			return err
		}
		if r.UserID != c.UserID {
			return ErrUnbound
		}
		return nil
	}
	if err = read(); err != nil {
		return Receipt{}, err
	}
	if !c.Revoke {
		var active bool
		err = tx.QueryRowContext(ctx, `SELECT is_active AND deleted_at IS NULL FROM public.users WHERE id=$1 FOR SHARE`, c.UserID).Scan(&active)
		if errors.Is(err, sql.ErrNoRows) || err == nil && !active {
			return Receipt{}, ErrUnbound
		}
		if err != nil {
			return Receipt{}, err
		}
	}
	if r.Revision != c.Revision {
		if observe || r.Revision != c.Previous || r.Revoked || c.Revoke && !expiry.Equal(c.ValidUntil) {
			return Receipt{}, ErrUnbound
		}
		_, err = tx.ExecContext(ctx, `UPDATE public.hb_oidc_binding SET revision=$3,valid_until=$4,
 revoked_at=CASE WHEN $5 THEN clock_timestamp() ELSE NULL END
 WHERE issuer=$1 AND subject=$2 AND revision=$6 AND revoked_at IS NULL`, issuer, c.Subject, c.Revision, c.ValidUntil, c.Revoke, c.Previous)
		if err != nil {
			return Receipt{}, err
		}
		changed = true
	}
	if err = read(); err != nil {
		return Receipt{}, err
	}
	if !previous.Valid || previous.Int64 != c.Previous || r.Revision != c.Revision || r.Revoked != c.Revoke || !expiry.Equal(c.ValidUntil) || !live && !c.Revoke {
		return Receipt{}, ErrUnbound
	}
	r.Changed = changed
	return r, nil
}

// ObserveChange checks the latest committed instruction after an unknown result.
// A match is historical evidence, never a grant or proof of current eligibility.
// The caller must authorize the same exact target as for Reconcile.
func ObserveChange(ctx context.Context, db *sql.DB, issuer string, c Change) (Receipt, error) {
	if ctx == nil || db == nil || !c.valid(issuer) {
		return Receipt{}, ErrUnbound
	}
	var r Receipt
	err := db.QueryRowContext(ctx, `SELECT native_user_id::text,revision,revoked_at IS NOT NULL
 FROM public.hb_oidc_binding
 WHERE issuer=$1 AND subject=$2 AND native_user_id=$3 AND previous_revision=$4
 AND revision=$5 AND valid_until=$6 AND (revoked_at IS NOT NULL)=$7`,
		issuer, c.Subject, c.UserID, c.Previous, c.Revision, c.ValidUntil, c.Revoke).Scan(&r.UserID, &r.Revision, &r.Revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return Receipt{}, ErrUnbound
	}
	if err != nil {
		return Receipt{}, err
	}
	return r, nil
}
