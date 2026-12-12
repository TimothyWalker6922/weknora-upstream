package service

import (
	"context"
	"errors"
	"github.com/jackc/pgx/v5/pgconn"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Tencent/WeKnora/internal/application/hboidc"
	apprepo "github.com/Tencent/WeKnora/internal/application/repository"
	"github.com/Tencent/WeKnora/internal/types"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func TestOIDCBindingPair(t *testing.T) {
	if os.Getenv("HB_TEST_OIDC_PG") != "isolated" {
		t.Skip("requires isolated PG17")
	}
	t.Setenv("JWT_SECRET", "")
	db, err := gorm.Open(postgres.Open("dbname=hb_oidc_test sslmode=disable"), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	pool, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	run := func(sql string) {
		t.Helper()
		if _, err := pool.ExecContext(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	read := func(file string) string {
		b, err := os.ReadFile("../../../migrations/versioned/" + file + ".up.sql")
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	// Use only the upstream authentication DDL. The isolated PG build has
	// gen_random_uuid but no uuid-ossp. No product migration is changed.
	_, tenant, _ := strings.Cut(read("000000_init"), "CREATE TABLE IF NOT EXISTS tenants")
	tenant, _, _ = strings.Cut(tenant, ");")
	run("CREATE TABLE IF NOT EXISTS tenants" + tenant + ");")
	auth, _, _ := strings.Cut(read("000001_agent"), "-- Section 2:")
	run(strings.ReplaceAll(auth, "uuid_generate_v4()", "gen_random_uuid()"))
	run(read("000138_hb_oidc_binding"))
	const uid = "11111111-1111-4111-8111-111111111111"
	run("INSERT INTO users (id,username,email,password_hash) VALUES ('" + uid + "','fixture','fixture@example.invalid','disabled')")
	run("INSERT INTO hb_oidc_binding VALUES ('https://id.invalid','fixture','" + uid + "',1,clock_timestamp()+interval '1 minute',NULL)")
	s := userService{userRepo: apprepo.NewUserRepository(db), tokenRepo: apprepo.NewAuthTokenRepository(db)}
	user := &types.User{ID: uid, IsActive: true}
	claims := map[string]any{"iss": "https://id.invalid", "sub": "fixture"}
	bound, err := hboidc.Resolve(ctx, pool, claims)
	if err != nil || bound.UserID != uid {
		t.Fatal("cannot read fixture binding")
	}
	issue := func() (string, string, error) { return s.issueOIDCPair(ctx, user, 1, claims, bound) }
	count := func(want int) {
		t.Helper()
		var n int
		if err := pool.QueryRowContext(ctx, "SELECT count(*) FROM auth_tokens").Scan(&n); err != nil || n != want {
			t.Fatalf("expected %d committed records, got %d, error %v", want, n, err)
		}
	}
	deny := func() error {
		t.Helper()
		a, b, err := issue()
		if err == nil || a != "" || b != "" {
			t.Fatal("unexpected issuance")
		}
		count(0)
		return err
	}
	run("ALTER TABLE auth_tokens ADD CONSTRAINT reject_refresh CHECK (token_type <> 'refresh_token')")
	var constraint *pgconn.PgError
	if !errors.As(deny(), &constraint) || constraint.Code != "23514" || constraint.ConstraintName != "reject_refresh" {
		t.Fatal("refresh constraint not reached")
	}
	run("ALTER TABLE auth_tokens DROP CONSTRAINT reject_refresh")

	run("UPDATE users SET is_active=false")
	deny()
	run("UPDATE users SET is_active=true")
	claims["sub"] = "other"
	deny()
	claims["sub"] = "fixture"
	run("UPDATE hb_oidc_binding SET revision=2")
	deny()
	bound.Revision = 2
	// Hold an uncommitted revocation. Wait for PG's actual blocking edge
	// before committing it, with no timing assumption about the goroutine.
	tx, err := pool.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	var pid int
	if err := tx.QueryRowContext(ctx, "UPDATE hb_oidc_binding SET revision=3,revoked_at=clock_timestamp() RETURNING pg_backend_pid()").Scan(&pid); err != nil {
		t.Fatal(err)
	}
	done := make(chan bool, 1)
	go func() {
		a, b, err := issue()
		done <- errors.Is(err, hboidc.ErrUnbound) && a == "" && b == ""
	}()
	for {
		var blocked bool
		if err := pool.QueryRowContext(ctx, "SELECT EXISTS(SELECT FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))", pid).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			break
		}
		select {
		case <-done:
			t.Fatal("issuance did not wait for concurrent revoke")
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(5 * time.Millisecond):
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if !<-done {
		t.Fatal("concurrent revocation lost")
	}
	count(0)
	// An independent active subject must still be able to commit both rows.
	const other = "22222222-2222-4222-8222-222222222222"
	run("INSERT INTO users (id,username,email,password_hash) VALUES ('" + other + "','second','second@example.invalid','disabled')")
	run("INSERT INTO hb_oidc_binding VALUES ('https://id.invalid','second','" + other + "',1,clock_timestamp()+interval '1 minute',NULL)")
	claims["sub"] = "second"
	user.ID = other
	bound, err = hboidc.Resolve(ctx, pool, claims)
	if err != nil {
		t.Fatal(err)
	}
	a, b, err := issue()
	if err != nil || a == "" || b == "" || a == b {
		t.Fatal("expected committed pair")
	}
	count(2)
	for kind, value := range map[string]string{"access_token": a, "refresh_token": b} {
		row, err := s.tokenRepo.GetTokenByValue(ctx, value)
		if err != nil || row.UserID != other || row.TokenType != kind || row.IsRevoked {
			t.Fatal("stored pair mismatch")
		}
	}
}
