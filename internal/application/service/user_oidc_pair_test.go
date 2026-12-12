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
	rbac, _, _ := strings.Cut(read("000043_tenant_rbac"), "-- 2. Backfill")
	run(rbac)
	for _, name := range []string{"000044_audit_log", "000049_user_preferences", "000053_system_admin_and_settings", "000140_hb_member_projection", "000141_hb_workspace_projection", "000142_hb_oidc_predecessor"} {
		run(read(name))
	}
	run("INSERT INTO tenants(id,name,api_key,business) VALUES (1,'home','unused','test'),(2,'peer','unused','test')")
	upgrade := read("000139_hb_oidc_revocation")
	down, err := os.ReadFile("../../../migrations/versioned/000139_hb_oidc_revocation.down.sql")
	if err != nil {
		t.Fatal(err)
	}
	run(upgrade)
	run(string(down))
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
	target := uint64(0)
	var epoch int64
	issue := func() (string, string, error) { return s.issueOIDCPair(ctx, user, target, epoch, claims, bound) }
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
	run("ALTER TABLE hb_workspace_session ADD CONSTRAINT reject_scope CHECK(epoch<>0)")
	if !errors.As(deny(), &constraint) || constraint.ConstraintName != "reject_scope" {
		t.Fatal("workspace proof insertion failure did not roll back session")
	}
	run("ALTER TABLE hb_workspace_session DROP CONSTRAINT reject_scope")

	// The login resolved a peer before retirement. Delayed issuance must
	// observe the withdrawal under the same lock as the binding.
	run("UPDATE users SET tenant_id=1")
	membership := hboidc.MemberChange{Subject: "fixture", UserID: uid, TenantID: 2, BindingRevision: 1, Revision: 1, Role: "viewer"}
	if _, err := hboidc.ReconcileMember(ctx, pool, "https://id.invalid", membership); err != nil {
		t.Fatal(err)
	}
	target = 2
	epoch = 1
	deny() // Membership alone has no current workspace epoch.
	selection := hboidc.WorkspaceChange{Subject: "fixture", UserID: uid, TenantID: 2, BindingRevision: 1, MemberRevision: 1, Epoch: 1, ValidUntil: time.Now().UTC().Truncate(time.Second).Add(30 * time.Second)}
	if receipt, err := hboidc.ReconcileWorkspace(ctx, pool, "https://id.invalid", selection); err != nil || !receipt.Changed {
		t.Fatal("workspace selection failed", err)
	}
	// A legacy session record without an issuance epoch must not gain
	// managed status just because the account has a live selection.
	run("INSERT INTO auth_tokens(user_id,token,token_type,expires_at) VALUES ('" + uid + "','unscoped-fixture','access_token',now()+interval '1 minute')")
	if record, err := s.tokenRepo.GetTokenByValue(ctx, "unscoped-fixture"); err != nil || !record.IsRevoked {
		t.Fatal("unscoped session appeared active", err)
	}
	run("DELETE FROM auth_tokens WHERE token='unscoped-fixture'")
	epoch = 2
	deny()
	epoch = 1
	run("UPDATE tenants SET status='disabled' WHERE id=2")
	deny()
	run("UPDATE tenants SET status='active' WHERE id=2")
	run("UPDATE tenant_members SET role='contributor' WHERE tenant_id=2")
	deny()
	run("UPDATE tenant_members SET role='viewer' WHERE tenant_id=2")
	run("UPDATE users SET is_system_admin=true")
	deny()
	run("UPDATE users SET is_system_admin=false,can_access_all_tenants=true")
	deny()
	run("UPDATE users SET can_access_all_tenants=false")
	membership.Previous, membership.Revision, membership.Role = 1, 2, "revoked"
	if _, err := hboidc.ReconcileMember(ctx, pool, "https://id.invalid", membership); err != nil {
		t.Fatal(err)
	}
	deny()
	target = 1
	deny()
	target = 0
	epoch = 0
	deny()
	run("UPDATE users SET tenant_id=NULL")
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
	// Changing the projection must invalidate both records atomically.
	revoked := func(want int) {
		t.Helper()
		var got int
		if err := pool.QueryRowContext(ctx, "SELECT count(*) FROM auth_tokens WHERE is_revoked").Scan(&got); err != nil || got != want {
			t.Fatalf("expected %d revoked records, got %d, error %v", want, got, err)
		}
	}
	// Upgrade from a previously issued pair, without changing the projection.
	oldAccess, oldRefresh := a, b
	run(upgrade)
	revoked(2)
	if _, err := pool.ExecContext(ctx, string(down)); !errors.As(err, &constraint) || constraint.Code != "P0001" {
		t.Fatal("nonempty downgrade must be refused")
	}
	a, b, err = issue()
	if err != nil || a == "" || b == "" {
		t.Fatal("active binding should survive upgrade")
	}
	count(4)
	if oldAccess == a || oldRefresh == b {
		t.Fatal("renewal must have distinct identities")
	}
	for _, value := range []string{a, b} {
		row, err := s.tokenRepo.GetTokenByValue(ctx, value)
		if err != nil || row.IsRevoked {
			t.Fatal("new pair unavailable after upgrade")
		}
	}
	revoked(2)
	run("UPDATE hb_oidc_binding SET revision=2 WHERE subject='second'")
	revoked(4)
	bound.Revision = 2
	a, b, err = issue()
	if err != nil || a == "" || b == "" {
		t.Fatal("renewed projection should allow new sign-in")
	}
	count(6)
	revoked(4)
	run("ALTER TABLE auth_tokens ADD CONSTRAINT keep_active CHECK (NOT is_revoked) NOT VALID")
	_, err = pool.ExecContext(ctx, "UPDATE hb_oidc_binding SET revision=3, revoked_at=clock_timestamp() WHERE subject='second'")
	if !errors.As(err, &constraint) || constraint.ConstraintName != "keep_active" {
		t.Fatal("failed invalidation must abort the projection change")
	}
	run("ALTER TABLE auth_tokens DROP CONSTRAINT keep_active")
	if current, err := hboidc.Resolve(ctx, pool, claims); err != nil || current != bound {
		t.Fatal("projection changed after rollback")
	}
	revoked(4)
	run("UPDATE hb_oidc_binding SET revision=3, revoked_at=clock_timestamp() WHERE subject='second'")
	revoked(6)
	if _, _, err := s.ValidateToken(ctx, a); err == nil || err.Error() != "token is revoked" {
		t.Fatal("access did not observe revocation")
	}
	if _, _, err := s.RefreshToken(ctx, b); err == nil || err.Error() != "refresh token is revoked" {
		t.Fatal("refresh did not observe revocation")
	}
	count(6)
	// Expiry is driven by the database clock, without a projection write.
	const third = "33333333-3333-4333-8333-333333333333"
	run("INSERT INTO users (id,username,email,password_hash) VALUES ('" + third + "','third','third@example.invalid','disabled')")
	run("INSERT INTO hb_oidc_binding VALUES ('https://id.invalid','third','" + third + "',1,clock_timestamp()+interval '2 seconds',NULL)")
	claims["sub"] = "third"
	user.ID = third
	bound, err = hboidc.Resolve(ctx, pool, claims)
	if err != nil {
		t.Fatal(err)
	}
	a, b, err = issue()
	if err != nil {
		t.Fatal("short-lived binding refused")
	}
	row, err := s.tokenRepo.GetTokenByValue(ctx, a)
	if err != nil || row.IsRevoked {
		t.Fatal("short-lived access missing")
	}
	run("SELECT pg_sleep(GREATEST(0,extract(epoch FROM valid_until-clock_timestamp()))) FROM hb_oidc_binding WHERE subject='third'")
	if _, err := hboidc.Resolve(ctx, pool, claims); !errors.Is(err, hboidc.ErrUnbound) {
		t.Fatal("expiry was not reached")
	}
	if current, err := s.tokenRepo.GetTokenByID(ctx, row.ID); err != nil || !current.IsRevoked {
		t.Fatal("expired binding visible by ID")
	}
	if _, _, err := s.ValidateToken(ctx, a); err == nil || err.Error() != "token is revoked" {
		t.Fatal("expired access binding")
	}
	if _, _, err := s.RefreshToken(ctx, b); err == nil || err.Error() != "refresh token is revoked" {
		t.Fatal("expired refresh binding")
	}
	count(8)
	revoked(6)
	run("UPDATE hb_oidc_binding SET revision=2, valid_until=clock_timestamp()+interval '1 minute' WHERE subject='third'")
	revoked(8)
}
