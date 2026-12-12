package service

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/Tencent/WeKnora/internal/application/hboidc"
	apprepo "github.com/Tencent/WeKnora/internal/application/repository"
	"github.com/Tencent/WeKnora/internal/config"
	"github.com/Tencent/WeKnora/internal/types"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// The disposable PG17 runner first installs the candidate DDL with
// TestOIDCBindingPair. A separate HTTPS realm supplies fresh PKCE callbacks
// through a private pipe. No production client, user or site credential.
func TestNativeOIDCRealCallback(t *testing.T) {
	if os.Getenv("HB_TEST_OIDC_PG") != "isolated" || os.Getenv("HB_TEST_IDP") != "isolated" {
		t.Skip("requires the isolated issuer and PG17")
	}
	t.Setenv("JWT_SECRET", "")
	issuer := os.Getenv("HB_TEST_ISSUER")
	u, err := url.Parse(issuer)
	if err != nil || u.Scheme != "https" || u.Hostname() != "127.0.0.1" || u.Port() == "" || issuer != "https://127.0.0.1:"+u.Port()+"/realms/hb-e006-probe" {
		t.Fatal("invalid local issuer")
	}
	withOIDCSSRFWhitelist(t, "127.0.0.1")
	const client = "native-local-probe"
	redirect := "https://" + u.Host + "/probe-callback/" + client
	var callbacks []struct{ Code, Verifier string }
	if err := json.NewDecoder(io.LimitReader(os.Stdin, 32768)).Decode(&callbacks); err != nil || len(callbacks) != 5 {
		t.Fatal("missing isolated callbacks")
	}
	db, err := gorm.Open(postgres.Open("dbname=hb_oidc_test sslmode=disable"), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal("native DB unavailable")
	}
	pool, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	run := func(query string, args ...any) {
		t.Helper()
		if _, err := pool.ExecContext(ctx, query, args...); err != nil {
			t.Fatal("native fixture write failed")
		}
	}
	const uid = "44444444-4444-4444-8444-444444444444"
	const subject = "f1a586d1-bd32-43f9-9202-21f129d70c67"
	run("INSERT INTO users(id,username,email,password_hash) VALUES ($1,'native-only','unrelated@example.invalid','disabled'),('55555555-5555-4555-8555-555555555555','different','probe@example.invalid','disabled')", uid)
	s := userService{config: &config.Config{OIDCAuth: &config.OIDCAuthConfig{
		Enable: true, ClientID: client, PKCEEnabled: true, IssuerURL: issuer, DiscoveryURL: issuer + "/.well-known/openid-configuration",
	}}, userRepo: apprepo.NewUserRepository(db), tokenRepo: apprepo.NewAuthTokenRepository(db)}
	login := func(i int) (*types.OIDCCallbackResponse, error) {
		return s.LoginWithOIDC(ctx, callbacks[i].Code, redirect, types.TenantProvisioningTenantless, callbacks[i].Verifier)
	}
	if result, err := login(0); !errors.Is(err, hboidc.ErrUnbound) || result != nil {
		t.Fatal("unbound subject should be refused despite matching email")
	}
	change := hboidc.Change{Subject: subject, UserID: uid, Revision: 1, ValidUntil: time.Now().UTC().Truncate(time.Second).Add(time.Minute)}
	verifyReceipt := func(changed bool) {
		t.Helper()
		r, err := hboidc.Reconcile(ctx, pool, issuer, change)
		if err != nil || r.UserID != uid || r.Revision != change.Revision || r.Changed != changed || r.Revoked != change.Revoke {
			t.Fatal("callback projection not reconciled")
		}
	}
	verifyReceipt(true)
	result, err := login(1)
	if err != nil || result == nil || !result.Success || result.User == nil || result.User.ID != uid || result.IsNewUser || result.Token == "" || result.RefreshToken == "" || result.Tenant != nil || len(result.Memberships) != 0 {
		t.Fatal("bound tenantless callback failed")
	}
	verifyReceipt(false)
	for _, value := range []string{result.Token, result.RefreshToken} {
		record, err := s.tokenRepo.GetTokenByValue(ctx, value)
		if err != nil || record.UserID != uid || record.IsRevoked {
			t.Fatal("exact projection replay retired an active session")
		}
	}
	// A separate home pointer and an explicit workspace preference must
	// select the managed peer via the native membership and tenant services.
	run("UPDATE users SET tenant_id=1,preferences='{\"last_active_tenant_id\":2}' WHERE id=$1", uid)
	member := hboidc.MemberChange{Subject: subject, UserID: uid, TenantID: 2, Role: "viewer", Revision: 1, BindingRevision: 1}
	project := func() {
		t.Helper()
		if receipt, err := hboidc.ReconcileMember(ctx, pool, issuer, member); err != nil || !receipt.Changed || receipt.MemberChange != member {
			t.Fatal("member projection failed", err)
		}
	}
	project()
	s.memberService = NewTenantMemberService(apprepo.NewTenantMemberRepository(db), nil, s.userRepo, s.tokenRepo)
	s.tenantService = NewTenantService(apprepo.NewTenantRepository(db), nil, nil)
	peer := func(index int) {
		t.Helper()
		result, err = login(index)
		if err != nil || result == nil || !result.Success || result.User == nil || result.User.ID != uid || result.User.TenantID != 1 || result.Tenant == nil || result.Tenant.ID != 2 || result.Tenant.Status != "active" || len(result.Memberships) != 1 || result.Memberships[0].TenantID != 2 || string(result.Memberships[0].Role) != member.Role || result.Token == "" || result.RefreshToken == "" {
			t.Fatal("managed workspace callback failed")
		}
	}
	selection := hboidc.WorkspaceChange{Subject: subject, UserID: uid, TenantID: 2, BindingRevision: 1, MemberRevision: 1, Epoch: 7, ValidUntil: change.ValidUntil}
	selectPeer := func() {
		t.Helper()
		if receipt, err := hboidc.ReconcileWorkspace(ctx, pool, issuer, selection); err != nil || !receipt.Changed || receipt.WorkspaceChange != selection {
			t.Fatal("workspace selection failed", err)
		}
	}
	selectPeer()
	peer(2)
	// A native client has no HB workspace transition receipt. Even selecting
	// its current workspace must not mint a second, unmanaged session.
	if switched, err := s.SwitchTenant(ctx, result.User, 2, result.RefreshToken); switched != nil || !errors.Is(err, hboidc.ErrUnbound) {
		t.Fatalf("direct switch was not fenced (response=%t, error=%t)", switched != nil, err != nil)
	}
	for _, target := range []uint64{0, 1, 2} {
		if _, err := s.UpdateUserPreferences(ctx, uid, types.UserPreferences{LastActiveTenantID: &target}); !errors.Is(err, hboidc.ErrUnbound) {
			t.Fatal("direct workspace preference accepted")
		}
	}
	instruction := "isolated display preference"
	if updated, err := s.UpdateUserPreferences(ctx, uid, types.UserPreferences{BrowserSearchInstructions: &instruction}); err != nil || updated.BrowserSearchInstructions == nil || *updated.BrowserSearchInstructions != instruction {
		t.Fatal("unrelated preference blocked")
	}
	var unchanged bool
	if err := pool.QueryRowContext(ctx, "SELECT preferences->>'last_active_tenant_id'='2' FROM users WHERE id=$1", uid).Scan(&unchanged); err != nil || !unchanged {
		t.Fatal("managed workspace changed")
	}
	// A failed second insert must leave the original pair usable. A
	// preference update in a separate tab cannot move a renewing session.
	run("ALTER TABLE auth_tokens ADD CONSTRAINT reject_new_refresh CHECK(token_type<>'refresh_token' OR is_revoked) NOT VALID")
	if a, b, err := s.RefreshToken(ctx, result.RefreshToken); err == nil || a != "" || b != "" {
		t.Fatal("refresh write failure not propagated")
	}
	run("ALTER TABLE auth_tokens DROP CONSTRAINT reject_new_refresh")
	var count int
	if err := pool.QueryRowContext(ctx, "SELECT count(*) FROM auth_tokens WHERE user_id=$1", uid).Scan(&count); err != nil || count != 4 {
		t.Fatal("partial pair persisted after failed renewal")
	}
	for _, value := range []string{result.Token, result.RefreshToken} {
		row, err := s.tokenRepo.GetTokenByValue(ctx, value)
		if err != nil || row.IsRevoked {
			t.Fatal("old pair lost on failed renewal")
		}
	}
	run("UPDATE users SET preferences='{}' WHERE id=$1", uid)
	type rotation struct {
		access, refresh string
		err             error
	}
	outcomes := make(chan rotation, 2)
	original := result.RefreshToken
	for i := 0; i < 2; i++ {
		go func() {
			a, b, e := s.RefreshToken(ctx, original)
			outcomes <- rotation{a, b, e}
		}()
	}
	var next, renewed string
	for i := 0; i < 2; i++ {
		outcome := <-outcomes
		if outcome.err != nil {
			if outcome.access != "" || outcome.refresh != "" {
				t.Fatal("failed renewal returned credentials")
			}
			continue
		}
		if next != "" || outcome.access == "" || outcome.refresh == "" {
			t.Fatal("expected one complete renewal")
		}
		next, renewed = outcome.access, outcome.refresh
	}
	if next == "" {
		t.Fatal("active managed renewal failed")
	}
	old, err := s.tokenRepo.GetTokenByValue(ctx, result.RefreshToken)
	if err != nil || !old.IsRevoked {
		t.Fatal("renewal did not retire original refresh")
	}
	if account, tenant, err := s.ValidateToken(ctx, next); err != nil || account == nil || account.ID != uid || tenant != 2 {
		t.Fatal("renewal changed workspace")
	}
	result.Token, result.RefreshToken = next, renewed
	// The active pair must be tied to its original epoch, including after renewal.
	var matched bool
	if err := pool.QueryRowContext(ctx, `SELECT count(*)=3 AND bool_and(s.epoch=7 AND s.binding_revision=1)
      FROM hb_workspace_session s JOIN auth_tokens t ON t.id=s.token_id
      WHERE s.user_id=$1 AND NOT t.is_revoked AND s.epoch>0`, uid).Scan(&matched); err != nil || !matched {
		t.Fatal("renewal lost workspace proof", err)
	}
	run("UPDATE tenant_members SET role='contributor' WHERE user_id=$1 AND tenant_id=2", uid)
	if _, _, err := s.ValidateToken(ctx, next); err == nil || err.Error() != "token is revoked" {
		t.Fatal("role drift did not block access")
	}
	if _, _, err := s.RefreshToken(ctx, renewed); err == nil || err.Error() != "refresh token is revoked" {
		t.Fatal("role drift did not block renewal")
	}
	run("UPDATE tenant_members SET role='viewer' WHERE user_id=$1 AND tenant_id=2", uid)
	member.Previous, member.Revision, member.Role = 1, 2, "revoked"
	project()
	if _, _, err := s.ValidateToken(ctx, result.Token); err == nil || err.Error() != "token is revoked" {
		t.Fatal("workspace withdrawal left access")
	}
	if _, _, err := s.RefreshToken(ctx, result.RefreshToken); err == nil || err.Error() != "refresh token is revoked" {
		t.Fatal("workspace withdrawal left refresh")
	}
	member.Previous, member.Revision, member.Role = 2, 3, "contributor"
	project()
	selection.Previous, selection.Epoch, selection.MemberRevision = 7, 8, 3
	selectPeer()
	// A stale profile preference cannot move the current selection.
	run("UPDATE users SET preferences='{\"last_active_tenant_id\":1}' WHERE id=$1", uid)
	peer(3)
	change.Previous, change.Revision, change.Revoke = 1, 2, true
	verifyReceipt(true)
	verifyReceipt(false)
	if _, _, err := s.ValidateToken(ctx, result.Token); err == nil || err.Error() != "token is revoked" {
		t.Fatal("native access did not stop")
	}
	if _, _, err := s.RefreshToken(ctx, result.RefreshToken); err == nil || err.Error() != "refresh token is revoked" {
		t.Fatal("native refresh did not stop")
	}
	if s.allowLocalWorkspaceSelection(ctx, uid) || !s.allowLocalWorkspaceSelection(ctx, "55555555-5555-4555-8555-555555555555") {
		t.Fatal("revoked binding treated as local or local account denied")
	}
	if result, err := login(4); !errors.Is(err, hboidc.ErrUnbound) || result != nil {
		t.Fatal("revoked subject was not refused")
	}
	var n int
	if err := pool.QueryRowContext(ctx, "SELECT count(*) FROM auth_tokens WHERE user_id=$1 AND is_revoked", uid).Scan(&n); err != nil || n != 8 {
		t.Fatal("unexpected native session count")
	}
}
