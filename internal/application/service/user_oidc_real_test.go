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
	if err := json.NewDecoder(io.LimitReader(os.Stdin, 32768)).Decode(&callbacks); err != nil || len(callbacks) != 3 {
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
	run("INSERT INTO hb_oidc_binding VALUES ($1,$2,$3,1,clock_timestamp()+interval '1 minute',NULL)", issuer, subject, uid)
	result, err := login(1)
	if err != nil || result == nil || !result.Success || result.User == nil || result.User.ID != uid || result.IsNewUser || result.Token == "" || result.RefreshToken == "" || result.Tenant != nil || len(result.Memberships) != 0 {
		t.Fatal("bound tenantless callback failed")
	}
	run("UPDATE hb_oidc_binding SET revision=2, revoked_at=clock_timestamp() WHERE native_user_id=$1", uid)
	if _, _, err := s.ValidateToken(ctx, result.Token); err == nil || err.Error() != "token is revoked" {
		t.Fatal("native access did not stop")
	}
	if _, _, err := s.RefreshToken(ctx, result.RefreshToken); err == nil || err.Error() != "refresh token is revoked" {
		t.Fatal("native refresh did not stop")
	}
	if result, err := login(2); !errors.Is(err, hboidc.ErrUnbound) || result != nil {
		t.Fatal("revoked subject was not refused")
	}
	var n int
	if err := pool.QueryRowContext(ctx, "SELECT count(*) FROM auth_tokens WHERE user_id=$1 AND is_revoked", uid).Scan(&n); err != nil || n != 2 {
		t.Fatal("unexpected native session count")
	}
}
