package handler_test

import (
	"context"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Tencent/WeKnora/internal/application/hboidc"
	repo "github.com/Tencent/WeKnora/internal/application/repository"
	"github.com/Tencent/WeKnora/internal/application/service"
	"github.com/Tencent/WeKnora/internal/config"
	"github.com/Tencent/WeKnora/internal/handler"
	"github.com/Tencent/WeKnora/internal/middleware"
	"github.com/Tencent/WeKnora/internal/utils"
	"github.com/gin-gonic/gin"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// The disposable PG17 fixture uses TestOIDCBindingPair's schema. Only the
// selected native routes are mounted. Unavailable services remain closed.
func TestNativeBrowserLogin(t *testing.T) {
	if os.Getenv("HB_TEST_OIDC_PG") != "isolated" || os.Getenv("HB_TEST_IDP") != "isolated" {
		t.Skip("isolated native browser only")
	}
	dir := os.Getenv("HB_TEST_BROWSER_DIR")
	issuer := os.Getenv("HB_TEST_ISSUER")
	u, err := url.Parse(issuer)
	if err != nil || u.Hostname() != "127.0.0.1" || u.Port() == "" || issuer != "https://127.0.0.1:"+u.Port()+"/realms/hb-e006-probe" || !filepath.IsAbs(dir) {
		t.Fatal("isolated realm required")
	}
	t.Setenv("SSRF_WHITELIST", "127.0.0.1")
	utils.ResetSSRFWhitelistForTest()
	t.Cleanup(utils.ResetSSRFWhitelistForTest)
	selected := os.Getenv("HB_TEST_SELECTED") == "isolated"
	database := "hb_oidc_test"
	if selected {
		database = "hb_browser_choice"
	}
	db, err := gorm.Open(postgres.Open("dbname="+database+" sslmode=disable"), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal("fixture DB")
	}
	pool, err := db.DB()
	if err != nil {
		t.Fatal("pool")
	}
	defer pool.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	uid := "44444444-4444-4444-8444-444444444444"
	if selected {
		// Only the private selector may establish this workspace. Never
		// synthesize a second binding or overwrite the live projection here.
		uid = "11111111-1111-4111-8111-111111111111"
		var ready bool
		if err := pool.QueryRowContext(ctx, `SELECT count(*)=1 FROM hb_live_workspace WHERE user_id=$1 AND tenant_id=2 AND epoch=4`, uid).Scan(&ready); err != nil || !ready {
			t.Fatal("missing selected workspace")
		}
	} else {
		const subject = "f1a586d1-bd32-43f9-9202-21f129d70c67"
		if _, err := pool.ExecContext(ctx, "INSERT INTO users(id,username,email,password_hash,tenant_id) VALUES ($1,'native-only','different@example.invalid','disabled',1)", uid); err != nil {
			t.Fatal("user")
		}
		until := time.Now().UTC().Truncate(time.Second).Add(2 * time.Minute)
		if r, err := hboidc.Reconcile(ctx, pool, issuer, hboidc.Change{Subject: subject, UserID: uid, Revision: 1, ValidUntil: until}); err != nil || !r.Changed {
			t.Fatal("binding")
		}
		if r, err := hboidc.ReconcileMember(ctx, pool, issuer, hboidc.MemberChange{Subject: subject, UserID: uid, TenantID: 2, Role: "viewer", Revision: 1, BindingRevision: 1}); err != nil || !r.Changed {
			t.Fatal("member")
		}
		if r, err := hboidc.ReconcileWorkspace(ctx, pool, issuer, hboidc.WorkspaceChange{Subject: subject, UserID: uid, TenantID: 2, BindingRevision: 1, MemberRevision: 1, Epoch: 7, ValidUntil: until}); err != nil || !r.Changed {
			t.Fatal("workspace")
		}
	}
	port, err := os.ReadFile(filepath.Join(dir, "web-port"))
	if err != nil {
		t.Fatal("port")
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:"+string(port))
	if err != nil {
		t.Fatal("listener")
	}
	defer listener.Close()
	cfg := &config.Config{FrontendBaseURL: "https://" + listener.Addr().String(), OIDCAuth: &config.OIDCAuthConfig{Enable: true, Scopes: []string{"openid"}, PKCEEnabled: true, ClientID: "native-local-probe", IssuerURL: issuer, DiscoveryURL: issuer + "/.well-known/openid-configuration"}}
	users, tokens := repo.NewUserRepository(db), repo.NewAuthTokenRepository(db)
	tenants := service.NewTenantService(repo.NewTenantRepository(db), nil, nil)
	members := service.NewTenantMemberService(repo.NewTenantMemberRepository(db), nil, users, tokens)
	accounts := service.NewUserService(cfg, users, tokens, tenants, members, nil)
	h := handler.NewAuthHandler(cfg, accounts, tenants, nil, nil)
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(middleware.ErrorHandler())
	auth := middleware.Auth(tenants, accounts, members, nil, cfg)
	if os.Getenv("HB_TEST_NATIVE_MIGRATIONS") != "" {
		if !cfg.Tenant.IsRBACEnforced() {
			t.Fatal("viewer enforcement required")
		}
		installWorkspaceResources(t, ctx, pool)
		mountWorkspaceReads(router, db, cfg, accounts, tenants, auth)
	}
	api := router.Group("/api/v1/auth", auth)
	api.GET("/oidc/start", h.OIDCStart)
	api.GET("/oidc/callback", h.OIDCRedirectCallback)
	api.POST("/oidc/finish", h.FinishOIDC)
	api.GET("/me", h.GetCurrentUser)
	api.POST("/logout", h.Logout)
	api.POST("/refresh", h.RefreshToken)
	dist := os.Getenv("HB_TEST_DIST")
	router.Static("/assets", filepath.Join(dist, "assets"))
	router.StaticFile("/config.js", filepath.Join(dist, "config.js"))
	router.StaticFile("/login", filepath.Join(dist, "index.html"))
	server := http.Server{Handler: router, ReadHeaderTimeout: 5 * time.Second}
	defer server.Close()
	stopped := make(chan error, 1)
	go func() {
		stopped <- server.ServeTLS(listener, filepath.Join(dir, "server.crt"), filepath.Join(dir, "server.key"))
	}()
	if err := os.WriteFile(filepath.Join(dir, "native-ready"), nil, 0600); err != nil {
		t.Fatal("ready")
	}
	for {
		select {
		case <-ctx.Done():
			t.Fatal("browser timed out")
		case <-stopped:
			t.Fatal("server stopped")
		case <-time.After(100 * time.Millisecond):
			if _, err := os.Stat(filepath.Join(dir, "native-done")); err == nil {
				var passed bool
				pairs := 2
				if os.Getenv("HB_TEST_NATIVE_MIGRATIONS") != "" {
					// Joint: one active reload. Selected: one department round trip.
					pairs++
				}
				if err := pool.QueryRowContext(ctx, "SELECT count(*)=$2 AND bool_and(is_revoked) FROM auth_tokens WHERE user_id=$1", uid, 2*pairs).Scan(&passed); err != nil || !passed {
					t.Fatal("native logout incomplete")
				}
				return
			}
		}
	}
}
