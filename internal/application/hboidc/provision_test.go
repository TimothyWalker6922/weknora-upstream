package hboidc

import (
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func provisionFixture(t *testing.T, name string) (*sql.DB, context.Context, ProvisionGrant) {
	t.Helper()
	db, ctx, run, ddl := projectionDB(t, name)
	rbac, _, _ := strings.Cut(ddl("000043_tenant_rbac"), "-- 2. Backfill")
	run(rbac)
	for _, name := range []string{"000044_audit_log", "000049_user_preferences", "000053_system_admin_and_settings", "000140_hb_member_projection", "000141_hb_workspace_projection"} {
		run(ddl(name))
	}
	const uid = "11111111-1111-4111-8111-111111111111"
	run("INSERT INTO tenants(id,name,api_key,business) SELECT i,'test','unused','test' FROM generate_series(1,3) i")
	run("INSERT INTO users(id,username,email,password_hash,tenant_id) VALUES ('" + uid + "','one','one@example.invalid','disabled',1)")
	until := time.Now().UTC().Truncate(time.Second).Add(15 * time.Second)
	return db, ctx, ProvisionGrant{Authority: ctx, Issuer: "https://id.invalid", Until: until,
		Binding: Change{Subject: "one", UserID: uid, Revision: 3, ValidUntil: until},
		Member:  MemberChange{Subject: "one", UserID: uid, TenantID: 2, BindingRevision: 3, Revision: 7, Role: "viewer"}}
}

func TestNativeProvision(t *testing.T) {
	db, ctx, g := provisionFixture(t, "hb_oidc_provision_test")
	reject := func(g ProvisionGrant, read bool) {
		t.Helper()
		if err := g.project(ctx, db, read); !errors.Is(err, ErrUnbound) {
			t.Fatal("expected refusal", err)
		}
	}
	accept := func(g ProvisionGrant, read bool) {
		t.Helper()
		if err := g.project(ctx, db, read); err != nil {
			t.Fatal("projection failed", err)
		}
	}
	reject(g, true)
	bad := g
	bad.Member.Previous = 6
	reject(bad, false)
	if _, err := ObserveChange(ctx, db, g.Issuer, g.Binding); !errors.Is(err, ErrUnbound) {
		t.Fatal("partial binding")
	}
	for _, mutate := range []func(*ProvisionGrant){
		func(g *ProvisionGrant) { g.Member.Subject = "two" },
		func(g *ProvisionGrant) { g.Member.BindingRevision++ },
		func(g *ProvisionGrant) { g.Binding.Revoke = true },
		func(g *ProvisionGrant) { g.Member.Role = "revoked" },
		func(g *ProvisionGrant) { g.Member.Role = "owner" },
	} {
		bad = g
		mutate(&bad)
		reject(bad, false)
	}
	accept(g, false)
	accept(g, true)
	accept(g, false)
	renewed := g
	renewed.Binding.Previous = 3
	renewed.Binding.Revision = 5
	renewed.Member.BindingRevision = 5
	renewed.Member.Previous = 6
	renewed.Member.Revision = 9
	renewed.Member.Role = "contributor"
	reject(renewed, false)
	accept(g, true)
	renewed.Member.Previous = 7
	accept(renewed, false)
	accept(renewed, true)
	reject(g, true)
	reject(g, false)
	bad = renewed
	bad.Binding.Previous = 4
	reject(bad, true)
	reject(bad, false)
	// One user can have different member revisions under the same binding.
	peer := renewed
	peer.Member.TenantID = 3
	peer.Member.Previous = 0
	peer.Member.Revision = 1
	peer.Member.Role = "viewer"
	reject(peer, true)
	accept(peer, false)
	accept(peer, true)
	accept(renewed, true)
	var count int
	if err := db.QueryRowContext(ctx, "SELECT count(*) FROM audit_logs").Scan(&count); err != nil || count != 3 {
		t.Fatal("unexpected side effects", count, err)
	}
}

func TestPrivateProvisionServer(t *testing.T) {
	privateProvision(t, true)
}
func TestPrivateProvisionAck(t *testing.T) {
	privateProvision(t, false)
}
func privateProvision(t *testing.T, drop bool) {
	dir := os.Getenv("HB_WITHDRAWAL_TEST_ROOT")
	if dir == "" {
		t.Skip("requires isolated service identities")
	}
	db, ctx, g := provisionFixture(t, "hb_oidc_provision_peer")
	cert, roots, client := testServiceIdentity(t, dir, "provisioner")
	auth, revoke := context.WithCancel(ctx)
	defer revoke()
	g.Client, g.Authority = client, auth
	handler, err := NewProvisionHandler(db, g)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots, Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	var writes, reads atomic.Int32
	var lost atomic.Bool
	srv := &http.Server{ReadTimeout: 3 * time.Second, WriteTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.RequestURI == "/internal/v1/provision/apply" {
			handler.ServeHTTP(&countedWorkspaceReply{ResponseWriter: w, count: &writes, drop: drop, dropped: &lost}, r)
		} else {
			handler.ServeHTTP(&countedWorkspaceReply{ResponseWriter: w, count: &reads}, r)
		}
	})}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	fmt.Println(ln.Addr().String(), g.Until.Format(time.RFC3339Nano))
	var signal [1]byte
	if _, err := io.ReadFull(os.Stdin, signal[:]); err != nil || signal[0] != 1 {
		t.Fatal("revocation signal")
	}
	revoke()
	fmt.Println("revoked")
	if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
		t.Fatal(err)
	}
	if err := srv.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if <-done != http.ErrServerClosed || writes.Load() != 1 || reads.Load() != 1 || lost.Load() != drop {
		t.Fatal("projection receipt mismatch", writes.Load(), reads.Load())
	}
}
