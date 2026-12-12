package hboidc

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestPrivateWithdrawalServer(t *testing.T) {
	dir := os.Getenv("HB_WITHDRAWAL_TEST_ROOT")
	if dir == "" {
		t.Skip("requires isolated service identities")
	}
	db, ctx, run, ddl := projectionDB(t, "hb_oidc_withdraw_test")
	rbac, _, _ := strings.Cut(ddl("000043_tenant_rbac"), "-- 2. Backfill")
	run(rbac)
	for _, name := range []string{"000044_audit_log", "000049_user_preferences", "000053_system_admin_and_settings", "000140_hb_member_projection"} {
		run(ddl(name))
	}
	const uid = "11111111-1111-4111-8111-111111111111"
	const issuer = "https://id.invalid"
	run("INSERT INTO tenants(id,name,api_key,business) SELECT i,'test','unused','test' FROM generate_series(1,3) i")
	run("INSERT INTO users(id,username,email,password_hash,tenant_id) VALUES ('" + uid + "','one','one@example.invalid','disabled',1)")
	until := time.Now().UTC().Truncate(time.Second).Add(time.Minute)
	if _, err := Reconcile(ctx, db, issuer, Change{Subject: "one", UserID: uid, Revision: 1, ValidUntil: until}); err != nil {
		t.Fatal(err)
	}
	member := MemberChange{Subject: "one", UserID: uid, TenantID: 2, BindingRevision: 1, Revision: 1, Role: "viewer"}
	if _, err := ReconcileMember(ctx, db, issuer, member); err != nil {
		t.Fatal(err)
	}
	run("INSERT INTO auth_tokens(user_id,token,token_type,expires_at) VALUES ('" + uid + "','fixture','access_token',now()+interval '1 minute')")
	cert, roots, client := testServiceIdentity(t, dir, "sender")
	member.Previous, member.Revision, member.Role = 1, 2, "revoked"
	authority, revoke := context.WithCancel(ctx)
	defer revoke()
	handler, err := NewWithdrawalHandler(db, WithdrawalGrant{
		Authority: authority, Client: client, Issuer: issuer, Member: member, Until: until,
	})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots, Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	var dropped atomic.Bool
	fault := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.RequestURI == "/internal/v1/membership/withdraw" {
			handler.ServeHTTP(dropFirstReceipt{w, &dropped}, r)
			return
		}
		handler.ServeHTTP(w, r)
	})
	srv := &http.Server{Handler: fault, ReadTimeout: 3 * time.Second, WriteTimeout: 5 * time.Second}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	fmt.Println(ln.Addr().String())
	var signal [1]byte
	if _, err = io.ReadFull(os.Stdin, signal[:]); err != nil || signal[0] != 1 || !dropped.Load() {
		t.Fatal("missing revocation signal")
	}
	revoke()
	fmt.Println("revoked")
	if _, err = io.Copy(io.Discard, os.Stdin); err != nil {
		t.Fatal(err)
	}
	if err = srv.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if err = <-done; err != http.ErrServerClosed {
		t.Fatal(err)
	}
	var ok bool
	if err = db.QueryRowContext(ctx, `SELECT
  (SELECT count(*) FROM audit_logs WHERE action='rbac.member_removed')=1
  AND (SELECT count(*) FROM audit_logs)=2
  AND (SELECT count(*) FROM tenant_members WHERE deleted_at IS NULL)=0
  AND (SELECT is_revoked FROM auth_tokens)
  AND (SELECT revision=2 AND role='revoked' FROM hb_member_projection)`).Scan(&ok); err != nil || !ok {
		t.Fatal("withdrawal verification", err)
	}
}

// Drop the first committed response at the actual connection boundary.
// Errors are returned normally. A later observation must read the database.
type dropFirstReceipt struct {
	http.ResponseWriter
	dropped *atomic.Bool
}

func (w dropFirstReceipt) Write(data []byte) (int, error) {
	if w.dropped.CompareAndSwap(false, true) {
		conn, _, err := http.NewResponseController(w.ResponseWriter).Hijack()
		if err != nil {
			return 0, err
		}
		return 0, conn.Close()
	}
	return w.ResponseWriter.Write(data)
}

func testServiceIdentity(t *testing.T, dir, leaf string) (tls.Certificate, *x509.CertPool, [32]byte) {
	t.Helper()
	load := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	block, _ := pem.Decode(load(leaf + ".crt"))
	if block == nil {
		t.Fatal("missing sender")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(load("ca.crt")) {
		t.Fatal("invalid CA")
	}
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, "server.crt"), filepath.Join(dir, "server.key"))
	if err != nil {
		t.Fatal(err)
	}

	return cert, roots, sha256.Sum256(block.Bytes)
}

func TestPrivateWorkspaceServer(t *testing.T) {
	privateWorkspaceServer(t, "hb_oidc_selection_test", true)
}

func TestPrivateWorkspaceAcknowledged(t *testing.T) {
	privateWorkspaceServer(t, "hb_oidc_selection_ack_test", false)
}

func privateWorkspaceServer(t *testing.T, database string, loseReply bool) {
	t.Helper()
	dir := os.Getenv("HB_WITHDRAWAL_TEST_ROOT")
	if dir == "" {
		t.Skip("requires isolated service identities")
	}
	db, ctx, run, ddl := projectionDB(t, database)
	rbac, _, _ := strings.Cut(ddl("000043_tenant_rbac"), "-- 2. Backfill")
	run(rbac)
	for _, name := range []string{"000044_audit_log", "000049_user_preferences", "000053_system_admin_and_settings", "000140_hb_member_projection", "000141_hb_workspace_projection"} {
		run(ddl(name))
	}
	const uid = "11111111-1111-4111-8111-111111111111"
	const issuer = "https://id.invalid"
	run("INSERT INTO tenants(id,name,api_key,business) SELECT i,'test','unused','test' FROM generate_series(1,3) i")
	run("INSERT INTO users(id,username,email,password_hash,tenant_id) VALUES ('" + uid + "','one','one@example.invalid','disabled',1)")
	until := time.Now().UTC().Truncate(time.Second).Add(15 * time.Second)
	if _, err := Reconcile(ctx, db, issuer, Change{Subject: "one", UserID: uid, Revision: 1, ValidUntil: until}); err != nil {
		t.Fatal(err)
	}
	member := MemberChange{Subject: "one", UserID: uid, TenantID: 2, BindingRevision: 1, Revision: 1, Role: "viewer"}
	if _, err := ReconcileMember(ctx, db, issuer, member); err != nil {
		t.Fatal(err)
	}
	cert, roots, client := testServiceIdentity(t, dir, "selector")
	authority, revoke := context.WithCancel(ctx)
	defer revoke()
	selection := WorkspaceChange{Subject: "one", UserID: uid, TenantID: 2, BindingRevision: 1, MemberRevision: 1, Epoch: 4, ValidUntil: until}
	grant := WorkspaceGrant{Authority: authority, Client: client, Issuer: issuer, Selection: selection, Until: until}
	handler, err := NewWorkspaceHandler(db, grant)
	if err != nil {
		t.Fatal(err)
	}
	grant.Until = until.Add(-time.Second)
	if _, err := NewWorkspaceHandler(db, grant); err == nil {
		t.Fatal("selection outlived authorization")
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots, Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	var dropped atomic.Bool
	var selections, observations atomic.Int32
	fault := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.RequestURI == "/internal/v1/workspace/select" && r.TLS != nil && len(r.TLS.PeerCertificates) > 0 && sha256.Sum256(r.TLS.PeerCertificates[0].Raw) == client {
			// Count successful responses only, including the one lost after commit.
			handler.ServeHTTP(&countedWorkspaceReply{ResponseWriter: w, count: &selections, drop: loseReply, dropped: &dropped}, r)
			return
		}
		if r.RequestURI == "/internal/v1/workspace/observation" {
			handler.ServeHTTP(&countedWorkspaceReply{ResponseWriter: w, count: &observations}, r)
			return
		}
		handler.ServeHTTP(w, r)
	})
	srv := &http.Server{Handler: fault, ReadTimeout: 3 * time.Second, WriteTimeout: 5 * time.Second}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	fmt.Println(ln.Addr().String(), until.Format(time.RFC3339Nano))
	var signal [1]byte
	if _, err = io.ReadFull(os.Stdin, signal[:]); err != nil || signal[0] != 1 || dropped.Load() != loseReply || selections.Load() != 1 || observations.Load() != 1 {
		t.Fatal("missing revocation signal")
	}
	revoke()
	fmt.Println("revoked")
	if _, err = io.Copy(io.Discard, os.Stdin); err != nil {
		t.Fatal(err)
	}
	if err = srv.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if err = <-done; err != http.ErrServerClosed {
		t.Fatal(err)
	}
	var ok bool
	if err = db.QueryRowContext(ctx, `SELECT
  (SELECT count(*) FROM audit_logs WHERE action='hb.workspace_selected')=1
  AND (SELECT count(*) FROM audit_logs)=2
  AND (SELECT count(*) FROM tenant_members WHERE deleted_at IS NULL)=1
  AND (SELECT epoch=4 AND tenant_id=2 FROM hb_live_workspace)`).Scan(&ok); err != nil || !ok {
		t.Fatal("workspace verification", err)
	}
}

type countedWorkspaceReply struct {
	http.ResponseWriter
	count   *atomic.Int32
	drop    bool
	dropped *atomic.Bool
}

func (w *countedWorkspaceReply) Write(b []byte) (int, error) {
	w.count.Add(1)
	if w.drop {
		return dropFirstReceipt{w.ResponseWriter, w.dropped}.Write(b)
	}
	return w.ResponseWriter.Write(b)
}
