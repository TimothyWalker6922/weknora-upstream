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
	load := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	block, _ := pem.Decode(load("sender.crt"))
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
	member.Previous, member.Revision, member.Role = 1, 2, "revoked"
	authority, revoke := context.WithCancel(ctx)
	defer revoke()
	handler, err := NewWithdrawalHandler(db, WithdrawalGrant{
		Authority: authority, Client: sha256.Sum256(block.Bytes), Issuer: issuer, Member: member, Until: until,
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
