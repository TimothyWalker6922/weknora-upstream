package hboidc

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

func TestNativeMemberSync(t *testing.T) {
	db, ctx, run, ddl := projectionDB(t, "hb_oidc_member_test")
	rbac, _, _ := strings.Cut(ddl("000043_tenant_rbac"), "-- 2. Backfill")
	run(rbac)
	run(ddl("000044_audit_log"))
	run(ddl("000049_user_preferences"))
	run(ddl("000053_system_admin_and_settings"))
	run(ddl("000140_hb_member_projection"))
	down, err := os.ReadFile("../../../migrations/versioned/000140_hb_member_projection.down.sql")
	if err != nil {
		t.Fatal(err)
	}
	run(string(down))
	run(ddl("000140_hb_member_projection"))
	const uid = "11111111-1111-4111-8111-111111111111"
	const issuer = "https://id.invalid"
	run("INSERT INTO tenants(id,name,api_key,business) SELECT i,'test','unused','test' FROM generate_series(1,4) i")
	run("INSERT INTO users(id,username,email,password_hash,tenant_id) VALUES ('" + uid + "','one','one@example.invalid','disabled',1)")
	bind := Change{Subject: "one", UserID: uid, Revision: 1, ValidUntil: time.Now().UTC().Truncate(time.Second).Add(time.Minute)}
	if _, err := Reconcile(ctx, db, issuer, bind); err != nil {
		t.Fatal(err)
	}
	cmd := MemberChange{Subject: "one", UserID: uid, BindingRevision: 1, TenantID: 2, Role: "viewer", Revision: 1}
	deny := func(c MemberChange) {
		t.Helper()
		if r, err := ReconcileMember(ctx, db, issuer, c); !errors.Is(err, ErrUnbound) || r != (MemberReceipt{}) {
			t.Fatalf("unexpected result %v", err)
		}
	}
	apply := func(c MemberChange) bool {
		t.Helper()
		r, err := ReconcileMember(ctx, db, issuer, c)
		if err != nil || r.MemberChange != c {
			t.Errorf("missing readback: %v", err)
		}
		return r.Changed
	}
	check := func(q string) {
		t.Helper()
		var ok bool
		if err := db.QueryRowContext(ctx, q).Scan(&ok); err != nil || !ok {
			t.Fatal(q, err)
		}
	}
	for _, mutate := range []func(*MemberChange){
		func(c *MemberChange) { c.Subject = "two" }, func(c *MemberChange) { c.UserID = "22222222-2222-4222-8222-222222222222" },
		func(c *MemberChange) { c.BindingRevision++ }, func(c *MemberChange) { c.TenantID = 1 }, func(c *MemberChange) { c.TenantID = 5 },
		func(c *MemberChange) { c.Role = "owner" }, func(c *MemberChange) { c.Role = "admin" }, func(c *MemberChange) { c.Role = "" }, func(c *MemberChange) { c.Previous = 1; c.Revision = 2 },
	} {
		bad := cmd
		mutate(&bad)
		deny(bad)
	}
	for _, col := range []string{"can_access_all_tenants", "is_system_admin"} {
		run("UPDATE users SET " + col + "=true")
		deny(cmd)
		run("UPDATE users SET " + col + "=false")
	}
	run("UPDATE tenants SET status='disabled' WHERE id=2")
	deny(cmd)
	run("UPDATE tenants SET status='active'")
	run("INSERT INTO tenant_members(user_id,tenant_id,role) VALUES ('" + uid + "',3,'viewer')")
	other := cmd
	other.TenantID = 3
	deny(other)
	other.Role = "revoked"
	deny(other)
	other.TenantID = 4
	other.Revision = 5
	if !apply(other) || apply(other) {
		t.Fatal("early removal")
	}
	other.Role = "viewer"
	other.Revision = 1
	deny(other)
	done := make(chan bool, 2)
	for range 2 {
		go func() { done <- apply(cmd) }()
	}
	a, b := <-done, <-done
	if a == b {
		t.Fatal("duplicate delivery")
	}
	run("INSERT INTO auth_tokens(user_id,token,token_type,expires_at) VALUES ('" + uid + "','fixture','access_token',now()+interval '1 minute')")
	if apply(cmd) {
		t.Fatal("duplicate updated")
	}
	change := cmd
	change.Role = "contributor"
	deny(change)
	change.Previous = 1
	change.Revision = 3
	run("ALTER TABLE audit_logs ADD CONSTRAINT reject_change CHECK (action <> 'rbac.member_role_changed')")
	if _, err := ReconcileMember(ctx, db, issuer, change); err == nil {
		t.Fatal("audit failure ignored")
	}
	check("SELECT role='viewer' FROM tenant_members WHERE tenant_id=2")
	check("SELECT NOT is_revoked FROM auth_tokens")
	run("ALTER TABLE audit_logs DROP CONSTRAINT reject_change")
	if !apply(change) || apply(change) {
		t.Fatal("role update")
	}
	check("SELECT is_revoked FROM auth_tokens")
	deny(cmd)
	bad := change
	bad.Previous = 2
	deny(bad)
	run("UPDATE tenant_members SET role='owner' WHERE tenant_id=2")
	deny(change)
	run("UPDATE tenant_members SET role='contributor' WHERE tenant_id=2")
	run("UPDATE users SET is_active=false,preferences='{\"last_active_tenant_id\":2,\"other\":true}'")
	deny(change)
	remove := change
	remove.Role = "revoked"
	remove.Previous = 3
	remove.Revision = 4
	if !apply(remove) || apply(remove) {
		t.Fatal("removal")
	}
	check("SELECT preferences='{\"other\":true}'::jsonb AND tenant_id=1 FROM users")
	check("SELECT count(*)=1 AND min(tenant_id)=3 FROM tenant_members WHERE deleted_at IS NULL")
	check("SELECT count(*)=3 FROM audit_logs WHERE tenant_id=2")
	run("UPDATE users SET is_active=true")
	deny(change)
	rejoin := remove
	rejoin.Role = "viewer"
	rejoin.Previous = 4
	rejoin.Revision = 6
	if !apply(rejoin) {
		t.Fatal("authorized rejoin")
	}
	run("UPDATE tenant_members SET deleted_at=now() WHERE tenant_id=2 AND deleted_at IS NULL")
	deny(rejoin)
	run("INSERT INTO tenant_members(user_id,tenant_id,role) VALUES ('" + uid + "',2,'viewer')")
	deny(rejoin)
	if _, err := db.ExecContext(ctx, string(down)); err == nil || !strings.Contains(err.Error(), "preserve membership revisions") {
		t.Fatal("unsafe downgrade", err)
	}
	check("SELECT count(*)=2 FROM hb_member_projection")
}
