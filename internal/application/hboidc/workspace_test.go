package hboidc

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestNativeWorkspaceEpoch(t *testing.T) {
	db, ctx, run, ddl := projectionDB(t, "hb_oidc_workspace_test")
	rbac, _, _ := strings.Cut(ddl("000043_tenant_rbac"), "-- 2. Backfill")
	run(rbac)
	for _, name := range []string{"000044_audit_log", "000049_user_preferences", "000053_system_admin_and_settings", "000140_hb_member_projection", "000141_hb_workspace_projection"} {
		run(ddl(name))
	}
	down, err := os.ReadFile("../../../migrations/versioned/000141_hb_workspace_projection.down.sql")
	if err != nil {
		t.Fatal(err)
	}
	run(string(down))
	run(ddl("000141_hb_workspace_projection"))
	const uid = "11111111-1111-4111-8111-111111111111"
	const issuer = "https://id.invalid"
	run("INSERT INTO tenants(id,name,api_key,business) SELECT i,'test','unused','test' FROM generate_series(1,3) i")
	run("INSERT INTO users(id,username,email,password_hash,tenant_id) VALUES ('" + uid + "','one','one@example.invalid','disabled',1)")
	until := time.Now().UTC().Truncate(time.Second).Add(time.Minute)
	if _, err := Reconcile(ctx, db, issuer, Change{Subject: "one", UserID: uid, Revision: 1, ValidUntil: until}); err != nil {
		t.Fatal(err)
	}
	member := MemberChange{Subject: "one", UserID: uid, TenantID: 2, BindingRevision: 1, Revision: 1, Role: "viewer"}
	for _, tenant := range []int32{2, 3} {
		member.TenantID = tenant
		if _, err := ReconcileMember(ctx, db, issuer, member); err != nil {
			t.Fatal(err)
		}
	}
	c := WorkspaceChange{Subject: "one", UserID: uid, TenantID: 2, BindingRevision: 1, MemberRevision: 1, Epoch: 3, ValidUntil: until}
	empty := c
	empty.ValidUntil = until.Add(-time.Minute)
	if !expiredResult(ctx, db, issuer, empty, false) || expiredResult(ctx, db, issuer, empty, true) {
		t.Fatal("absent first selection")
	}
	empty.Previous = 1
	if expiredResult(ctx, db, issuer, empty, false) {
		t.Fatal("missing predecessor")
	}
	reject := func(q WorkspaceChange) {
		t.Helper()
		if got, err := ReconcileWorkspace(ctx, db, issuer, q); err == nil || got != (WorkspaceReceipt{}) {
			t.Fatal("unexpected workspace change")
		}
	}
	check := func(q string) {
		t.Helper()
		var ok bool
		if err := db.QueryRowContext(ctx, q).Scan(&ok); err != nil || !ok {
			t.Fatal(q, err)
		}
	}
	if _, err := ObserveWorkspace(ctx, db, issuer, c); err == nil {
		t.Fatal("read issued a workspace")
	}
	for _, edit := range []func(*WorkspaceChange){
		func(q *WorkspaceChange) { q.Subject = "other" }, func(q *WorkspaceChange) { q.TenantID = 1 },
		func(q *WorkspaceChange) { q.Previous = 1 }, func(q *WorkspaceChange) { q.BindingRevision++ },
		func(q *WorkspaceChange) { q.MemberRevision++ }, func(q *WorkspaceChange) { q.ValidUntil = until.Add(time.Second) },
		func(q *WorkspaceChange) { q.ValidUntil = until.Add(-time.Minute) },
	} {
		bad := c
		edit(&bad)
		reject(bad)
	}
	run("ALTER TABLE audit_logs ADD CONSTRAINT reject_workspace CHECK(action<>'hb.workspace_selected') NOT VALID")
	reject(c)
	check("SELECT NOT EXISTS (SELECT FROM hb_workspace_projection)")
	run("ALTER TABLE audit_logs DROP CONSTRAINT reject_workspace")
	first, err := ReconcileWorkspace(ctx, db, issuer, c)
	if err != nil || !first.Changed || first.WorkspaceChange != c {
		t.Fatal("initial selection", err)
	}
	run("INSERT INTO auth_tokens(user_id,token,token_type,expires_at) VALUES ('" + uid + "','fixture','access_token',now()+interval '1 minute')")
	if replay, err := ReconcileWorkspace(ctx, db, issuer, c); err != nil || replay.Changed || replay.WorkspaceChange != c {
		t.Fatal("replay", err)
	}
	other := c
	other.TenantID = 3
	reject(other)
	other.Previous, other.Epoch = 3, 4
	if _, err := ObserveWorkspace(ctx, db, issuer, other); err == nil {
		t.Fatal("observation changed workspace")
	}
	run("ALTER TABLE audit_logs ADD CONSTRAINT reject_switch CHECK(action<>'hb.workspace_selected') NOT VALID")
	reject(other)
	check("SELECT NOT is_revoked FROM auth_tokens")
	check("SELECT epoch=3 FROM hb_live_workspace")
	run("ALTER TABLE audit_logs DROP CONSTRAINT reject_switch")
	results := make(chan WorkspaceReceipt, 2)
	for i := 0; i < 2; i++ {
		go func() {
			receipt, err := ReconcileWorkspace(ctx, db, issuer, other)
			if err != nil {
				t.Errorf("switch failed: %v", err)
			}
			results <- receipt
		}()
	}
	a, b := <-results, <-results
	if a.Changed == b.Changed || a.WorkspaceChange != other || b.WorkspaceChange != other {
		t.Fatal("concurrent switch applied twice or missing receipt")
	}
	check("SELECT is_revoked FROM auth_tokens")
	if receipt, err := ObserveWorkspace(ctx, db, issuer, other); err != nil || receipt.Changed || receipt.WorkspaceChange != other {
		t.Fatal("readback", err)
	}
	reject(c)
	check("SELECT count(*)=1 AND bool_and(tenant_id=3 AND epoch=4) FROM hb_live_workspace")
	check("SELECT count(*)=2 FROM audit_logs WHERE action='hb.workspace_selected'")
	// Loss of a response may outlive the selection. The old grant must not
	// produce a live observation, even when the exact write is recorded.
	next := other
	next.Previous = 4
	next.Epoch = 5
	next.ValidUntil = time.Now().UTC().Truncate(time.Microsecond).Add(750 * time.Millisecond)
	if _, err := ReconcileWorkspace(ctx, db, issuer, next); err != nil {
		t.Fatal(err)
	}
	if expiredResult(ctx, db, issuer, next, true) {
		t.Fatal("non-expired result")
	}
	time.Sleep(time.Until(next.ValidUntil) + 10*time.Millisecond)
	if _, err := ObserveWorkspace(ctx, db, issuer, next); err == nil {
		t.Fatal("live observation after expiry")
	}
	if !expiredResult(ctx, db, issuer, next, true) || expiredResult(ctx, db, issuer, next, false) {
		t.Fatal("expired result not exact")
	}
	skipped := next
	skipped.Previous = 5
	skipped.Epoch = 6
	if expiredResult(ctx, db, issuer, skipped, true) || !expiredResult(ctx, db, issuer, skipped, false) {
		t.Fatal("unchanged epoch not proven")
	}
	for _, edit := range []func(*WorkspaceChange){
		func(q *WorkspaceChange) { q.ValidUntil = q.ValidUntil.Add(-time.Microsecond) },
		func(q *WorkspaceChange) { q.BindingRevision++ },
		func(q *WorkspaceChange) { q.MemberRevision++ },
		func(q *WorkspaceChange) { q.TenantID-- },
	} {
		bad := next
		edit(&bad)
		if expiredResult(ctx, db, issuer, bad, true) || expiredResult(ctx, db, issuer, bad, false) {
			t.Fatal("changed expired selection")
		}
	}
	if expiredResult(ctx, db, issuer, empty, false) || expiredResult(ctx, db, "https://other.invalid", next, true) {
		t.Fatal("wrong selection")
	}
	check("SELECT NOT EXISTS(SELECT FROM hb_live_workspace)")
	check("SELECT count(*)=3 FROM audit_logs WHERE action='hb.workspace_selected'")
	resume := skipped
	resume.ValidUntil = until
	if _, err := ReconcileWorkspace(ctx, db, issuer, resume); err != nil {
		t.Fatal(err)
	}
	if expiredResult(ctx, db, issuer, next, true) || expiredResult(ctx, db, issuer, next, false) || expiredResult(ctx, db, issuer, skipped, true) || expiredResult(ctx, db, issuer, skipped, false) {
		t.Fatal("late proof after newer epoch")
	}
	check("SELECT epoch=6 FROM hb_live_workspace")
	run("UPDATE tenants SET status='disabled' WHERE id=3")
	if _, err := ObserveWorkspace(ctx, db, issuer, resume); err == nil {
		t.Fatal("disabled target")
	}
	check("SELECT NOT EXISTS(SELECT FROM hb_live_workspace)")
	if _, err := Reconcile(ctx, db, issuer, Change{Subject: "one", UserID: uid, Previous: 1, Revision: 2, ValidUntil: until.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	skipped.Epoch = 7
	skipped.Previous = 6
	if !expiredResult(ctx, db, issuer, skipped, false) {
		t.Fatal("renewal prevented historical observation")
	}
	if _, err := db.ExecContext(ctx, string(down)); err == nil || !strings.Contains(err.Error(), "preserve workspace epochs") {
		t.Fatal("unsafe downgrade", err)
	}
}
