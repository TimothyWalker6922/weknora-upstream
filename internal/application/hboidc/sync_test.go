package hboidc

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

func projectionDB(t *testing.T, name string) (*sql.DB, context.Context, func(string), func(string) string) {
	if os.Getenv("HB_TEST_OIDC_PG") != "isolated" {
		t.Skip("requires isolated native PG17")
	}
	db, err := sql.Open("pgx", "dbname="+name+" sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	t.Cleanup(cancel)
	run := func(query string) {
		t.Helper()
		if _, err := db.ExecContext(ctx, query); err != nil {
			t.Fatal(err)
		}
	}
	ddl := func(name string) string {
		b, err := os.ReadFile("../../../migrations/versioned/" + name + ".up.sql")
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	_, tenant, _ := strings.Cut(ddl("000000_init"), "CREATE TABLE IF NOT EXISTS tenants")
	tenant, _, _ = strings.Cut(tenant, ");")
	run("CREATE TABLE IF NOT EXISTS tenants" + tenant + ");")
	auth, _, _ := strings.Cut(ddl("000001_agent"), "-- Section 2:")
	run(strings.ReplaceAll(auth, "uuid_generate_v4()", "gen_random_uuid()"))
	run(ddl("000138_hb_oidc_binding"))
	run(ddl("000139_hb_oidc_revocation"))
	run(ddl("000142_hb_oidc_predecessor"))
	return db, ctx, run, ddl
}

func TestNativeProjectionSync(t *testing.T) {
	db, ctx, run, ddl := projectionDB(t, "hb_oidc_sync_test")
	down, err := os.ReadFile("../../../migrations/versioned/000142_hb_oidc_predecessor.down.sql")
	if err != nil {
		t.Fatal(err)
	}
	run(string(down))
	const uid = "11111111-1111-4111-8111-111111111111"
	const other = "22222222-2222-4222-8222-222222222222"
	const issuer = "https://id.invalid"
	run("INSERT INTO users(id,username,email,password_hash) VALUES ('" + uid + "','one','one@example.invalid','disabled'),('" + other + "','two','two@example.invalid','disabled')")
	cmd := Change{Subject: "one", UserID: uid, Revision: 1, ValidUntil: time.Now().UTC().Truncate(time.Second).Add(time.Minute)}
	observe := func(c Change, want bool) {
		t.Helper()
		r, err := ObserveChange(ctx, db, issuer, c)
		if want {
			if err != nil || r != (Receipt{Binding: Binding{c.UserID, c.Revision}, Revoked: c.Revoke}) {
				t.Fatalf("missing exact receipt: %v", err)
			}
		} else if !errors.Is(err, ErrUnbound) || r != (Receipt{}) {
			t.Fatalf("unexpected receipt: %v", err)
		}
	}
	legacy := Change{Subject: "legacy", UserID: "44444444-4444-4444-8444-444444444444", Previous: 1, Revision: 3, Revoke: true, ValidUntil: cmd.ValidUntil}
	if _, err := db.ExecContext(ctx, `INSERT INTO hb_oidc_binding VALUES ($1,$2,$3,$4,$5,clock_timestamp())`, issuer, legacy.Subject, legacy.UserID, legacy.Revision, legacy.ValidUntil); err != nil {
		t.Fatal(err)
	}
	run(ddl("000142_hb_oidc_predecessor"))
	observe(legacy, false)
	observe(cmd, false)
	deny := func(c Change) {
		t.Helper()
		if r, err := Reconcile(ctx, db, issuer, c); !errors.Is(err, ErrUnbound) || r != (Receipt{}) {
			t.Fatalf("invalid projection accepted: %v", err)
		}
	}
	deny(legacy)
	for _, mutate := range []func(*Change){
		func(c *Change) { c.UserID = "not-an-id" }, func(c *Change) { c.Subject = " " }, func(c *Change) { c.Subject = "a\x00b" },
		func(c *Change) { c.Revision = 0 }, func(c *Change) { c.ValidUntil = time.Now().UTC().Truncate(time.Second).Add(-time.Minute) },
		func(c *Change) { c.ValidUntil = c.ValidUntil.Add(time.Nanosecond) }, func(c *Change) { c.Previous = 1 },
		func(c *Change) { c.UserID = "33333333-3333-4333-8333-333333333333" },
	} {
		bad := cmd
		mutate(&bad)
		deny(bad)
	}
	run("UPDATE users SET is_active=false")
	deny(cmd)
	run("UPDATE users SET is_active=true")
	receipts := make(chan Receipt, 2)
	for range 2 {
		go func() {
			r, err := Reconcile(ctx, db, issuer, cmd)
			if err != nil {
				t.Error(err)
			}
			receipts <- r
		}()
	}
	a, b := <-receipts, <-receipts
	if a.Changed == b.Changed || a.Binding != (Binding{uid, 1}) || b.Binding != a.Binding || a.Revoked || b.Revoked {
		t.Fatal("concurrent duplicate not serialized")
	}
	observe(cmd, true)
	if _, err := db.ExecContext(ctx, string(down)); err == nil {
		t.Fatal("downgrade lost evidence")
	}
	bad := cmd
	bad.Subject = "other"
	deny(bad)
	bad = cmd
	bad.UserID = other
	deny(bad)
	bad = cmd
	bad.ValidUntil = cmd.ValidUntil.Add(time.Second)
	deny(bad)
	bad = cmd
	bad.Revision = 2
	deny(bad)
	update := cmd
	update.Previous = 1
	update.Revision = 3
	update.ValidUntil = cmd.ValidUntil.Add(time.Minute)
	if r, err := Reconcile(ctx, db, issuer, update); err != nil || !r.Changed || r.Revision != 3 {
		t.Fatal("renewal", err)
	}
	bad = update
	bad.Previous = 2
	observe(bad, false)
	if r, err := Reconcile(ctx, db, issuer, bad); !errors.Is(err, ErrUnbound) || r != (Receipt{}) {
		t.Errorf("wrong predecessor accepted on update replay: %v", err)
	}
	if r, err := Reconcile(ctx, db, issuer, update); err != nil || r.Changed || r.Revision != update.Revision {
		t.Fatal("exact update replay failed", err)
	}
	observe(update, true)
	observe(cmd, false)
	deny(cmd)
	revoke := update
	revoke.Previous = 3
	revoke.Revision = 4
	revoke.Revoke = true
	run("UPDATE users SET is_active=false")
	for _, want := range []bool{true, false} {
		r, err := Reconcile(ctx, db, issuer, revoke)
		if err != nil || r.Changed != want || !r.Revoked || r.Revision != 4 {
			t.Fatal("revocation", err)
		}
	}
	bad = revoke
	bad.Previous = 2
	observe(bad, false)
	if r, err := Reconcile(ctx, db, issuer, bad); !errors.Is(err, ErrUnbound) || r != (Receipt{}) {
		t.Errorf("wrong predecessor accepted on revoke replay: %v", err)
	}
	if r, err := Reconcile(ctx, db, issuer, revoke); err != nil || r.Changed || r.Revision != revoke.Revision {
		t.Fatal("exact revoke replay failed", err)
	}
	run("UPDATE users SET is_active=true")
	observe(revoke, true)
	observe(update, false)
	deny(update)
	update.Previous = 4
	update.Revision = 5
	deny(update)
	if _, err := Resolve(ctx, db, map[string]any{"iss": issuer, "sub": "one"}); !errors.Is(err, ErrUnbound) {
		t.Fatal("revoked principal resolved")
	}
	// A withdrawal can arrive before the first scheduled enrollment.
	// Preserve the terminal revision so a delayed enrollment cannot win.
	withdrawn := Change{Subject: "withdrawn", UserID: other, Revision: 5, Revoke: true, ValidUntil: cmd.ValidUntil}
	for _, want := range []bool{true, false} {
		r, err := Reconcile(ctx, db, issuer, withdrawn)
		if err != nil || !r.Revoked || r.Changed != want || r.Revision != 5 {
			t.Fatal("early withdrawal not retained")
		}
	}
	withdrawn.Revision = 1
	withdrawn.Revoke = false
	deny(withdrawn)
}
