package hboidc

import (
	"database/sql"
	"errors"
	"os"
	"testing"

	_ "github.com/jackc/pgx/v5/stdlib"
)

func TestNativeSubject(t *testing.T) {
	if os.Getenv("HB_TEST_OIDC_PG") != "isolated" {
		t.Skip("requires the disposable PG17 runner")
	}
	db, err := sql.Open("pgx", "dbname=hb_oidc_test sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := t.Context()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	ddl, err := os.ReadFile("../../../migrations/versioned/000138_hb_oidc_binding.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.ExecContext(ctx, string(ddl)); err != nil {
		t.Fatal(err)
	}
	down, err := os.ReadFile("../../../migrations/versioned/000138_hb_oidc_binding.down.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range [][]byte{down, ddl} {
		if _, err = tx.ExecContext(ctx, string(step)); err != nil {
			t.Fatal(err)
		}
	}
	rejectWrite := func(query string) {
		t.Helper()
		if _, err := tx.ExecContext(ctx, "SAVEPOINT probe"); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.ExecContext(ctx, query); err == nil {
			t.Fatal("unexpected mutation")
		}
		if _, err := tx.ExecContext(ctx, "ROLLBACK TO SAVEPOINT probe"); err != nil {
			t.Fatal(err)
		}
	}
	const id = "11111111-1111-4111-8111-111111111111"
	claims := map[string]any{"iss": "https://id.invalid", "sub": "a", "email": "one@example.invalid"}
	deny := func() {
		t.Helper()
		if got, err := Resolve(ctx, tx, claims); !errors.Is(err, ErrUnbound) || got != (Binding{}) {
			t.Fatal("unbound identity resolved")
		}
	}
	deny()
	_, err = tx.ExecContext(ctx, "INSERT INTO public.hb_oidc_binding VALUES ('https://id.invalid','a',$1,1,clock_timestamp()+interval '1 minute',NULL)", id)
	if err != nil {
		t.Fatal(err)
	}
	rejectWrite(string(down))
	rejectWrite("UPDATE public.hb_oidc_binding SET revision=2, subject='new'")
	rejectWrite("UPDATE public.hb_oidc_binding SET revision=1")
	rejectWrite("DELETE FROM public.hb_oidc_binding")
	rejectWrite("TRUNCATE public.hb_oidc_binding")
	rejectWrite("INSERT INTO public.hb_oidc_binding SELECT * FROM public.hb_oidc_binding")
	for _, mail := range []string{"one@example.invalid", "other@example.invalid", ""} {
		claims["email"] = mail
		if got, err := Resolve(ctx, tx, claims); err != nil || got != (Binding{id, 1}) {
			t.Fatal("exact identity rejected", err)
		}
	}
	claims["email"] = "one@example.invalid"
	for _, subject := range []any{"b", "A", " a", "a ", nil, 123} {
		claims["sub"] = subject
		deny()
	}
	claims["sub"] = "a"
	claims["email"] = "one@example.invalid"
	claims["iss"] = "https://different.invalid"
	deny()
	claims["iss"] = "https://id.invalid"
	if _, err = tx.ExecContext(ctx, "UPDATE public.hb_oidc_binding SET revoked_at=clock_timestamp(), revision=2"); err != nil {
		t.Fatal(err)
	}
	deny()
	rejectWrite("UPDATE public.hb_oidc_binding SET revision=3, revoked_at=NULL")
	if _, err = tx.ExecContext(ctx, "INSERT INTO public.hb_oidc_binding VALUES ('https://id.invalid','c','22222222-2222-4222-8222-222222222222',1,clock_timestamp()-interval '1 second',NULL)"); err != nil {
		t.Fatal(err)
	}
	claims["sub"] = "c"
	deny()
}
