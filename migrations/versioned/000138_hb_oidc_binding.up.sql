-- Native-only, initially empty. No HB database access or email backfill.
CREATE TABLE public.hb_oidc_binding (
    issuer varchar(512) COLLATE "C" NOT NULL CHECK (issuer <> '' AND issuer = btrim(issuer)),
    subject varchar(255) COLLATE "C" NOT NULL CHECK (subject <> '' AND subject = btrim(subject)),
    native_user_id uuid UNIQUE NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0),
    valid_until timestamptz NOT NULL CHECK (isfinite(valid_until)),
    revoked_at timestamptz CHECK (revoked_at IS NULL OR isfinite(revoked_at)),
    PRIMARY KEY (issuer, subject)
);
REVOKE ALL ON public.hb_oidc_binding FROM PUBLIC;

CREATE FUNCTION public.hb_guard_oidc_binding() RETURNS trigger LANGUAGE plpgsql
SET search_path=pg_catalog AS $$
BEGIN
    IF TG_OP <> 'UPDATE' THEN
        RAISE EXCEPTION 'retain revoked OIDC bindings' USING ERRCODE='23514';
    END IF;
    IF ROW(OLD.issuer, OLD.subject, OLD.native_user_id) IS DISTINCT FROM
       ROW(NEW.issuer, NEW.subject, NEW.native_user_id)
       OR OLD.revoked_at IS NOT NULL OR NEW.revision <= OLD.revision THEN
        RAISE EXCEPTION 'invalid OIDC binding revision' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER hb_oidc_binding_history BEFORE UPDATE OR DELETE ON public.hb_oidc_binding
FOR EACH ROW EXECUTE FUNCTION public.hb_guard_oidc_binding();
CREATE TRIGGER hb_oidc_binding_truncate BEFORE TRUNCATE ON public.hb_oidc_binding
FOR EACH STATEMENT EXECUTE FUNCTION public.hb_guard_oidc_binding();
