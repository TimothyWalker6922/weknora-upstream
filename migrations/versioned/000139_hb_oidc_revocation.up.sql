CREATE INDEX hb_oidc_binding_user_text ON public.hb_oidc_binding ((native_user_id::text));
-- Retire existing native sessions on enrollment and every binding revision.
-- A failed retirement must roll back the binding change in the same transaction.
CREATE FUNCTION public.hb_retire_oidc_sessions() RETURNS trigger LANGUAGE plpgsql
SET search_path=pg_catalog AS $$
BEGIN
    UPDATE public.auth_tokens SET is_revoked=true, updated_at=clock_timestamp()
    WHERE user_id=NEW.native_user_id::text AND NOT is_revoked;
    RETURN NEW;
END $$;
CREATE TRIGGER hb_retire_oidc_sessions AFTER INSERT OR UPDATE ON public.hb_oidc_binding
FOR EACH ROW EXECUTE FUNCTION public.hb_retire_oidc_sessions();

-- Cover bindings created on the previous candidate before the trigger existed.
UPDATE public.auth_tokens AS t SET is_revoked=true, updated_at=clock_timestamp()
FROM public.hb_oidc_binding AS b
WHERE t.user_id=b.native_user_id::text AND NOT t.is_revoked;
