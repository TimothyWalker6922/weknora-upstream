-- Legacy rows have no provable predecessor. Never infer revision - 1.
ALTER TABLE public.hb_oidc_binding ADD COLUMN previous_revision bigint
    CHECK (previous_revision >= 0 AND previous_revision < revision);

CREATE FUNCTION public.hb_oidc_predecessor() RETURNS trigger LANGUAGE plpgsql
SET search_path=pg_catalog AS $$
BEGIN
    NEW.previous_revision := CASE WHEN TG_OP='INSERT' THEN 0 ELSE OLD.revision END;
    RETURN NEW;
END $$;
CREATE TRIGGER hb_oidc_predecessor BEFORE INSERT OR UPDATE ON public.hb_oidc_binding
    FOR EACH ROW EXECUTE FUNCTION public.hb_oidc_predecessor();
