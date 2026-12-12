-- Only empty installations can roll back automatically.
LOCK TABLE public.hb_oidc_binding IN ACCESS EXCLUSIVE MODE;
DO $$ BEGIN
    IF EXISTS (SELECT FROM public.hb_oidc_binding) THEN
        RAISE EXCEPTION 'preserve OIDC binding history';
    END IF;
END $$;
DROP TABLE public.hb_oidc_binding;
DROP FUNCTION public.hb_guard_oidc_binding();
