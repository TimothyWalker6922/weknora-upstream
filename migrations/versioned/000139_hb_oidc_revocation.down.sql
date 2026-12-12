LOCK TABLE public.hb_oidc_binding IN ACCESS EXCLUSIVE MODE;
DO $$ BEGIN
    IF EXISTS (SELECT FROM public.hb_oidc_binding) THEN
        RAISE EXCEPTION 'cannot remove session retirement for existing bindings';
    END IF;
END $$;
DROP TRIGGER hb_retire_oidc_sessions ON public.hb_oidc_binding;
DROP FUNCTION public.hb_retire_oidc_sessions();
DROP INDEX public.hb_oidc_binding_user_text;
