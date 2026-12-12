LOCK TABLE public.hb_oidc_binding IN ACCESS EXCLUSIVE MODE;
DO $$ BEGIN
    IF EXISTS (SELECT FROM public.hb_oidc_binding WHERE previous_revision IS NOT NULL) THEN
        RAISE EXCEPTION 'preserve binding predecessors';
    END IF;
END $$;
DROP TRIGGER hb_oidc_predecessor ON public.hb_oidc_binding;
DROP FUNCTION public.hb_oidc_predecessor();
ALTER TABLE public.hb_oidc_binding DROP COLUMN previous_revision;
