LOCK TABLE public.hb_workspace_projection,public.hb_workspace_session IN ACCESS EXCLUSIVE MODE;
DO $$ BEGIN
    IF EXISTS (SELECT FROM public.hb_workspace_projection) OR EXISTS (SELECT FROM public.hb_workspace_session) THEN
        RAISE EXCEPTION 'preserve workspace epochs';
    END IF;
END $$;
DROP TABLE public.hb_workspace_session;
DROP VIEW public.hb_live_workspace;
DROP TABLE public.hb_workspace_projection;
