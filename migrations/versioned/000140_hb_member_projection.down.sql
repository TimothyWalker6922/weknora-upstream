LOCK TABLE public.hb_member_projection IN ACCESS EXCLUSIVE MODE;
DO $$ BEGIN
    IF EXISTS (SELECT FROM public.hb_member_projection) THEN
        RAISE EXCEPTION 'preserve membership revisions';
    END IF;
END $$;
DROP TABLE public.hb_member_projection;
