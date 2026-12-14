LOCK TABLE public.embeddings,public.hb_index_generation IN ACCESS EXCLUSIVE MODE;
DO $$ BEGIN
 IF EXISTS(SELECT FROM public.hb_index_generation) THEN RAISE EXCEPTION 'retain managed index generations'; END IF;
END $$;
DROP TRIGGER hb_index_guard ON public.embeddings;
DROP FUNCTION public.hb_index_guard();
DROP TABLE public.hb_index_generation;
DROP TABLE public.hb_index_nonce;
