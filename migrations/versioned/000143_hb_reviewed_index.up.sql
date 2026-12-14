-- A generation belongs to one immutable library version. Its terminal marker
-- survives index removal. No archived source or credentials are kept here.
CREATE TABLE public.hb_index_generation (
 library varchar(64) NOT NULL,
 generation varchar(64) PRIMARY KEY CHECK(generation ~ '^hb[.][0-9a-f]{40}$'),
 state text NOT NULL CHECK(state IN ('building','sealed','activating','live','retiring','retired'))
);
REVOKE ALL ON public.hb_index_generation FROM PUBLIC;
CREATE FUNCTION public.hb_index_guard() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE phase text; book text; rev text;
BEGIN
 IF TG_OP='UPDATE' AND (old.knowledge_id LIKE 'hb.%' OR new.knowledge_id LIKE 'hb.%') THEN
  IF (to_jsonb(old)-'updated_at'-'is_enabled') IS DISTINCT FROM (to_jsonb(new)-'updated_at'-'is_enabled')
  THEN RAISE EXCEPTION 'immutable managed chunk'; END IF;
 END IF;
 IF TG_OP='DELETE' THEN book:=old.knowledge_base_id; rev:=old.knowledge_id;
 ELSE book:=new.knowledge_base_id; rev:=new.knowledge_id; END IF;
 IF TG_OP<>'DELETE' AND (new.source_id LIKE 'hb.%' OR new.chunk_id LIKE 'hb.%') AND coalesce(rev,'') NOT LIKE 'hb.%'
 THEN RAISE EXCEPTION 'reserved managed index prefix'; END IF;
 IF rev LIKE 'hb.%' THEN
  IF TG_OP='INSERT' THEN
   INSERT INTO public.hb_index_generation VALUES(book,rev,'building') ON CONFLICT DO NOTHING;
  END IF;
  SELECT state INTO STRICT phase FROM public.hb_index_generation WHERE library=book AND generation=rev FOR UPDATE;
  IF TG_OP='INSERT' AND (phase<>'building' OR new.is_enabled IS DISTINCT FROM false OR new.chunk_id IS DISTINCT FROM new.source_id OR new.source_id NOT LIKE rev||'.%')
   OR TG_OP='UPDATE' AND (phase<>'activating' OR old.is_enabled IS DISTINCT FROM false OR new.is_enabled IS DISTINCT FROM true)
   OR TG_OP='DELETE' AND phase<>'retiring' THEN RAISE EXCEPTION 'invalid managed index transition'; END IF;
 END IF;
 IF TG_OP='DELETE' THEN RETURN old; END IF;
 RETURN new;
END $$;
LOCK TABLE public.embeddings IN ACCESS EXCLUSIVE MODE;
DO $$ BEGIN
 IF EXISTS(SELECT FROM public.embeddings WHERE knowledge_id LIKE 'hb.%' OR source_id LIKE 'hb.%') THEN
  RAISE EXCEPTION 'managed namespace already in use';
 END IF;
END $$;
CREATE TRIGGER hb_index_guard BEFORE INSERT OR UPDATE OR DELETE ON public.embeddings
 FOR EACH ROW EXECUTE FUNCTION public.hb_index_guard();
CREATE TABLE public.hb_index_nonce(nonce varchar(48) PRIMARY KEY,expires_at timestamptz NOT NULL);
REVOKE ALL ON public.hb_index_nonce FROM PUBLIC;
