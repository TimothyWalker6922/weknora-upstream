CREATE TABLE public.hb_member_projection (
    user_id uuid NOT NULL REFERENCES public.hb_oidc_binding(native_user_id),
    tenant_id integer NOT NULL REFERENCES public.tenants(id),
    binding_revision bigint NOT NULL CHECK (binding_revision > 0),
    previous bigint NOT NULL CHECK (previous >= 0),
    revision bigint NOT NULL CHECK (revision > previous),
    role text NOT NULL CHECK (role IN ('viewer','contributor','revoked')),
    member_id bigint UNIQUE REFERENCES public.tenant_members(id),
    CHECK ((role='revoked') = (member_id IS NULL)),
    PRIMARY KEY (user_id,tenant_id)
);
REVOKE ALL ON public.hb_member_projection FROM PUBLIC;
