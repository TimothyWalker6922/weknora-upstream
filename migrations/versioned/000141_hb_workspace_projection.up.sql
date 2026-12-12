-- Native projection only. HB remains the authority for the active context.
CREATE TABLE public.hb_workspace_projection (
    user_id uuid PRIMARY KEY,
    tenant_id integer NOT NULL,
    binding_revision bigint NOT NULL CHECK (binding_revision > 0),
    member_revision bigint NOT NULL CHECK (member_revision > 0),
    previous bigint NOT NULL CHECK (previous >= 0),
    epoch bigint NOT NULL CHECK (epoch > previous),
    valid_until timestamptz NOT NULL CHECK (isfinite(valid_until)),
    FOREIGN KEY(user_id,tenant_id) REFERENCES public.hb_member_projection(user_id,tenant_id)
);
REVOKE ALL ON public.hb_workspace_projection FROM PUBLIC;
CREATE VIEW public.hb_live_workspace AS
SELECT w.user_id,w.tenant_id,w.epoch
FROM public.hb_workspace_projection w
JOIN public.hb_oidc_binding b ON b.native_user_id=w.user_id AND b.revision=w.binding_revision
JOIN public.users u ON u.id=w.user_id::text
JOIN public.tenants t ON t.id=w.tenant_id
JOIN public.hb_member_projection p ON p.user_id=w.user_id AND p.tenant_id=w.tenant_id
    AND p.binding_revision=w.binding_revision AND p.revision=w.member_revision
JOIN public.tenant_members m ON m.id=p.member_id AND m.user_id=u.id AND m.tenant_id=w.tenant_id
WHERE b.revoked_at IS NULL AND w.valid_until<=b.valid_until AND w.valid_until>clock_timestamp()
    AND u.is_active AND u.deleted_at IS NULL AND NOT u.can_access_all_tenants AND NOT u.is_system_admin
    AND u.tenant_id>0 AND u.tenant_id<>w.tenant_id
    AND t.status='active' AND t.deleted_at IS NULL AND m.status='active' AND m.deleted_at IS NULL
    AND p.role IN ('viewer','contributor') AND m.role=p.role;
REVOKE ALL ON public.hb_live_workspace FROM PUBLIC;

-- Only metadata, never the credential itself. Zero is for a tenantless pair.
CREATE TABLE public.hb_workspace_session (
    token_id varchar(36) PRIMARY KEY REFERENCES public.auth_tokens(id) ON DELETE CASCADE,
    user_id uuid NOT NULL REFERENCES public.hb_oidc_binding(native_user_id),
    binding_revision bigint NOT NULL CHECK (binding_revision>0),
    epoch bigint NOT NULL CHECK (epoch>=0)
);
REVOKE ALL ON public.hb_workspace_session FROM PUBLIC;

-- All sessions issued before the workspace requirement must sign in again.
UPDATE public.auth_tokens a SET is_revoked=true,updated_at=clock_timestamp()
FROM public.hb_oidc_binding b WHERE a.user_id=b.native_user_id::text AND NOT a.is_revoked;
