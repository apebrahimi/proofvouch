CREATE TABLE public.org_members (
    org_id uuid NOT NULL,
    user_id uuid NOT NULL,
    role text NOT NULL
);
ALTER TABLE public.org_members ENABLE ROW LEVEL SECURITY;

CREATE POLICY org_members_self_read ON public.org_members
    FOR SELECT TO authenticated
    USING (user_id = auth.uid());

CREATE TABLE public.documents (
    id uuid PRIMARY KEY,
    org_id uuid NOT NULL,
    published boolean NOT NULL
);
ALTER TABLE public.documents ENABLE ROW LEVEL SECURITY;

CREATE POLICY documents_org_isolation ON public.documents
    FOR ALL TO authenticated
    USING (
        EXISTS (
            SELECT 1 FROM public.org_members m
            WHERE m.org_id = documents.org_id AND m.user_id = auth.uid()
        )
    );

CREATE POLICY documents_public_published ON public.documents
    FOR SELECT TO anon
    USING (published = true);
