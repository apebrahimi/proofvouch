use proofvouch::config::VerifyConfig;
use proofvouch::domains::rls::{verify_sql_diff_strs, verify_sql_str};
use proofvouch::output::ProofStatus;
use proofvouch::solver::SolverPool;

#[test]
fn realworld_supabase_rls_migrations_and_edge_cases() {
    let cfg = VerifyConfig::default();
    let pool = SolverPool::new(&cfg, 1).unwrap();

    // 1. SECURITY DEFINER helper with SET search_path + REVOKE FROM PUBLIC -> PROVED
    let secdef_safe = r#"
CREATE TABLE public.team_members (
    team_id uuid NOT NULL,
    user_id uuid NOT NULL
);
ALTER TABLE public.team_members ENABLE ROW LEVEL SECURITY;
CREATE POLICY tm_self ON public.team_members FOR SELECT TO authenticated
    USING (user_id = auth.uid());

CREATE OR REPLACE FUNCTION public.user_in_team(p_team uuid)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
  SELECT EXISTS (
    SELECT 1 FROM public.team_members m
    WHERE m.team_id = p_team AND m.user_id = auth.uid()
  );
$$;
REVOKE ALL ON FUNCTION public.user_in_team(uuid) FROM PUBLIC;

CREATE TABLE public.tasks (
    id uuid PRIMARY KEY,
    team_id uuid NOT NULL,
    title text NOT NULL
);
ALTER TABLE public.tasks ENABLE ROW LEVEL SECURITY;
CREATE POLICY tasks_team_access ON public.tasks
    FOR ALL TO authenticated
    USING (public.user_in_team(team_id));
"#;
    let env_safe = verify_sql_str("001_tasks.sql", secdef_safe, &pool, &cfg);
    assert_eq!(
        env_safe.status,
        ProofStatus::Proved,
        "{:?}",
        env_safe.findings
    );

    // 2. SECURITY INVOKER self-referencing policy cycle -> RLS_INVOKER_RECURSIVE_HELPER (OUT_OF_FRAGMENT)
    let recursive_rls = r#"
CREATE TABLE public.memberships (
    org_id uuid NOT NULL,
    user_id uuid NOT NULL
);
ALTER TABLE public.memberships ENABLE ROW LEVEL SECURITY;
CREATE POLICY rec_pol ON public.memberships FOR SELECT TO authenticated
    USING (
        EXISTS (
            SELECT 1 FROM public.memberships m2
            WHERE m2.org_id = memberships.org_id AND m2.user_id = auth.uid()
        )
    );
"#;
    let env_rec = verify_sql_str("002_recursive.sql", recursive_rls, &pool, &cfg);
    assert_eq!(env_rec.status, ProofStatus::OutOfFragment);
    assert!(env_rec
        .findings
        .iter()
        .any(|f| f.id == "RLS_INVOKER_RECURSIVE_HELPER"));

    // 3. View missing `security_invoker = true` + Orphan RESTRICTIVE policy + Mutable search_path
    let structural_bugs = r#"
CREATE TABLE public.ledger (
    id uuid PRIMARY KEY,
    owner_id uuid NOT NULL
);
ALTER TABLE public.ledger ENABLE ROW LEVEL SECURITY;
CREATE POLICY restrict_only ON public.ledger AS RESTRICTIVE FOR SELECT TO authenticated
    USING (owner_id = auth.uid());

CREATE VIEW public.ledger_summary AS
    SELECT id, owner_id FROM public.ledger;

CREATE FUNCTION public.unsafe_helper(p_id uuid) RETURNS boolean
LANGUAGE sql SECURITY DEFINER AS $$ SELECT p_id IS NOT NULL; $$;
"#;
    let env_struct = verify_sql_str("003_struct.sql", structural_bugs, &pool, &cfg);
    let ids: Vec<&str> = env_struct.findings.iter().map(|f| f.id.as_str()).collect();
    assert!(ids.contains(&"RLS_ORPHAN_RESTRICTIVE"), "{ids:?}");
    assert!(ids.contains(&"RLS_VIEW_DEFINER_BYPASS"), "{ids:?}");
    assert!(ids.contains(&"RLS_SECDEF_MUTABLE_SEARCH_PATH"), "{ids:?}");
    assert!(ids.contains(&"RLS_SECDEF_PUBLIC_EXECUTE"), "{ids:?}");

    // 4. Tightening a migration (restricting role from PUBLIC to authenticated) -> PROVED non-widening
    let loose = r#"
CREATE TABLE public.notes (id uuid PRIMARY KEY, user_id uuid NOT NULL);
ALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;
CREATE POLICY p ON public.notes FOR SELECT USING (user_id = auth.uid());
"#;
    let tighter = r#"
CREATE TABLE public.notes (id uuid PRIMARY KEY, user_id uuid NOT NULL);
ALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;
CREATE POLICY p ON public.notes FOR SELECT TO authenticated USING (user_id = auth.uid());
"#;
    let diff_ok = verify_sql_diff_strs("notes.sql", loose, tighter, &pool, &cfg);
    assert_eq!(
        diff_ok.status,
        ProofStatus::Proved,
        "{:?}",
        diff_ok.findings
    );
}
