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

    // 5. Composite table-level PRIMARY KEY + ::boolean JWT cast + EXISTS --diff equivalence
    let cpk_and_exists = r#"
CREATE TABLE public.org_members (
    org_id uuid,
    user_id uuid,
    PRIMARY KEY (org_id, user_id)
);
ALTER TABLE public.org_members ENABLE ROW LEVEL SECURITY;
CREATE POLICY om_self ON public.org_members FOR SELECT TO authenticated
    USING (COALESCE(user_id, auth.uid()) = auth.uid());

CREATE TABLE public.records (
    id uuid PRIMARY KEY,
    org_id uuid NOT NULL,
    min_rank int NOT NULL
);
ALTER TABLE public.records ENABLE ROW LEVEL SECURITY;
CREATE POLICY rec_access ON public.records FOR ALL TO authenticated
    USING (
        (auth.jwt() ->> 'active')::boolean
        AND EXISTS (
            SELECT 1 FROM public.org_members m
            WHERE m.org_id = records.org_id AND m.user_id = auth.uid() AND min_rank >= 1
        )
    );
"#;
    let cpk_refactored = cpk_and_exists.replace("min_rank >= 1", "records.min_rank >= 1");
    let cpk_diff =
        verify_sql_diff_strs("records.sql", cpk_and_exists, &cpk_refactored, &pool, &cfg);
    assert_eq!(
        cpk_diff.status,
        ProofStatus::Proved,
        "{:?}",
        cpk_diff.findings
    );

    // 6. Standalone policy-only follow-up migration + WITH CTE fail-closed + UPDATE USING row takeover
    let policy_only_safe = "CREATE POLICY docs_owner ON public.docs FOR ALL TO authenticated USING (user_id = auth.uid());\n";
    let pol_env = verify_sql_str("004_policy_only.sql", policy_only_safe, &pool, &cfg);
    assert_eq!(
        pol_env.status,
        ProofStatus::Proved,
        "{:?}",
        pol_env.findings
    );

    let cte_pol = "CREATE TABLE public.docs (id uuid PRIMARY KEY, user_id uuid NOT NULL);\nALTER TABLE public.docs ENABLE ROW LEVEL SECURITY;\nCREATE POLICY p ON public.docs FOR SELECT TO authenticated USING (EXISTS (WITH c AS (SELECT 1) SELECT 1 FROM c));\n";
    let cte_env = verify_sql_str("005_cte.sql", cte_pol, &pool, &cfg);
    assert_eq!(cte_env.status, ProofStatus::OutOfFragment);
    assert_eq!(cte_env.findings[0].id, "RLS_UNSUPPORTED_SUBQUERY_FEATURE");

    let upd_takeover = "CREATE TABLE public.notes (id uuid PRIMARY KEY, user_id uuid NOT NULL, body text);\nALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;\nCREATE POLICY p_upd ON public.notes FOR UPDATE TO authenticated USING (body IS NOT NULL) WITH CHECK (user_id = auth.uid());\n";
    let upd_env = verify_sql_str("006_upd.sql", upd_takeover, &pool, &cfg);
    assert_eq!(upd_env.status, ProofStatus::Counterexample);
    assert!(upd_env
        .findings
        .iter()
        .any(|f| f.id == "RLS_TENANT_ISOLATION_BREACH"));
}
