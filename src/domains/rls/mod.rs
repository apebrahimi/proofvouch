pub mod checks;
pub mod lower;
pub mod schema;
pub mod splitter;

use std::fs;
use std::path::Path;

use crate::config::VerifyConfig;
use crate::domains::rls::checks::{verify_rls_diff, verify_rls_state};
use crate::domains::rls::schema::RlsSchemaState;
use crate::output::VerificationEnvelope;
use crate::solver::SolverPool;

pub fn verify_sql_str(
    file_label: &str,
    sql_source: &str,
    pool: &SolverPool,
    cfg: &VerifyConfig,
) -> VerificationEnvelope {
    let mut state = RlsSchemaState::new();
    state.replay_sql_file(file_label, sql_source);
    verify_rls_state(&state, pool, cfg)
}

pub fn verify_sql_diff_strs(
    file_label: &str,
    old_sql: &str,
    new_sql: &str,
    pool: &SolverPool,
    cfg: &VerifyConfig,
) -> VerificationEnvelope {
    let mut old_state = RlsSchemaState::new();
    old_state.replay_sql_file(&format!("{file_label}@old"), old_sql);
    let mut new_state = RlsSchemaState::new();
    new_state.replay_sql_file(file_label, new_sql);
    verify_rls_diff(&old_state, &new_state, pool, cfg)
}

pub fn verify_sql_path(path: &Path, pool: &SolverPool, cfg: &VerifyConfig) -> VerificationEnvelope {
    if path.is_dir() {
        let mut sql_files = Vec::new();
        if let Ok(entries) = fs::read_dir(path) {
            for e in entries.flatten() {
                let p = e.path();
                if p.extension().and_then(|s| s.to_str()) == Some("sql") {
                    sql_files.push(p);
                }
            }
        }
        sql_files.sort();
        let mut state = RlsSchemaState::new();
        for f in sql_files {
            match fs::read_to_string(&f) {
                Ok(raw) => state.replay_sql_file(&f.display().to_string(), &raw),
                Err(err) => {
                    return VerificationEnvelope::error(
                        "IO_READ_ERROR",
                        &f.display().to_string(),
                        &format!("Failed reading SQL migration: {err}"),
                        "Ensure migration file exists and is readable UTF-8.",
                    );
                }
            }
        }
        verify_rls_state(&state, pool, cfg)
    } else {
        match fs::read_to_string(path) {
            Ok(raw) => verify_sql_str(&path.display().to_string(), &raw, pool, cfg),
            Err(err) => VerificationEnvelope::error(
                "IO_READ_ERROR",
                &path.display().to_string(),
                &format!("Failed reading SQL file: {err}"),
                "Ensure SQL file exists and is readable UTF-8.",
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::output::ProofStatus;

    #[test]
    fn proves_well_isolated_rls_and_catches_leak_null_hijack_and_diff_widening() {
        let cfg = VerifyConfig::default();
        let pool = SolverPool::new(&cfg, 1).unwrap();

        // 1. Safe tenant-isolated table with NOT NULL + correlated EXISTS membership
        let safe_sql = r#"
CREATE TABLE public.org_members (
    org_id uuid NOT NULL,
    user_id uuid NOT NULL,
    role text NOT NULL
);
ALTER TABLE public.org_members ENABLE ROW LEVEL SECURITY;
CREATE POLICY members_self ON public.org_members
    FOR SELECT TO authenticated
    USING (user_id = auth.uid());

CREATE TABLE public.documents (
    id uuid PRIMARY KEY,
    org_id uuid NOT NULL,
    published boolean NOT NULL
);
ALTER TABLE public.documents ENABLE ROW LEVEL SECURITY;
CREATE POLICY docs_org_member ON public.documents
    FOR ALL TO authenticated
    USING (
        EXISTS (
            SELECT 1 FROM public.org_members m
            WHERE m.org_id = documents.org_id AND m.user_id = auth.uid()
        )
    );
CREATE POLICY docs_public_published ON public.documents
    FOR SELECT TO anon
    USING (published = true);
"#;
        let safe_env = verify_sql_str("safe.sql", safe_sql, &pool, &cfg);
        assert_eq!(
            safe_env.status,
            ProofStatus::Proved,
            "Expected Proved, got: {:?}",
            safe_env.findings
        );

        // 2. Buggy migration: nullable COALESCE leak + UPDATE WITH CHECK (true) hijack + broken EXISTS join
        let buggy_sql = r#"
CREATE TABLE public.invoices (
    id uuid PRIMARY KEY,
    user_id uuid
);
ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;
CREATE POLICY inv_null_leak ON public.invoices
    FOR SELECT TO authenticated
    USING (COALESCE(user_id, auth.uid()) = auth.uid());
CREATE POLICY inv_hijack ON public.invoices
    FOR UPDATE TO authenticated
    USING (user_id = auth.uid())
    WITH CHECK (true);
"#;
        let buggy_env = verify_sql_str("buggy.sql", buggy_sql, &pool, &cfg);
        assert_eq!(buggy_env.status, ProofStatus::Counterexample);
        let ids: Vec<&str> = buggy_env.findings.iter().map(|f| f.id.as_str()).collect();
        assert!(
            ids.contains(&"RLS_NULL_BYPASS"),
            "missing RLS_NULL_BYPASS: {ids:?}"
        );
        assert!(
            ids.contains(&"RLS_UPDATE_TENANT_HIJACK"),
            "missing RLS_UPDATE_TENANT_HIJACK: {ids:?}"
        );

        // 3. Diff privilege widening: dropping `AND m.role = 'admin'` widens DELETE access
        let old_mig = r#"
CREATE TABLE public.projects (id uuid PRIMARY KEY, user_id uuid NOT NULL, tier text NOT NULL);
ALTER TABLE public.projects ENABLE ROW LEVEL SECURITY;
CREATE POLICY p_del ON public.projects FOR DELETE TO authenticated
    USING (user_id = auth.uid() AND tier = 'free');
"#;
        let new_mig = r#"
CREATE TABLE public.projects (id uuid PRIMARY KEY, user_id uuid NOT NULL, tier text NOT NULL);
ALTER TABLE public.projects ENABLE ROW LEVEL SECURITY;
CREATE POLICY p_del ON public.projects FOR DELETE TO authenticated
    USING (user_id = auth.uid());
"#;
        let diff_env = verify_sql_diff_strs("projects.sql", old_mig, new_mig, &pool, &cfg);
        assert_eq!(diff_env.status, ProofStatus::Counterexample);
        assert!(diff_env
            .findings
            .iter()
            .any(|f| f.id == "RLS_PRIVILEGE_WIDENING"));
    }

    #[test]
    fn proves_and_catches_custom_tenant_columns_integer_settings_and_custom_pg_roles() {
        let cfg = VerifyConfig::default();
        let pool = SolverPool::new(&cfg, 1).unwrap();

        // 1. Custom non-Supabase role `app_user` + `team_id` integer with `current_setting(...)::int`: SAFE -> PROVED
        let safe_custom = r#"
CREATE TABLE public.boards (
    id integer PRIMARY KEY,
    team_id integer NOT NULL,
    title text
);
ALTER TABLE public.boards ENABLE ROW LEVEL SECURITY;
CREATE POLICY boards_app_user ON public.boards
    FOR ALL TO app_user
    USING (team_id = current_setting('app.team_id', true)::int)
    WITH CHECK (team_id = current_setting('app.team_id', true)::int);
"#;
        let env_safe = verify_sql_str("safe_custom.sql", safe_custom, &pool, &cfg);
        assert_eq!(
            env_safe.status,
            ProofStatus::Proved,
            "Expected safe custom role + int team_id to prove, got: {:?}",
            env_safe.findings
        );

        // 2. Custom role `app_user` + `company_id` wildcard leak + `team_id` COALESCE NULL bypass + custom `corp_slug` UPDATE hijack
        let buggy_custom = r#"
CREATE TABLE public.accounts (
    id uuid PRIMARY KEY,
    company_id uuid NOT NULL,
    team_id uuid,
    corp_slug text NOT NULL
);
ALTER TABLE public.accounts ENABLE ROW LEVEL SECURITY;
CREATE POLICY acc_select ON public.accounts
    FOR SELECT TO app_user
    USING (COALESCE(team_id, auth.uid()) = auth.uid());
CREATE POLICY acc_update ON public.accounts
    FOR UPDATE TO app_user
    USING (corp_slug = current_setting('app.corp_slug', true))
    WITH CHECK (true);
"#;
        let env_bug = verify_sql_str("buggy_custom.sql", buggy_custom, &pool, &cfg);
        assert_eq!(env_bug.status, ProofStatus::Counterexample);
        let ids: Vec<&str> = env_bug.findings.iter().map(|f| f.id.as_str()).collect();
        assert!(
            ids.contains(&"RLS_NULL_BYPASS"),
            "missing RLS_NULL_BYPASS on team_id for app_user: {ids:?}"
        );
        assert!(
            ids.contains(&"RLS_UPDATE_TENANT_HIJACK"),
            "missing RLS_UPDATE_TENANT_HIJACK on AST-inferred corp_slug for app_user: {ids:?}"
        );
        assert!(
            ids.contains(&"RLS_USING_TRUE_WILDCARD"),
            "missing RLS_USING_TRUE_WILDCARD on app_user: {ids:?}"
        );

        // 3. Diff widening on custom role `TO app_user` MUST NOT be silently skipped!
        let old_custom = r#"
CREATE TABLE public.tickets (id uuid PRIMARY KEY, company_id uuid NOT NULL, archived boolean NOT NULL);
ALTER TABLE public.tickets ENABLE ROW LEVEL SECURITY;
CREATE POLICY t_app ON public.tickets FOR SELECT TO app_user
    USING (company_id = current_setting('app.company_id', true)::uuid AND archived = false);
"#;
        let new_custom = r#"
CREATE TABLE public.tickets (id uuid PRIMARY KEY, company_id uuid NOT NULL, archived boolean NOT NULL);
ALTER TABLE public.tickets ENABLE ROW LEVEL SECURITY;
CREATE POLICY t_app ON public.tickets FOR SELECT TO app_user
    USING (company_id = current_setting('app.company_id', true)::uuid);
"#;
        let env_diff = verify_sql_diff_strs("tickets.sql", old_custom, new_custom, &pool, &cfg);
        assert_eq!(env_diff.status, ProofStatus::Counterexample);
        assert!(
            env_diff
                .findings
                .iter()
                .any(|f| f.id == "RLS_PRIVILEGE_WIDENING"),
            "missing RLS_PRIVILEGE_WIDENING for custom role app_user: {:?}",
            env_diff.findings
        );
    }
}
