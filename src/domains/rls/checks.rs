use std::collections::BTreeSet;

use crate::config::VerifyConfig;
use crate::domains::rls::lower::{
    collect_patterns_from_expr, is_public_visibility_column, is_tenant_or_owner_column, KleeneVal,
    RlsLowerError, RlsLoweringCtx, RowBinding, StringArena,
};
use crate::domains::rls::schema::{
    is_system_schema, ColScalarKind, RlsCommand, RlsSchemaState, TableMeta,
};
use crate::output::{
    DomainKind, Finding, ObligationOutcome, ObligationReport, Severity, SourceSpan,
    VerificationEnvelope,
};
use crate::solver::smtlib::{SmtExpr, SmtObligation};
use crate::solver::{SolveVerdict, SolverPool};

pub fn verify_rls_state(
    state: &RlsSchemaState,
    pool: &SolverPool,
    cfg: &VerifyConfig,
) -> VerificationEnvelope {
    if !state.had_any_rls_relevant_ddl && state.replay_findings.is_empty() {
        return VerificationEnvelope::passthrough(
            "No PostgreSQL tables, views, functions, or RLS policies found in SQL input.",
        );
    }

    let mut findings: Vec<Finding> = state
        .replay_findings
        .iter()
        .filter(|f| !cfg.is_rule_ignored(&f.id))
        .cloned()
        .collect();
    let mut obligations: Vec<ObligationReport> = Vec::new();

    // 1. Structural Function Checks (SECURITY DEFINER search_path & PUBLIC EXECUTE)
    for func in state.functions.values() {
        let fn_schema = func.qualified_name.split('.').next().unwrap_or("public");
        if is_system_schema(fn_schema) {
            continue;
        }
        if func.security_definer {
            if !func.has_search_path && !cfg.is_rule_ignored("RLS_SECDEF_MUTABLE_SEARCH_PATH") {
                findings.push(Finding {
                    id: "RLS_SECDEF_MUTABLE_SEARCH_PATH".to_string(),
                    domain: DomainKind::Rls,
                    severity: Severity::High,
                    title: format!(
                        "SECURITY DEFINER function '{}' omits 'SET search_path', allowing schema-shadowing privilege escalation",
                        func.qualified_name
                    ),
                    span: func.span.clone(),
                    witness: None,
                    smt2_sha256: None,
                    remediation: format!(
                        "Add `SET search_path = ''` (or `SET search_path = pg_catalog, public`) to `{}` and schema-qualify all table references.",
                        func.qualified_name
                    ),
                });
            }
            if func.public_execute && !cfg.is_rule_ignored("RLS_SECDEF_PUBLIC_EXECUTE") {
                findings.push(Finding {
                    id: "RLS_SECDEF_PUBLIC_EXECUTE".to_string(),
                    domain: DomainKind::Rls,
                    severity: Severity::Warn,
                    title: format!(
                        "SECURITY DEFINER function '{}' retains default PUBLIC EXECUTE privilege",
                        func.qualified_name
                    ),
                    span: func.span.clone(),
                    witness: None,
                    smt2_sha256: None,
                    remediation: format!(
                        "Run `REVOKE ALL ON FUNCTION {} FROM PUBLIC;` and grant EXECUTE only to required roles.",
                        func.qualified_name
                    ),
                });
            }
        }
    }

    // 2. Structural View & Materialized View RLS Bypass Checks
    for view in state.views.values() {
        let v_schema = view.qualified_name.split('.').next().unwrap_or("public");
        if is_system_schema(v_schema) || view.revoked_anon_or_public {
            continue;
        }
        let touches_rls_table = view.referenced_tables.iter().any(|t| {
            state
                .tables
                .get(t)
                .map(|tm| tm.rls_enabled || !is_system_schema(&tm.schema))
                .unwrap_or(false)
        });
        if !touches_rls_table {
            continue;
        }
        if view.materialized {
            if !cfg.is_rule_ignored("RLS_MATVIEW_BYPASS") {
                findings.push(Finding {
                    id: "RLS_MATVIEW_BYPASS".to_string(),
                    domain: DomainKind::Rls,
                    severity: Severity::High,
                    title: format!(
                        "Materialized view '{}' caches rows from RLS-scoped table(s) ({}) without enforcing per-caller RLS",
                        view.qualified_name,
                        view.referenced_tables.join(", ")
                    ),
                    span: view.span.clone(),
                    witness: None,
                    smt2_sha256: None,
                    remediation: format!(
                        "Revoke SELECT on `{}` from `anon` and `PUBLIC`, or query via a `WITH (security_invoker = true)` view.",
                        view.qualified_name
                    ),
                });
            }
        } else if !view.security_invoker && !cfg.is_rule_ignored("RLS_VIEW_DEFINER_BYPASS") {
            findings.push(Finding {
                id: "RLS_VIEW_DEFINER_BYPASS".to_string(),
                domain: DomainKind::Rls,
                severity: Severity::High,
                title: format!(
                    "View '{}' executes as view owner (missing `security_invoker = true`), bypassing RLS on {}",
                    view.qualified_name,
                    view.referenced_tables.join(", ")
                ),
                span: view.span.clone(),
                witness: None,
                smt2_sha256: None,
                remediation: format!(
                    "Set `WITH (security_invoker = true)` on view `{}` (PostgreSQL 15+).",
                    view.qualified_name
                ),
            });
        }
    }

    // 3. Per-Table Structural & Z3 SMT Mathematical Proofs
    for table in state.tables.values() {
        if is_system_schema(&table.schema) {
            continue;
        }

        if !table.rls_enabled {
            if !(table.revoked_anon && table.revoked_public)
                && !cfg.is_rule_ignored("RLS_TABLE_UNPROTECTED")
            {
                findings.push(Finding {
                    id: "RLS_TABLE_UNPROTECTED".to_string(),
                    domain: DomainKind::Rls,
                    severity: Severity::Critical,
                    title: format!(
                        "Table '{}' does not have Row-Level Security enabled",
                        table.qualified_name
                    ),
                    span: table.span.clone(),
                    witness: None,
                    smt2_sha256: None,
                    remediation: format!(
                        "Add `ALTER TABLE {} ENABLE ROW LEVEL SECURITY;` and define explicit policies.",
                        table.qualified_name
                    ),
                });
            }
            continue;
        }

        // Build unified StringArena across all policies on this table
        let mut arena = StringArena::new();
        let mut arena_err: Option<(RlsLowerError, SourceSpan)> = None;
        for pol in table.policies.values() {
            let mut visited = BTreeSet::new();
            if let Some(u) = &pol.using_expr {
                if let Err(e) = collect_patterns_from_expr(u, state, &mut arena, &mut visited) {
                    arena_err = Some((e, pol.span.clone()));
                    break;
                }
            }
            if let Some(wc) = &pol.with_check_expr {
                if let Err(e) = collect_patterns_from_expr(wc, state, &mut arena, &mut visited) {
                    arena_err = Some((e, pol.span.clone()));
                    break;
                }
            }
        }
        if arena_err.is_none() {
            if let Err(e) = arena.compile() {
                arena_err = Some((e, table.span.clone()));
            }
        }
        if let Some((err, err_span)) = arena_err {
            record_lower_error(
                &err,
                &table.qualified_name,
                "string_dfa_compile",
                &err_span,
                cfg,
                &mut findings,
                &mut obligations,
            );
            continue;
        }

        // Check Orphan Restrictive Policies per command
        for cmd in RlsCommand::ALL {
            let matching_pols: Vec<_> = table
                .policies
                .values()
                .filter(|p| p.matches_command(cmd))
                .collect();
            let has_restrictive = matching_pols.iter().any(|p| !p.permissive);
            let has_permissive = matching_pols.iter().any(|p| p.permissive);
            if has_restrictive && !has_permissive && !cfg.is_rule_ignored("RLS_ORPHAN_RESTRICTIVE")
            {
                let span = matching_pols
                    .iter()
                    .find(|p| !p.permissive)
                    .map(|p| p.span.clone())
                    .unwrap_or_else(|| table.span.clone());
                findings.push(Finding {
                    id: "RLS_ORPHAN_RESTRICTIVE".to_string(),
                    domain: DomainKind::Rls,
                    severity: Severity::High,
                    title: format!(
                        "Table '{}' defines RESTRICTIVE policy for {} with zero PERMISSIVE policies (denies all rows)",
                        table.qualified_name,
                        cmd.as_str()
                    ),
                    span,
                    witness: None,
                    smt2_sha256: None,
                    remediation: "PostgreSQL requires at least one PERMISSIVE policy before RESTRICTIVE policies take effect; add a PERMISSIVE base policy.".to_string(),
                });
            }
        }

        // Identify tenant/owner columns and visibility boolean columns on `table`
        let tenant_cols: Vec<String> = table
            .columns
            .keys()
            .filter(|c| is_tenant_or_owner_column(c))
            .cloned()
            .collect();
        let vis_cols: Vec<String> = table
            .columns
            .iter()
            .filter(|(c, m)| is_public_visibility_column(c, m))
            .map(|(c, _)| c.clone())
            .collect();

        // Proof 1: Anonymous exposure (`RLS_ANON_EXPOSURE`) across SELECT / INSERT / UPDATE / DELETE
        if !table.revoked_anon && !cfg.is_rule_ignored("RLS_ANON_EXPOSURE") {
            for cmd in RlsCommand::ALL {
                if !table_has_permissive_policy_for(state, table, cmd, "anon") {
                    continue;
                }
                // For SELECT without any tenant column AND explicitly targeting `TO anon`, skip;
                // otherwise verify anon cannot read private/tenant rows or mutate data.
                let explicit_anon_select_without_vis = cmd == RlsCommand::Select
                    && vis_cols.is_empty()
                    && tenant_cols.is_empty()
                    && table
                        .policies
                        .values()
                        .any(|p| p.matches_command(cmd) && p.roles.iter().any(|r| r == "anon"));
                if explicit_anon_select_without_vis {
                    continue;
                }

                run_anon_exposure_proof(
                    state,
                    table,
                    cmd,
                    &vis_cols,
                    &arena,
                    pool,
                    cfg,
                    &mut findings,
                    &mut obligations,
                );
            }
        }

        // Proof 2: Unconditional Wildcard Policy (`RLS_USING_TRUE_WILDCARD`) on write commands for `authenticated`
        if !cfg.is_rule_ignored("RLS_USING_TRUE_WILDCARD") {
            for cmd in [RlsCommand::Insert, RlsCommand::Update, RlsCommand::Delete] {
                if !table_has_permissive_policy_for(state, table, cmd, "authenticated") {
                    continue;
                }
                run_tautology_write_check(
                    state,
                    table,
                    cmd,
                    &arena,
                    pool,
                    cfg,
                    &mut findings,
                    &mut obligations,
                );
            }
        }

        // Proof 3, 4 & 5: Nullable Tenant Bypass, Cross-Tenant Isolation Breach & UPDATE Hijack
        if !tenant_cols.is_empty() {
            for tcol in &tenant_cols {
                let col_not_null = table.columns.get(tcol).map(|m| m.not_null).unwrap_or(false);
                if !col_not_null && !cfg.is_rule_ignored("RLS_NULL_BYPASS") {
                    for cmd in RlsCommand::ALL {
                        if !table_has_permissive_policy_for(state, table, cmd, "authenticated") {
                            continue;
                        }
                        run_null_bypass_proof(
                            state,
                            table,
                            cmd,
                            cmd == RlsCommand::Insert,
                            tcol,
                            &vis_cols,
                            &arena,
                            pool,
                            cfg,
                            &mut findings,
                            &mut obligations,
                        );
                    }
                }
            }

            if !cfg.is_rule_ignored("RLS_TENANT_ISOLATION_BREACH") {
                for cmd in RlsCommand::ALL {
                    if !table_has_permissive_policy_for(state, table, cmd, "authenticated") {
                        continue;
                    }
                    run_tenant_isolation_proof(
                        state,
                        table,
                        cmd,
                        cmd == RlsCommand::Insert,
                        &tenant_cols,
                        &vis_cols,
                        &arena,
                        pool,
                        cfg,
                        &mut findings,
                        &mut obligations,
                    );
                }
            }

            if table_has_permissive_policy_for(state, table, RlsCommand::Update, "authenticated")
                && !cfg.is_rule_ignored("RLS_UPDATE_TENANT_HIJACK")
            {
                for tcol in &tenant_cols {
                    run_update_hijack_proof(
                        state,
                        table,
                        tcol,
                        &tenant_cols,
                        &arena,
                        pool,
                        cfg,
                        &mut findings,
                        &mut obligations,
                    );
                }
            }
        }
    }

    VerificationEnvelope::from_parts(findings, obligations)
}

/// Proves whether `new_state` widens row-level privileges relative to `old_state`
/// (`SAT(Eff_new && !Eff_old)`) across all shared RLS tables, roles, and commands.
pub fn verify_rls_diff(
    old_state: &RlsSchemaState,
    new_state: &RlsSchemaState,
    pool: &SolverPool,
    cfg: &VerifyConfig,
) -> VerificationEnvelope {
    let mut base_env = verify_rls_state(new_state, pool, cfg);
    let mut findings = base_env.findings;
    let mut obligations = base_env.obligations;
    for old_rf in &old_state.replay_findings {
        if !cfg.is_rule_ignored(&old_rf.id) && !findings.iter().any(|f| f.id == old_rf.id) {
            findings.push(old_rf.clone());
        }
    }

    for (qname, new_tbl) in &new_state.tables {
        if is_system_schema(&new_tbl.schema) {
            continue;
        }
        let Some(old_tbl) = old_state.tables.get(qname) else {
            continue;
        };

        // Disable RLS regression
        if old_tbl.rls_enabled && !new_tbl.rls_enabled {
            findings.push(Finding {
                id: "RLS_PRIVILEGE_WIDENING".to_string(),
                domain: DomainKind::Rls,
                severity: Severity::Critical,
                title: format!(
                    "Migration disables Row-Level Security on previously protected table '{qname}'"
                ),
                span: new_tbl.span.clone(),
                witness: None,
                smt2_sha256: None,
                remediation: format!(
                    "Keep `ALTER TABLE {qname} ENABLE ROW LEVEL SECURITY;` enabled."
                ),
            });
            continue;
        }
        if !old_tbl.rls_enabled || !new_tbl.rls_enabled {
            continue;
        }

        // Compile joint StringArena across old + new policies
        let mut arena = StringArena::new();
        let mut arena_err: Option<RlsLowerError> = None;
        for (st, tb) in [(old_state, old_tbl), (new_state, new_tbl)] {
            for pol in tb.policies.values() {
                let mut vis = BTreeSet::new();
                if let Some(u) = &pol.using_expr {
                    if let Err(e) = collect_patterns_from_expr(u, st, &mut arena, &mut vis) {
                        arena_err = Some(e);
                    }
                }
                if let Some(wc) = &pol.with_check_expr {
                    if let Err(e) = collect_patterns_from_expr(wc, st, &mut arena, &mut vis) {
                        arena_err = Some(e);
                    }
                }
            }
        }
        if arena_err.is_none() {
            if let Err(e) = arena.compile() {
                arena_err = Some(e);
            }
        }
        if let Some(err) = arena_err {
            if !findings.iter().any(|f| f.id == err.code) {
                record_lower_error(
                    &err,
                    qname,
                    "diff_string_dfa_compile",
                    &new_tbl.span,
                    cfg,
                    &mut findings,
                    &mut obligations,
                );
            }
            continue;
        }

        let diff_phases = [
            (RlsCommand::Select, false, "SELECT"),
            (RlsCommand::Insert, true, "INSERT"),
            (RlsCommand::Update, false, "UPDATE_USING"),
            (RlsCommand::Update, true, "UPDATE_CHECK"),
            (RlsCommand::Delete, false, "DELETE"),
        ];

        for role in ["anon", "authenticated"] {
            for (cmd, use_wc, phase_label) in diff_phases {
                let ob_id = format!(
                    "rls_diff_{}_{}_{}",
                    qname.replace('.', "_"),
                    role,
                    phase_label
                );
                let mut ob = SmtObligation::new(&ob_id);
                let row = RowBinding {
                    table_qname: qname.clone(),
                    alias: new_tbl.table.clone(),
                    row_prefix: "row".to_string(),
                };

                let (eff_new, new_cols, new_claims) = {
                    let mut ctx_new = RlsLoweringCtx::new(new_state, cfg, &arena, &mut ob, role);
                    match ctx_new.effective_table_rls(new_tbl, cmd, use_wc, &row) {
                        Ok(e) => (e, ctx_new.declared_cols, ctx_new.declared_jwt_claims),
                        Err(err) => {
                            if !findings.iter().any(|f| f.id == err.code) {
                                let sp = policy_span_for_cmd(new_tbl, cmd);
                                record_lower_error(
                                    &err,
                                    qname,
                                    "no_privilege_widening",
                                    &sp,
                                    cfg,
                                    &mut findings,
                                    &mut obligations,
                                );
                            }
                            continue;
                        }
                    }
                };

                // Evaluate old effective RLS over the SAME symbolic row, session, and shared `db_sub_` pool!
                let mut ctx_old = RlsLoweringCtx::new(old_state, cfg, &arena, &mut ob, role);
                ctx_old.declared_cols.extend(new_cols);
                ctx_old.declared_jwt_claims.extend(new_claims);
                let eff_old = match ctx_old.effective_table_rls(old_tbl, cmd, use_wc, &row) {
                    Ok(e) => e,
                    Err(err) => {
                        if !findings.iter().any(|f| f.id == err.code) {
                            let sp = policy_span_for_cmd(new_tbl, cmd);
                            record_lower_error(
                                &err,
                                qname,
                                "no_privilege_widening",
                                &sp,
                                cfg,
                                &mut findings,
                                &mut obligations,
                            );
                        }
                        continue;
                    }
                };

                if eff_new == SmtExpr::BoolLit(false) {
                    continue;
                }

                ctx_old
                    .ob
                    .assert(SmtExpr::and(vec![eff_new, SmtExpr::not(eff_old)]));

                match pool.solve(ctx_old.ob, cfg) {
                    SolveVerdict::Unsat {
                        elapsed_ms,
                        smt2_sha256,
                    } => {
                        obligations.push(ObligationReport {
                            id: ob_id,
                            domain: DomainKind::Rls,
                            target: format!("{qname} ({role} {})", cmd.as_str()),
                            property: "no_privilege_widening".to_string(),
                            outcome: ObligationOutcome::Proved,
                            solver_ms: elapsed_ms,
                            smt2_sha256: Some(smt2_sha256),
                            witness: None,
                        });
                    }
                    SolveVerdict::Sat {
                        model,
                        elapsed_ms,
                        smt2_sha256,
                        ..
                    } => {
                        let witness = ctx_old.decode_witness(&model);
                        obligations.push(ObligationReport {
                            id: ob_id,
                            domain: DomainKind::Rls,
                            target: format!("{qname} ({role} {})", cmd.as_str()),
                            property: "no_privilege_widening".to_string(),
                            outcome: ObligationOutcome::Counterexample,
                            solver_ms: elapsed_ms,
                            smt2_sha256: Some(smt2_sha256.clone()),
                            witness: Some(witness.clone()),
                        });
                        if !cfg.is_rule_ignored("RLS_PRIVILEGE_WIDENING") {
                            findings.push(Finding {
                                id: "RLS_PRIVILEGE_WIDENING".to_string(),
                                domain: DomainKind::Rls,
                                severity: Severity::High,
                                title: format!(
                                    "Migration widens {} access on '{}' for role '{}' relative to baseline policy",
                                    cmd.as_str(),
                                    qname,
                                    role
                                ),
                                span: policy_span_for_cmd(new_tbl, cmd),
                                witness: Some(witness),
                                smt2_sha256: Some(smt2_sha256),
                                remediation: "Verify the newly permitted rows and role grants are intentional or tighten the policy predicate.".to_string(),
                            });
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    base_env = VerificationEnvelope::from_parts(findings, obligations);
    base_env
}

fn table_has_permissive_policy_for(
    state: &RlsSchemaState,
    table: &TableMeta,
    cmd: RlsCommand,
    role: &str,
) -> bool {
    table
        .policies
        .values()
        .any(|p| p.permissive && p.matches_command(cmd) && state.policy_applies_to_role(p, role))
}

fn policy_span_for_cmd(table: &TableMeta, cmd: RlsCommand) -> SourceSpan {
    table
        .policies
        .values()
        .find(|p| p.matches_command(cmd))
        .map(|p| p.span.clone())
        .unwrap_or_else(|| table.span.clone())
}

#[allow(clippy::too_many_arguments)]
fn run_anon_exposure_proof(
    state: &RlsSchemaState,
    table: &TableMeta,
    cmd: RlsCommand,
    vis_cols: &[String],
    arena: &StringArena,
    pool: &SolverPool,
    cfg: &VerifyConfig,
    findings: &mut Vec<Finding>,
    obligations: &mut Vec<ObligationReport>,
) {
    let ob_id = format!(
        "rls_anon_{}_{}",
        table.qualified_name.replace('.', "_"),
        cmd.as_str()
    );
    let mut ob = SmtObligation::new(&ob_id);
    let mut ctx = RlsLoweringCtx::new(state, cfg, arena, &mut ob, "anon");
    let row = RowBinding {
        table_qname: table.qualified_name.clone(),
        alias: table.table.clone(),
        row_prefix: "row".to_string(),
    };
    let use_wc = cmd == RlsCommand::Insert;
    let eff = match ctx.effective_table_rls(table, cmd, use_wc, &row) {
        Ok(e) => e,
        Err(err) => {
            let sp = policy_span_for_cmd(table, cmd);
            record_lower_error(
                &err,
                &table.qualified_name,
                "anon_isolation",
                &sp,
                cfg,
                findings,
                obligations,
            );
            return;
        }
    };

    // For SELECT, constrain any boolean public-visibility flags (`published`, `is_public`) to FALSE
    // so explicit public-post policies (`USING (published = true)`) are proved safe on private rows!
    if cmd == RlsCommand::Select {
        for vc in vis_cols {
            if let KleeneVal::Bool { val, is_null } = ctx.ensure_row_column(&row, vc, None) {
                ctx.ob.assert(SmtExpr::or(vec![is_null, SmtExpr::not(val)]));
            }
        }
    }
    ctx.ob.assert(eff);

    let span = policy_span_for_cmd(table, cmd);
    dispatch_proof(
        pool,
        cfg,
        &ctx,
        ob_id,
        format!("{} ({})", table.qualified_name, cmd.as_str()),
        "anon_cannot_access_private_or_write",
        "RLS_ANON_EXPOSURE",
        Severity::Critical,
        format!(
            "Unauthenticated role 'anon' (auth.uid() IS NULL) can {} rows in '{}'",
            cmd.as_str(),
            table.qualified_name
        ),
        format!(
            "Restrict policy with `TO authenticated` and bind ownership (e.g. `auth.uid() = user_id`) on `{}`.",
            table.qualified_name
        ),
        span,
        findings,
        obligations,
    );
}

#[allow(clippy::too_many_arguments)]
fn run_tautology_write_check(
    state: &RlsSchemaState,
    table: &TableMeta,
    cmd: RlsCommand,
    arena: &StringArena,
    pool: &SolverPool,
    cfg: &VerifyConfig,
    findings: &mut Vec<Finding>,
    _obligations: &mut Vec<ObligationReport>,
) {
    // Check if `!Eff` is UNSAT even when auth.uid() IS NULL (meaning the write policy is a pure `TRUE` tautology!)
    let ob_id = format!(
        "rls_wildcard_{}_{}",
        table.qualified_name.replace('.', "_"),
        cmd.as_str()
    );
    let mut ob = SmtObligation::new(&ob_id);
    let mut ctx = RlsLoweringCtx::new(state, cfg, arena, &mut ob, "authenticated");
    let row = RowBinding {
        table_qname: table.qualified_name.clone(),
        alias: table.table.clone(),
        row_prefix: "row".to_string(),
    };
    let use_wc = matches!(cmd, RlsCommand::Insert | RlsCommand::Update);
    let Ok(eff) = ctx.effective_table_rls(table, cmd, use_wc, &row) else {
        return;
    };
    ctx.ob.assert(SmtExpr::not(eff));

    if let SolveVerdict::Unsat { smt2_sha256, .. } = pool.solve(ctx.ob, cfg) {
        findings.push(Finding {
            id: "RLS_USING_TRUE_WILDCARD".to_string(),
            domain: DomainKind::Rls,
            severity: Severity::High,
            title: format!(
                "Write policy for {} on '{}' is an unconditional tautology (permits any authenticated user to mutate every row)",
                cmd.as_str(),
                table.qualified_name
            ),
            span: policy_span_for_cmd(table, cmd),
            witness: None,
            smt2_sha256: Some(smt2_sha256),
            remediation: format!(
                "Replace `USING (true)` / `WITH CHECK (true)` on `{}` with a tenant or owner predicate.",
                table.qualified_name
            ),
        });
    }
}

#[allow(clippy::too_many_arguments)]
fn run_null_bypass_proof(
    state: &RlsSchemaState,
    table: &TableMeta,
    cmd: RlsCommand,
    use_wc: bool,
    tenant_col: &str,
    vis_cols: &[String],
    arena: &StringArena,
    pool: &SolverPool,
    cfg: &VerifyConfig,
    findings: &mut Vec<Finding>,
    obligations: &mut Vec<ObligationReport>,
) {
    let ob_id = format!(
        "rls_null_bypass_{}_{}_{}",
        table.qualified_name.replace('.', "_"),
        tenant_col,
        cmd.as_str()
    );
    let mut ob = SmtObligation::new(&ob_id);
    let mut ctx = RlsLoweringCtx::new(state, cfg, arena, &mut ob, "authenticated");
    let row = RowBinding {
        table_qname: table.qualified_name.clone(),
        alias: table.table.clone(),
        row_prefix: "row".to_string(),
    };

    let eff = match ctx.effective_table_rls(table, cmd, use_wc, &row) {
        Ok(e) => e,
        Err(err) => {
            let sp = policy_span_for_cmd(table, cmd);
            record_lower_error(
                &err,
                &table.qualified_name,
                "null_bypass",
                &sp,
                cfg,
                findings,
                obligations,
            );
            return;
        }
    };

    // Authenticated caller has non-null auth.uid(), while row.<tenant_col> IS NULL
    ctx.ob
        .assert(SmtExpr::not(SmtExpr::var("session__uid__null")));
    let tval = ctx.ensure_row_column(&row, tenant_col, None);
    ctx.ob.assert(tval.is_null_expr());
    for vc in vis_cols {
        if let KleeneVal::Bool { val, is_null } = ctx.ensure_row_column(&row, vc, None) {
            ctx.ob.assert(SmtExpr::or(vec![is_null, SmtExpr::not(val)]));
        }
    }
    ctx.ob.assert(eff);

    let span = policy_span_for_cmd(table, cmd);
    dispatch_proof(
        pool,
        cfg,
        &ctx,
        ob_id,
        format!("{}.{} ({})", table.qualified_name, tenant_col, cmd.as_str()),
        "nullable_tenant_column_cannot_bypass_rls",
        "RLS_NULL_BYPASS",
        Severity::High,
        format!(
            "Nullable tenant column '{}.{}' allows {} access when NULL (e.g. via COALESCE, IS NULL, or IS NOT DISTINCT FROM)",
            table.qualified_name,
            tenant_col,
            cmd.as_str()
        ),
        format!(
            "Add `NOT NULL` constraint to `{}.{}` or require `{tenant_col} IS NOT NULL` before matching.",
            table.qualified_name, tenant_col
        ),
        span,
        findings,
        obligations,
    );
}

#[allow(clippy::too_many_arguments)]
fn run_tenant_isolation_proof(
    state: &RlsSchemaState,
    table: &TableMeta,
    cmd: RlsCommand,
    use_wc: bool,
    tenant_cols: &[String],
    vis_cols: &[String],
    arena: &StringArena,
    pool: &SolverPool,
    cfg: &VerifyConfig,
    findings: &mut Vec<Finding>,
    obligations: &mut Vec<ObligationReport>,
) {
    let ob_id = format!(
        "rls_tenant_iso_{}_{}",
        table.qualified_name.replace('.', "_"),
        cmd.as_str()
    );
    let mut ob = SmtObligation::new(&ob_id);
    let mut ctx = RlsLoweringCtx::new(state, cfg, arena, &mut ob, "authenticated");
    let row = RowBinding {
        table_qname: table.qualified_name.clone(),
        alias: table.table.clone(),
        row_prefix: "row".to_string(),
    };

    let eff = match ctx.effective_table_rls(table, cmd, use_wc, &row) {
        Ok(e) => e,
        Err(err) => {
            let sp = policy_span_for_cmd(table, cmd);
            record_lower_error(
                &err,
                &table.qualified_name,
                "tenant_isolation",
                &sp,
                cfg,
                findings,
                obligations,
            );
            return;
        }
    };

    // Authenticated caller with non-null auth.uid()
    ctx.ob
        .assert(SmtExpr::not(SmtExpr::var("session__uid__null")));

    // Target row is completely foreign to caller across ALL tenant/owner columns on the table
    assert_row_is_foreign_to_caller(&mut ctx, &row, tenant_cols);

    // Any boolean public visibility flag on target row is FALSE (private row)
    for vc in vis_cols {
        if let KleeneVal::Bool { val, is_null } = ctx.ensure_row_column(&row, vc, None) {
            ctx.ob.assert(SmtExpr::or(vec![is_null, SmtExpr::not(val)]));
        }
    }

    ctx.ob.assert(eff);

    let cols_joined = tenant_cols.join(", ");
    let span = policy_span_for_cmd(table, cmd);
    dispatch_proof(
        pool,
        cfg,
        &ctx,
        ob_id,
        format!("{} ({})", table.qualified_name, cmd.as_str()),
        "cross_tenant_isolation",
        "RLS_TENANT_ISOLATION_BREACH",
        Severity::Critical,
        format!(
            "Cross-tenant {} breach on '{}': authenticated user can access row belonging to another tenant/owner ({})",
            cmd.as_str(),
            table.qualified_name,
            cols_joined
        ),
        format!(
            "Bind `{}` to `auth.uid()` (or a correlated membership `EXISTS` join equating both tenant key and `user_id = auth.uid()`) across all permissive policies on `{}`.",
            cols_joined, table.qualified_name
        ),
        span,
        findings,
        obligations,
    );
}

fn assert_row_is_foreign_to_caller(
    ctx: &mut RlsLoweringCtx<'_>,
    target_row: &RowBinding,
    tenant_cols: &[String],
) {
    let mut foreign_vals = Vec::new();
    for tcol in tenant_cols {
        let tkv = ctx.ensure_row_column(target_row, tcol, None);
        if let KleeneVal::Scalar {
            val,
            is_null,
            is_string_pool,
        } = tkv
        {
            ctx.ob.assert(SmtExpr::not(is_null));
            if is_string_pool {
                ctx.ob
                    .assert(SmtExpr::ne(val.clone(), SmtExpr::var("session__uid__val")));
                for claim in ctx.declared_jwt_claims.clone() {
                    if is_tenant_or_owner_column(&claim)
                        || claim.contains("tenant")
                        || claim.contains("org")
                    {
                        ctx.ob.assert(SmtExpr::or(vec![
                            SmtExpr::var(format!("jwt__{claim}__null")),
                            SmtExpr::ne(val.clone(), SmtExpr::var(format!("jwt__{claim}__val"))),
                        ]));
                    }
                }
                foreign_vals.push((tcol.clone(), val));
            }
        }
    }

    // Caller holds NO inner ACL/membership skolem row authorizing any foreign tenant value on `target_row`
    let skolem_prefixes: BTreeSet<String> = ctx
        .declared_cols
        .keys()
        .filter(|k| k.starts_with("db_sub_") || k.starts_with("sub_") || k.starts_with("insub_"))
        .filter_map(|k| k.split("__col__").next().map(String::from))
        .collect();

    for sp in skolem_prefixes {
        let user_col_key = [
            "user_id",
            "member_id",
            "owner_id",
            "profile_id",
            "account_id",
        ]
        .into_iter()
        .map(|uc| format!("{sp}__col__{uc}"))
        .find(|k| ctx.declared_cols.contains_key(k));

        for (tcol, row_t_val) in &foreign_vals {
            let tenant_fk_key = [
                tcol.as_str(),
                "org_id",
                "organization_id",
                "tenant_id",
                "workspace_id",
                "team_id",
                "project_id",
            ]
            .into_iter()
            .map(|tc| format!("{sp}__col__{tc}"))
            .find(|k| ctx.declared_cols.contains_key(k));

            if let (Some(uk), Some(tk)) = (&user_col_key, tenant_fk_key) {
                if ctx
                    .declared_cols
                    .get(&tk)
                    .map(|(k, _)| *k != ColScalarKind::Int)
                    .unwrap_or(false)
                {
                    let both_match = SmtExpr::and(vec![
                        SmtExpr::var(format!("{sp}__present")),
                        SmtExpr::not(SmtExpr::var(format!("{uk}__null"))),
                        SmtExpr::eq(
                            SmtExpr::var(format!("{uk}__val")),
                            SmtExpr::var("session__uid__val"),
                        ),
                        SmtExpr::not(SmtExpr::var(format!("{tk}__null"))),
                        SmtExpr::eq(SmtExpr::var(format!("{tk}__val")), row_t_val.clone()),
                    ]);
                    ctx.ob.assert(SmtExpr::not(both_match));
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_update_hijack_proof(
    state: &RlsSchemaState,
    table: &TableMeta,
    tenant_col: &str,
    all_tenant_cols: &[String],
    arena: &StringArena,
    pool: &SolverPool,
    cfg: &VerifyConfig,
    findings: &mut Vec<Finding>,
    obligations: &mut Vec<ObligationReport>,
) {
    let ob_id = format!(
        "rls_update_hijack_{}_{}",
        table.qualified_name.replace('.', "_"),
        tenant_col
    );
    let mut ob = SmtObligation::new(&ob_id);
    let mut ctx = RlsLoweringCtx::new(state, cfg, arena, &mut ob, "authenticated");
    let old_row = RowBinding {
        table_qname: table.qualified_name.clone(),
        alias: table.table.clone(),
        row_prefix: "old_row".to_string(),
    };
    let new_row = RowBinding {
        table_qname: table.qualified_name.clone(),
        alias: table.table.clone(),
        row_prefix: "new_row".to_string(),
    };

    let eff_using = match ctx.effective_table_rls(table, RlsCommand::Update, false, &old_row) {
        Ok(e) => e,
        Err(err) => {
            let sp = policy_span_for_cmd(table, RlsCommand::Update);
            record_lower_error(
                &err,
                &table.qualified_name,
                "update_hijack",
                &sp,
                cfg,
                findings,
                obligations,
            );
            return;
        }
    };
    let Ok(eff_check) = ctx.effective_table_rls(table, RlsCommand::Update, true, &new_row) else {
        return;
    };

    ctx.ob
        .assert(SmtExpr::not(SmtExpr::var("session__uid__null")));

    let old_t = ctx.ensure_row_column(&old_row, tenant_col, None);
    let new_t = ctx.ensure_row_column(&new_row, tenant_col, None);
    let (
        KleeneVal::Scalar {
            val: old_v,
            is_null: old_n,
            is_string_pool: sp1,
        },
        KleeneVal::Scalar {
            val: new_v,
            is_null: new_n,
            is_string_pool: sp2,
        },
    ) = (old_t, new_t)
    else {
        return;
    };
    if sp1 != sp2 {
        return;
    }

    ctx.ob.assert(SmtExpr::not(old_n));
    ctx.ob.assert(SmtExpr::not(new_n));
    ctx.ob.assert(SmtExpr::ne(new_v, old_v));
    // Reassigning `new_row` into a target tenant that is completely unauthorized for the caller!
    assert_row_is_foreign_to_caller(&mut ctx, &new_row, all_tenant_cols);
    ctx.ob.assert(eff_using);
    ctx.ob.assert(eff_check);

    let span = policy_span_for_cmd(table, RlsCommand::Update);
    dispatch_proof(
        pool,
        cfg,
        &ctx,
        ob_id,
        format!("{}.{} (UPDATE)", table.qualified_name, tenant_col),
        "update_cannot_reassign_tenant_owner",
        "RLS_UPDATE_TENANT_HIJACK",
        Severity::High,
        format!(
            "UPDATE policy on '{}' checks '{}' in USING without enforcing matching WITH CHECK, allowing cross-tenant row reassignment",
            table.qualified_name, tenant_col
        ),
        format!(
            "Add an explicit `WITH CHECK ({tenant_col} = auth.uid())` (or omit `WITH CHECK (true)` so PostgreSQL inherits `USING`) on `{}`.",
            table.qualified_name
        ),
        span,
        findings,
        obligations,
    );
}

#[allow(clippy::too_many_arguments)]
fn dispatch_proof(
    pool: &SolverPool,
    cfg: &VerifyConfig,
    ctx: &RlsLoweringCtx<'_>,
    ob_id: String,
    target: String,
    property: &str,
    rule_id: &str,
    severity: Severity,
    title: String,
    remediation: String,
    span: SourceSpan,
    findings: &mut Vec<Finding>,
    obligations: &mut Vec<ObligationReport>,
) {
    match pool.solve(ctx.ob, cfg) {
        SolveVerdict::Unsat {
            elapsed_ms,
            smt2_sha256,
        } => {
            obligations.push(ObligationReport {
                id: ob_id,
                domain: DomainKind::Rls,
                target,
                property: property.to_string(),
                outcome: ObligationOutcome::Proved,
                solver_ms: elapsed_ms,
                smt2_sha256: Some(smt2_sha256),
                witness: None,
            });
        }
        SolveVerdict::Sat {
            model,
            elapsed_ms,
            smt2_sha256,
            ..
        } => {
            let witness = ctx.decode_witness(&model);
            obligations.push(ObligationReport {
                id: ob_id,
                domain: DomainKind::Rls,
                target,
                property: property.to_string(),
                outcome: ObligationOutcome::Counterexample,
                solver_ms: elapsed_ms,
                smt2_sha256: Some(smt2_sha256.clone()),
                witness: Some(witness.clone()),
            });
            findings.push(Finding {
                id: rule_id.to_string(),
                domain: DomainKind::Rls,
                severity,
                title,
                span,
                witness: Some(witness),
                smt2_sha256: Some(smt2_sha256),
                remediation,
            });
        }
        SolveVerdict::Unknown {
            reason,
            elapsed_ms,
            smt2_sha256,
        } => {
            obligations.push(ObligationReport {
                id: ob_id,
                domain: DomainKind::Rls,
                target,
                property: property.to_string(),
                outcome: ObligationOutcome::Timeout,
                solver_ms: elapsed_ms,
                smt2_sha256: Some(smt2_sha256.clone()),
                witness: None,
            });
            findings.push(Finding {
                id: "SOLVER_TIMEOUT_OR_UNKNOWN".to_string(),
                domain: DomainKind::Rls,
                severity: Severity::High,
                title: format!("Solver boundary reached on RLS obligation ({property}): {reason}"),
                span,
                witness: None,
                smt2_sha256: Some(smt2_sha256),
                remediation:
                    "Increase timeout_ms/rlimit in .proofvouch.toml or simplify policy expression."
                        .to_string(),
            });
        }
        SolveVerdict::Error { code, message } => {
            obligations.push(ObligationReport {
                id: ob_id,
                domain: DomainKind::Rls,
                target,
                property: property.to_string(),
                outcome: ObligationOutcome::Error,
                solver_ms: 0.0,
                smt2_sha256: None,
                witness: None,
            });
            findings.push(Finding {
                id: code.to_string(),
                domain: DomainKind::Solver,
                severity: Severity::Critical,
                title: message,
                span,
                witness: None,
                smt2_sha256: None,
                remediation: "Run `proofvouch doctor` or `proofvouch solver install` to verify local Z3 binary.".to_string(),
            });
        }
    }
}

fn record_lower_error(
    err: &RlsLowerError,
    target: &str,
    property: &str,
    span: &SourceSpan,
    cfg: &VerifyConfig,
    findings: &mut Vec<Finding>,
    obligations: &mut Vec<ObligationReport>,
) {
    let outcome = if err.code.ends_with("_PARSE_ERROR") {
        ObligationOutcome::Error
    } else {
        ObligationOutcome::OutOfFragment
    };
    obligations.push(ObligationReport {
        id: format!("rls_oof_{}_{}", target.replace('.', "_"), property),
        domain: DomainKind::Rls,
        target: target.to_string(),
        property: property.to_string(),
        outcome,
        solver_ms: 0.0,
        smt2_sha256: None,
        witness: None,
    });
    if !cfg.is_rule_ignored(err.code) {
        findings.push(Finding {
            id: err.code.to_string(),
            domain: DomainKind::Rls,
            severity: Severity::High,
            title: err.message.clone(),
            span: span.clone(),
            witness: None,
            smt2_sha256: None,
            remediation: "Refactor policy into supported declarative SQL fragment (or pass --model-time-as-int for timestamps); see docs/FRAGMENTS.md.".to_string(),
        });
    }
}
