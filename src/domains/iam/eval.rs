use crate::config::VerifyConfig;
use crate::domains::iam::conditions::{
    all_docs_in_bundle, normalize_principal_pattern, parse_condition_operator, IamDfaArenas,
    IamFragmentError, IamRequestCtx, SetQuantifier,
};
use crate::domains::iam::model::{
    IamEffect, IamEvalBundle, IamPolicyDoc, IamStatement, PrincipalClause,
};
use crate::output::{
    DomainKind, Finding, ObligationOutcome, ObligationReport, Severity, SourceSpan,
    VerificationEnvelope,
};
use crate::solver::dfa::PatternSpec;
use crate::solver::smtlib::{SmtExpr, SmtObligation};
use crate::solver::{SolveVerdict, SolverPool};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PrincipalGrantCategory {
    /// Specific IAM User (`:user/...`) or Assumed-Role Session (`:assumed-role/...`) in same account:
    /// NOT constrained by Permissions Boundary or Session Policy implicit deny.
    DirectUserOrSession,
    /// IAM Role ARN (`:role/...`) or Wildcard (`"*"`):
    /// In same-account, allowed without Identity policy SUBJECT TO Permissions Boundary & Session Policy.
    RoleOrWildcard,
    /// Same-Account Root Delegation (`"<acct>"` or `arn:aws:iam::<acct>:root`):
    /// Delegates authorization to Identity Policies (still requires `Eff_Id`, unless principal literally IS `:root`).
    AccountRootDelegation,
    /// Cross-Account or External Principal
    External,
}

fn extract_account_root_delegation(entry: &str) -> Option<String> {
    let norm = normalize_principal_pattern(entry);
    let parts: Vec<&str> = norm.splitn(6, ':').collect();
    if parts.len() == 6
        && parts[0] == "arn"
        && parts[2] == "iam"
        && parts[4].len() == 12
        && parts[4].chars().all(|c| c.is_ascii_digit())
        && parts[5] == "root"
    {
        Some(parts[4].to_string())
    } else {
        None
    }
}

fn classify_principal_entry(entry: &str, resource_account: &str) -> PrincipalGrantCategory {
    if entry == "*" {
        return PrincipalGrantCategory::RoleOrWildcard;
    }
    if let Some(acct) = extract_account_root_delegation(entry) {
        if acct == resource_account {
            return PrincipalGrantCategory::AccountRootDelegation;
        } else {
            return PrincipalGrantCategory::External;
        }
    }
    let norm = normalize_principal_pattern(entry);
    let iam_user_pfx = format!("arn:aws:iam::{resource_account}:user/");
    let sts_sess_pfx = format!("arn:aws:sts::{resource_account}:assumed-role/");
    if norm.starts_with(&iam_user_pfx) || norm.starts_with(&sts_sess_pfx) {
        return PrincipalGrantCategory::DirectUserOrSession;
    }
    let iam_role_pfx = format!("arn:aws:iam::{resource_account}:role/");
    if norm.starts_with(&iam_role_pfx) {
        return PrincipalGrantCategory::RoleOrWildcard;
    }
    PrincipalGrantCategory::External
}

/// Evaluates the exact 6-layer AWS IAM authorization decision formula as an `SmtExpr`.
pub fn lower_6_layer_allow(
    bundle: &IamEvalBundle,
    ctx: &mut IamRequestCtx<'_>,
) -> Result<SmtExpr, IamFragmentError> {
    lower_6_layer_allow_ext(bundle, ctx, true)
}

fn lower_6_layer_allow_ext(
    bundle: &IamEvalBundle,
    ctx: &mut IamRequestCtx<'_>,
    standalone_root_delegates: bool,
) -> Result<SmtExpr, IamFragmentError> {
    let mut explicit_denies = Vec::new();
    let has_id_policies = !bundle.identity_policies.is_empty();

    // Helper closure for evaluating a policy doc's Allow and Deny expressions
    let eval_identity_style_docs = |docs: &[IamPolicyDoc],
                                    ctx: &mut IamRequestCtx<'_>,
                                    denies: &mut Vec<SmtExpr>|
     -> Result<SmtExpr, IamFragmentError> {
        let mut allows = Vec::new();
        for doc in docs {
            for st in &doc.statements {
                let m = lower_statement_match(st, false, ctx)?;
                match st.effect {
                    IamEffect::Allow => allows.push(m),
                    IamEffect::Deny => denies.push(m),
                }
            }
        }
        Ok(SmtExpr::or(allows))
    };

    // Layer 2-4: Guardrails (SCP, RCP, VPCE)
    let guardrail_scp = if bundle.scp_policies.is_empty() {
        SmtExpr::BoolLit(true)
    } else {
        eval_identity_style_docs(&bundle.scp_policies, ctx, &mut explicit_denies)?
    };
    let guardrail_rcp = if bundle.rcp_policies.is_empty() {
        SmtExpr::BoolLit(true)
    } else {
        let mut rcp_allows = Vec::new();
        for doc in &bundle.rcp_policies {
            for st in &doc.statements {
                let m = lower_statement_match(st, true, ctx)?;
                match st.effect {
                    IamEffect::Allow => rcp_allows.push(m),
                    IamEffect::Deny => explicit_denies.push(m),
                }
            }
        }
        SmtExpr::or(rcp_allows)
    };
    let guardrail_vpce = if let Some(vp) = &bundle.vpce_policy {
        let mut vp_allows = Vec::new();
        for st in &vp.statements {
            let m = lower_statement_match(st, true, ctx)?;
            match st.effect {
                IamEffect::Allow => vp_allows.push(m),
                IamEffect::Deny => explicit_denies.push(m),
            }
        }
        SmtExpr::or(vp_allows)
    } else {
        SmtExpr::BoolLit(true)
    };

    // Permissions Boundary & Session Policy gates
    let pb_gate = if let Some(pb) = &bundle.permissions_boundary {
        eval_identity_style_docs(std::slice::from_ref(pb), ctx, &mut explicit_denies)?
    } else {
        SmtExpr::BoolLit(true)
    };
    let sess_gate = if let Some(sp) = &bundle.session_policy {
        eval_identity_style_docs(std::slice::from_ref(sp), ctx, &mut explicit_denies)?
    } else {
        SmtExpr::BoolLit(true)
    };

    // Identity Allow (applies to IAM Users & Roles in `bundle.principal_account`)
    let id_raw_allow = if !has_id_policies {
        SmtExpr::BoolLit(false)
    } else {
        let caller_in_prin_acct =
            principal_belongs_to_account_expr(&bundle.principal_account, false, ctx.arenas);
        let raw = eval_identity_style_docs(&bundle.identity_policies, ctx, &mut explicit_denies)?;
        SmtExpr::and(vec![caller_in_prin_acct, raw])
    };
    let eff_id = SmtExpr::and(vec![id_raw_allow, pb_gate.clone(), sess_gate.clone()]);

    // Resource Policy Allow split
    let mut res_direct_allows = Vec::new();
    let mut res_role_or_star_allows = Vec::new();
    let mut res_root_delegated_allows = Vec::new();
    let mut res_external_or_anon_allows = Vec::new();

    if let Some(res_doc) = &bundle.resource_policy {
        for st in &res_doc.statements {
            if st.effect == IamEffect::Deny {
                explicit_denies.push(lower_statement_match(st, true, ctx)?);
                continue;
            }
            let base_no_prin = lower_statement_without_principal(st, ctx)?;
            match &st.principals {
                None => {
                    res_role_or_star_allows.push(base_no_prin);
                }
                Some(PrincipalClause::Any) => {
                    res_role_or_star_allows.push(base_no_prin.clone());
                    res_external_or_anon_allows.push(base_no_prin);
                }
                Some(PrincipalClause::List(entries)) => {
                    for entry in entries {
                        if let Some(delegated_acct) = extract_account_root_delegation(entry) {
                            let acct_match = principal_belongs_to_account_expr(
                                &delegated_acct,
                                !has_id_policies,
                                ctx.arenas,
                            );
                            let full_match = SmtExpr::and(vec![acct_match, base_no_prin.clone()]);
                            if delegated_acct == bundle.resource_account {
                                res_root_delegated_allows.push(full_match);
                            } else {
                                res_external_or_anon_allows.push(full_match);
                            }
                            continue;
                        }

                        let norm = normalize_principal_pattern(entry);
                        let p_match = match ctx.arenas.principal_idx(&PatternSpec::Glob {
                            pattern: norm,
                            case_insensitive: false,
                        }) {
                            Some(pidx) => ctx
                                .arenas
                                .principal_part
                                .match_expr_single("req__principal", pidx),
                            None => SmtExpr::BoolLit(false),
                        };
                        let full_match = SmtExpr::and(vec![p_match, base_no_prin.clone()]);
                        match classify_principal_entry(entry, &bundle.resource_account) {
                            PrincipalGrantCategory::DirectUserOrSession => {
                                res_direct_allows.push(full_match);
                            }
                            PrincipalGrantCategory::RoleOrWildcard => {
                                res_role_or_star_allows.push(full_match);
                            }
                            PrincipalGrantCategory::AccountRootDelegation => {
                                res_root_delegated_allows.push(full_match);
                            }
                            PrincipalGrantCategory::External => {
                                res_external_or_anon_allows.push(full_match);
                            }
                        }
                    }
                }
            }
        }
    }

    let no_explicit_deny = SmtExpr::not(SmtExpr::or(explicit_denies));
    let guardrails = SmtExpr::and(vec![guardrail_scp, guardrail_rcp, guardrail_vpce]);

    let is_same_account = bundle.principal_account == bundle.resource_account;
    let is_anon_caller = match ctx.arenas.principal_idx(&PatternSpec::Exact {
        value: "anonymous".to_string(),
        case_insensitive: false,
    }) {
        Some(idx) => ctx
            .arenas
            .principal_part
            .match_expr_single("req__principal", idx),
        None => SmtExpr::BoolLit(false),
    };
    let is_external_caller = SmtExpr::not(principal_belongs_to_account_expr(
        &bundle.resource_account,
        true,
        ctx.arenas,
    ));

    let allow_core = if bundle.resource_policy.is_none() {
        if is_same_account {
            // Pure same-account identity evaluation: caller must belong to `principal_account` and satisfy `eff_id`
            let same_acct_prin =
                principal_belongs_to_account_expr(&bundle.principal_account, false, ctx.arenas);
            SmtExpr::and(vec![same_acct_prin, eff_id])
        } else {
            // Cross-account access without a resource-based policy on the target resource is always denied in AWS IAM
            SmtExpr::BoolLit(false)
        }
    } else if !has_id_policies {
        // Standalone resource policy evaluation: check what the resource policy itself grants
        // (respecting PB/Session gates on RoleOrStar in same-account, and direct/anon grants)
        let mut same_branches = vec![
            SmtExpr::or(res_direct_allows),
            SmtExpr::and(vec![
                SmtExpr::or(res_role_or_star_allows),
                pb_gate,
                sess_gate,
            ]),
        ];
        if standalone_root_delegates {
            same_branches.push(SmtExpr::or(res_root_delegated_allows));
        }
        let same_acct_branch = SmtExpr::or(same_branches);
        let ext_branch = SmtExpr::and(vec![
            SmtExpr::or(vec![is_anon_caller, is_external_caller]),
            SmtExpr::or(res_external_or_anon_allows),
        ]);
        SmtExpr::or(vec![same_acct_branch, ext_branch])
    } else if is_same_account {
        // Full 6-layer Same-Account evaluation:
        // Account-root delegation (`Principal: {"AWS": "<acct>"}`) delegates to `eff_id` and NEVER bypasses `eff_id` or `pb_gate`!
        let same_acct_prin =
            principal_belongs_to_account_expr(&bundle.resource_account, false, ctx.arenas);
        let iam_same_acct = SmtExpr::and(vec![
            same_acct_prin,
            SmtExpr::or(vec![
                eff_id,
                SmtExpr::or(res_direct_allows),
                SmtExpr::and(vec![
                    SmtExpr::or(res_role_or_star_allows),
                    pb_gate,
                    sess_gate,
                ]),
            ]),
        ]);
        let anon_grant = SmtExpr::and(vec![
            is_anon_caller,
            SmtExpr::or(res_external_or_anon_allows),
        ]);
        SmtExpr::or(vec![iam_same_acct, anon_grant])
    } else {
        // Full 6-layer Cross-Account evaluation:
        // Authenticated cross-account caller in `principal_account` requires BOTH `eff_id` AND resource-policy grant!
        // Anonymous caller requires `Allow_Res` matching `"*"`!
        let cross_acct_prin =
            principal_belongs_to_account_expr(&bundle.principal_account, false, ctx.arenas);
        let cross_iam = SmtExpr::and(vec![
            cross_acct_prin,
            eff_id,
            SmtExpr::or(res_external_or_anon_allows.clone()),
        ]);
        let anon_grant = SmtExpr::and(vec![
            is_anon_caller,
            SmtExpr::or(res_external_or_anon_allows),
        ]);
        SmtExpr::or(vec![cross_iam, anon_grant])
    };

    Ok(SmtExpr::and(vec![no_explicit_deny, guardrails, allow_core]))
}

fn principal_belongs_to_account_expr(
    account_id: &str,
    include_literal_root: bool,
    arenas: &IamDfaArenas,
) -> SmtExpr {
    let iam_prefix = format!("::{account_id}:");
    let root_exact = format!("arn:aws:iam::{account_id}:root");
    let matching: Vec<SmtExpr> = arenas
        .principal_part
        .classes
        .iter()
        .filter(|c| {
            c.witness.contains(&iam_prefix) && (include_literal_root || c.witness != root_exact)
        })
        .map(|c| {
            SmtExpr::eq(
                SmtExpr::var("req__principal__cls"),
                SmtExpr::IntLit(c.index as i128),
            )
        })
        .collect();
    SmtExpr::or(matching)
}

fn lower_statement_match(
    st: &IamStatement,
    check_principal: bool,
    ctx: &mut IamRequestCtx<'_>,
) -> Result<SmtExpr, IamFragmentError> {
    let base = lower_statement_without_principal(st, ctx)?;
    if !check_principal {
        return Ok(base);
    }
    let prin_match = if let Some(pclause) = &st.principals {
        lower_principal_clause(pclause, ctx.arenas)
    } else if let Some(np_clause) = &st.not_principals {
        SmtExpr::not(lower_principal_clause(np_clause, ctx.arenas))
    } else {
        SmtExpr::BoolLit(true)
    };
    Ok(SmtExpr::and(vec![prin_match, base]))
}

fn lower_principal_clause(clause: &PrincipalClause, arenas: &IamDfaArenas) -> SmtExpr {
    match clause {
        PrincipalClause::Any => SmtExpr::BoolLit(true),
        PrincipalClause::List(entries) => {
            let mut disj = Vec::new();
            for e in entries {
                let norm = normalize_principal_pattern(e);
                if let Some(pidx) = arenas.principal_idx(&PatternSpec::Glob {
                    pattern: norm,
                    case_insensitive: false,
                }) {
                    disj.push(
                        arenas
                            .principal_part
                            .match_expr_single("req__principal", pidx),
                    );
                }
            }
            SmtExpr::or(disj)
        }
    }
}

fn lower_statement_without_principal(
    st: &IamStatement,
    ctx: &mut IamRequestCtx<'_>,
) -> Result<SmtExpr, IamFragmentError> {
    // Action / NotAction
    let act_expr = if let Some(acts) = &st.actions {
        let mut disj = Vec::with_capacity(acts.len());
        for a in acts {
            if let Some(idx) = ctx.arenas.action_idx(&PatternSpec::Glob {
                pattern: a.clone(),
                case_insensitive: true,
            }) {
                disj.push(ctx.arenas.action_part.match_expr_single("req__action", idx));
            }
        }
        SmtExpr::or(disj)
    } else if let Some(nacts) = &st.not_actions {
        let mut disj = Vec::with_capacity(nacts.len());
        for a in nacts {
            if let Some(idx) = ctx.arenas.action_idx(&PatternSpec::Glob {
                pattern: a.clone(),
                case_insensitive: true,
            }) {
                disj.push(ctx.arenas.action_part.match_expr_single("req__action", idx));
            }
        }
        SmtExpr::not(SmtExpr::or(disj))
    } else {
        SmtExpr::BoolLit(false)
    };

    // Resource / NotResource (whole-string glob DFA; `*` crosses `:`)
    let res_expr = if let Some(ress) = &st.resources {
        let mut disj = Vec::with_capacity(ress.len());
        for r in ress {
            if let Some(idx) = ctx.arenas.resource_idx(&PatternSpec::Glob {
                pattern: r.clone(),
                case_insensitive: false,
            }) {
                disj.push(
                    ctx.arenas
                        .resource_part
                        .match_expr_single("req__resource", idx),
                );
            }
        }
        SmtExpr::or(disj)
    } else if let Some(nress) = &st.not_resources {
        let mut disj = Vec::with_capacity(nress.len());
        for r in nress {
            if let Some(idx) = ctx.arenas.resource_idx(&PatternSpec::Glob {
                pattern: r.clone(),
                case_insensitive: false,
            }) {
                disj.push(
                    ctx.arenas
                        .resource_part
                        .match_expr_single("req__resource", idx),
                );
            }
        }
        SmtExpr::not(SmtExpr::or(disj))
    } else {
        // AssumeRole trust policies often omit Resource -> applies to trust target
        SmtExpr::BoolLit(true)
    };

    let cond_expr = ctx.lower_statement_conditions(st)?;
    Ok(SmtExpr::and(vec![act_expr, res_expr, cond_expr]))
}

pub fn verify_iam_bundle(
    file_label: &str,
    bundle: &IamEvalBundle,
    pool: &SolverPool,
    cfg: &VerifyConfig,
) -> VerificationEnvelope {
    let mut findings: Vec<Finding> = Vec::new();
    let mut obligations: Vec<ObligationReport> = Vec::new();

    // Structural check: NotPrincipal + Deny alongside PermissionsBoundary
    if bundle.permissions_boundary.is_some() && !cfg.is_rule_ignored("IAM_NOT_PRINCIPAL_WITH_PB") {
        for doc in all_docs_in_bundle(bundle) {
            for st in &doc.statements {
                if st.effect == IamEffect::Deny && st.not_principals.is_some() {
                    findings.push(Finding {
                        id: "IAM_NOT_PRINCIPAL_WITH_PB".to_string(),
                        domain: DomainKind::Iam,
                        severity: Severity::Warn,
                        title: "Deny statement uses NotPrincipal in a bundle with PermissionsBoundary; prefer Principal '*' with ArnNotEquals/StringNotEquals conditions".to_string(),
                        span: st.span.clone(),
                        witness: None,
                        smt2_sha256: None,
                        remediation: "Replace `NotPrincipal` on `Deny` with `Principal: \"*\"` and `Condition: {\"ArnNotEquals\": {\"aws:PrincipalArn\": ...}}`.".to_string(),
                    });
                }
            }
        }
    }

    let arenas = match IamDfaArenas::build(&[bundle]) {
        Ok(a) => a,
        Err(err) => {
            return record_iam_fragment_err(file_label, err, cfg);
        }
    };

    let first_span = all_docs_in_bundle(bundle)
        .first()
        .and_then(|d| d.statements.first())
        .map(|s| s.span.clone())
        .unwrap_or_else(|| SourceSpan::new(file_label, 1, 1));

    // Proof 1: Wildcard Admin (`IAM_WILDCARD_ADMIN`) - can effective policy execute `iam:CreateAccessKey` on `arn:aws:iam::<acct>:user/admin` without conditions?
    if !cfg.is_rule_ignored("IAM_WILDCARD_ADMIN") {
        let mut ob = SmtObligation::new("iam_wildcard_admin");
        let mut ctx = IamRequestCtx::new(&arenas, &mut ob);
        if let Ok(eff) = lower_6_layer_allow_ext(bundle, &mut ctx, false) {
            let admin_user_arn = format!("arn:aws:iam::{}:user/admin", bundle.principal_account);
            if let (Some(a_idx), Some(r_idx)) = (
                arenas.action_idx(&PatternSpec::Exact {
                    value: "iam:CreateAccessKey".to_string(),
                    case_insensitive: true,
                }),
                arenas.resource_idx(&PatternSpec::Exact {
                    value: admin_user_arn,
                    case_insensitive: false,
                }),
            ) {
                let a_match = arenas.action_part.match_expr_single("req__action", a_idx);
                let r_match = arenas
                    .resource_part
                    .match_expr_single("req__resource", r_idx);
                // Require zero extra security context keys present (unconditioned admin!)
                let present_vars: Vec<String> = ctx
                    .key_pretty_names
                    .keys()
                    .map(|k| format!("ctx__{k}__present"))
                    .collect();
                for pv in present_vars {
                    ctx.ob.assert(SmtExpr::not(SmtExpr::var(&pv)));
                }
                ctx.ob.assert(SmtExpr::and(vec![eff, a_match, r_match]));
                dispatch_iam_proof(
                    pool,
                    cfg,
                    &ctx,
                    "iam_wildcard_admin".to_string(),
                    file_label.to_string(),
                    "no_unconditioned_iam_admin",
                    "IAM_WILDCARD_ADMIN",
                    Severity::Critical,
                    "Policy grants unconditioned administrative IAM privilege (e.g. iam:CreateAccessKey on arbitrary IAM users)".to_string(),
                    "Scope `Action` and `Resource` to least-privilege services or require `aws:MultiFactorAuthPresent` / `PermissionsBoundary` conditions.".to_string(),
                    first_span.clone(),
                    &mut findings,
                    &mut obligations,
                );
            }
        }
    }

    // Proof 2: Public / External Unconditioned Resource Exposure (`IAM_PUBLIC_RESOURCE_EXPOSURE`)
    if bundle.resource_policy.is_some() && !cfg.is_rule_ignored("IAM_PUBLIC_RESOURCE_EXPOSURE") {
        let mut ob = SmtObligation::new("iam_public_resource_exposure");
        let mut ctx = IamRequestCtx::new(&arenas, &mut ob);
        if let Ok(eff) = lower_6_layer_allow(bundle, &mut ctx) {
            let anon_idx = arenas.principal_idx(&PatternSpec::Exact {
                value: "anonymous".to_string(),
                case_insensitive: false,
            });
            let ext_idx = arenas.principal_idx(&PatternSpec::Exact {
                value: arenas.untrusted_external_principal.clone(),
                case_insensitive: false,
            });
            let untrusted_prin = SmtExpr::or(
                [anon_idx, ext_idx]
                    .into_iter()
                    .flatten()
                    .map(|i| arenas.principal_part.match_expr_single("req__principal", i))
                    .collect(),
            );
            // Attacker outside org/VPC has no org/vpc context keys set
            for (kid, pretty) in ctx.key_pretty_names.clone() {
                if pretty.contains("principalorgid")
                    || pretty.contains("sourcevpc")
                    || pretty.contains("sourcevpce")
                    || pretty.contains("sourceaccount")
                    || pretty.contains("sourcearn")
                {
                    ctx.ob
                        .assert(SmtExpr::not(SmtExpr::var(format!("ctx__{kid}__present"))));
                }
            }
            ctx.ob.assert(SmtExpr::and(vec![eff, untrusted_prin]));
            dispatch_iam_proof(
                pool,
                cfg,
                &ctx,
                "iam_public_resource_exposure".to_string(),
                file_label.to_string(),
                "no_public_or_untrusted_cross_account_access",
                "IAM_PUBLIC_RESOURCE_EXPOSURE",
                Severity::Critical,
                "Resource policy permits anonymous or arbitrary external AWS account access without Org/VPC/SourceArn guard".to_string(),
                "Restrict `Principal` to trusted AWS account/role ARNs or add `aws:PrincipalOrgID` / `aws:SourceVpce` / `aws:SourceArn` conditions.".to_string(),
                first_span.clone(),
                &mut findings,
                &mut obligations,
            );
        }
    }

    // Proof 3: Unconditioned `iam:PassRole` / `sts:AssumeRole` on AdminRole (`IAM_UNCONDITIONED_PASSROLE_ASSUMEROLE`)
    if !cfg.is_rule_ignored("IAM_UNCONDITIONED_PASSROLE_ASSUMEROLE") {
        let mut ob = SmtObligation::new("iam_unconditioned_passrole");
        let mut ctx = IamRequestCtx::new(&arenas, &mut ob);
        if let Ok(eff) = lower_6_layer_allow_ext(bundle, &mut ctx, false) {
            let admin_role_arn =
                format!("arn:aws:iam::{}:role/AdminRole", bundle.principal_account);
            let pass_idx = arenas.action_idx(&PatternSpec::Exact {
                value: "iam:PassRole".to_string(),
                case_insensitive: true,
            });
            let assume_idx = if !bundle.identity_policies.is_empty() {
                arenas.action_idx(&PatternSpec::Exact {
                    value: "sts:AssumeRole".to_string(),
                    case_insensitive: true,
                })
            } else {
                None
            };
            let act_disj: Vec<SmtExpr> = [pass_idx, assume_idx]
                .into_iter()
                .flatten()
                .map(|idx| arenas.action_part.match_expr_single("req__action", idx))
                .collect();
            if let (false, Some(r_idx)) = (
                act_disj.is_empty(),
                arenas.resource_idx(&PatternSpec::Exact {
                    value: admin_role_arn,
                    case_insensitive: false,
                }),
            ) {
                let a_m = SmtExpr::or(act_disj);
                let r_m = arenas
                    .resource_part
                    .match_expr_single("req__resource", r_idx);
                for (kid, pretty) in ctx.key_pretty_names.clone() {
                    if pretty.contains("passedtoservice")
                        || pretty.contains("multifactorauthpresent")
                        || pretty.contains("externalid")
                    {
                        ctx.ob
                            .assert(SmtExpr::not(SmtExpr::var(format!("ctx__{kid}__present"))));
                    }
                }
                ctx.ob.assert(SmtExpr::and(vec![eff, a_m, r_m]));
                dispatch_iam_proof(
                    pool,
                    cfg,
                    &ctx,
                    "iam_unconditioned_passrole".to_string(),
                    file_label.to_string(),
                    "no_wildcard_passrole_or_assumerole",
                    "IAM_UNCONDITIONED_PASSROLE_ASSUMEROLE",
                    Severity::High,
                    "Policy permits `iam:PassRole` or `sts:AssumeRole` to arbitrary roles (including AdminRole) without `iam:PassedToService`, MFA, or ExternalId restriction".to_string(),
                    "Pin `Resource` to dedicated role ARNs and add `StringEquals: {\"iam:PassedToService\": ...}` or MFA/ExternalId conditions.".to_string(),
                    first_span.clone(),
                    &mut findings,
                    &mut obligations,
                );
            }
        }
    }

    // Proof 3b: AWS IAM Privilege Escalation Action Catalog (`IAM_PRIVILEGE_ESCALATION`)
    // Checks 13 canonical IAM escalation vectors (policy attachment, inline policy mutation,
    // trust policy backdoor, permissions-boundary deletion, default policy version takeover,
    // group membership escalation, login profile creation) through the full 6-layer formula.
    let already_wildcard_admin = findings.iter().any(|f| f.id == "IAM_WILDCARD_ADMIN");
    if !already_wildcard_admin && !cfg.is_rule_ignored("IAM_PRIVILEGE_ESCALATION") {
        let mut ob = SmtObligation::new("iam_privilege_escalation");
        let mut ctx = IamRequestCtx::new(&arenas, &mut ob);
        if let Ok(eff) = lower_6_layer_allow_ext(bundle, &mut ctx, false) {
            let privesc_actions = [
                "iam:CreatePolicyVersion",
                "iam:SetDefaultPolicyVersion",
                "iam:AttachUserPolicy",
                "iam:AttachRolePolicy",
                "iam:AttachGroupPolicy",
                "iam:PutUserPolicy",
                "iam:PutRolePolicy",
                "iam:PutGroupPolicy",
                "iam:UpdateAssumeRolePolicy",
                "iam:DeleteRolePermissionsBoundary",
                "iam:DeleteUserPermissionsBoundary",
                "iam:AddUserToGroup",
                "iam:CreateLoginProfile",
                "iam:UpdateLoginProfile",
            ];
            let act_disj: Vec<SmtExpr> = privesc_actions
                .iter()
                .filter_map(|a| {
                    arenas.action_idx(&PatternSpec::Exact {
                        value: (*a).to_string(),
                        case_insensitive: true,
                    })
                })
                .map(|idx| arenas.action_part.match_expr_single("req__action", idx))
                .collect();
            let target_arns = [
                format!("arn:aws:iam::{}:user/admin", bundle.principal_account),
                format!("arn:aws:iam::{}:role/AdminRole", bundle.principal_account),
                format!(
                    "arn:aws:iam::{}:policy/AdminPolicy",
                    bundle.principal_account
                ),
            ];
            let res_disj: Vec<SmtExpr> = target_arns
                .iter()
                .filter_map(|r| {
                    arenas.resource_idx(&PatternSpec::Exact {
                        value: r.clone(),
                        case_insensitive: false,
                    })
                })
                .map(|idx| arenas.resource_part.match_expr_single("req__resource", idx))
                .collect();
            if !act_disj.is_empty() && !res_disj.is_empty() {
                for (kid, pretty) in ctx.key_pretty_names.clone() {
                    if pretty.contains("multifactorauthpresent")
                        || pretty.contains("permissionsboundary")
                        || pretty.contains("principalorgid")
                    {
                        ctx.ob
                            .assert(SmtExpr::not(SmtExpr::var(format!("ctx__{kid}__present"))));
                    }
                }
                ctx.ob.assert(SmtExpr::and(vec![
                    eff,
                    SmtExpr::or(act_disj),
                    SmtExpr::or(res_disj),
                ]));
                dispatch_iam_proof(
                    pool,
                    cfg,
                    &ctx,
                    "iam_privilege_escalation".to_string(),
                    file_label.to_string(),
                    "no_unconditioned_iam_privilege_escalation",
                    "IAM_PRIVILEGE_ESCALATION",
                    Severity::Critical,
                    "Policy grants an unconditioned AWS IAM privilege-escalation action (e.g. AttachRolePolicy, PutRolePolicy, CreatePolicyVersion, UpdateAssumeRolePolicy, or DeleteRolePermissionsBoundary)".to_string(),
                    "Remove self-modifying IAM permissions, scope `Resource` away from privileged roles/policies, or enforce an `iam:PermissionsBoundary` / SCP / MFA guardrail.".to_string(),
                    first_span.clone(),
                    &mut findings,
                    &mut obligations,
                );
            }
        }
    }

    // Proof 4 & 5: Statement-guided Z3 proofs for `StringNotEquals` missing-key bypass & `ForAllValues` empty-context bypass!
    for doc in all_docs_in_bundle(bundle) {
        for (s_idx, st) in doc.statements.iter().enumerate() {
            if st.effect != IamEffect::Allow {
                continue;
            }
            for (raw_op, kv_map) in &st.conditions {
                let Ok((quant, base_op, _)) = parse_condition_operator(raw_op) else {
                    continue;
                };
                for raw_key in kv_map.keys() {
                    // Negated single-valued missing-key bypass proof
                    if quant == SetQuantifier::Single
                        && base_op.is_negated_single()
                        && !cfg.is_rule_ignored("IAM_NEGATED_CONDITION_MISSING_KEY_BYPASS")
                    {
                        let ob_id = format!("iam_neg_missing_key_{s_idx}");
                        let mut ob = SmtObligation::new(&ob_id);
                        let mut ctx = IamRequestCtx::new(&arenas, &mut ob);
                        if let Ok(eff) = lower_6_layer_allow(bundle, &mut ctx) {
                            let kid = ctx.key_id(raw_key);
                            let p_var = ctx.ensure_present_var(&kid);
                            ctx.ob.assert(SmtExpr::and(vec![
                                eff,
                                SmtExpr::not(SmtExpr::var(&p_var)),
                            ]));
                            dispatch_iam_proof(
                                pool,
                                cfg,
                                &ctx,
                                ob_id,
                                format!("{file_label} (Statement #{s_idx})"),
                                "negated_condition_requires_null_false_guard",
                                "IAM_NEGATED_CONDITION_MISSING_KEY_BYPASS",
                                Severity::High,
                                format!(
                                    "Allow statement uses negated operator '{raw_op}' on '{raw_key}', which evaluates to TRUE when '{raw_key}' is missing from request context"
                                ),
                                format!(
                                    "Add `\"Null\": {{\"{raw_key}\": \"false\"}}` alongside `{raw_op}` on `Allow` statements so missing keys do not bypass the check."
                                ),
                                st.span.clone(),
                                &mut findings,
                                &mut obligations,
                            );
                        }
                    }

                    // ForAllValues empty-set vacuous-truth bypass proof
                    if quant == SetQuantifier::ForAllValues
                        && !cfg.is_rule_ignored("IAM_FOR_ALL_VALUES_EMPTY_BYPASS")
                    {
                        let ob_id = format!("iam_forall_empty_{s_idx}");
                        let mut ob = SmtObligation::new(&ob_id);
                        let mut ctx = IamRequestCtx::new(&arenas, &mut ob);
                        if let Ok(eff) = lower_6_layer_allow(bundle, &mut ctx) {
                            let kid = ctx.key_id(raw_key);
                            let p_var = ctx.ensure_present_var(&kid);
                            ctx.ob.assert(SmtExpr::and(vec![
                                eff,
                                SmtExpr::not(SmtExpr::var(&p_var)),
                            ]));
                            dispatch_iam_proof(
                                pool,
                                cfg,
                                &ctx,
                                ob_id,
                                format!("{file_label} (Statement #{s_idx})"),
                                "for_all_values_non_empty_guard",
                                "IAM_FOR_ALL_VALUES_EMPTY_BYPASS",
                                Severity::High,
                                format!(
                                    "Allow statement uses '{raw_op}' on '{raw_key}' without a non-empty guard; an empty/missing key [] evaluates vacuously to TRUE"
                                ),
                                format!(
                                    "Pair `ForAllValues` on `Allow` statements with `\"Null\": {{\"{raw_key}\": \"false\"}}`."
                                ),
                                st.span.clone(),
                                &mut findings,
                                &mut obligations,
                            );
                        }
                    }
                }
            }
        }
    }

    VerificationEnvelope::from_parts(findings, obligations)
}

pub fn verify_iam_diff(
    file_label: &str,
    old_bundle: &IamEvalBundle,
    new_bundle: &IamEvalBundle,
    pool: &SolverPool,
    cfg: &VerifyConfig,
) -> VerificationEnvelope {
    let base = verify_iam_bundle(file_label, new_bundle, pool, cfg);
    let mut findings = base.findings;
    let mut obligations = base.obligations;

    let arenas = match IamDfaArenas::build(&[old_bundle, new_bundle]) {
        Ok(a) => a,
        Err(err) => return record_iam_fragment_err(file_label, err, cfg),
    };

    let ob_id = "iam_diff_privilege_widening".to_string();
    let mut ob = SmtObligation::new(&ob_id);
    let mut ctx = IamRequestCtx::new(&arenas, &mut ob);
    let eff_old = match lower_6_layer_allow(old_bundle, &mut ctx) {
        Ok(e) => e,
        Err(err) => return record_iam_fragment_err(file_label, err, cfg),
    };
    let eff_new = match lower_6_layer_allow(new_bundle, &mut ctx) {
        Ok(e) => e,
        Err(err) => return record_iam_fragment_err(file_label, err, cfg),
    };

    ctx.ob
        .assert(SmtExpr::and(vec![eff_new, SmtExpr::not(eff_old)]));

    dispatch_iam_proof(
        pool,
        cfg,
        &ctx,
        ob_id,
        file_label.to_string(),
        "no_iam_privilege_widening",
        "IAM_PRIVILEGE_WIDENING",
        Severity::High,
        format!("Updated IAM policy '{file_label}' permits requests that were denied by the baseline policy"),
        "Review the synthesized (principal, action, resource, context) counterexample or tighten the modified Allow/Condition.".to_string(),
        SourceSpan::new(file_label, 1, 1),
        &mut findings,
        &mut obligations,
    );

    VerificationEnvelope::from_parts(findings, obligations)
}

fn record_iam_fragment_err(
    file_label: &str,
    err: IamFragmentError,
    cfg: &VerifyConfig,
) -> VerificationEnvelope {
    let outcome = if err.code.ends_with("_PARSE_ERROR") {
        ObligationOutcome::Error
    } else {
        ObligationOutcome::OutOfFragment
    };
    let ob_rep = ObligationReport {
        id: "iam_fragment_check".to_string(),
        domain: DomainKind::Iam,
        target: file_label.to_string(),
        property: "decidable_iam_fragment".to_string(),
        outcome,
        solver_ms: 0.0,
        smt2_sha256: None,
        witness: None,
    };
    let mut findings = Vec::new();
    if !cfg.is_rule_ignored(err.code) {
        findings.push(Finding {
            id: err.code.to_string(),
            domain: DomainKind::Iam,
            severity: Severity::High,
            title: err.message,
            span: SourceSpan::new(file_label, 1, 1),
            witness: None,
            smt2_sha256: None,
            remediation: "See docs/FRAGMENTS.md for supported static IAM policy constructs."
                .to_string(),
        });
    }
    VerificationEnvelope::from_parts(findings, vec![ob_rep])
}

#[allow(clippy::too_many_arguments)]
fn dispatch_iam_proof(
    pool: &SolverPool,
    cfg: &VerifyConfig,
    ctx: &IamRequestCtx<'_>,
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
                domain: DomainKind::Iam,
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
                domain: DomainKind::Iam,
                target,
                property: property.to_string(),
                outcome: ObligationOutcome::Counterexample,
                solver_ms: elapsed_ms,
                smt2_sha256: Some(smt2_sha256.clone()),
                witness: Some(witness.clone()),
            });
            findings.push(Finding {
                id: rule_id.to_string(),
                domain: DomainKind::Iam,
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
                domain: DomainKind::Iam,
                target,
                property: property.to_string(),
                outcome: ObligationOutcome::Timeout,
                solver_ms: elapsed_ms,
                smt2_sha256: Some(smt2_sha256.clone()),
                witness: None,
            });
            findings.push(Finding {
                id: "SOLVER_TIMEOUT_OR_UNKNOWN".to_string(),
                domain: DomainKind::Iam,
                severity: Severity::High,
                title: format!("Solver boundary reached on IAM obligation ({property}): {reason}"),
                span,
                witness: None,
                smt2_sha256: Some(smt2_sha256),
                remediation: "Increase timeout_ms/rlimit in .proofvouch.toml.".to_string(),
            });
        }
        SolveVerdict::Error { code, message } => {
            obligations.push(ObligationReport {
                id: ob_id,
                domain: DomainKind::Iam,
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
                remediation: "Run `proofvouch doctor` to verify Z3 installation.".to_string(),
            });
        }
    }
}
