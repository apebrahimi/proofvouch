use std::collections::{BTreeMap, BTreeSet};

use crate::config::VerifyConfig;
use crate::domains::rbac::parser::{PolicyRule, RbacBinding, RbacRole, RbacSnapshot, RbacSubject};
use crate::output::{
    DomainKind, Finding, ObligationOutcome, ObligationReport, Severity, SourceSpan,
    VerificationEnvelope,
};
use crate::solver::smtlib::{SmtExpr, SmtModel, SmtObligation, SmtSort, SmtVal};
use crate::solver::{SolveVerdict, SolverPool};

/// Exact upstream `kubernetes/kubernetes` `pkg/apis/rbac/v1/evaluation_helpers.go`
/// `VerbMatches(rule, requestedVerb)`.
pub fn k8s_verb_matches(rule: &PolicyRule, requested_verb: &str) -> bool {
    rule.verbs.iter().any(|v| v == "*" || v == requested_verb)
}

/// Exact upstream `APIGroupMatches(rule, requestedGroup)`.
pub fn k8s_api_group_matches(rule: &PolicyRule, requested_group: &str) -> bool {
    rule.api_groups
        .iter()
        .any(|g| g == "*" || g == requested_group)
}

/// Exact upstream `ResourceMatches(rule, combinedRequestedResource, requestedSubresource)`.
/// `combined_resource` is `"pods"` or `"pods/exec"`.
/// Upstream rule: `"*"` matches all; exact string matches; `"*/<subresource>"` matches any
/// resource's `<subresource>`. `"pods/*"` does NOT match `"pods"` or `"pods/exec"`.
pub fn k8s_resource_matches(rule: &PolicyRule, combined_resource: &str) -> bool {
    for r in &rule.resources {
        if r == "*" || r == combined_resource {
            return true;
        }
        if r.len() >= 3 && r.starts_with("*/") {
            let suffix = &r[1..]; // "/<subresource>"
            if combined_resource.len() > suffix.len() && combined_resource.ends_with(suffix) {
                return true;
            }
        }
    }
    false
}

/// Exact upstream `ResourceNameMatches(rule, requestedName)` combined with Kubernetes API
/// server request construction: top-level `create` and `deletecollection` pass `requestedName == ""`!
pub fn k8s_resource_name_matches(
    rule: &PolicyRule,
    requested_verb: &str,
    requested_name: &str,
) -> bool {
    if rule.resource_names.is_empty() {
        return true;
    }
    // Top-level `create` and `deletecollection` evaluate against an empty requestedName `""` in K8s authorizer
    let effective_name = if matches!(requested_verb, "create" | "deletecollection") {
        ""
    } else {
        requested_name
    };
    rule.resource_names.iter().any(|n| n == effective_name)
}

/// Exact upstream `NonResourceURLMatches(rule, requestedURL)`.
pub fn k8s_non_resource_url_matches(rule: &PolicyRule, requested_url: &str) -> bool {
    for rule_url in &rule.non_resource_urls {
        if rule_url == "*" || rule_url == requested_url {
            return true;
        }
        if rule_url.ends_with('*') {
            let prefix = rule_url.trim_end_matches('*');
            if requested_url.starts_with(prefix) {
                return true;
            }
        }
    }
    false
}

/// Checks whether `subject` matches a concrete caller `(caller_id, caller_groups)`.
pub fn subject_matches_caller(
    sub: &RbacSubject,
    caller_id: &str,
    caller_groups: &BTreeSet<String>,
) -> bool {
    match sub.kind.as_str() {
        "User" => sub.name == caller_id,
        "Group" => caller_groups.contains(&sub.name),
        "ServiceAccount" => {
            if let Some(ns) = &sub.namespace {
                let canonical = format!("system:serviceaccount:{ns}:{}", sub.name);
                canonical == caller_id
            } else {
                false
            }
        }
        _ => false,
    }
}

pub fn expand_caller_groups(caller_id: &str, explicit_groups: &[String]) -> BTreeSet<String> {
    let mut groups: BTreeSet<String> = explicit_groups.iter().cloned().collect();
    if caller_id == "system:anonymous" {
        groups.insert("system:unauthenticated".to_string());
    } else {
        groups.insert("system:authenticated".to_string());
        if let Some(rest) = caller_id.strip_prefix("system:serviceaccount:") {
            if let Some((ns, _sa)) = rest.split_once(':') {
                groups.insert("system:serviceaccounts".to_string());
                groups.insert(format!("system:serviceaccounts:{ns}"));
            }
        }
    }
    groups
}

/// Pure reference oracle evaluating whether `(caller_id, caller_groups)` is authorized
/// for `(namespace_opt, api_group, combined_resource, verb, resource_name)` or `non_resource_url`
/// under `snap` (used both to construct exact finite-domain Z3 tables and for 4-oracle conformance tests).
#[allow(clippy::too_many_arguments)]
pub fn evaluate_k8s_request(
    snap: &RbacSnapshot,
    complete_snapshot: bool,
    caller_id: &str,
    explicit_groups: &[String],
    req_namespace: Option<&str>,
    api_group: &str,
    combined_resource: &str,
    verb: &str,
    resource_name: &str,
    non_resource_url: Option<&str>,
) -> bool {
    let groups = expand_caller_groups(caller_id, explicit_groups);
    let resolved_roles = resolve_effective_roles(snap, complete_snapshot);

    for b in &snap.bindings {
        if b.is_cluster_binding && b.role_kind == "Role" {
            continue;
        }
        if !b.is_cluster_binding {
            // Namespaced RoleBinding only authorizes resource requests inside `b.namespace`
            if non_resource_url.is_some() {
                continue;
            }
            if req_namespace != b.namespace.as_deref() {
                continue;
            }
        }

        if !b
            .subjects
            .iter()
            .any(|s| subject_matches_caller(s, caller_id, &groups))
        {
            continue;
        }

        let matching_role = resolved_roles.iter().find(|r| {
            if b.role_kind == "ClusterRole" {
                r.is_cluster_role && r.name == b.role_name
            } else if b.role_kind == "Role" {
                !r.is_cluster_role && r.name == b.role_name && r.namespace == b.namespace
            } else {
                false
            }
        });

        // Built-in Kubernetes `cluster-admin` superuser ClusterRole fallback when referenced in bindings
        if matching_role.is_none()
            && b.role_kind == "ClusterRole"
            && b.role_name == "cluster-admin"
            && (b.is_cluster_binding
                || (non_resource_url.is_none() && req_namespace == b.namespace.as_deref()))
        {
            return true;
        }

        let Some(role) = matching_role else {
            continue;
        };

        for rule in &role.rules {
            if let Some(url) = non_resource_url {
                if b.is_cluster_binding
                    && role.is_cluster_role
                    && k8s_verb_matches(rule, verb)
                    && k8s_non_resource_url_matches(rule, url)
                {
                    return true;
                }
            } else if k8s_verb_matches(rule, verb)
                && k8s_api_group_matches(rule, api_group)
                && k8s_resource_matches(rule, combined_resource)
                && k8s_resource_name_matches(rule, verb, resource_name)
            {
                return true;
            }
        }
    }

    false
}

pub fn resolve_effective_roles(snap: &RbacSnapshot, complete_snapshot: bool) -> Vec<RbacRole> {
    let mut out = snap.roles.clone();
    if complete_snapshot {
        for role in &mut out {
            if role.is_cluster_role && !role.aggregation_selectors.is_empty() {
                let selectors = role.aggregation_selectors.clone();
                let mut agg_rules = role.rules.clone();
                for other in &snap.roles {
                    if other.is_cluster_role
                        && other.name != role.name
                        && selectors.iter().any(|sel| sel.matches(&other.labels))
                    {
                        agg_rules.extend(other.rules.clone());
                    }
                }
                role.rules = agg_rules;
            }
        }
    }
    out
}

struct RbacFiniteDomains {
    principals: Vec<String>,
    namespaces: Vec<String>,
    api_groups: Vec<String>,
    resources: Vec<String>,
    verbs: Vec<String>,
    resource_names: Vec<String>,
    non_resource_urls: Vec<String>,
}

impl RbacFiniteDomains {
    fn build(snap: &RbacSnapshot) -> Self {
        let mut principals = BTreeSet::new();
        principals.insert("system:anonymous".to_string());
        principals.insert("system:serviceaccount:default:default".to_string());
        principals.insert("user:developer".to_string());

        let mut namespaces = BTreeSet::new();
        namespaces.insert("default".to_string());
        namespaces.insert("kube-system".to_string());

        let mut api_groups = BTreeSet::new();
        for g in [
            "",
            "apps",
            "batch",
            "rbac.authorization.k8s.io",
            "certificates.k8s.io",
            "admissionregistration.k8s.io",
        ] {
            api_groups.insert(g.to_string());
        }

        let mut resources = BTreeSet::new();
        for r in [
            "pods",
            "pods/exec",
            "pods/attach",
            "pods/portforward",
            "pods/ephemeralcontainers",
            "serviceaccounts/token",
            "secrets",
            "roles",
            "clusterroles",
            "rolebindings",
            "clusterrolebindings",
            "users",
            "groups",
            "serviceaccounts",
            "nodes/proxy",
            "nodes/status",
            "certificatesigningrequests/approval",
            "signers",
            "mutatingwebhookconfigurations",
            "validatingwebhookconfigurations",
            "persistentvolumes",
            "deployments",
            "daemonsets",
            "statefulsets",
            "jobs",
            "cronjobs",
        ] {
            resources.insert(r.to_string());
        }

        let mut verbs = BTreeSet::new();
        for v in [
            "get",
            "list",
            "watch",
            "create",
            "update",
            "patch",
            "delete",
            "deletecollection",
            "bind",
            "escalate",
            "impersonate",
            "approve",
        ] {
            verbs.insert(v.to_string());
        }

        let mut resource_names = BTreeSet::new();
        resource_names.insert("".to_string());
        resource_names.insert("any-target-object".to_string());

        let mut non_resource_urls = BTreeSet::new();
        for u in ["/healthz", "/metrics", "/any-non-resource-url"] {
            non_resource_urls.insert(u.to_string());
        }

        for r in &snap.roles {
            if let Some(ns) = &r.namespace {
                namespaces.insert(ns.clone());
            }
            for rule in &r.rules {
                for g in &rule.api_groups {
                    if g != "*" {
                        api_groups.insert(g.clone());
                    }
                }
                for res in &rule.resources {
                    if res != "*" && !res.contains('*') {
                        resources.insert(res.clone());
                    } else if let Some(sub) = res.strip_prefix("*/") {
                        resources.insert(format!("pods/{sub}"));
                    }
                }
                for v in &rule.verbs {
                    if v != "*" {
                        verbs.insert(v.clone());
                    }
                }
                for rn in &rule.resource_names {
                    resource_names.insert(rn.clone());
                }
                for nurl in &rule.non_resource_urls {
                    if nurl != "*" {
                        if nurl.ends_with('*') {
                            let pfx = nurl.trim_end_matches('*');
                            non_resource_urls.insert(format!("{pfx}probe"));
                        } else {
                            non_resource_urls.insert(nurl.clone());
                        }
                    }
                }
            }
        }

        for b in &snap.bindings {
            if let Some(ns) = &b.namespace {
                namespaces.insert(ns.clone());
            }
            for s in &b.subjects {
                if let Some(ns) = &s.namespace {
                    namespaces.insert(ns.clone());
                }
                match s.kind.as_str() {
                    "User" => {
                        principals.insert(s.name.clone());
                    }
                    "ServiceAccount" => {
                        if let Some(ns) = &s.namespace {
                            principals.insert(format!("system:serviceaccount:{ns}:{}", s.name));
                        }
                    }
                    "Group" => {
                        if s.name == "system:unauthenticated" {
                            principals.insert("system:anonymous".to_string());
                        } else if let Some(ns) = s.name.strip_prefix("system:serviceaccounts:") {
                            principals.insert(format!("system:serviceaccount:{ns}:default"));
                        } else if s.name != "system:masters" {
                            principals.insert(format!("group-member:{}", s.name));
                        }
                    }
                    _ => {}
                }
            }
        }

        Self {
            principals: principals.into_iter().collect(),
            namespaces: namespaces.into_iter().collect(),
            api_groups: api_groups.into_iter().collect(),
            resources: resources.into_iter().collect(),
            verbs: verbs.into_iter().collect(),
            resource_names: resource_names.into_iter().collect(),
            non_resource_urls: non_resource_urls.into_iter().collect(),
        }
    }

    fn declare_request_vars(&self, ob: &mut SmtObligation) {
        ob.declare_const("req__is_non_resource", SmtSort::Bool);
        for (name, len) in [
            ("req__principal", self.principals.len()),
            ("req__namespace", self.namespaces.len()),
            ("req__api_group", self.api_groups.len()),
            ("req__resource", self.resources.len()),
            ("req__verb", self.verbs.len()),
            ("req__resource_name", self.resource_names.len()),
            ("req__non_resource_url", self.non_resource_urls.len()),
        ] {
            ob.declare_const(name, SmtSort::Int);
            ob.assert(SmtExpr::Ge(
                Box::new(SmtExpr::var(name)),
                Box::new(SmtExpr::IntLit(0)),
            ));
            ob.assert(SmtExpr::Le(
                Box::new(SmtExpr::var(name)),
                Box::new(SmtExpr::IntLit((len.saturating_sub(1)) as i128)),
            ));
            ob.minimize(SmtExpr::var(name));
        }
    }

    fn lower_snapshot_allow(&self, snap: &RbacSnapshot, complete_snapshot: bool) -> SmtExpr {
        let resolved_roles = resolve_effective_roles(snap, complete_snapshot);
        let mut binding_disj = Vec::new();
        let is_non_res = SmtExpr::var("req__is_non_resource");

        for b in &snap.bindings {
            if b.is_cluster_binding && b.role_kind == "Role" {
                continue;
            }
            let ns_cond = if b.is_cluster_binding {
                SmtExpr::BoolLit(true)
            } else if let Some(bns) = &b.namespace {
                SmtExpr::and(vec![
                    SmtExpr::not(is_non_res.clone()),
                    self.eq_one("req__namespace", &self.namespaces, bns),
                ])
            } else {
                SmtExpr::BoolLit(false)
            };

            let sub_cond = self.lower_binding_subjects(&b.subjects);
            if sub_cond == SmtExpr::BoolLit(false) {
                continue;
            }

            let matching_role = resolved_roles.iter().find(|r| {
                if b.role_kind == "ClusterRole" {
                    r.is_cluster_role && r.name == b.role_name
                } else if b.role_kind == "Role" {
                    !r.is_cluster_role && r.name == b.role_name && r.namespace == b.namespace
                } else {
                    false
                }
            });

            let rules_cond = if let Some(role) = matching_role {
                let mut r_disj = Vec::new();
                let allow_non_res = b.is_cluster_binding && role.is_cluster_role;
                for rule in &role.rules {
                    r_disj.push(self.lower_policy_rule(rule, allow_non_res));
                }
                SmtExpr::or(r_disj)
            } else if b.role_kind == "ClusterRole" && b.role_name == "cluster-admin" {
                if b.is_cluster_binding {
                    SmtExpr::BoolLit(true)
                } else {
                    SmtExpr::not(is_non_res.clone())
                }
            } else {
                SmtExpr::BoolLit(false)
            };

            binding_disj.push(SmtExpr::and(vec![ns_cond, sub_cond, rules_cond]));
        }

        SmtExpr::or(binding_disj)
    }

    fn lower_binding_subjects(&self, subjects: &[RbacSubject]) -> SmtExpr {
        let mut matching_p_indices = Vec::new();
        for (p_idx, p_str) in self.principals.iter().enumerate() {
            let explicit_grp = p_str
                .strip_prefix("group-member:")
                .map(|g| vec![g.to_string()])
                .unwrap_or_default();
            let groups = expand_caller_groups(p_str, &explicit_grp);
            if subjects
                .iter()
                .any(|s| subject_matches_caller(s, p_str, &groups))
            {
                matching_p_indices.push(SmtExpr::eq(
                    SmtExpr::var("req__principal"),
                    SmtExpr::IntLit(p_idx as i128),
                ));
            }
        }
        SmtExpr::or(matching_p_indices)
    }

    fn lower_policy_rule(&self, rule: &PolicyRule, allow_non_resource: bool) -> SmtExpr {
        let verb_match = SmtExpr::or(
            self.verbs
                .iter()
                .enumerate()
                .filter(|(_, v)| k8s_verb_matches(rule, v))
                .map(|(i, _)| SmtExpr::eq(SmtExpr::var("req__verb"), SmtExpr::IntLit(i as i128)))
                .collect(),
        );
        let group_match = SmtExpr::or(
            self.api_groups
                .iter()
                .enumerate()
                .filter(|(_, g)| k8s_api_group_matches(rule, g))
                .map(|(i, _)| {
                    SmtExpr::eq(SmtExpr::var("req__api_group"), SmtExpr::IntLit(i as i128))
                })
                .collect(),
        );
        let res_match = SmtExpr::or(
            self.resources
                .iter()
                .enumerate()
                .filter(|(_, r)| k8s_resource_matches(rule, r))
                .map(|(i, _)| {
                    SmtExpr::eq(SmtExpr::var("req__resource"), SmtExpr::IntLit(i as i128))
                })
                .collect(),
        );

        let rname_match = if rule.resource_names.is_empty() {
            SmtExpr::BoolLit(true)
        } else {
            // `create` and `deletecollection` send empty requestedName `""` and CANNOT match non-empty resourceNames!
            let not_nameless_verb = SmtExpr::and(
                ["create", "deletecollection"]
                    .into_iter()
                    .map(|nv| SmtExpr::not(self.eq_one("req__verb", &self.verbs, nv)))
                    .collect(),
            );
            let matched_names = SmtExpr::or(
                self.resource_names
                    .iter()
                    .enumerate()
                    .filter(|(_, rn)| !rn.is_empty() && rule.resource_names.contains(rn))
                    .map(|(i, _)| {
                        SmtExpr::eq(
                            SmtExpr::var("req__resource_name"),
                            SmtExpr::IntLit(i as i128),
                        )
                    })
                    .collect(),
            );
            SmtExpr::and(vec![not_nameless_verb, matched_names])
        };

        let res_branch = SmtExpr::and(vec![
            SmtExpr::not(SmtExpr::var("req__is_non_resource")),
            verb_match.clone(),
            group_match,
            res_match,
            rname_match,
        ]);

        if allow_non_resource && !rule.non_resource_urls.is_empty() {
            let url_match = SmtExpr::or(
                self.non_resource_urls
                    .iter()
                    .enumerate()
                    .filter(|(_, u)| k8s_non_resource_url_matches(rule, u))
                    .map(|(i, _)| {
                        SmtExpr::eq(
                            SmtExpr::var("req__non_resource_url"),
                            SmtExpr::IntLit(i as i128),
                        )
                    })
                    .collect(),
            );
            let non_res_branch = SmtExpr::and(vec![
                SmtExpr::var("req__is_non_resource"),
                verb_match,
                url_match,
            ]);
            SmtExpr::or(vec![res_branch, non_res_branch])
        } else {
            res_branch
        }
    }

    fn eq_one(&self, var: &str, domain: &[String], val: &str) -> SmtExpr {
        match domain.iter().position(|x| x == val) {
            Some(idx) => SmtExpr::eq(SmtExpr::var(var), SmtExpr::IntLit(idx as i128)),
            None => SmtExpr::BoolLit(false),
        }
    }

    fn eq_any(&self, var: &str, domain: &[String], vals: &[&str]) -> SmtExpr {
        SmtExpr::or(vals.iter().map(|v| self.eq_one(var, domain, v)).collect())
    }

    fn non_privileged_system_caller_expr(&self) -> SmtExpr {
        // Exclude built-in Kubernetes control-plane superusers (`system:masters`, `system:kube-*`, `system:node*`)
        SmtExpr::or(
            self.principals
                .iter()
                .enumerate()
                .filter(|(_, p)| {
                    !p.starts_with("system:kube-")
                        && !p.starts_with("system:node")
                        && *p != "group-member:system:masters"
                })
                .map(|(i, _)| {
                    SmtExpr::eq(SmtExpr::var("req__principal"), SmtExpr::IntLit(i as i128))
                })
                .collect(),
        )
    }

    fn decode_witness(&self, model: &SmtModel) -> BTreeMap<String, serde_json::Value> {
        let mut out = BTreeMap::new();
        let lookup = |var: &str, dom: &[String]| -> Option<String> {
            if let Some(SmtVal::Int(i)) = model.get(var) {
                let u = usize::try_from(*i).ok()?;
                dom.get(u).cloned()
            } else {
                None
            }
        };
        if let Some(v) = lookup("req__principal", &self.principals) {
            out.insert("subject".to_string(), serde_json::json!(v));
        }
        let is_non_res = matches!(model.get("req__is_non_resource"), Some(SmtVal::Bool(true)));
        if is_non_res {
            if let Some(u) = lookup("req__non_resource_url", &self.non_resource_urls) {
                out.insert("nonResourceURL".to_string(), serde_json::json!(u));
            }
            if let Some(v) = lookup("req__verb", &self.verbs) {
                out.insert("verb".to_string(), serde_json::json!(v));
            }
            return out;
        }
        if let Some(v) = lookup("req__namespace", &self.namespaces) {
            out.insert("namespace".to_string(), serde_json::json!(v));
        }
        if let Some(v) = lookup("req__api_group", &self.api_groups) {
            out.insert("apiGroup".to_string(), serde_json::json!(v));
        }
        if let Some(v) = lookup("req__resource", &self.resources) {
            out.insert("resource".to_string(), serde_json::json!(v));
        }
        if let Some(v) = lookup("req__verb", &self.verbs) {
            out.insert("verb".to_string(), serde_json::json!(v));
        }
        if let Some(v) = lookup("req__resource_name", &self.resource_names) {
            if !v.is_empty() {
                out.insert("resourceName".to_string(), serde_json::json!(v));
            }
        }
        out
    }
}

pub fn verify_rbac_snapshot(
    file_label: &str,
    snap: &RbacSnapshot,
    pool: &SolverPool,
    cfg: &VerifyConfig,
) -> VerificationEnvelope {
    if !snap.has_rbac_docs {
        return VerificationEnvelope::passthrough(
            "YAML document contains no Kubernetes Role, ClusterRole, RoleBinding, or ClusterRoleBinding objects.",
        );
    }

    let mut findings: Vec<Finding> = snap
        .parse_findings
        .iter()
        .filter(|f| !cfg.is_rule_ignored(&f.id))
        .cloned()
        .collect();
    let mut obligations: Vec<ObligationReport> = Vec::new();

    if snap.has_unrendered_template {
        obligations.push(ObligationReport {
            id: "k8s_template_check".to_string(),
            domain: DomainKind::Rbac,
            target: file_label.to_string(),
            property: "rendered_rbac_manifest".to_string(),
            outcome: ObligationOutcome::OutOfFragment,
            solver_ms: 0.0,
            smt2_sha256: None,
            witness: None,
        });
        return VerificationEnvelope::from_parts(findings, obligations);
    }

    // 1. Structural & Semantic Rule Warnings (`pods/*`, `resourceNames` on `create`/`deletecollection`, `nonResourceURLs` on Role, `aggregationRule`)
    for role in &snap.roles {
        if role.is_cluster_role
            && !role.aggregation_selectors.is_empty()
            && !cfg.complete_snapshot
            && !cfg.is_rule_ignored("K8S_UNRESOLVED_AGGREGATION")
        {
            obligations.push(ObligationReport {
                id: format!("k8s_agg_{}", role.name),
                domain: DomainKind::Rbac,
                target: format!("ClusterRole/{}", role.name),
                property: "aggregation_rule_expansion".to_string(),
                outcome: ObligationOutcome::OutOfFragment,
                solver_ms: 0.0,
                smt2_sha256: None,
                witness: None,
            });
            findings.push(Finding {
                id: "K8S_UNRESOLVED_AGGREGATION".to_string(),
                domain: DomainKind::Rbac,
                severity: Severity::High,
                title: format!(
                    "ClusterRole '{}' uses 'aggregationRule' without --complete-snapshot; effective rules depend on external cluster labels",
                    role.name
                ),
                span: role.span.clone(),
                witness: None,
                smt2_sha256: None,
                remediation: "Pass `--complete-snapshot` with all aggregated ClusterRoles included in the input manifest.".to_string(),
            });
        }

        for rule in &role.rules {
            for res in &rule.resources {
                if res.len() > 2
                    && res.ends_with("/*")
                    && !res.starts_with("*/")
                    && !cfg.is_rule_ignored("K8S_INVALID_SUBRESOURCE_WILDCARD")
                {
                    findings.push(Finding {
                        id: "K8S_INVALID_SUBRESOURCE_WILDCARD".to_string(),
                        domain: DomainKind::Rbac,
                        severity: Severity::Warn,
                        title: format!(
                            "Rule in {} '{}' specifies resource '{}', which matches NOTHING in Kubernetes RBAC (only '*' or '*/<subresource>' is supported)",
                            if role.is_cluster_role { "ClusterRole" } else { "Role" },
                            role.name,
                            res
                        ),
                        span: rule.span.clone(),
                        witness: None,
                        smt2_sha256: None,
                        remediation: format!(
                            "List explicit subresources (e.g. `{0}`, `{0}/log`, `{0}/status`) instead of `{res}`.",
                            res.trim_end_matches("/*")
                        ),
                    });
                }
            }

            if !rule.resource_names.is_empty()
                && rule
                    .verbs
                    .iter()
                    .any(|v| v == "create" || v == "deletecollection")
                && !cfg.is_rule_ignored("K8S_RESOURCENAMES_INEFFECTIVE")
            {
                findings.push(Finding {
                    id: "K8S_RESOURCENAMES_INEFFECTIVE".to_string(),
                    domain: DomainKind::Rbac,
                    severity: Severity::Warn,
                    title: format!(
                        "Rule in '{}' pairs non-empty 'resourceNames' with 'create' or 'deletecollection'; Kubernetes ignores/denies resourceNames on nameless collection requests",
                        role.name
                    ),
                    span: rule.span.clone(),
                    witness: None,
                    smt2_sha256: None,
                    remediation: "Split `create` / `deletecollection` into a separate rule without `resourceNames`, and keep `get`/`update`/`patch`/`delete` scoped by `resourceNames`.".to_string(),
                });
            }

            if !role.is_cluster_role
                && !rule.non_resource_urls.is_empty()
                && !cfg.is_rule_ignored("K8S_NONRESOURCEURL_IN_NAMESPACED_ROLE")
            {
                findings.push(Finding {
                    id: "K8S_NONRESOURCEURL_IN_NAMESPACED_ROLE".to_string(),
                    domain: DomainKind::Rbac,
                    severity: Severity::Warn,
                    title: format!(
                        "Namespaced Role '{}' defines 'nonResourceURLs', which are only effective in ClusterRole + ClusterRoleBinding",
                        role.name
                    ),
                    span: rule.span.clone(),
                    witness: None,
                    smt2_sha256: None,
                    remediation: "Move `nonResourceURLs` rules to a `ClusterRole` bound via `ClusterRoleBinding`.".to_string(),
                });
            }
        }
    }

    let eval_snap = with_synthetic_bindings_if_standalone(snap);

    let dom = RbacFiniteDomains::build(&eval_snap);
    let eff_allow = dom.lower_snapshot_allow(&eval_snap, cfg.complete_snapshot);
    let default_span = snap
        .bindings
        .first()
        .map(|b| b.span.clone())
        .or_else(|| snap.roles.first().map(|r| r.span.clone()))
        .unwrap_or_else(|| SourceSpan::new(file_label, 1, 1));

    // 10 Built-in Kubernetes Privilege-Escalation Z3 Proofs
    struct PrivescSpec<'a> {
        id: &'a str,
        prop: &'a str,
        severity: Severity,
        title: &'a str,
        remediation: &'a str,
        groups: &'a [&'a str],
        resources: &'a [&'a str],
        verbs: &'a [&'a str],
        require_unscoped_name: bool,
        require_kube_system_ns: bool,
    }

    let specs = [
        PrivescSpec {
            id: "K8S_PRIVESC_POD_EXEC_ATTACH",
            prop: "no_pod_exec_attach_ephemeral",
            severity: Severity::Critical,
            title: "RBAC grants pod interactive execution/debug access (pods/exec, pods/attach, pods/portforward, or pods/ephemeralcontainers), enabling container ServiceAccount token theft",
            remediation: "Remove `pods/exec`, `pods/attach`, `pods/portforward`, and `pods/ephemeralcontainers` grants from application subjects.",
            groups: &[""],
            resources: &["pods/exec", "pods/attach", "pods/portforward", "pods/ephemeralcontainers"],
            verbs: &["create", "get", "update", "patch"],
            require_unscoped_name: false,
            require_kube_system_ns: false,
        },
        PrivescSpec {
            id: "K8S_PRIVESC_TOKEN_REQUEST",
            prop: "no_serviceaccount_token_mint",
            severity: Severity::Critical,
            title: "RBAC permits 'create' on 'serviceaccounts/token' (TokenRequest API), allowing minting credentials for other ServiceAccounts",
            remediation: "Revoke `serviceaccounts/token` `create` permission or restrict tightly via `resourceNames`.",
            groups: &[""],
            resources: &["serviceaccounts/token"],
            verbs: &["create"],
            require_unscoped_name: false,
            require_kube_system_ns: false,
        },
        PrivescSpec {
            id: "K8S_PRIVESC_SECRETS_READ",
            prop: "no_unscoped_secrets_read",
            severity: Severity::High,
            title: "RBAC grants unscoped read/list/watch access to Kubernetes 'secrets' without 'resourceNames' restriction",
            remediation: "Restrict `secrets` access to `verbs: [\"get\"]` with explicit `resourceNames: [\"my-app-secret\"]`.",
            groups: &[""],
            resources: &["secrets"],
            verbs: &["get", "list", "watch"],
            require_unscoped_name: true,
            require_kube_system_ns: false,
        },
        PrivescSpec {
            id: "K8S_PRIVESC_RBAC_MUTATION",
            prop: "no_rbac_bind_escalate_write",
            severity: Severity::Critical,
            title: "RBAC permits mutating Roles/ClusterRoles/Bindings (create/update/patch/bind/escalate), enabling direct privilege escalation",
            remediation: "Remove write, `bind`, and `escalate` verbs on `rbac.authorization.k8s.io` resources.",
            groups: &["rbac.authorization.k8s.io"],
            resources: &["roles", "clusterroles", "rolebindings", "clusterrolebindings"],
            verbs: &["create", "update", "patch", "bind", "escalate"],
            require_unscoped_name: false,
            require_kube_system_ns: false,
        },
        PrivescSpec {
            id: "K8S_PRIVESC_IMPERSONATE",
            prop: "no_subject_impersonation",
            severity: Severity::Critical,
            title: "RBAC grants 'impersonate' verb on users, groups, or serviceaccounts",
            remediation: "Remove `impersonate` permissions from non-gateway subjects.",
            groups: &[""],
            resources: &["users", "groups", "serviceaccounts"],
            verbs: &["impersonate"],
            require_unscoped_name: false,
            require_kube_system_ns: false,
        },
        PrivescSpec {
            id: "K8S_PRIVESC_NODE_PROXY_CSR",
            prop: "no_node_proxy_or_csr_approval",
            severity: Severity::Critical,
            title: "RBAC permits Kubelet 'nodes/proxy', 'nodes/status', or CSR approval, enabling cluster-wide node/certificate compromise",
            remediation: "Remove `nodes/proxy`, `nodes/status`, and `certificatesigningrequests/approval` / `signers` permissions.",
            groups: &["", "certificates.k8s.io"],
            resources: &["nodes/proxy", "nodes/status", "certificatesigningrequests/approval", "signers"],
            verbs: &["get", "create", "update", "patch", "approve"],
            require_unscoped_name: false,
            require_kube_system_ns: false,
        },
        PrivescSpec {
            id: "K8S_PRIVESC_ADMISSION_WEBHOOK",
            prop: "no_admission_webhook_tampering",
            severity: Severity::Critical,
            title: "RBAC permits creating or modifying Mutating/ValidatingWebhookConfigurations, allowing cluster-wide API interception",
            remediation: "Remove write permissions on `admissionregistration.k8s.io` webhook configurations.",
            groups: &["admissionregistration.k8s.io"],
            resources: &["mutatingwebhookconfigurations", "validatingwebhookconfigurations"],
            verbs: &["create", "update", "patch"],
            require_unscoped_name: false,
            require_kube_system_ns: false,
        },
        PrivescSpec {
            id: "K8S_PRIVESC_PERSISTENT_VOLUMES",
            prop: "no_persistentvolume_hostpath_escape",
            severity: Severity::High,
            title: "RBAC permits creating or modifying cluster-scoped 'persistentvolumes', enabling arbitrary node hostPath mounts",
            remediation: "Grant access to namespaced `persistentvolumeclaims` rather than cluster-scoped `persistentvolumes`.",
            groups: &[""],
            resources: &["persistentvolumes"],
            verbs: &["create", "update", "patch"],
            require_unscoped_name: false,
            require_kube_system_ns: false,
        },
        PrivescSpec {
            id: "K8S_PRIVESC_WORKLOAD_CREATE",
            prop: "no_kubesystem_workload_injection",
            severity: Severity::High,
            title: "RBAC permits creating or patching workloads (pods/deployments/daemonsets/jobs) inside 'kube-system' (cluster-wide workload control)",
            remediation: "Bind workload creation via a namespaced `RoleBinding` inside the application namespace rather than cluster-wide or `kube-system`.",
            groups: &["", "apps", "batch"],
            resources: &["pods", "deployments", "daemonsets", "statefulsets", "jobs", "cronjobs"],
            verbs: &["create", "update", "patch"],
            require_unscoped_name: false,
            require_kube_system_ns: true,
        },
        PrivescSpec {
            id: "K8S_WILDCARD_CLUSTER_ADMIN",
            prop: "no_wildcard_cluster_admin",
            severity: Severity::Critical,
            title: "RBAC grants cluster-wide administrative wildcard privileges across kube-system secrets and RBAC",
            remediation: "Replace `cluster-admin` or `*` rules with least-privilege namespaced Roles.",
            groups: &["rbac.authorization.k8s.io"],
            resources: &["clusterrolebindings"],
            verbs: &["deletecollection"],
            require_unscoped_name: true,
            require_kube_system_ns: true,
        },
    ];

    for spec in specs {
        if cfg.is_rule_ignored(spec.id) {
            continue;
        }
        let ob_id = format!("rbac_{}", spec.prop);
        let mut ob = SmtObligation::new(&ob_id);
        dom.declare_request_vars(&mut ob);

        let mut conds = vec![
            SmtExpr::not(SmtExpr::var("req__is_non_resource")),
            eff_allow.clone(),
            dom.non_privileged_system_caller_expr(),
            dom.eq_any("req__api_group", &dom.api_groups, spec.groups),
            dom.eq_any("req__resource", &dom.resources, spec.resources),
            dom.eq_any("req__verb", &dom.verbs, spec.verbs),
        ];
        if spec.require_unscoped_name {
            conds.push(dom.eq_one(
                "req__resource_name",
                &dom.resource_names,
                "any-target-object",
            ));
        }
        if spec.require_kube_system_ns {
            conds.push(dom.eq_one("req__namespace", &dom.namespaces, "kube-system"));
        }
        ob.assert(SmtExpr::and(conds));

        dispatch_rbac_proof(
            pool,
            cfg,
            &dom,
            &ob,
            ob_id,
            file_label.to_string(),
            spec.prop,
            spec.id,
            spec.severity,
            spec.title.to_string(),
            spec.remediation.to_string(),
            default_span.clone(),
            &mut findings,
            &mut obligations,
        );
    }

    VerificationEnvelope::from_parts(findings, obligations)
}

fn with_synthetic_bindings_if_standalone(snap: &RbacSnapshot) -> RbacSnapshot {
    if snap.bindings.is_empty() && !snap.roles.is_empty() {
        let mut synthetic = snap.clone();
        for r in &snap.roles {
            synthetic.bindings.push(RbacBinding {
                is_cluster_binding: r.is_cluster_role,
                name: format!("synthetic-audit-{}", r.name),
                namespace: r.namespace.clone(),
                role_kind: if r.is_cluster_role {
                    "ClusterRole".to_string()
                } else {
                    "Role".to_string()
                },
                role_name: r.name.clone(),
                subjects: vec![RbacSubject {
                    kind: "User".to_string(),
                    name: "user:developer".to_string(),
                    namespace: None,
                    span: r.span.clone(),
                }],
                span: r.span.clone(),
            });
        }
        synthetic
    } else {
        snap.clone()
    }
}

pub fn verify_rbac_diff(
    file_label: &str,
    old_snap: &RbacSnapshot,
    new_snap: &RbacSnapshot,
    pool: &SolverPool,
    cfg: &VerifyConfig,
) -> VerificationEnvelope {
    let base = verify_rbac_snapshot(file_label, new_snap, pool, cfg);
    let mut findings = base.findings;
    let mut obligations = base.obligations;

    for old_f in &old_snap.parse_findings {
        if !cfg.is_rule_ignored(&old_f.id) && !findings.iter().any(|f| f.id == old_f.id) {
            findings.push(old_f.clone());
        }
    }
    if old_snap.has_unrendered_template {
        obligations.push(ObligationReport {
            id: "k8s_baseline_template_check".to_string(),
            domain: DomainKind::Rbac,
            target: format!("{file_label}@old"),
            property: "rendered_rbac_manifest".to_string(),
            outcome: ObligationOutcome::OutOfFragment,
            solver_ms: 0.0,
            smt2_sha256: None,
            witness: None,
        });
        return VerificationEnvelope::from_parts(findings, obligations);
    }

    if new_snap.has_unrendered_template
        || old_snap
            .parse_findings
            .iter()
            .any(|f| f.id.ends_with("_PARSE_ERROR"))
        || !new_snap.has_rbac_docs
    {
        return VerificationEnvelope::from_parts(findings, obligations);
    }

    let eval_old = with_synthetic_bindings_if_standalone(old_snap);
    let eval_new = with_synthetic_bindings_if_standalone(new_snap);

    // Build joint domain across old + new snapshots
    let mut merged = eval_old.clone();
    merged.roles.extend(eval_new.roles.clone());
    merged.bindings.extend(eval_new.bindings.clone());
    let dom = RbacFiniteDomains::build(&merged);

    let eff_old = dom.lower_snapshot_allow(&eval_old, cfg.complete_snapshot);
    let eff_new = dom.lower_snapshot_allow(&eval_new, cfg.complete_snapshot);

    let ob_id = "rbac_diff_privilege_widening".to_string();
    let mut ob = SmtObligation::new(&ob_id);
    dom.declare_request_vars(&mut ob);
    ob.assert(SmtExpr::and(vec![eff_new, SmtExpr::not(eff_old)]));

    dispatch_rbac_proof(
        pool,
        cfg,
        &dom,
        &ob,
        ob_id,
        file_label.to_string(),
        "no_rbac_privilege_widening",
        "K8S_PRIVILEGE_WIDENING",
        Severity::High,
        format!("Updated Kubernetes RBAC manifest '{file_label}' grants permissions denied by the baseline manifest"),
        "Inspect the synthesized (subject, namespace, apiGroup, resource, verb) counterexample.".to_string(),
        SourceSpan::new(file_label, 1, 1),
        &mut findings,
        &mut obligations,
    );

    VerificationEnvelope::from_parts(findings, obligations)
}

#[allow(clippy::too_many_arguments)]
fn dispatch_rbac_proof(
    pool: &SolverPool,
    cfg: &VerifyConfig,
    dom: &RbacFiniteDomains,
    ob: &SmtObligation,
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
    match pool.solve(ob, cfg) {
        SolveVerdict::Unsat {
            elapsed_ms,
            smt2_sha256,
        } => {
            obligations.push(ObligationReport {
                id: ob_id,
                domain: DomainKind::Rbac,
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
            let witness = dom.decode_witness(&model);
            obligations.push(ObligationReport {
                id: ob_id,
                domain: DomainKind::Rbac,
                target,
                property: property.to_string(),
                outcome: ObligationOutcome::Counterexample,
                solver_ms: elapsed_ms,
                smt2_sha256: Some(smt2_sha256.clone()),
                witness: Some(witness.clone()),
            });
            findings.push(Finding {
                id: rule_id.to_string(),
                domain: DomainKind::Rbac,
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
                domain: DomainKind::Rbac,
                target,
                property: property.to_string(),
                outcome: ObligationOutcome::Timeout,
                solver_ms: elapsed_ms,
                smt2_sha256: Some(smt2_sha256.clone()),
                witness: None,
            });
            findings.push(Finding {
                id: "SOLVER_TIMEOUT_OR_UNKNOWN".to_string(),
                domain: DomainKind::Rbac,
                severity: Severity::High,
                title: format!("Solver boundary reached on RBAC obligation ({property}): {reason}"),
                span,
                witness: None,
                smt2_sha256: Some(smt2_sha256),
                remediation: "Increase timeout_ms in .proofvouch.toml.".to_string(),
            });
        }
        SolveVerdict::Error { code, message } => {
            obligations.push(ObligationReport {
                id: ob_id,
                domain: DomainKind::Rbac,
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
                remediation: "Run `proofvouch doctor`.".to_string(),
            });
        }
    }
}
