use std::collections::BTreeMap;

use saphyr::{LoadableYamlNode, MarkedYaml};

use crate::output::{DomainKind, Finding, Severity, SourceSpan};

#[derive(Debug, Clone)]
pub struct PolicyRule {
    pub verbs: Vec<String>,
    pub api_groups: Vec<String>,
    pub resources: Vec<String>,
    pub resource_names: Vec<String>,
    pub non_resource_urls: Vec<String>,
    pub span: SourceSpan,
}

#[derive(Debug, Clone)]
pub struct LabelSelectorReq {
    pub key: String,
    pub operator: String,
    pub values: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct LabelSelector {
    pub match_labels: BTreeMap<String, String>,
    pub match_expressions: Vec<LabelSelectorReq>,
}

impl LabelSelector {
    pub fn matches(&self, labels: &BTreeMap<String, String>) -> bool {
        for (k, v) in &self.match_labels {
            if labels.get(k) != Some(v) {
                return false;
            }
        }
        for expr in &self.match_expressions {
            let val_opt = labels.get(&expr.key);
            let ok = match expr.operator.as_str() {
                "In" => val_opt.map(|v| expr.values.contains(v)).unwrap_or(false),
                "NotIn" => val_opt.map(|v| !expr.values.contains(v)).unwrap_or(true),
                "Exists" => val_opt.is_some(),
                "DoesNotExist" => val_opt.is_none(),
                _ => false,
            };
            if !ok {
                return false;
            }
        }
        true
    }
}

#[derive(Debug, Clone)]
pub struct RbacRole {
    pub is_cluster_role: bool,
    pub name: String,
    pub namespace: Option<String>,
    pub labels: BTreeMap<String, String>,
    pub rules: Vec<PolicyRule>,
    pub aggregation_selectors: Vec<LabelSelector>,
    pub span: SourceSpan,
}

#[derive(Debug, Clone)]
pub struct RbacSubject {
    pub kind: String,
    pub name: String,
    pub namespace: Option<String>,
    pub span: SourceSpan,
}

#[derive(Debug, Clone)]
pub struct RbacBinding {
    pub is_cluster_binding: bool,
    pub name: String,
    pub namespace: Option<String>,
    pub role_kind: String,
    pub role_name: String,
    pub subjects: Vec<RbacSubject>,
    pub span: SourceSpan,
}

#[derive(Debug, Clone, Default)]
pub struct RbacSnapshot {
    pub roles: Vec<RbacRole>,
    pub bindings: Vec<RbacBinding>,
    pub parse_findings: Vec<Finding>,
    pub has_rbac_docs: bool,
    pub has_unrendered_template: bool,
}

fn ym_get<'a, 'i>(node: &'a MarkedYaml<'i>, key: &str) -> Option<&'a MarkedYaml<'i>> {
    node.data.as_mapping_get(key)
}

fn ym_str<'a>(node: &'a MarkedYaml<'_>) -> Option<&'a str> {
    node.data.as_str()
}

fn ym_vec<'a, 'i>(node: &'a MarkedYaml<'i>) -> Option<&'a Vec<MarkedYaml<'i>>> {
    node.data.as_vec()
}

pub fn parse_rbac_yaml(file_label: &str, raw_yaml: &str) -> RbacSnapshot {
    let mut snap = RbacSnapshot::default();

    if raw_yaml.contains("{{") && raw_yaml.contains("}}") && looks_like_k8s_rbac_text(raw_yaml) {
        let line = locate_substr_line(raw_yaml, "{{");
        snap.has_rbac_docs = true;
        snap.has_unrendered_template = true;
        snap.parse_findings.push(Finding {
            id: "K8S_UNRENDERED_TEMPLATE".to_string(),
            domain: DomainKind::Rbac,
            severity: Severity::High,
            title: "Unrendered Helm/template '{{ ... }}' expressions found in Kubernetes RBAC manifest".to_string(),
            span: SourceSpan::new(file_label, line, 1),
            witness: None,
            smt2_sha256: None,
            remediation: "Render templates first (`helm template` or `kustomize build`) and run proofvouch on the rendered YAML.".to_string(),
        });
        return snap;
    }

    let docs = match MarkedYaml::load_from_str(raw_yaml) {
        Ok(d) => d,
        Err(err) => {
            if looks_like_k8s_rbac_text(raw_yaml) {
                snap.has_rbac_docs = true;
                let line = err.marker().line().max(1);
                let col = err.marker().col() + 1;
                snap.parse_findings.push(Finding {
                    id: "K8S_YAML_PARSE_ERROR".to_string(),
                    domain: DomainKind::Rbac,
                    severity: Severity::Critical,
                    title: format!("Invalid YAML syntax in RBAC manifest: {err}"),
                    span: SourceSpan::new(file_label, line, col),
                    witness: None,
                    smt2_sha256: None,
                    remediation: "Fix YAML indentation or syntax errors.".to_string(),
                });
            }
            return snap;
        }
    };

    for doc in &docs {
        parse_single_k8s_object(doc, file_label, &mut snap);
    }

    snap
}

fn parse_single_k8s_object(node: &MarkedYaml<'_>, file_label: &str, snap: &mut RbacSnapshot) {
    let Some(kind) = ym_get(node, "kind").and_then(ym_str) else {
        return;
    };

    if kind.ends_with("List") {
        if let Some(items) = ym_get(node, "items").and_then(ym_vec) {
            for item in items {
                parse_single_k8s_object(item, file_label, snap);
            }
        }
        return;
    }

    if !matches!(
        kind,
        "Role" | "ClusterRole" | "RoleBinding" | "ClusterRoleBinding"
    ) {
        return;
    }

    snap.has_rbac_docs = true;
    let span = node_span(node, file_label);
    let meta = ym_get(node, "metadata");
    let name = meta
        .and_then(|m| ym_get(m, "name"))
        .and_then(ym_str)
        .unwrap_or("unnamed")
        .to_string();
    let namespace = meta
        .and_then(|m| ym_get(m, "namespace"))
        .and_then(ym_str)
        .map(String::from);

    let mut labels = BTreeMap::new();
    if let Some(lbl_map) = meta
        .and_then(|m| ym_get(m, "labels"))
        .and_then(|v| v.data.as_mapping())
    {
        for (k, v) in lbl_map {
            if let (Some(ks), Some(vs)) = (ym_str(k), ym_str(v)) {
                labels.insert(ks.to_string(), vs.to_string());
            }
        }
    }

    match kind {
        "Role" | "ClusterRole" => {
            let is_cluster_role = kind == "ClusterRole";
            let mut rules = Vec::new();
            if let Some(rules_seq) = ym_get(node, "rules").and_then(ym_vec) {
                for rnode in rules_seq {
                    rules.push(PolicyRule {
                        verbs: extract_str_seq(ym_get(rnode, "verbs")),
                        api_groups: extract_str_seq(ym_get(rnode, "apiGroups")),
                        resources: extract_str_seq(ym_get(rnode, "resources")),
                        resource_names: extract_str_seq(ym_get(rnode, "resourceNames")),
                        non_resource_urls: extract_str_seq(ym_get(rnode, "nonResourceURLs")),
                        span: node_span(rnode, file_label),
                    });
                }
            }

            let mut aggregation_selectors = Vec::new();
            if is_cluster_role {
                if let Some(sels) = ym_get(node, "aggregationRule")
                    .and_then(|a| ym_get(a, "clusterRoleSelectors"))
                    .and_then(ym_vec)
                {
                    for snode in sels {
                        aggregation_selectors.push(parse_label_selector(snode));
                    }
                }
            }

            snap.roles.push(RbacRole {
                is_cluster_role,
                name,
                namespace: if is_cluster_role {
                    None
                } else {
                    Some(namespace.unwrap_or_else(|| "default".to_string()))
                },
                labels,
                rules,
                aggregation_selectors,
                span,
            });
        }
        "RoleBinding" | "ClusterRoleBinding" => {
            let is_cluster_binding = kind == "ClusterRoleBinding";
            let binding_ns = if is_cluster_binding {
                None
            } else {
                Some(namespace.unwrap_or_else(|| "default".to_string()))
            };

            let role_ref = ym_get(node, "roleRef");
            let role_kind = role_ref
                .and_then(|r| ym_get(r, "kind"))
                .and_then(ym_str)
                .unwrap_or("")
                .to_string();
            let role_name = role_ref
                .and_then(|r| ym_get(r, "name"))
                .and_then(ym_str)
                .unwrap_or("")
                .to_string();

            if is_cluster_binding && role_kind == "Role" {
                snap.parse_findings.push(Finding {
                    id: "K8S_INVALID_ROLEREF".to_string(),
                    domain: DomainKind::Rbac,
                    severity: Severity::High,
                    title: format!(
                        "ClusterRoleBinding '{name}' cannot reference namespaced Role '{role_name}'"
                    ),
                    span: span.clone(),
                    witness: None,
                    smt2_sha256: None,
                    remediation: "Change `roleRef.kind` to `ClusterRole` or convert binding to a namespaced `RoleBinding`.".to_string(),
                });
            }

            let mut subjects = Vec::new();
            if let Some(sub_seq) = ym_get(node, "subjects").and_then(ym_vec) {
                for snode in sub_seq {
                    let skind = ym_get(snode, "kind")
                        .and_then(ym_str)
                        .unwrap_or("")
                        .to_string();
                    let sname = ym_get(snode, "name")
                        .and_then(ym_str)
                        .unwrap_or("")
                        .to_string();
                    let mut sns = ym_get(snode, "namespace")
                        .and_then(ym_str)
                        .map(String::from);
                    let sspan = node_span(snode, file_label);

                    if skind == "ServiceAccount" && sns.is_none() {
                        if let Some(bns) = &binding_ns {
                            sns = Some(bns.clone());
                        } else {
                            snap.parse_findings.push(Finding {
                                id: "K8S_SUBJECT_MISSING_NAMESPACE".to_string(),
                                domain: DomainKind::Rbac,
                                severity: Severity::Warn,
                                title: format!(
                                    "ServiceAccount subject '{sname}' in ClusterRoleBinding '{name}' omits required 'namespace'"
                                ),
                                span: sspan.clone(),
                                witness: None,
                                smt2_sha256: None,
                                remediation: "Add `namespace: <ns>` to every `ServiceAccount` subject in a `ClusterRoleBinding`.".to_string(),
                            });
                        }
                    }

                    subjects.push(RbacSubject {
                        kind: skind,
                        name: sname,
                        namespace: sns,
                        span: sspan,
                    });
                }
            }

            snap.bindings.push(RbacBinding {
                is_cluster_binding,
                name,
                namespace: binding_ns,
                role_kind,
                role_name,
                subjects,
                span,
            });
        }
        _ => {}
    }
}

fn parse_label_selector(node: &MarkedYaml<'_>) -> LabelSelector {
    let mut match_labels = BTreeMap::new();
    if let Some(ml) = ym_get(node, "matchLabels").and_then(|v| v.data.as_mapping()) {
        for (k, v) in ml {
            if let (Some(ks), Some(vs)) = (ym_str(k), ym_str(v)) {
                match_labels.insert(ks.to_string(), vs.to_string());
            }
        }
    }
    let mut match_expressions = Vec::new();
    if let Some(me) = ym_get(node, "matchExpressions").and_then(ym_vec) {
        for item in me {
            let key = ym_get(item, "key")
                .and_then(ym_str)
                .unwrap_or("")
                .to_string();
            let operator = ym_get(item, "operator")
                .and_then(ym_str)
                .unwrap_or("")
                .to_string();
            let values = extract_str_seq(ym_get(item, "values"));
            match_expressions.push(LabelSelectorReq {
                key,
                operator,
                values,
            });
        }
    }
    LabelSelector {
        match_labels,
        match_expressions,
    }
}

fn extract_str_seq(opt: Option<&MarkedYaml<'_>>) -> Vec<String> {
    let Some(seq) = opt.and_then(ym_vec) else {
        return Vec::new();
    };
    seq.iter()
        .map(|item| ym_str(item).unwrap_or("").to_string())
        .collect()
}

fn node_span(node: &MarkedYaml<'_>, file_label: &str) -> SourceSpan {
    let start = node.span.start;
    let end = node.span.end;
    let mut sp = SourceSpan::new(file_label, start.line().max(1), start.col() + 1);
    if end.line() >= start.line() && end.line() > 0 {
        sp.end_line = Some(end.line());
        sp.end_column = Some(end.col() + 1);
    }
    sp
}

fn looks_like_k8s_rbac_text(raw: &str) -> bool {
    raw.contains("rbac.authorization.k8s.io")
        || raw.contains("kind: Role")
        || raw.contains("kind: ClusterRole")
        || raw.contains("kind: RoleBinding")
        || raw.contains("kind: ClusterRoleBinding")
}

fn locate_substr_line(raw: &str, needle: &str) -> usize {
    raw.find(needle)
        .map(|idx| raw[..idx].bytes().filter(|&b| b == b'\n').count() + 1)
        .unwrap_or(1)
}
