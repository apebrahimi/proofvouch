pub mod eval;
pub mod parser;

use std::fs;
use std::path::Path;

use crate::config::VerifyConfig;
use crate::domains::rbac::eval::{verify_rbac_diff, verify_rbac_snapshot};
use crate::domains::rbac::parser::parse_rbac_yaml;
use crate::output::VerificationEnvelope;
use crate::solver::SolverPool;

pub fn verify_rbac_str(
    file_label: &str,
    raw_yaml: &str,
    pool: &SolverPool,
    cfg: &VerifyConfig,
) -> VerificationEnvelope {
    let snap = parse_rbac_yaml(file_label, raw_yaml);
    verify_rbac_snapshot(file_label, &snap, pool, cfg)
}

pub fn verify_rbac_diff_strs(
    file_label: &str,
    old_yaml: &str,
    new_yaml: &str,
    pool: &SolverPool,
    cfg: &VerifyConfig,
) -> VerificationEnvelope {
    let old_snap = parse_rbac_yaml(&format!("{file_label}@old"), old_yaml);
    let new_snap = parse_rbac_yaml(file_label, new_yaml);
    verify_rbac_diff(file_label, &old_snap, &new_snap, pool, cfg)
}

pub fn verify_rbac_path(
    path: &Path,
    pool: &SolverPool,
    cfg: &VerifyConfig,
) -> VerificationEnvelope {
    match fs::read_to_string(path) {
        Ok(raw) => verify_rbac_str(&path.display().to_string(), &raw, pool, cfg),
        Err(err) => VerificationEnvelope::error(
            "IO_READ_ERROR",
            &path.display().to_string(),
            &format!("Failed reading YAML file: {err}"),
            "Ensure YAML file exists and is readable UTF-8.",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::output::ProofStatus;

    #[test]
    fn proves_scoped_rbac_and_catches_pods_star_resourcenames_create_and_exec_privesc() {
        let cfg = VerifyConfig::default();
        let pool = SolverPool::new(&cfg, 1).unwrap();

        // 1. Scoped ConfigMap + resourceNames-pinned Secret read -> PROVED
        let safe_yaml = r#"
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: app-reader
  namespace: payments
rules:
  - apiGroups: [""]
    resources: ["configmaps"]
    verbs: ["get", "list"]
  - apiGroups: [""]
    resources: ["secrets"]
    resourceNames: ["payments-db-url"]
    verbs: ["get"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: app-reader-bind
  namespace: payments
subjects:
  - kind: ServiceAccount
    name: payments-api
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: app-reader
"#;
        let safe_env = verify_rbac_str("safe-rbac.yaml", safe_yaml, &pool, &cfg);
        assert_eq!(
            safe_env.status,
            ProofStatus::Proved,
            "{:?}",
            safe_env.findings
        );

        // 2. Buggy RBAC: `pods/*` warning + `resourceNames` on `create` + `*/exec` privesc!
        let buggy_yaml = r#"
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: debug-ops
rules:
  - apiGroups: [""]
    resources: ["pods/*", "*/exec"]
    verbs: ["get", "create"]
  - apiGroups: [""]
    resources: ["configmaps"]
    resourceNames: ["pinned-cm"]
    verbs: ["create", "get"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: debug-ops-bind
subjects:
  - kind: Group
    name: system:serviceaccounts
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: debug-ops
"#;
        let buggy_env = verify_rbac_str("buggy-rbac.yaml", buggy_yaml, &pool, &cfg);
        assert_eq!(buggy_env.status, ProofStatus::Counterexample);
        let ids: Vec<&str> = buggy_env.findings.iter().map(|f| f.id.as_str()).collect();
        assert!(ids.contains(&"K8S_INVALID_SUBRESOURCE_WILDCARD"), "{ids:?}");
        assert!(ids.contains(&"K8S_RESOURCENAMES_INEFFECTIVE"), "{ids:?}");
        assert!(ids.contains(&"K8S_PRIVESC_POD_EXEC_ATTACH"), "{ids:?}");

        // 3. Unrendered Helm template -> OUT_OF_FRAGMENT (K8S_UNRENDERED_TEMPLATE)
        let helm_yaml = r#"
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: {{ .Values.roleName }}
rules: []
"#;
        let helm_env = verify_rbac_str("chart.yaml", helm_yaml, &pool, &cfg);
        assert_eq!(helm_env.status, ProofStatus::OutOfFragment);
        assert_eq!(helm_env.findings[0].id, "K8S_UNRENDERED_TEMPLATE");
    }
}
