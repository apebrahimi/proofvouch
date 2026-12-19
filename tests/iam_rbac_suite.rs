use proofvouch::config::VerifyConfig;
use proofvouch::domains::iam::verify_iam_diff_strs;
use proofvouch::domains::rbac::{verify_rbac_diff_strs, verify_rbac_str};
use proofvouch::output::ProofStatus;
use proofvouch::solver::SolverPool;

#[test]
fn iam_and_rbac_security_proof_suites() {
    let cfg = VerifyConfig::default();
    let pool = SolverPool::new(&cfg, 1).unwrap();

    // 1. IAM diff widening caught when IPv4 CIDR is widened from /24 to /16
    let old_iam = r#"{
      "Version": "2012-10-17",
      "Statement": [{
        "Effect": "Allow",
        "Action": "s3:GetObject",
        "Resource": "arn:aws:s3:::vault/*",
        "Condition": { "IpAddress": { "aws:SourceIp": "192.168.10.0/24" } }
      }]
    }"#;
    let new_iam = r#"{
      "Version": "2012-10-17",
      "Statement": [{
        "Effect": "Allow",
        "Action": "s3:GetObject",
        "Resource": "arn:aws:s3:::vault/*",
        "Condition": { "IpAddress": { "aws:SourceIp": "192.168.0.0/16" } }
      }]
    }"#;
    let iam_diff = verify_iam_diff_strs("vault-iam.json", old_iam, new_iam, &pool, &cfg);
    assert_eq!(iam_diff.status, ProofStatus::Counterexample);
    assert!(iam_diff
        .findings
        .iter()
        .any(|f| f.id == "IAM_PRIVILEGE_WIDENING"));

    // 2. RBAC multi-vector privesc detection (serviceaccounts/token + mutatingwebhookconfigurations + impersonate)
    let privesc_yaml = r#"
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: risky-controller
rules:
  - apiGroups: [""]
    resources: ["serviceaccounts/token"]
    verbs: ["create"]
  - apiGroups: ["admissionregistration.k8s.io"]
    resources: ["mutatingwebhookconfigurations"]
    verbs: ["create", "patch"]
  - apiGroups: [""]
    resources: ["users"]
    verbs: ["impersonate"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: risky-controller-bind
subjects:
  - kind: ServiceAccount
    name: ci-agent
    namespace: default
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: risky-controller
"#;
    let rbac_env = verify_rbac_str("risky.yaml", privesc_yaml, &pool, &cfg);
    assert_eq!(rbac_env.status, ProofStatus::Counterexample);
    let ids: Vec<&str> = rbac_env.findings.iter().map(|f| f.id.as_str()).collect();
    assert!(ids.contains(&"K8S_PRIVESC_TOKEN_REQUEST"), "{ids:?}");
    assert!(ids.contains(&"K8S_PRIVESC_ADMISSION_WEBHOOK"), "{ids:?}");
    assert!(ids.contains(&"K8S_PRIVESC_IMPERSONATE"), "{ids:?}");

    // 3. RBAC diff tightening (removing `list` verb) -> PROVED non-widening
    let base_rbac = r#"
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: { name: cm-read, namespace: app }
rules:
  - apiGroups: [""]
    resources: ["configmaps"]
    verbs: ["get", "list"]
"#;
    let tight_rbac = r#"
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: { name: cm-read, namespace: app }
rules:
  - apiGroups: [""]
    resources: ["configmaps"]
    verbs: ["get"]
"#;
    let rbac_diff_ok = verify_rbac_diff_strs("cm.yaml", base_rbac, tight_rbac, &pool, &cfg);
    assert_eq!(
        rbac_diff_ok.status,
        ProofStatus::Proved,
        "{:?}",
        rbac_diff_ok.findings
    );

    // 4. RBAC diff widening on `nonResourceURLs` (`/healthz` -> `*`) caught as K8S_PRIVILEGE_WIDENING!
    let nru_old = r#"
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: { name: health-probe }
rules:
  - nonResourceURLs: ["/healthz"]
    verbs: ["get"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: { name: health-probe-bind }
subjects: [{ kind: User, name: probe-client }]
roleRef: { apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: health-probe }
"#;
    let nru_new = nru_old.replace("[\"/healthz\"]", "[\"*\"]");
    let nru_diff = verify_rbac_diff_strs("health.yaml", nru_old, &nru_new, &pool, &cfg);
    assert_eq!(nru_diff.status, ProofStatus::Counterexample);
    assert!(nru_diff
        .findings
        .iter()
        .any(|f| f.id == "K8S_PRIVILEGE_WIDENING"));
}
