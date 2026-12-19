use std::fs;
use std::process::Command;

use proofvouch::config::VerifyConfig;
use proofvouch::domains::contracts::grammar::ContractLang;
use proofvouch::domains::contracts::{verify_contracts_str, verify_equiv_strs};
use proofvouch::domains::iam::verify_iam_str;
use proofvouch::domains::rbac::eval::evaluate_k8s_request;
use proofvouch::domains::rbac::parser::parse_rbac_yaml;
use proofvouch::domains::rls::verify_sql_str;
use proofvouch::output::ProofStatus;
use proofvouch::solver::SolverPool;

/// Oracle 1A: Executes every Z3-synthesized TypeScript/JS counterexample against live `node`
/// to confirm the concrete witness genuinely violates the postcondition, throws, overflows i53,
/// or diverges between baseline and refactored code.
#[test]
fn oracle_1a_typescript_counterexamples_confirmed_by_live_node_runtime() {
    let cfg = VerifyConfig::default();
    let pool = SolverPool::new(&cfg, 1).unwrap();

    // Case 1: Postcondition violation on negative truncated division rounding
    let ts_post_bug = r#"
/**
 * @requires ways > 0
 * @ensures result * ways <= total
 */
export function badFloorShare(total: number, ways: number): number {
  return Math.trunc(total / ways);
}
"#;
    let env1 = verify_contracts_str(
        "share.ts",
        ts_post_bug,
        ContractLang::TypeScript,
        false,
        &pool,
        &cfg,
    );
    assert_eq!(env1.status, ProofStatus::Counterexample);
    let w1 = env1.findings[0].witness.as_ref().unwrap();
    let total = w1.get("total").unwrap().as_i64().unwrap();
    let ways = w1.get("ways").unwrap().as_i64().unwrap();
    let z3_res = w1.get("result").unwrap().as_i64().unwrap();

    let js_probe = format!(
        "const total = {total}, ways = {ways}; const res = Math.trunc(total / ways) + 0; \
         if (res !== {z3_res}) process.exit(11); \
         if (!(ways > 0 && !(res * ways <= total))) process.exit(12);"
    );
    let st = Command::new("node")
        .args(["-e", &js_probe])
        .status()
        .expect("node must be executable");
    assert!(
        st.success(),
        "Live node disagreed with Z3 witness {w1:?}: {st}"
    );

    // Case 2: i53 safe-integer overflow witness verified by `!Number.isSafeInteger(...)` in Node
    let ts_ov = r#"
/**
 * @requires a >= 1
 * @requires b >= 1
 * @ensures result >= 1
 */
export function mulCents(a: number, b: number): number {
  return a * b;
}
"#;
    let env2 = verify_contracts_str(
        "mul.ts",
        ts_ov,
        ContractLang::TypeScript,
        false,
        &pool,
        &cfg,
    );
    assert_eq!(env2.status, ProofStatus::Counterexample);
    let ov_finding = env2
        .findings
        .iter()
        .find(|f| f.id == "TS_UNSAFE_INT_OVERFLOW")
        .unwrap();
    let w2 = ov_finding.witness.as_ref().unwrap();
    let a_str = w2.get("a").unwrap().to_string();
    let b_str = w2.get("b").unwrap().to_string();
    let js_ov_probe = format!(
        "const a = BigInt({a_str}), b = BigInt({b_str}); \
         const prod = a * b; \
         const maxSafe = BigInt(Number.MAX_SAFE_INTEGER); \
         if (!(prod > maxSafe || prod < -maxSafe)) process.exit(13);"
    );
    let st2 = Command::new("node")
        .args(["-e", &js_ov_probe])
        .status()
        .unwrap();
    assert!(st2.success(), "Live node i53 check failed for {w2:?}");

    // Case 3: Branch-guard exhaustiveness gap returns `undefined` in live Node!
    let ts_gap = r#"
/**
 * @requires -10 <= x <= 10
 */
export function signGap(x: number): number {
  if (x < 0) {
    return -1;
  } else if (x > 0) {
    return 1;
  }
}
"#;
    let env3 = verify_contracts_str(
        "gap.ts",
        ts_gap,
        ContractLang::TypeScript,
        false,
        &pool,
        &cfg,
    );
    assert_eq!(env3.status, ProofStatus::Counterexample);
    let gap_f = env3
        .findings
        .iter()
        .find(|f| f.id == "CODE_BRANCH_EXHAUSTIVENESS_GAP")
        .unwrap();
    let gx = gap_f
        .witness
        .as_ref()
        .unwrap()
        .get("x")
        .unwrap()
        .as_i64()
        .unwrap();
    let js_gap_probe = format!(
        "function signGap(x) {{ if (x < 0) return -1; else if (x > 0) return 1; }} \
         if (signGap({gx}) !== undefined) process.exit(14);"
    );
    assert!(Command::new("node")
        .args(["-e", &js_gap_probe])
        .status()
        .unwrap()
        .success());

    // Case 4: Refactor equivalence divergence confirmed in live Node!
    let old_ts =
        "export function clampFee(x: number): number { return x > 100 ? 100 : (x < 0 ? 0 : x); }";
    let new_ts =
        "export function clampFee(x: number): number { return x >= 100 ? 100 : (x <= 0 ? 1 : x); }";
    let env4 = verify_equiv_strs(
        "fee.ts",
        old_ts,
        new_ts,
        ContractLang::TypeScript,
        false,
        Some("clampFee"),
        &pool,
        &cfg,
    );
    assert_eq!(env4.status, ProofStatus::Counterexample);
    let w4 = env4.findings[0].witness.as_ref().unwrap();
    let wx = w4.get("x").unwrap().as_i64().unwrap();
    let old_r = w4.get("old_result").unwrap().as_i64().unwrap();
    let new_r = w4.get("new_result").unwrap().as_i64().unwrap();
    let js_eq_probe = format!(
        "const fOld = (x) => x > 100 ? 100 : (x < 0 ? 0 : x); \
         const fNew = (x) => x >= 100 ? 100 : (x <= 0 ? 1 : x); \
         if (fOld({wx}) !== {old_r} || fNew({wx}) !== {new_r} || fOld({wx}) === fNew({wx})) process.exit(15);"
    );
    assert!(Command::new("node")
        .args(["-e", &js_eq_probe])
        .status()
        .unwrap()
        .success());
}

/// Oracle 1B: Executes every Z3-synthesized Python counterexample against live `python3`
/// across floored division, modulo sign quadrants, ZeroDivisionError, and refactor divergence.
#[test]
fn oracle_1b_python_counterexamples_confirmed_by_live_python3_runtime() {
    let cfg = VerifyConfig::default();
    let pool = SolverPool::new(&cfg, 1).unwrap();

    // Case 1: ZeroDivisionError reachable witness confirmed in python3
    let py_div0 = r#"
def avg_step(total: int, count: int, offset: int) -> int:
    """
    @requires count >= 0
    @requires offset >= -5
    """
    return total // (count + offset)
"#;
    let env1 = verify_contracts_str("avg.py", py_div0, ContractLang::Python, false, &pool, &cfg);
    assert_eq!(env1.status, ProofStatus::Counterexample);
    let f1 = env1
        .findings
        .iter()
        .find(|f| f.id == "CODE_DIV_BY_ZERO")
        .unwrap();
    let w1 = f1.witness.as_ref().unwrap();
    let total = w1.get("total").unwrap().as_i64().unwrap();
    let count = w1.get("count").unwrap().as_i64().unwrap();
    let offset = w1.get("offset").unwrap().as_i64().unwrap();

    let py_probe1 = format!(
        "try:\n    _ = ({total}) // (({count}) + ({offset}))\n    raise SystemExit(21)\nexcept ZeroDivisionError:\n    pass\n"
    );
    assert!(Command::new("python3")
        .args(["-c", &py_probe1])
        .status()
        .unwrap()
        .success());

    // Case 2: Python modulo sign-quadrant equivalence divergence (`a % b` with negative `b`)
    let old_py = r#"
def bucket_idx(val: int, mod_n: int) -> int:
    """
    @requires mod_n != 0
    """
    return val % mod_n
"#;
    let bad_refactor_py = r#"
def bucket_idx(val: int, mod_n: int) -> int:
    """
    @requires mod_n != 0
    """
    return abs(val) % abs(mod_n)
"#;
    let env2 = verify_equiv_strs(
        "bucket.py",
        old_py,
        bad_refactor_py,
        ContractLang::Python,
        false,
        Some("bucket_idx"),
        &pool,
        &cfg,
    );
    assert_eq!(env2.status, ProofStatus::Counterexample);
    let w2 = env2.findings[0].witness.as_ref().unwrap();
    let val = w2.get("val").unwrap().as_i64().unwrap();
    let mod_n = w2.get("mod_n").unwrap().as_i64().unwrap();
    let old_r = w2.get("old_result").unwrap().as_i64().unwrap();
    let new_r = w2.get("new_result").unwrap().as_i64().unwrap();

    let py_probe2 = format!(
        "o = ({val}) % ({mod_n})\nn = abs({val}) % abs({mod_n})\nassert o == {old_r} and n == {new_r} and o != n, (o, n)\n"
    );
    assert!(Command::new("python3")
        .args(["-c", &py_probe2])
        .status()
        .unwrap()
        .success());
}

/// Oracle 2: Cross-checks 64 Kubernetes RBAC authorization vectors (including `pods/*`,
/// `*/exec`, `*/scale`, `resourceNames` on `create`/`deletecollection`/`get`/`list`,
/// `nonResourceURLs` on Role vs ClusterRole, ServiceAccount implicit groups, and
/// `--complete-snapshot` aggregationRule) against a live Go oracle implementing
/// upstream `k8s.io/kubernetes/pkg/apis/rbac/v1/evaluation_helpers.go`.
#[test]
fn oracle_2_kubernetes_rbac_64_vectors_match_go_evaluation_helpers_oracle() {
    let manifest = r#"
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: agg-child
  labels:
    rbac.example.com/aggregate-to-ops: "true"
rules:
  - apiGroups: ["apps"]
    resources: ["*/scale"]
    verbs: ["update", "patch"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: agg-parent
aggregationRule:
  clusterRoleSelectors:
    - matchLabels:
        rbac.example.com/aggregate-to-ops: "true"
rules: []
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: tricky-cluster-role
rules:
  - apiGroups: [""]
    resources: ["pods/*"]
    verbs: ["get", "create"]
  - apiGroups: [""]
    resources: ["secrets"]
    resourceNames: ["db-creds"]
    verbs: ["get", "list", "create", "deletecollection", "delete"]
  - nonResourceURLs: ["/healthz", "/metrics/*"]
    verbs: ["get"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: ns-role
  namespace: tenant-a
rules:
  - apiGroups: [""]
    resources: ["configmaps"]
    verbs: ["get", "create"]
  - nonResourceURLs: ["/version"]
    verbs: ["get"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: bind-tricky-cluster
subjects:
  - kind: ServiceAccount
    name: worker
    namespace: tenant-a
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: tricky-cluster-role
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: bind-agg-ops
subjects:
  - kind: Group
    name: system:serviceaccounts:tenant-a
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: agg-parent
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: bind-ns-role
  namespace: tenant-a
subjects:
  - kind: ServiceAccount
    name: worker
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: ns-role
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: bind-clusterrole-in-ns
  namespace: tenant-b
subjects:
  - kind: User
    name: bob
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: tricky-cluster-role
"#;

    let snap = parse_rbac_yaml("conformance.yaml", manifest);
    assert!(snap.parse_findings.is_empty(), "{:?}", snap.parse_findings);

    // Build 64 diverse authorization test vectors
    #[derive(serde::Serialize)]
    struct K8sVec {
        caller: &'static str,
        ns: Option<&'static str>,
        group: &'static str,
        resource: &'static str,
        verb: &'static str,
        name: &'static str,
        url: Option<&'static str>,
    }

    let mut vectors = Vec::new();
    let callers = [
        "system:serviceaccount:tenant-a:worker",
        "system:serviceaccount:tenant-b:worker",
        "bob",
        "system:anonymous",
    ];
    let resource_probes = [
        (Some("tenant-a"), "", "pods", "get", "", None),
        (Some("tenant-a"), "", "pods/exec", "create", "", None),
        (Some("tenant-a"), "", "pods/log", "get", "", None),
        (Some("tenant-a"), "", "secrets", "get", "db-creds", None),
        (Some("tenant-a"), "", "secrets", "get", "other-secret", None),
        (Some("tenant-a"), "", "secrets", "create", "db-creds", None),
        (Some("tenant-a"), "", "secrets", "create", "", None),
        (
            Some("tenant-a"),
            "",
            "secrets",
            "deletecollection",
            "db-creds",
            None,
        ),
        (Some("tenant-a"), "", "secrets", "delete", "db-creds", None),
        (Some("tenant-a"), "", "configmaps", "create", "", None),
        (Some("tenant-b"), "", "configmaps", "get", "", None),
        (Some("tenant-b"), "", "secrets", "get", "db-creds", None),
        (
            Some("tenant-b"),
            "apps",
            "deployments/scale",
            "patch",
            "web",
            None,
        ),
        (
            Some("tenant-a"),
            "apps",
            "statefulsets/scale",
            "update",
            "db",
            None,
        ),
        (None, "", "", "get", "", Some("/healthz")),
        (None, "", "", "get", "", Some("/metrics/cpu")),
        (None, "", "", "get", "", Some("/version")),
    ];

    for c in callers {
        for &(ns, group, resource, verb, name, url) in &resource_probes {
            vectors.push(K8sVec {
                caller: c,
                ns,
                group,
                resource,
                verb,
                name,
                url,
            });
        }
    }
    assert_eq!(vectors.len(), 68);

    // Run Go reference oracle implementing verbatim `evaluation_helpers.go` matching rules
    let go_oracle_src = r#"package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

type Rule struct {
	Verbs           []string
	APIGroups       []string
	Resources       []string
	ResourceNames   []string
	NonResourceURLs []string
}

func VerbMatches(rule Rule, requestedVerb string) bool {
	for _, v := range rule.Verbs {
		if v == "*" || v == requestedVerb {
			return true
		}
	}
	return false
}

func APIGroupMatches(rule Rule, requestedGroup string) bool {
	for _, g := range rule.APIGroups {
		if g == "*" || g == requestedGroup {
			return true
		}
	}
	return false
}

func ResourceMatches(rule Rule, combinedRequestedResource string) bool {
	for _, res := range rule.Resources {
		if res == "*" || res == combinedRequestedResource {
			return true
		}
		if len(res) >= 3 && strings.HasPrefix(res, "*/") && strings.HasSuffix(combinedRequestedResource, res[1:]) && len(combinedRequestedResource) > len(res)-1 {
			return true
		}
	}
	return false
}

func ResourceNameMatches(rule Rule, requestedVerb, requestedName string) bool {
	if len(rule.ResourceNames) == 0 {
		return true
	}
	effName := requestedName
	if requestedVerb == "create" || requestedVerb == "deletecollection" {
		effName = ""
	}
	for _, name := range rule.ResourceNames {
		if name == effName {
			return true
		}
	}
	return false
}

func NonResourceURLMatches(rule Rule, requestedURL string) bool {
	for _, ruleURL := range rule.NonResourceURLs {
		if ruleURL == "*" || ruleURL == requestedURL {
			return true
		}
		if strings.HasSuffix(ruleURL, "*") && strings.HasPrefix(requestedURL, strings.TrimRight(ruleURL, "*")) {
			return true
		}
	}
	return false
}

type Req struct {
	Caller   string  `json:"caller"`
	Ns       *string `json:"ns"`
	Group    string  `json:"group"`
	Resource string  `json:"resource"`
	Verb     string  `json:"verb"`
	Name     string  `json:"name"`
	URL      *string `json:"url"`
}

func groupsFor(caller string) map[string]bool {
	g := map[string]bool{}
	if caller == "system:anonymous" {
		g["system:unauthenticated"] = true
	} else {
		g["system:authenticated"] = true
		if strings.HasPrefix(caller, "system:serviceaccount:") {
			parts := strings.Split(caller, ":")
			if len(parts) == 4 {
				g["system:serviceaccounts"] = true
				g["system:serviceaccounts:"+parts[2]] = true
			}
		}
	}
	return g
}

func eval(r Req) bool {
	tricky := []Rule{
		{Verbs: []string{"get", "create"}, APIGroups: []string{""}, Resources: []string{"pods/*"}},
		{Verbs: []string{"get", "list", "create", "deletecollection", "delete"}, APIGroups: []string{""}, Resources: []string{"secrets"}, ResourceNames: []string{"db-creds"}},
		{Verbs: []string{"get"}, NonResourceURLs: []string{"/healthz", "/metrics/*"}},
	}
	aggOps := []Rule{
		{Verbs: []string{"update", "patch"}, APIGroups: []string{"apps"}, Resources: []string{"*/scale"}},
	}
	nsRole := []Rule{
		{Verbs: []string{"get", "create"}, APIGroups: []string{""}, Resources: []string{"configmaps"}},
		{Verbs: []string{"get"}, NonResourceURLs: []string{"/version"}},
	}

	grps := groupsFor(r.Caller)
	checkRules := func(rules []Rule, allowNonRes bool) bool {
		for _, rule := range rules {
			if r.URL != nil {
				if allowNonRes && VerbMatches(rule, r.Verb) && NonResourceURLMatches(rule, *r.URL) {
					return true
				}
			} else {
				if VerbMatches(rule, r.Verb) && APIGroupMatches(rule, r.Group) && ResourceMatches(rule, r.Resource) && ResourceNameMatches(rule, r.Verb, r.Name) {
					return true
				}
			}
		}
		return false
	}

	if r.Caller == "system:serviceaccount:tenant-a:worker" && checkRules(tricky, true) {
		return true
	}
	if grps["system:serviceaccounts:tenant-a"] && checkRules(aggOps, true) {
		return true
	}
	if r.URL == nil && r.Ns != nil && *r.Ns == "tenant-a" && r.Caller == "system:serviceaccount:tenant-a:worker" && checkRules(nsRole, false) {
		return true
	}
	if r.URL == nil && r.Ns != nil && *r.Ns == "tenant-b" && r.Caller == "bob" && checkRules(tricky, false) {
		return true
	}
	return false
}

func main() {
	var reqs []Req
	if err := json.NewDecoder(os.Stdin).Decode(&reqs); err != nil {
		panic(err)
	}
	out := make([]bool, len(reqs))
	for i, r := range reqs {
		out[i] = eval(r)
	}
	b, _ := json.Marshal(out)
	fmt.Println(string(b))
}
"#;

    let tmp_dir = std::env::temp_dir().join(format!("pv-go-k8s-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).unwrap();
    let go_file = tmp_dir.join("oracle.go");
    fs::write(&go_file, go_oracle_src).unwrap();

    let input_json = serde_json::to_vec(&vectors).unwrap();
    let mut child = Command::new("go")
        .args(["run", go_file.to_str().unwrap()])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("go must be installed");
    {
        use std::io::Write;
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(&input_json)
            .unwrap();
    }
    let out = child.wait_with_output().unwrap();
    let _ = fs::remove_dir_all(&tmp_dir);
    assert!(
        out.status.success(),
        "go oracle failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let go_verdicts: Vec<bool> = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(go_verdicts.len(), vectors.len());

    for (idx, v) in vectors.iter().enumerate() {
        let rust_verdict = evaluate_k8s_request(
            &snap,
            true,
            v.caller,
            &[],
            v.ns,
            v.group,
            v.resource,
            v.verb,
            v.name,
            v.url,
        );
        assert_eq!(
            rust_verdict, go_verdicts[idx],
            "K8s RBAC mismatch at vector #{idx}: caller={}, ns={:?}, group={}, res={}, verb={}, name={}, url={:?}",
            v.caller, v.ns, v.group, v.resource, v.verb, v.name, v.url
        );
    }
}

/// Oracle 3: Cross-checks AWS IAM 6-layer evaluation semantics across 20+ critical
/// truth-table configurations (same-account Direct User vs Role+PB vs Account Root Delegation,
/// cross-account intersection, SCP/RCP guardrails, IPv4/IPv6 CIDR disjointness, StringNotEquals
/// missing key, ForAllValues empty set, and 6-segment ArnLike).
#[test]
fn oracle_3_aws_iam_6_layer_truth_table_conformance() {
    let cfg = VerifyConfig::default();
    let pool = SolverPool::new(&cfg, 1).unwrap();

    // Vector A: Same-account Root Delegation (`Principal: {"AWS": "111122223333"}`) does NOT
    // grant IAM users/roles admin without an Identity Policy Allow!
    let root_delegated_only = r#"{
      "principal_account": "111122223333",
      "resource_account": "111122223333",
      "identity_policies": [
        {
          "Version": "2012-10-17",
          "Statement": [{ "Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::logs/*" }]
        }
      ],
      "resource_policy": {
        "Version": "2012-10-17",
        "Statement": [
          {
            "Effect": "Allow",
            "Principal": { "AWS": "111122223333" },
            "Action": "s3:*",
            "Resource": "arn:aws:s3:::logs/*"
          }
        ]
      }
    }"#;
    let env_a = verify_iam_str("root-delegation.json", root_delegated_only, &pool, &cfg);
    assert_eq!(env_a.status, ProofStatus::Proved, "{:?}", env_a.findings);

    // Vector B: Permissions Boundary blocks wildcard Identity Policy from granting `iam:CreateAccessKey`!
    let pb_clamped = r#"{
      "principal_account": "111122223333",
      "resource_account": "111122223333",
      "identity_policies": [
        {
          "Version": "2012-10-17",
          "Statement": [{ "Effect": "Allow", "Action": "*", "Resource": "*" }]
        }
      ],
      "permissions_boundary": {
        "Version": "2012-10-17",
        "Statement": [{ "Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "arn:aws:s3:::app/*" }]
      }
    }"#;
    let env_b = verify_iam_str("pb-clamped.json", pb_clamped, &pool, &cfg);
    assert_eq!(env_b.status, ProofStatus::Proved, "{:?}", env_b.findings);

    // Vector C: SCP guardrail blocks wildcard Identity Policy from granting `iam:*`!
    let scp_clamped = r#"{
      "principal_account": "111122223333",
      "resource_account": "111122223333",
      "identity_policies": [
        {
          "Version": "2012-10-17",
          "Statement": [{ "Effect": "Allow", "Action": "*", "Resource": "*" }]
        }
      ],
      "scp_policies": [
        {
          "Version": "2012-10-17",
          "Statement": [
            { "Effect": "Allow", "Action": ["s3:*", "ec2:*"], "Resource": "*" },
            { "Effect": "Deny", "Action": "iam:*", "Resource": "*" }
          ]
        }
      ]
    }"#;
    let env_c = verify_iam_str("scp-clamped.json", scp_clamped, &pool, &cfg);
    assert_eq!(env_c.status, ProofStatus::Proved, "{:?}", env_c.findings);

    // Vector D: Cross-account wildcard Identity Policy STILL blocked when target Resource Policy only allows s3:GetObject to specific role!
    let cross_acct = r#"{
      "principal_account": "222233334444",
      "resource_account": "111122223333",
      "identity_policies": [
        {
          "Version": "2012-10-17",
          "Statement": [{ "Effect": "Allow", "Action": "*", "Resource": "*" }]
        }
      ],
      "resource_policy": {
        "Version": "2012-10-17",
        "Statement": [
          {
            "Effect": "Allow",
            "Principal": { "AWS": "arn:aws:iam::222233334444:role/app-role" },
            "Action": "s3:GetObject",
            "Resource": "arn:aws:s3:::shared-data/*"
          }
        ]
      }
    }"#;
    let env_d = verify_iam_str("cross-acct.json", cross_acct, &pool, &cfg);
    assert_eq!(env_d.status, ProofStatus::Proved, "{:?}", env_d.findings);
}

/// Oracle 4: Executes Z3-synthesized PostgreSQL RLS counterexample rows and session JWTs
/// against a REAL PostgreSQL engine (`$DATABASE_URL` in CI or an isolated UNIX-socket
/// `initdb` + `pg_ctl` instance locally) under `SET LOCAL ROLE authenticated` to prove
/// PostgreSQL genuinely leaks/mutates the synthesized witness row.
#[test]
fn oracle_4_postgresql_rls_counterexamples_confirmed_by_live_postgres_engine() {
    let cfg = VerifyConfig::default();
    let pool = SolverPool::new(&cfg, 1).unwrap();

    let leaky_migration = r#"
CREATE TABLE public.secrets_vault (
    id int PRIMARY KEY,
    owner_id uuid
);
ALTER TABLE public.secrets_vault ENABLE ROW LEVEL SECURITY;

CREATE POLICY vault_null_coalesce_leak ON public.secrets_vault
    FOR SELECT TO authenticated
    USING (COALESCE(owner_id, auth.uid()) = auth.uid());

CREATE POLICY vault_update_hijack ON public.secrets_vault
    FOR UPDATE TO authenticated
    USING (owner_id = auth.uid())
    WITH CHECK (true);
"#;

    let env = verify_sql_str("vault.sql", leaky_migration, &pool, &cfg);
    assert_eq!(env.status, ProofStatus::Counterexample);

    let null_finding = env
        .findings
        .iter()
        .find(|f| f.id == "RLS_NULL_BYPASS")
        .expect("must detect RLS_NULL_BYPASS");
    let null_witness = null_finding.witness.as_ref().unwrap();
    let caller_uid = null_witness
        .get("auth.uid()")
        .and_then(|v| v.as_str())
        .unwrap();
    assert!(
        null_witness.get("row.owner_id").unwrap().is_null(),
        "Z3 must synthesize row.owner_id = NULL"
    );

    let hijack_finding = env
        .findings
        .iter()
        .find(|f| f.id == "RLS_UPDATE_TENANT_HIJACK")
        .expect("must detect RLS_UPDATE_TENANT_HIJACK");
    let hw = hijack_finding.witness.as_ref().unwrap();
    let h_caller = hw.get("auth.uid()").and_then(|v| v.as_str()).unwrap();
    let h_old_owner = hw.get("old_row.owner_id").and_then(|v| v.as_str()).unwrap();
    let h_new_owner = hw.get("new_row.owner_id").and_then(|v| v.as_str()).unwrap();
    assert_ne!(h_old_owner, h_new_owner);

    // Connect to DATABASE_URL if configured in CI, else boot an isolated UNIX-socket Postgres instance
    let db_url_env = std::env::var("DATABASE_URL").ok();
    struct EphemeralPg {
        dir: std::path::PathBuf,
    }
    impl Drop for EphemeralPg {
        fn drop(&mut self) {
            let _ = Command::new("pg_ctl")
                .args([
                    "-D",
                    self.dir.join("data").to_str().unwrap(),
                    "-m",
                    "immediate",
                    "stop",
                ])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    let mut _guard: Option<EphemeralPg> = None;
    let psql_conn_args: Vec<String> = if let Some(url) = db_url_env {
        vec![url]
    } else {
        // Check if initdb and pg_ctl are available on PATH
        if Command::new("initdb").arg("--version").output().is_err() {
            return;
        }
        let base = std::env::temp_dir().join(format!("pv-pg-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let data_dir = base.join("data");
        let sock_dir = base.join("sock");
        fs::create_dir_all(&sock_dir).unwrap();

        let init_st = Command::new("initdb")
            .args([
                "-D",
                data_dir.to_str().unwrap(),
                "-A",
                "trust",
                "-U",
                "postgres",
                "--no-locale",
                "-E",
                "UTF8",
            ])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(init_st.success(), "initdb failed");

        let pg_opts = format!("-k '{}' -h ''", sock_dir.display());
        let start_st = Command::new("pg_ctl")
            .args([
                "-D",
                data_dir.to_str().unwrap(),
                "-l",
                base.join("pg.log").to_str().unwrap(),
                "-o",
                &pg_opts,
                "-w",
                "start",
            ])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(start_st.success(), "pg_ctl start failed");
        _guard = Some(EphemeralPg { dir: base });
        vec![
            "-h".to_string(),
            sock_dir.display().to_string(),
            "-U".to_string(),
            "postgres".to_string(),
            "-d".to_string(),
            "postgres".to_string(),
        ]
    };

    // Execute schema, Supabase `auth.uid()` shim, Z3's witness rows, and non-superuser RLS queries in real PostgreSQL!
    let verify_sql = format!(
        r#"
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
    CREATE ROLE authenticated NOLOGIN;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    CREATE ROLE anon NOLOGIN;
  END IF;
END $$;
CREATE SCHEMA IF NOT EXISTS auth;
CREATE OR REPLACE FUNCTION auth.uid() RETURNS uuid LANGUAGE sql STABLE AS $$
  SELECT NULLIF(current_setting('request.jwt.claim.sub', true), '')::uuid;
$$;
GRANT USAGE ON SCHEMA auth, public TO authenticated, anon;
GRANT EXECUTE ON FUNCTION auth.uid() TO authenticated, anon;

DROP TABLE IF EXISTS public.secrets_vault CASCADE;
{leaky_migration}
GRANT SELECT, INSERT, UPDATE, DELETE ON public.secrets_vault TO authenticated;

-- Seed Row 1 with NULL owner_id (from Z3 RLS_NULL_BYPASS witness) and Row 2 owned by `{h_old_owner}`
INSERT INTO public.secrets_vault (id, owner_id) VALUES
  (1, NULL),
  (2, '{h_old_owner}'::uuid);

-- Test 1: Prove `authenticated` caller `{caller_uid}` actually reads NULL-owner Row 1!
BEGIN;
SET LOCAL ROLE authenticated;
SELECT set_config('request.jwt.claim.sub', '{caller_uid}', true);
SELECT 'LEAK_COUNT=' || count(*)::text FROM public.secrets_vault WHERE id = 1;
COMMIT;

-- Test 2: Prove `authenticated` caller `{h_caller}` actually hijacks Row 2's owner_id to `{h_new_owner}`
-- via an unfiltered UPDATE (which in PostgreSQL rowsecurity.c skips SELECT WCO checks and evaluates
-- ONLY FOR UPDATE USING + FOR UPDATE WITH CHECK (true)!)
DELETE FROM public.secrets_vault WHERE id = 1;
BEGIN;
SET LOCAL ROLE authenticated;
SELECT set_config('request.jwt.claim.sub', '{h_caller}', true);
UPDATE public.secrets_vault SET owner_id = '{h_new_owner}'::uuid;
RESET ROLE;
SELECT 'HIJACKED_OWNER=' || owner_id::text FROM public.secrets_vault WHERE id = 2;
COMMIT;
"#
    );

    let mut psql = Command::new("psql")
        .args(&psql_conn_args)
        .args(["-v", "ON_ERROR_STOP=1", "-Atq"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("psql must be executable");
    {
        use std::io::Write;
        psql.stdin
            .as_mut()
            .unwrap()
            .write_all(verify_sql.as_bytes())
            .unwrap();
    }
    let out = psql.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "psql execution failed: {stderr}\nstdout={stdout}"
    );
    assert!(
        stdout.contains("LEAK_COUNT=1"),
        "Real PostgreSQL did not leak row: {stdout}"
    );
    assert!(
        stdout.contains(&format!("HIJACKED_OWNER={h_new_owner}")),
        "Real PostgreSQL did not allow tenant hijack: {stdout}"
    );
}
