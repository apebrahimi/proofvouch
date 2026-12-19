# Static IAM JSON and Kubernetes RBAC YAML Verification

Both policy engines operate 100% offline on local `.json` and `.yaml` files without cloud accounts or cluster credentials.

## 6-Layer IAM JSON Evaluation

`proofvouch` lowers single IAM policy documents or multi-layer policy bundles (`identity_policies`, `resource_policy`, `permissions_boundary`, `scp_chain`, `rcp_chain`, `session_policy`) into `QF_LIA` + Zelkova-style DFA character-class minterms:

1. **Explicit Deny** across any active layer overrides all allows.
2. **SCPs, RCPs, Permissions Boundaries, and Session Policies** act as strict upper-bound intersection filters; none of them grant permissions on their own.
3. **Same-account 3-way principal resolution**:
   - Direct resource-policy allow matching the specific user/session principal authorizes same-account access without requiring an identity-policy allow (still bounded by SCP/PB/Session).
   - Resource-policy allow matching a role ARN or wildcard `"*"` authorizes same-account role principals when bounded by PB/SCP/Session.
   - Resource-policy allow delegating purely to the account root (`arn:aws:iam::<acct>:root`) requires an explicit identity-policy allow (`Eff_Id`) for non-root principals.
4. **Cross-account requests** require the intersection of `Eff_Id` AND `Allow_Res` (plus SCP, RCP, PB, Session).
5. **Exact missing-key semantics**: positive operators (`StringEquals`, `ArnLike`, `IpAddress`) require key presence unless `...IfExists` is suffixed; negated single-valued operators (`StringNotEquals`, `StringNotLike`, `ArnNotLike`, `NotIpAddress`) evaluate to `true` when the context key is absent (`!present_K || AND_v !Op(val_K, v)`), exposing classic missing-key `Allow` bypasses (`IAM_WILDCARD_ADMIN`, `IAM_PASSROLE_ESCALATION`, `IAM_PRIVILEGE_WIDENING`).
6. **Multi-valued `ForAllValues` / `ForAnyValue`**: lowered over finite DFA Minterm Boolean Vectors so vacuous empty-set `ForAllValues:StringLike` bypasses are caught automatically.

## Kubernetes RBAC YAML Evaluation (`evaluation_helpers.go` Parity)

`proofvouch` parses multi-document YAML with exact 1-indexed `(line, column)` spans via `saphyr` (rejecting unrendered Helm/Jinja `{{ ... }}` templates as `K8S_UNRENDERED_TEMPLATE`) and mirrors `k8s.io/kubernetes/pkg/apis/rbac/v1/evaluation_helpers.go`:

- `resources: ["pods/*"]` does **not** match subresources (`pods/exec`, `pods/log`); only `"*"`, `"*/exec"`, or explicit `"pods/exec"` match in Kubernetes RBAC (`K8S_BOGUS_SUBRESOURCE_WILDCARD`).
- `resourceNames` restrictions are ignored by Kubernetes on `create` and `deletecollection` requests and do not prevent unscoped creation (`K8S_RESOURCENAMES_INEFFECTIVE_ON_CREATE`).
- Detects all 10 privilege-escalation vectors: cluster-admin `*/*`, secret bulk reads (`get`/`list`/`watch` without `resourceNames`), `pods/exec` + `pods/attach` + `pods/ephemeralcontainers`, workload creation (`pods`, `deployments`, `daemonsets`, `jobs`, `cronjobs`), RBAC `escalate`/`bind`, `impersonate`, `certificatesigningrequests/approval`, `serviceaccounts/token`, `mutatingwebhookconfigurations`/`validatingwebhookconfigurations`, and `nodes/proxy`.
