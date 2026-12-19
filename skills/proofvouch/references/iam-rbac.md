# Static IAM JSON and Kubernetes RBAC YAML Verification

Both policy engines operate 100% offline on local `.json` and `.yaml` files without cloud accounts or cluster credentials.

## 6-Layer IAM JSON Evaluation

`proofvouch` lowers single IAM policy documents or multi-layer policy bundles (`identity_policies`, `resource_policy`, `permissions_boundary`, `session_policy`, `scp_policies`, `rcp_policies`, `vpce_policy`) into `QF_LIA` + Zelkova-style DFA character-class minterms:

1. **Explicit Deny** across any active layer overrides all allows.
2. **SCPs, RCPs, VPCE policies, Permissions Boundaries, and Session Policies** act as strict upper-bound intersection filters; none of them grant permissions on their own.
3. **Same-account 3-way principal resolution**:
   - Direct resource-policy allow matching the specific user/session principal authorizes same-account access without requiring an identity-policy allow or PB/Session implicit allow (still bounded by SCP/RCP/explicit deny).
   - Resource-policy allow matching a role ARN or wildcard `"*"` authorizes same-account role principals when bounded by PB/SCP/Session.
   - Resource-policy allow delegating purely to the account root (`arn:aws:iam::<acct>:root` or `"<acct>"`) delegates to identity policies and requires an explicit identity-policy allow (`Eff_Id`).
4. **Cross-account requests** require the intersection of `Eff_Id` AND `Allow_Res` (including cross-account root delegation, plus SCP, RCP, PB, Session).
5. **Exact missing-key semantics**: positive operators (`StringEquals`, `ArnLike`, `IpAddress`) require key presence unless `...IfExists` is suffixed; negated single-valued operators (`StringNotEquals`, `StringNotLike`, `ArnNotLike`, `NotIpAddress`) evaluate to `true` when the context key is absent (`!present_K || AND_v !Op(val_K, v)`), exposing missing-key `Allow` bypasses (`IAM_NEGATED_CONDITION_MISSING_KEY_BYPASS`, `IAM_WILDCARD_ADMIN`, `IAM_UNCONDITIONED_PASSROLE_ASSUMEROLE`, `IAM_PUBLIC_RESOURCE_EXPOSURE`, `IAM_PRIVILEGE_WIDENING`).
6. **Multi-valued `ForAllValues` / `ForAnyValue`**: lowered over finite DFA Minterm Boolean Vectors so vacuous empty-set `ForAllValues:StringLike` bypasses are caught automatically (`IAM_FOR_ALL_VALUES_EMPTY_BYPASS`).

## Kubernetes RBAC YAML Evaluation (`evaluation_helpers.go` Parity)

`proofvouch` parses multi-document YAML with exact 1-indexed `(line, column)` spans via `saphyr` (rejecting unrendered Helm/Jinja `{{ ... }}` templates as `K8S_UNRENDERED_TEMPLATE`) and mirrors `k8s.io/kubernetes/pkg/apis/rbac/v1/evaluation_helpers.go`:

- `resources: ["pods/*"]` does **not** match subresources (`pods/exec`, `pods/log`); only `"*"`, `"*/exec"`, or explicit `"pods/exec"` match in Kubernetes RBAC (`K8S_INVALID_SUBRESOURCE_WILDCARD`).
- `resourceNames` restrictions are ignored/denied by Kubernetes on `create` and `deletecollection` requests (`K8S_RESOURCENAMES_INEFFECTIVE`).
- Detects all 10 privilege-escalation vectors: `K8S_WILDCARD_CLUSTER_ADMIN`, `K8S_PRIVESC_SECRETS_READ`, `K8S_PRIVESC_POD_EXEC_ATTACH`, `K8S_PRIVESC_WORKLOAD_CREATE`, `K8S_PRIVESC_RBAC_MUTATION`, `K8S_PRIVESC_IMPERSONATE`, `K8S_PRIVESC_NODE_PROXY_CSR`, `K8S_PRIVESC_TOKEN_REQUEST`, `K8S_PRIVESC_ADMISSION_WEBHOOK`, and `K8S_PRIVESC_PERSISTENT_VOLUMES`, plus `--diff` `K8S_PRIVILEGE_WIDENING`.
