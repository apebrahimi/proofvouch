# Counterexample Remediation Guide

When `proofvouch` emits `status: "counterexample"` or `"out_of_fragment"`, use the finding ID and `witness` dictionary to apply a targeted fix:

| Domain | Finding ID | Root Cause & Exact Fix |
| :--- | :--- | :--- |
| Contracts | `CODE_DIV_BY_ZERO` | `witness` assigns `0` to a divisor. Guard the divisor (`if (d === 0) ...`) or add `@requires d != 0` when callers guarantee non-zero inputs. |
| Contracts | `TS_UNSAFE_INT_OVERFLOW` | Intermediate `+`, `-`, or `*` exceeds `Number.MAX_SAFE_INTEGER` (`9007199254740991`). Tighten `@requires` input bounds, reorder division before multiplication where exact, or switch to `bigint`. |
| Contracts | `CODE_POSTCONDITION_VIOLATION` | Function output violates `@ensures` on the `witness` assignment (commonly negative numbers under `Math.trunc` vs `//` or off-by-one boundary comparisons). Test the exact `witness` inputs and fix the branch/formula. |
| Contracts | `CODE_EQUIVALENCE_DIVERGENCE` | `old_result` and `new_result` (or division-by-zero behavior) differ on `witness`. Preserve truncation/sign/rounding behavior on negative and boundary inputs. |
| Contracts | `CODE_BRANCH_EXHAUSTIVENESS_GAP` | Control flow reaches implicit `undefined` (TS/JS) or `None` (Python) on `witness`. Add an explicit exhaustive `else` / `return`. |
| RLS | `RLS_MISSING_ON_PUBLIC_TABLE` | Table in `public` lacks `ALTER TABLE ... ENABLE ROW LEVEL SECURITY;`. Enable RLS and define explicit policies. |
| RLS | `RLS_CROSS_TENANT_READ` / `WRITE` | `witness` shows `caller_uid != row_owner` (or `anon`) reading/mutating a foreign row. Remove `OR true`, scope `TO authenticated`, and bind `USING` / `WITH CHECK` to `auth.uid()` or membership `EXISTS`. |
| RLS | `RLS_NULL_TENANT_BYPASS` | Nullable tenant/owner column combined with `COALESCE` or `IS NULL` grants cross-tenant access. Mark tenant columns `NOT NULL` and require non-null equality. |
| RLS | `RLS_UPDATE_OWNER_HIJACK` | `FOR UPDATE` policy allows changing `owner_id`/`tenant_id` to a victim's ID. Add `WITH CHECK (owner_id = auth.uid())` (and matching membership checks). |
| RLS | `RLS_UNREVOKED_SECURITY_DEFINER` | `SECURITY DEFINER` helper remains executable by `PUBLIC`/`anon`. Append `REVOKE EXECUTE ON FUNCTION ... FROM PUBLIC, anon;`. |
| IAM | `IAM_WILDCARD_ADMIN` / `PASSROLE_ESCALATION` | Statement grants `*:*` or unscoped `iam:PassRole` + compute launch, or relies on negated conditions (`StringNotEquals`) / `ForAllValues` without a null/presence guard. Scope `Action`/`Resource` and use positive `StringEquals`/`ArnLike` conditions. |
| RBAC | `K8S_WILDCARD_CLUSTER_ADMIN` / `SECRET_BULK_ACCESS` / `POD_EXEC_ESCALATION` | Role or ClusterRole grants wildcard verbs/resources, cluster/namespace-wide `secrets` `list`/`watch`, or `pods/exec`. Restrict verbs, scope `RoleBinding` to a single namespace, and pin `resourceNames` on `get`. |
| Any | `*_OUT_OF_FRAGMENT` | Construct exceeds decidable SMT fragment (dynamic `DO $$` SQL, floating-point `/` outside `Math.trunc`, unbounded loops, unrendered `{{ ... }}` Helm templates). Render templates first (`helm template`) or isolate pure integer/boolean decision helpers. |
