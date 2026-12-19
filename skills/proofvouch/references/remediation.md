# Counterexample Remediation Guide

When `proofvouch` emits `status: "counterexample"` or `"out_of_fragment"`, use the finding ID and `witness` dictionary to apply a targeted fix:

| Domain | Finding ID | Root Cause & Exact Fix |
| :--- | :--- | :--- |
| Contracts | `CODE_DIV_BY_ZERO` | `witness` assigns `0` to a divisor. Guard the divisor (`if (d === 0) ...`) or add `@requires d != 0` when callers guarantee non-zero inputs. |
| Contracts | `TS_UNSAFE_INT_OVERFLOW` | Intermediate `+`, `-`, or `*` exceeds `Number.MAX_SAFE_INTEGER` (`9007199254740991`). Tighten `@requires` input bounds, reorder division before multiplication where exact, or switch to `bigint`. |
| Contracts | `CODE_POSTCONDITION_VIOLATION` | Function output violates `@ensures` on the `witness` assignment (commonly negative numbers under `Math.trunc` vs `//` or off-by-one boundary comparisons). Test the exact `witness` inputs and fix the branch/formula. |
| Contracts | `CODE_EQUIVALENCE_DIVERGENCE` | `old_result` and `new_result` (or division-by-zero behavior) differ on `witness`. Preserve truncation/sign/rounding behavior on negative and boundary inputs. |
| Contracts | `CODE_BRANCH_EXHAUSTIVENESS_GAP` | Control flow reaches implicit `undefined` (TS/JS) or `None` (Python) on `witness`. Add an explicit exhaustive `else` / `return`. |
| RLS | `RLS_TABLE_UNPROTECTED` | Table in `public` lacks `ALTER TABLE ... ENABLE ROW LEVEL SECURITY;`. Enable RLS and define explicit policies. |
| RLS | `RLS_TENANT_ISOLATION_BREACH` / `RLS_ANON_EXPOSURE` | `witness` shows `auth.uid() != row.<tenant>` (or `anon`) reading/mutating a row. Remove `OR true`, scope `TO authenticated`, and bind `USING` / `WITH CHECK` to `auth.uid()` or correlated membership `EXISTS`. |
| RLS | `RLS_NULL_BYPASS` | Nullable tenant/owner column combined with `COALESCE`, `IS NULL`, or `IS NOT DISTINCT FROM` grants access when `NULL`. Mark tenant columns `NOT NULL` and require non-null equality. |
| RLS | `RLS_UPDATE_TENANT_HIJACK` | `FOR UPDATE` policy allows reassigning `owner_id`/`tenant_id` to a foreign tenant. Add `WITH CHECK (owner_id = auth.uid())` (or omit `WITH CHECK (true)` so PostgreSQL inherits `USING`). |
| RLS | `RLS_SECDEF_MUTABLE_SEARCH_PATH` / `RLS_SECDEF_PUBLIC_EXECUTE` | `SECURITY DEFINER` helper lacks `SET search_path = ''` or retains default `PUBLIC` execution. Add `SET search_path = ''` and `REVOKE ALL ON FUNCTION ... FROM PUBLIC;`. |
| IAM | `IAM_WILDCARD_ADMIN` / `IAM_UNCONDITIONED_PASSROLE_ASSUMEROLE` / `IAM_NEGATED_CONDITION_MISSING_KEY_BYPASS` / `IAM_FOR_ALL_VALUES_EMPTY_BYPASS` | Statement grants `*:*` or unscoped `iam:PassRole`/`sts:AssumeRole`, or uses negated conditions (`StringNotEquals`) / `ForAllValues` without `"Null": {"<key>": "false"}`. Scope `Action`/`Resource` and guard presence with `"Null": {"<key>": "false"}`. |
| RBAC | `K8S_WILDCARD_CLUSTER_ADMIN` / `K8S_PRIVESC_SECRETS_READ` / `K8S_PRIVESC_POD_EXEC_ATTACH` | Role or ClusterRole grants wildcard verbs/resources, unscoped `secrets` `get`/`list`/`watch`, or `pods/exec`. Restrict verbs, scope `RoleBinding` to a single namespace, and pin `resourceNames` on `get`. |
| Any | `CODE_FLOAT_DIVISION_FORBIDDEN` / `CODE_UNSUPPORTED_CONSTRUCT` / `RLS_*` / `IAM_*` / `K8S_*` out-of-fragment codes | Construct exceeds decidable SMT fragment (dynamic `DO $$` SQL, floating-point `/` outside `Math.trunc`, unbounded loops, unrendered `{{ ... }}` Helm templates). Render templates first (`helm template`) or isolate pure integer/boolean decision helpers. |
