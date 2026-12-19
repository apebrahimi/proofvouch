# Supported Decidable Fragments and Boundaries

`proofvouch` prioritizes soundness within explicitly bounded decidable SMT fragments (`QF_LIA`, `QF_UF`, `QF_BV`). When an input uses constructs outside these fragments, `proofvouch` refuses to guess: it emits a domain-specific `*_OUT_OF_FRAGMENT` finding and exits `2` (`out_of_fragment`) in CLI and `--hook-mode`.

## 1. TypeScript, JavaScript, and Python Contracts (`contracts`)

### In-Fragment Constructs

- **Parameters and Types**: integer numbers (`number` in TS/JS, `int` in Python), `boolean` / `bool`, and flat object/record parameter projections (`req.amount`, `user.is_admin`).
- **Expressions**: `+`, `-`, `*` (linear or constant-bounded), Python floor division `//` and `%`, TypeScript/JavaScript `Math.trunc(a / b)`, `(a / b) | 0`, and `%`, unary `-` / `!` / `not`, comparisons (`==`, `===`, `!=`, `!==`, `<`, `<=`, `>`, `>=`, chained Python/contract comparisons), boolean connectives (`&&`, `||`, `and`, `or`), conditional/ternary expressions, and `Math.abs`/`abs`, `Math.min`/`min`, `Math.max`/`max`.
- **Control Flow**: `const`/`let` and variable rebinding, sequential `if` / `else if` / `else`, nested branches, and early `return` statements.
- **Properties Checked**:
  - `@requires` vacuity check (`CODE_VACUOUS_PRECONDITION`).
  - `@ensures` postcondition verification (`CODE_POSTCONDITION_VIOLATION`).
  - Division/modulo by zero at all reachable sites (`CODE_DIV_BY_ZERO`).
  - TypeScript IEEE-754 safe-integer overflow (`[-9007199254740991, 9007199254740991]`) at every intermediate arithmetic node when `ts_int_model = "i53"` (`TS_UNSAFE_INT_OVERFLOW`).
  - Exhaustive return coverage (`CODE_BRANCH_EXHAUSTIVENESS_GAP`).
  - Full input-output + division-by-zero exception equivalence (`verify-equiv` -> `CODE_EQUIVALENCE_DIVERGENCE`).

### Out-of-Fragment Constructs (`exit 2`)

- Floating-point division `/` outside `Math.trunc(a / b)` or `(a / b) | 0` (`CONTRACT_AMBIGUOUS_FLOAT_DIV` / `CODE_OUT_OF_FRAGMENT`).
- `while` / `for` loops (`@invariant` loop-induction synthesis is reserved for `v0.2` via `CODE_LOOP_INVARIANT_V02`).
- Heap mutation, closures, `async`/`await`, exceptions other than division by zero, arbitrary external function calls, and `BigInt` / float NaN-Infinity arithmetic.

## 2. PostgreSQL Row-Level Security (`rls`)

### In-Fragment Constructs

- **DDL**: `CREATE TABLE`, `ALTER TABLE ... ENABLE/FORCE ROW LEVEL SECURITY`, `CREATE POLICY ... AS PERMISSIVE|RESTRICTIVE FOR ALL|SELECT|INSERT|UPDATE|DELETE TO <roles> USING (...) WITH CHECK (...)`, `CREATE [OR REPLACE] FUNCTION ... LANGUAGE sql SECURITY INVOKER|DEFINER`, `GRANT`, `REVOKE`, `ALTER DEFAULT PRIVILEGES`.
- **Session Contexts**: `auth.uid()`, `auth.role()`, `auth.jwt() ->> '<claim>'`, `(auth.jwt() -> 'app_metadata' ->> '<claim>')`, `current_setting('<key>', true)`, `current_user`, `session_user`.
- **Predicates**: Kleene 3-valued (`TRUE`, `FALSE`, `UNKNOWN`) boolean algebra (`AND`, `OR`, `NOT`), `=`, `!=`, `<`, `<=`, `>`, `>=`, `IS [NOT] NULL`, `IS [NOT] TRUE/FALSE`, `IN (...)`, `= ANY(ARRAY[...])`, `COALESCE`, `CASE WHEN`, `LIKE` (via DFA minterms), type casts (`::uuid`, `::text`, `::int`), and correlated `EXISTS (SELECT ...)` / `IN (SELECT ...)` over workspace tables.
- **Empirical `rowsecurity.c` `UPDATE` Hijack Modeling**: in PostgreSQL (verified against live PostgreSQL 18.6), `UPDATE tbl SET owner_id = '<victim>' WHERE id = 2` triggers `FOR SELECT` policies as `WCO` checks because `WHERE id = 2` reads `id`, whereas an **unfiltered `UPDATE tbl SET owner_id = '<victim>'`** (no `WHERE` or `RETURNING`) skips `FOR SELECT` policies in `rowsecurity.c` and checks only `FOR UPDATE USING` and `WITH CHECK`. `proofvouch` models both paths and flags missing or weak `WITH CHECK` clauses as `RLS_UPDATE_OWNER_HIJACK`.

### Out-of-Fragment Constructs (`exit 2`)

- Dynamic SQL blocks (`DO $$ ... $$`, `EXECUTE format(...)`) -> `RLS_DYNAMIC_SQL_OUT_OF_FRAGMENT`.
- `LANGUAGE plpgsql` procedural helper bodies (only pure `LANGUAGE sql` expression functions are inlined; opaque functions emit `RLS_OUT_OF_FRAGMENT`).
- Volatile time calls (`now()`, `CURRENT_TIMESTAMP`, `clock_timestamp()`) unless `--model-time-as-int` / `model_time_as_int = true` is explicitly enabled (`RLS_VOLATILE_CALL`).

## 3. Static IAM JSON (`iam`)

- **In-Fragment**: IAM policy documents (`Version`, `Statement` array or single object), 6-layer bundles (`identity_policies`, `resource_policy`, `permissions_boundary`, `scp_chain`, `rcp_chain`, `session_policy`), `Action`/`NotAction`, `Resource`/`NotResource` (6-segment ARN DFA), `Principal`/`NotPrincipal` (with 3-way same-account root delegation vs role vs direct user semantics), `StringEquals`/`NotEquals`/`Like`/`NotLike` (+ `IgnoreCase`), `ArnEquals`/`Like`/`NotEquals`/`NotLike`, `IpAddress`/`NotIpAddress` (IPv4 & IPv6 128-bit CIDR), `Bool`, `Numeric*`, `Null`, `...IfExists`, and `ForAllValues:` / `ForAnyValue:` set operators.
- **Out-of-Fragment (`IAM_OUT_OF_FRAGMENT`)**: ABAC policy variables with dynamic runtime tag interpolation (`${aws:PrincipalTag/...}` inside arbitrary regex arithmetic not reducible to symbolic equality or finite minterms) when combined with unsupported condition operators.

## 4. Kubernetes RBAC YAML (`rbac`)

- **In-Fragment**: Multi-document YAML containing `Role`, `ClusterRole` (including `aggregationRule.clusterRoleSelectors` with `matchLabels` and `matchExpressions` under `--complete-snapshot`), `RoleBinding`, and `ClusterRoleBinding`, evaluated with 100% parity against `k8s.io/kubernetes/pkg/apis/rbac/v1/evaluation_helpers.go` (verified across 68/68 differential vectors against `go run`).
- **Out-of-Fragment**: Unrendered Helm/Jinja templates (`{{ .Values... }}`) emit `K8S_UNRENDERED_TEMPLATE` (`exit 2`); partial snapshots using `aggregationRule` without `--complete-snapshot` emit `K8S_AGGREGATION_INCOMPLETE_SNAPSHOT`.
