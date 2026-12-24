# Supported Decidable Fragments and Boundaries

`proofvouch` prioritizes soundness within explicitly bounded decidable SMT fragments (`QF_LIA`, `QF_UF`, `QF_BV`). When an input uses constructs outside these fragments, `proofvouch` refuses to guess: it emits a domain-specific `*_OUT_OF_FRAGMENT` finding and exits `2` (`out_of_fragment`) in CLI and `--hook-mode`.

## 1. TypeScript, JavaScript, and Python Contracts (`contracts`)

### In-Fragment Constructs

- **Parameters and Types**: integer numbers (`number` in TS/JS, `int` in Python), `boolean` / `bool`, optional default parameter expressions (`x: number = 10`, `x: int = 10`), array/sequence lengths (`arr.length`, `len(items)`), and flat object/record parameter projections (`req.amount`, `user.is_admin`).
- **Expressions**: `+`, `-`, `*` (linear or constant-bounded), Python floor division `//`, `int(a / b)`, and `%`, TypeScript/JavaScript `Math.trunc(a / b)`, `Math.floor(a / b)`, and `%` (plus `trunc_div(a, b)`, `floor_div(a, b)`, `trunc_mod(a, b)`, `floor_mod(a, b)` inside `@requires`/`@ensures`), unary `-` / `!` / `not`, comparisons (`==`, `===`, `!=`, `!==`, `<`, `<=`, `>`, `>=`, chained Python/contract comparisons), boolean connectives (`&&`, `||`, `and`, `or`, `==>`, `=>`, `<==>`), conditional/ternary expressions, and `Math.abs`/`abs`, `Math.min`/`min`, `Math.max`/`max`.
- **Control Flow**: `const`/`let` and variable rebinding, sequential `if` / `else if` / `else`, nested branches, `throw`/`raise`/`assert`, and early `return` statements.
- **Properties Checked**:
  - `@requires` vacuity check (`CODE_VACUOUS_PRECONDITION`).
  - `@ensures` and flat-record `@invariant` postcondition verification (`CODE_POSTCONDITION_VIOLATION`).
  - Division/modulo by zero at all reachable sites (`CODE_DIV_BY_ZERO`).
  - TypeScript IEEE-754 safe-integer overflow (`[-9007199254740991, 9007199254740991]`) at every intermediate arithmetic node when `ts_int_model = "i53"` (`TS_UNSAFE_INT_OVERFLOW`).
  - Exhaustive return coverage (`CODE_BRANCH_EXHAUSTIVENESS_GAP`).
  - Full input-output, default-parameter, TypeScript `i53` overflow, and division-by-zero exception equivalence (`verify-equiv` -> `CODE_EQUIVALENCE_DIVERGENCE`).

### Out-of-Fragment Constructs (`exit 2`)

- Unwrapped floating-point division `/` outside `Math.trunc(a / b)`, `Math.floor(a / b)`, or Python `int(a / b)` (`CODE_FLOAT_DIVISION_FORBIDDEN`).
- `while` / `for` loops (`@invariant` loop-induction synthesis is scheduled for `v0.2` via `CODE_LOOP_INVARIANT_V02`; unannotated loops emit `CODE_UNSUPPORTED_CONSTRUCT`).
- Heap mutation, closures, `async`/`await`, arbitrary external function calls, and `BigInt` / float NaN-Infinity arithmetic (`CODE_UNSUPPORTED_CONSTRUCT`).

## 2. PostgreSQL Row-Level Security (`rls`)

### In-Fragment Constructs

- **DDL**: `CREATE TABLE` (including column and composite table-level `PRIMARY KEY`), `ALTER TABLE ... ENABLE/DISABLE/FORCE ROW LEVEL SECURITY`, `CREATE/ALTER/DROP POLICY ... AS PERMISSIVE|RESTRICTIVE FOR ALL|SELECT|INSERT|UPDATE|DELETE TO <roles> USING (...) WITH CHECK (...)`, `CREATE [MATERIALIZED] VIEW`, `CREATE [OR REPLACE] FUNCTION ... LANGUAGE sql SECURITY INVOKER|DEFINER`, `GRANT`, `REVOKE`, `ALTER DEFAULT PRIVILEGES`, plus standalone follow-up policy migration files.
- **Session Contexts**: `auth.uid()`, `auth.role()`, `auth.jwt() ->> '<claim>'`, `(auth.jwt() -> 'app_metadata' ->> '<claim>')`, `auth.jwt() #>> '{...}'`, `current_setting('<key>', true)`, `current_user`, `current_role`, `session_user`.
- **Predicates**: Kleene 3-valued (`TRUE`, `FALSE`, `UNKNOWN`) boolean algebra (`AND`, `OR`, `NOT`), `=`, `!=`, `<`, `<=`, `>`, `>=`, `IS [NOT] NULL`, `IS [NOT] TRUE/FALSE`, `IS [NOT] DISTINCT FROM`, `[NOT] IN (...)`, `= ANY(ARRAY[...])`, `= ANY('{a,b}'::text[])`, `COALESCE`, `NULLIF`, `CASE WHEN`, `LIKE`/`ILIKE` and POSIX regex `~`/`~*` (via DFA minterms), type casts (`::uuid`, `::text`, `::int`, `::boolean`), and correlated `EXISTS (SELECT ...)` / `IN (SELECT ...)` over workspace tables.
- **Empirical `rowsecurity.c` `UPDATE` Hijack Modeling**: in PostgreSQL (verified against live PostgreSQL 18.6), `UPDATE tbl SET owner_id = '<victim>' WHERE id = 2` triggers `FOR SELECT` policies as `WCO` checks because `WHERE id = 2` reads `id`, whereas an **unfiltered `UPDATE tbl SET owner_id = '<victim>'`** (no `WHERE` or `RETURNING`) skips `FOR SELECT` policies in `rowsecurity.c` and checks only `FOR UPDATE USING` and `WITH CHECK`. `proofvouch` models both cross-tenant `FOR UPDATE USING` targeting (`RLS_TENANT_ISOLATION_BREACH`) and missing or weak `WITH CHECK` ownership reassignment (`RLS_UPDATE_TENANT_HIJACK`).

### Out-of-Fragment Constructs (`exit 2`)

- Dynamic SQL blocks (`DO $$ ... $$` mutating policies, RLS, or grants) -> `RLS_DO_BLOCK_DYNAMIC_DDL`.
- `LANGUAGE plpgsql` or `VOLATILE` procedural helper bodies (only pure `LANGUAGE sql` expression functions are inlined; opaque functions emit `RLS_OPAQUE_HELPER_FUNCTION`, and recursive `SECURITY INVOKER` cycles emit `RLS_INVOKER_RECURSIVE_HELPER`).
- `WITH` / `WITH RECURSIVE` CTEs, multi-table `JOIN`s, `GROUP BY`/`HAVING`, aggregates, or window functions inside policy subqueries (`RLS_UNSUPPORTED_SUBQUERY_FEATURE`), dynamic string splitting (`RLS_DYNAMIC_STRING_SPLIT`), and JSONB/array containment operators `@>`, `<@`, `&&`, `?` (`RLS_COMPLEX_COLLECTION_OP`).
- Volatile time calls (`now()`, `CURRENT_TIMESTAMP`, `CURRENT_DATE`, `clock_timestamp()`) unless `--model-time-as-int` / `model_time_as_int = true` is explicitly enabled (`RLS_TEMPORAL_PREDICATE`).

## 3. Static IAM JSON, Terraform Plans, and CloudFormation/CDK (`iam`)

- **In-Fragment**: standalone IAM policy documents (`Version`, `Statement` array or single object), 6-layer bundles (`identity_policies`, `resource_policy`, `permissions_boundary`, `session_policy`, `scp_policies`, `rcp_policies`, `vpce_policy`), Terraform plan/state JSON (`terraform show -json`: `aws_iam_role`, `aws_iam_policy`, `aws_iam_role_policy`, `aws_iam_role_policy_attachment`, `aws_s3_bucket_policy`, `aws_sqs_queue_policy`, `aws_sns_topic_policy`, `aws_kms_key`, `aws_secretsmanager_secret_policy`, `aws_ecr_repository_policy`, `aws_organizations_policy`, `aws_vpc_endpoint`), and AWS CloudFormation / CDK synth JSON templates (`AWS::IAM::Role`, `AWS::IAM::Policy`, `AWS::IAM::ManagedPolicy`, `AWS::S3::BucketPolicy`, `AWS::KMS::Key`, `AWS::Organizations::Policy`, normalizing `Ref`, `Fn::Sub`, `Fn::Join`, and `Fn::GetAtt`). Encodes `Action`/`NotAction`, `Resource`/`NotResource` (whole-string glob DFA), `Principal`/`NotPrincipal` (with 3-way same-account root delegation vs role/`*` vs direct user/session semantics and cross-account root delegation), 14 canonical AWS IAM privilege-escalation vectors (`IAM_PRIVILEGE_ESCALATION`), `StringEquals`/`NotEquals`/`Like`/`NotLike` (+ `IgnoreCase`), `ArnEquals`/`Like`/`NotEquals`/`NotLike` (6-segment ARN DFA), `IpAddress`/`NotIpAddress` (IPv4 & IPv6 128-bit CIDR), `Bool`, `Numeric*`, `Date*`, `Null`, `...IfExists`, and `ForAllValues:` / `ForAnyValue:` set operators.
- **Out-of-Fragment**: Wildcard/affix variable interpolation such as `arn:aws:s3:::b/${aws:username}/*` (`IAM_DYNAMIC_VAR_INTERPOLATION`), multi-hop chain ordering keys `aws:CalledViaFirst`/`Last` (`IAM_CALLED_VIA_ORDERING`), `Allow` + `NotPrincipal` (`IAM_NOT_PRINCIPAL_AMBIGUOUS`), and external service mechanisms (`IAM_EXTERNAL_AUTHZ_MECHANISM`).

## 4. Kubernetes RBAC YAML (`rbac`)

- **In-Fragment**: Multi-document YAML containing `Role`, `ClusterRole` (including `aggregationRule.clusterRoleSelectors` with `matchLabels` and `matchExpressions` under `--complete-snapshot`), `RoleBinding`, and `ClusterRoleBinding` (including `nonResourceURLs`), evaluated with 100% parity against `k8s.io/kubernetes/pkg/apis/rbac/v1/evaluation_helpers.go` (verified across 68/68 differential vectors against `go run`).
- **Out-of-Fragment**: Unrendered Helm/Jinja templates (`{{ .Values... }}`) emit `K8S_UNRENDERED_TEMPLATE` (`exit 2`); partial snapshots using `aggregationRule` without `--complete-snapshot` emit `K8S_UNRESOLVED_AGGREGATION`.
