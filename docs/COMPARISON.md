# How `proofvouch` Compares to Adjacent Verification and Security Tools

`proofvouch` is a single offline Rust binary (`8.95 MB`) that lowers security-boundary policies and pure arithmetic helpers into decidable Z3 SMT-LIB2 (`QF_LIA`, `QF_UF`, `QF_BV`) obligations. It requires zero cloud accounts, zero running database servers, and zero Python/Node runtimes.

## 1. AWS IAM Verification (Primary Greenfield Niche)

| Tool | Model / Engine | Offline Without AWS Account | 6-Layer Lattice (SCP + RCP + PB + Session + Resource + Identity) | Terraform / CFN / CDK Input | Privilege-Widening Diff (`SAT(New && !Old)`) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`proofvouch`** | Pure-Rust Zelkova-style DFA minterms (`QF_LIA`) + Z3 | **Yes** (100% local) | **Yes** (all 6 layers + 3-way same-account root delegation vs direct user vs role/`*`) | **Yes** (raw IAM JSON, 6-layer bundles, `terraform show -json`, CloudFormation / CDK `.template.json`) | **Yes** (`--baseline` / `--diff`, `~18 ms` with concrete `(principal, action, resource, context)` witness) |
| **AWS IAM Access Analyzer (Zelkova)** | Proprietary AWS cloud SMT engine | No (requires AWS credentials & cloud API calls) | Single-policy checks / live account findings | Cloud-side API checks | Cloud API only |
| **`prowler` / `checkov` / `cloudsplaining` / `parliament`** | Heuristic / regex / graph rules | Yes | No full SMT cross-layer lattice proof | Yes (broad IaC coverage) | Heuristic diff only (cannot prove `ForAllValues`, CIDR, or negated missing-key equivalence) |
| **`cedar-policy/cedar`** | Formal policy language + analyzer | Yes | New language (does not verify legacy AWS IAM JSON) | Requires policy migration | Yes (for Cedar policies) |

**When to combine tools:** Use `checkov` or `prowler` for broad cloud posture checks (encryption, logging, public SGs, networking); use `proofvouch` in PR CI and agent hooks for mathematical authorization proofs on IAM policies, permissions boundaries, SCPs, and Terraform/CloudFormation diffs.

## 2. PostgreSQL / Supabase Row-Level Security (`proofvouch` vs `pgrls 0.57.1`)

`pgrls` is a mature Python/PostgreSQL RLS toolkit with 68 heuristic lint rules, 19 auto-fixes, an LSP server, VS Code extension, `pgvector` checks, and a Z3 verifier (`pgrls verify`). We ran `proofvouch 0.1.0` head-to-head against `pgrls 0.57.1` on 26 offline SQL RLS test cases (17 adversarial leaks/regressions + 9 benign controls, including Kleene 3-valued `COALESCE`/`CASE`/`IS NOT DISTINCT FROM`, correlated `EXISTS`/`IN (SELECT ...)` joins, `SECURITY DEFINER` SQL helper functions, `LIKE` patterns, custom roles `TO app_user`, and `--diff` widening).

### Measured 26-Case Offline SQL Comparison (Dec 24, 2026)

| Engine / Mode | True Positives (17) | False Positives (9) | Recall | Precision | F1 | Offline `.sql` CLI Z3 Proof |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| **`proofvouch 0.1.0` (`verify-rls`)** | **17 / 17** | **0 / 9** | **100.0%** | **100.0%** | **100.0%** | **Yes** (single Rust binary, no Postgres/Python) |
| **`pgrls 0.57.1` Z3 + `diff_schemas`** *(Python API over offline SQL)* | 5 / 17 | 1 / 9 | 29.4% | 83.3% | 43.5% | `pgrls verify` CLI requires `--database-url` (live DB); offline SQL uses `lint`/`snapshot`/`diff` |
| **`pgrls 0.57.1` Z3 + `diff` + `lint`** *(all warnings/errors)* | 17 / 17 | 9 / 9 | 100.0% | 65.4% | 79.1% | Heuristic rules (`SEC002`, `SEC007`, `PERF001`) flag every control table lacking `FORCE RLS` or indexes |

### Specific Semantic Cases Where Each Tool Wins

- **Where `proofvouch` proves or refutes what `pgrls 0.57.1` leaves `UNVERIFIED`:**
  - **Kleene 3-valued `NULL` traps**: `COALESCE(user_id, auth.uid()) = auth.uid()`, `CASE WHEN user_id IS NULL THEN auth.uid() ELSE user_id END = auth.uid()`, `IS NOT DISTINCT FROM`, and Kleene `COALESCE` widening in `--diff` (`pgrls` returned `unverified` / `requires_review`; `proofvouch` proved concrete `RLS_NULL_BYPASS` and `RLS_PRIVILEGE_WIDENING` witnesses).
  - **Correlated membership subqueries and inlined `LANGUAGE sql` helpers**: `EXISTS (SELECT 1 FROM members m WHERE ...)` (catching both missing tenant FK joins and `m.org_id = m.org_id` self-comparison typos while proving valid joins), `IN (SELECT ...)`, and `SECURITY DEFINER` SQL helper functions (`pgrls` marked all 5 `unverified`; `proofvouch` decided 5/5).
  - **String pattern predicates and JSONB JWT claims**: `LIKE 'acme_%'` / POSIX regex via DFA minterms and `(auth.jwt() ->> 'tenant_id')::uuid` (`pgrls` marked `unverified`; `proofvouch` decided both).
  - **Offline view bypass and custom non-Supabase roles**: `CREATE VIEW` missing `security_invoker = true` (`RLS_VIEW_DEFINER_BYPASS`) and custom role `TO app_user` wildcard leaks (`RLS_USING_TRUE_WILDCARD` + `RLS_TENANT_ISOLATION_BREACH`).
- **Where `pgrls` is stronger:**
  - Broad operational RLS hygiene: 68 lint rules (missing indexes `PERF001`, `FORCE ROW LEVEL SECURITY` `SEC002`, `pgvector` checks), 19 mechanical auto-fixes (`pgrls fix`), live database catalog introspection (`BYPASSRLS`, table owners, `pg_auth_members`), `--probe` live transaction confirmation, LSP + VS Code extension, and pytest/TypeScript/Go test kits.
  - Pair `proofvouch` in pre-commit / agent hooks / offline PR diff gates with `pgrls --probe` against staging databases.

## 3. Kubernetes RBAC YAML

| Tool | Scope | Strength |
| :--- | :--- | :--- |
| **`proofvouch`** | Offline multi-document RBAC YAML (`Role`, `ClusterRole`, bindings, `aggregationRule`) | Exact `evaluation_helpers.go` parity (68/68 vectors vs Go), 10 privilege-escalation proofs, and `--diff` widening proofs in the same binary as IAM and RLS |
| **`trivy` / `kubescape` / `kyverno`** | Full cluster & container security platforms | Broad workload, image CVE, admission control, and CIS benchmark coverage |

## 4. TypeScript / Python Pure Contracts & Refactor Equivalence

| Tool | Scope | Honest Trade-Off |
| :--- | :--- | :--- |
| **`proofvouch`** | Bounded loop-free, pure integer/boolean/flat-record functions (`@requires`/`@ensures`, `verify-equiv`) | Sub-25 ms Rust lowering (`oxc_parser` + `ruff_python_parser`), exact JS `Math.trunc` + `i53` overflow vs Python `//`/`%` floor division, zero Python/Node runtime. Intentionally rejects loops, `async`/`await`, floats, and heap mutation (`exit 2`, `< 1%` of general app code). |
| **`CrossHair`** | Mature Python Z3 symbolic execution & `diffbehavior` | Handles Python strings, lists, loops, exceptions, and richer standard library types; requires Python runtime and takes seconds per module. |
| **`LemmaScript`** | TypeScript `//@verify` lowered to Dafny / Lean 4 | Supports richer specifications and inductive proofs via Dafny/Lean toolchains rather than a single lightweight Z3 CLI. |
