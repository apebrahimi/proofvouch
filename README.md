# proofvouch

Offline Zelkova-style Z3 theorem-prover verification gate, `PreToolUse`/`PostToolUse` hook, GitHub Action (SARIF 2.1.0), and `stdio` MCP server (`v0.1.0`) for **AWS IAM policies (JSON, Terraform `terraform show -json`, CloudFormation/CDK)**, **PostgreSQL/Supabase Row-Level Security (`.sql`)**, **Kubernetes RBAC (`.yaml`)**, and **TypeScript/Python pure refactor equivalence**.

![proofvouch terminal session](docs/assets/terminal-session.svg)

## Why proofvouch (and Zero Cloud Accounts Required)

Autonomous coding agents and infrastructure PRs regularly pass linters and happy-path tests while silently widening authorization boundaries or breaking arithmetic invariants:

- Dropping a Terraform `permissions_boundary` or writing `StringNotEquals` / `ForAllValues:StringEquals` without `Null: false` silently grants access when AWS request context keys are missing or empty.
- Writing `COALESCE(team_id, auth.uid()) = auth.uid()` or a PostgreSQL `FOR UPDATE USING (owner_id = auth.uid()) WITH CHECK (true)` policy allows NULL bypasses or cross-tenant row hijacking (including on custom roles like `TO app_user` and custom columns like `team_id` / `company_id`).
- Granting `pods/exec`, `*/exec`, or `resourceNames`-restricted `create` verbs in Kubernetes RBAC bypasses namespace isolation.
- Refactoring `int(a / b)` to `a // b` in Python flips negative rounding (`split_fee(-1, 2)` changes from `0` to `-1`), and multiplying integers in TypeScript silently overflows `Number.MAX_SAFE_INTEGER` (`2^53 - 1`).

`proofvouch` lowers these local files into decidable SMT-LIB2 (`QF_LIA`, `QF_UF`, `QF_BV`) obligations and solves them with a local `z3 -in -smt2` worker pool. Either every obligation is mathematically proved (`UNSAT`, exit `0`), or `proofvouch` returns a minimal concrete counterexample witness (`SAT`, exit `1` on CLI / exit `2` in `--hook-mode`) validated in-process against the lowered AST.

**No AWS account, no Supabase account, no running database server, and no network access are required.** Every engine runs 100% locally on files on disk or piped over stdin:

- **Offline 6-Layer AWS IAM Verification (`verify-iam`)**: evaluates Identity, Resource, Permissions Boundary, Session, SCP, RCP, and VPC Endpoint policies together (including 3-way same-account root delegation vs direct user vs role/`*`), 14 canonical AWS IAM privilege-escalation vectors, 128-bit IPv4/IPv6 CIDR masks, and privilege-widening `--diff` proofs directly on **standalone IAM JSON, 6-layer bundles, `terraform show -json` plans/state, and CloudFormation / AWS CDK `.template.json` files**.
- **Offline PostgreSQL / Supabase RLS Verification (`verify-rls`)**: proves cross-tenant `SELECT`/`INSERT`/`UPDATE`/`DELETE` isolation, Kleene 3-valued `NULL` safety (`COALESCE`, `CASE`, `IS NOT DISTINCT FROM`), correlated `EXISTS`/`IN (SELECT ...)` joins, `SECURITY DEFINER` SQL helper inlining, DFA minterm `LIKE`/regex predicates, and PG `rowsecurity.c` unfiltered-`UPDATE` hijack resistance across both Supabase roles (`anon`/`authenticated`) and arbitrary custom PostgreSQL roles (`TO app_user`), with dynamic AST identity-column inference and integer `current_setting(...)::int` support.
- **Offline Kubernetes RBAC Verification (`verify-rbac`)**: exact `k8s.io/kubernetes/pkg/apis/rbac/v1/evaluation_helpers.go` parity across 10 privilege-escalation checks, `aggregationRule`, and `--diff` widening proofs.
- **Pure TypeScript/Python Contracts & Refactor Equivalence (`verify-equiv`)**: bounded loop-free pure-function equivalence and `@requires`/`@ensures` proofs with exact JS `Math.trunc` + `i53` overflow vs Python `//`/`%` floor division semantics.

## Quick Start

### 1. Prove Offline 6-Layer AWS IAM, Terraform Plan, and CloudFormation Safety (`verify-iam`)

```bash
# Audit a Terraform plan offline (roles + inline/attached policies + permissions boundaries + SCPs + S3 bucket policies):
terraform plan -out=tfplan
terraform show -json tfplan > plan.json
proofvouch verify-iam plan.json

# Prove a Terraform or CloudFormation PR does not widen effective IAM privileges:
proofvouch verify-iam plan_new.json --baseline plan_old.json

# Audit standalone IAM JSON, 6-layer bundles, or AWS CDK synth templates:
proofvouch verify-iam fixtures/iam/scoped_s3.json
proofvouch verify-iam cdk.out/AppStack.template.json
```

### 2. Prove Local PostgreSQL / Supabase Row-Level Security (`.sql`) Without a Database

```sql
-- migrations/001_rls.sql
CREATE TABLE public.boards (
  id integer PRIMARY KEY,
  team_id integer NOT NULL,
  title text NOT NULL
);

ALTER TABLE public.boards ENABLE ROW LEVEL SECURITY;

CREATE POLICY boards_tenant_isolation ON public.boards
  FOR ALL TO app_user
  USING (team_id = current_setting('app.team_id', true)::int)
  WITH CHECK (team_id = current_setting('app.team_id', true)::int);
```

```bash
proofvouch verify-rls migrations/001_rls.sql
# Proves SELECT, INSERT, DELETE cross-tenant isolation and UPDATE tenant-owner immutability offline.

# Prove a migration diff does not widen row access (including Kleene NULL / COALESCE traps):
proofvouch verify-rls migrations/002_rls.sql --baseline migrations/001_rls.sql
```

### 3. Audit Kubernetes RBAC YAML and Git Diffs Offline

```bash
proofvouch verify-rbac fixtures/rbac/scoped_role.yaml

# Verify only files changed relative to git HEAD (including privilege-widening regression checks):
proofvouch verify --diff --json
```

### 4. Prove or Refute a Pure Python / TypeScript Refactor (`verify-equiv`)

Compare two versions of a pure loop-free function across every valid 64-bit / `i53` input without writing test cases:

```bash
cat > billing_v1.py <<'EOF'
def split_fee(total_cents: int, ways: int) -> int:
    # @requires ways > 0
    return int(total_cents / ways)
EOF

cat > billing_v2.py <<'EOF'
def split_fee(total_cents: int, ways: int) -> int:
    # @requires ways > 0
    return total_cents // ways
EOF

proofvouch verify-equiv billing_v1.py billing_v2.py
```

`proofvouch` immediately synthesizes `{"total_cents": -1, "ways": 2, "old_result": 0, "new_result": -1}` (`CODE_EQUIVALENCE_DIVERGENCE`) because `int(-1 / 2)` truncates toward zero (`0`) whereas `-1 // 2` floors toward negative infinity (`-1`).

## Architecture

![proofvouch architecture](docs/assets/architecture.svg)

1. **Sub-3ms Pre-Filter**: Non-target edits (Markdown, CSS, plain CRUD modules without `@requires`/`@ensures`, non-IAM JSON, non-RBAC YAML) exit `0` (`passthrough`) in **`2.89 ms` P50** without spawning `z3`.
2. **Pure-Rust Frontends**:
   - **6-Layer IAM JSON, Terraform Plan & CloudFormation/CDK**: models explicit deny, SCPs, RCPs, permissions boundaries, session policies, same-account 3-way principal resolution, 14 canonical AWS IAM privilege-escalation vectors (`AttachRolePolicy`, `PutRolePolicy`, `CreatePolicyVersion`, `UpdateAssumeRolePolicy`, `DeleteRolePermissionsBoundary`, etc.), negated missing-key conditions, `ForAllValues`/`ForAnyValue` Minterm Boolean Vectors, and 128-bit IPv4/IPv6 CIDR masks.
   - **PostgreSQL RLS (`sqlparser` + custom PG lexer)**: tracks nested `/* ... */` comments, `$tag$...$tag$` dollar-quoting, `COPY ... FROM stdin`, Kleene 3-valued `(val, is_null)` logic, dynamic policy-AST tenant column inference, arbitrary custom PostgreSQL roles, `PERMISSIVE` OR / `RESTRICTIVE` AND composition, and correlated `EXISTS`/`IN (SELECT ...)` subqueries under `SECURITY INVOKER` vs `SECURITY DEFINER`.
   - **Kubernetes RBAC YAML (`saphyr`)**: preserves 1-indexed `(line, column)` spans across multi-document YAML and matches `k8s.io/kubernetes/pkg/apis/rbac/v1/evaluation_helpers.go` (`pods/*` non-match, `*/<subresource>`, `resourceNames` ineffective on `create`/`deletecollection`, `aggregationRule`).
   - **TypeScript/JavaScript & Python (`oxc_parser` + `ruff_python_parser`)**: lowers pure loop-free functions, `if`/`else` chains, ternary expressions, early returns, and EBNF contract comments with exact JS `Math.trunc` + `i53` vs Python `//`/`%` floor division semantics.
3. **Zelkova-Style DFA Minterm Partitioner & Persistent `z3 -in -smt2` Pool**: compiles IAM globs, ARN patterns, and SQL `LIKE` clauses into disjoint finite character-class DFAs (`regex-automata`) in `QF_LIA` (**`7.5x` faster** than raw Z3 `QF_SLIA` regex queries), solves via persistent `z3 -in -smt2` workers with post-`(reset)` `:timeout`/`:rlimit` re-assertion and `Optimize` minimal witnesses, and re-evaluates every `SAT` witness in-process before reporting a finding.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/FRAGMENTS.md](docs/FRAGMENTS.md), [docs/SECURITY-MODEL.md](docs/SECURITY-MODEL.md), and [docs/COMPARISON.md](docs/COMPARISON.md) for full details.

## Empirical Benchmarks

![proofvouch benchmarks](docs/assets/benchmark-comparison.svg)

Reproduce locally with `python3 benchmarks/run_benchmarks.py && python3 benchmarks/render_assets.py` (full breakdown in [docs/BENCHMARKS.md](docs/BENCHMARKS.md) and head-to-head comparison against `pgrls 0.57.1` in [docs/COMPARISON.md](docs/COMPARISON.md)):

| Metric | Result | Notes |
| :--- | :--- | :--- |
| **80-Case Detection F1** | **`100.0%`** (`48/48` TP, `0/32` FP) | 20 IAM JSON + 20 PostgreSQL RLS + 20 K8s RBAC YAML + 20 TS/Py Contracts |
| **26-Case Offline RLS Head-to-Head vs `pgrls 0.57.1`** | **`100.0%` F1 vs `43.5%` F1** *(Z3+diff)* | `proofvouch` decides Kleene `COALESCE`/`CASE`, correlated `EXISTS`/`IN`, SQL helper inlining, and `LIKE` that `pgrls 0.57.1` leaves `UNVERIFIED` |
| **Differential Runtime Conformance** | **5/5 live oracle suites pass** | Verified against real `node`, `python3`, `go` (`evaluation_helpers.go` 68/68), 88-vector 6-layer IAM truth table, and PostgreSQL `18.6` |
| **Fail-Closed Fault Injection** | **`5/5`** (`exit 2`) | Missing `--offline` Z3, tampered wheel SHA-256, `:rlimit` timeout, `OUT_OF_FRAGMENT`, worker `SIGKILL` |
| **Hook Non-Target Passthrough** | **`2.89 ms` P50** / `3.37 ms` P95 | 60 cold OS process spawns (`PreToolUse` JSON on stdin, zero Z3 spawn) |
| **Persistent Z3 Obligation Solve** | **`1.57 ms` P50** / `7.39 ms` P95 | Measured across 355 live SMT-LIB2 obligations |
| **Single-File Cold End-to-End Proof** | **`24.91 ms` P50** / `121.31 ms` P95 | Full CLI parse + lowering + Z3 check-sat + witness validation |
| **DFA Minterm (`QF_LIA`) vs Raw `QF_SLIA`** | **`18.14 ms` vs `136.46 ms`** | **`7.5x` speedup** on multi-wildcard IAM/glob equivalence obligations |
| **Footprint** | **`8.95 MB` binary / `39.12 MB` RSS** | Stripped LTO release binary including `z3` child RSS |

## Installation

### Homebrew (macOS & Linux, brings `z3` automatically)

```bash
brew install apebrahimi/tap/proofvouch
```

### Cargo

```bash
cargo install proofvouch
```

### npm / npx

```bash
npx -y proofvouch doctor
```

### PyPI / uvx

```bash
uvx proofvouch doctor
```

### Z3 Solver Resolution (3-Tier Bootstrap)

1. Uses `PROOFVOUCH_Z3_BIN` (or `PROOFVOUCH_Z3_PATH`) / `--z3-bin` or `z3` (`>= 4.12`) on `PATH` when already installed (`brew install z3`, `apt-get install z3`).
2. Otherwise downloads the pinned `z3-solver==5.5.0.0` wheel over HTTPS (GitHub Releases primary, PyPI CDN fallback), verifies both the outer archive SHA-256 and inner `z3` binary SHA-256 before atomic rename into `~/.cache/proofvouch/z3/5.5.0/bin/` (`proofvouch solver install` or `proofvouch doctor --install-solver`).
3. Under `--offline` (or `offline = true` in `.proofvouch.toml`), network downloads are disabled and missing `z3` fails closed with `exit 2`.

## Coding-Agent Integration (Hooks, MCP, Plugins, Skill)

### Claude Code (`PreToolUse` / `PostToolUse` + MCP)

Install as a Claude Code plugin or add to `.claude/settings.json`:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Write|Edit|MultiEdit",
        "hooks": [
          {
            "type": "command",
            "command": "proofvouch hook --hook-mode --format claude"
          }
        ]
      }
    ]
  }
}
```

Add the `stdio` MCP server:

```bash
claude mcp add proofvouch -- proofvouch mcp
```

### Cursor, Codex, Gemini CLI, and Antigravity

- **Cursor**: includes `.cursor-plugin/plugin.json` (`afterFileEdit` hook + `.mcp.json` + `skills/proofvouch/SKILL.md`).
- **Gemini CLI**: `gemini extensions install https://github.com/apebrahimi/proofvouch` (`gemini-extension.json`).
- **Antigravity**: includes `.antigravity-plugin/plugin.json`, `hooks.json` (`PreToolUse` on `write_file|edit_file|replace_file_content|multi_replace_file_content`), `mcp_config.json`, and `rules/AGENTS.md`.
- **Agent Skill**: `npx skills add apebrahimi/proofvouch` (`skills/proofvouch/SKILL.md`).

### MCP Server Tools (`proofvouch mcp`)

`proofvouch mcp` speaks JSON-RPC 2.0 over `stdio` (`2025-11-25` / `2025-06-18`) and exposes 7 read-only verification tools:

- `verify_iam`: verify inline IAM JSON, 6-layer bundles, `terraform show -json` plans, or CloudFormation/CDK `.template.json` files.
- `verify_rls`: verify inline SQL or a `.sql` migration file/directory.
- `verify_rbac`: verify inline Kubernetes RBAC YAML or a `.yaml` manifest file.
- `verify_diff`: verify changed workspace files against `git HEAD`, including privilege-widening regression proofs (`IAM_PRIVILEGE_WIDENING`, `RLS_PRIVILEGE_WIDENING`, `K8S_PRIVILEGE_WIDENING`).
- `verify_equiv`: prove or refute mathematical equivalence between `old_code` and `new_code` (`ts`, `js`, or `python`).
- `verify_file`: auto-detect and verify a `.json`, `.sql`, `.yaml`, `.ts`, `.js`, or `.py` file or directory.
- `emit_smt2`: export raw `.smt2` obligations and SHA-256 digests for independent auditing.

### GitHub Action (SARIF 2.1.0 Code Scanning)

```yaml
- uses: apebrahimi/proofvouch@v0.1.0
  with:
    path: "."
    diff: "true"
    sarif-file: "proofvouch.sarif"
```

## CLI Reference and Exit Codes

```text
proofvouch verify [path] [--diff] [--json|--sarif] [--hook-mode] [--offline] [--emit-smt2 <dir>]
proofvouch verify-iam <policy_or_tfplan_or_cfn.json> [--baseline <old.json>] [--json|--sarif]
proofvouch verify-rls <file_or_dir.sql> [--baseline <old.sql>] [--model-time-as-int] [--json|--sarif]
proofvouch verify-rbac <file.yaml> [--baseline <old.yaml>] [--complete-snapshot] [--json|--sarif]
proofvouch verify-equiv <old_file> <new_file> [--function <name>] [--json|--sarif] [--hook-mode]
proofvouch emit-smt2 <path> <out_dir>
proofvouch hook [--hook-mode] [--format claude|cursor|antigravity]
proofvouch mcp
proofvouch doctor [--install-solver] [--offline] [--json]
```

| Exit Code | Status | Meaning |
| :--- | :--- | :--- |
| `0` | `proved` / `passthrough` / `warn` | All obligations proved (`UNSAT`), or file contains no target obligations. |
| `1` | `counterexample` | CLI mode: Z3 synthesized a validated counterexample witness (`SAT`). |
| `2` | `counterexample` (`--hook-mode`), `out_of_fragment`, `error` | Fail-closed agent hook block, unsupported fragment construct, or solver error. |

## Configuration (`.proofvouch.toml`)

Optional `.proofvouch.toml` at the workspace root (JSON Schema at [`schemas/config.schema.json`](schemas/config.schema.json)):

```toml
mode = "balanced"          # "strict" | "balanced" | "audit"
timeout_ms = 2000          # per-obligation Z3 check-sat timeout
optimize_timeout_ms = 1000 # secondary Optimize pass for minimal witnesses
rlimit = 1500000           # deterministic Z3 resource limit
offline = false            # set true in air-gapped CI
ts_int_model = "i53"       # "i53" (IEEE-754 safe integer bounds) | "unbounded"
model_time_as_int = false  # model SQL now()/CURRENT_TIMESTAMP as symbolic epoch int
complete_snapshot = false  # evaluate K8s ClusterRole aggregationRule across snapshot
cross_check = false        # cross-check obligations with local cvc5 when installed
identity_columns = []      # extra RLS tenant/owner column names beyond AST inference + defaults
admin_roles = []           # extra privileged Postgres roles excluded from tenant-isolation checks
ignore_rules = []
```

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
