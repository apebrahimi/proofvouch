# proofvouch

Local, offline Z3 theorem-prover verification gate, `PreToolUse`/`PostToolUse` hook, GitHub Action (SARIF 2.1.0), and `stdio` MCP server (`v0.1.0`) for TypeScript/JavaScript and Python pure functions, PostgreSQL Row-Level Security (`.sql`), static IAM policies (`.json`), and Kubernetes RBAC manifests (`.yaml`).

![proofvouch terminal session](docs/assets/terminal-session.svg)

## Why proofvouch (and Zero Cloud Accounts Required)

Coding agents routinely refactor arithmetic helpers, write PostgreSQL migrations, and edit authorization manifests that compile and pass happy-path unit tests while introducing edge-case bugs:

- Replacing `int(a / b)` with `a // b` in Python changes negative rounding (`split_fee(-1, 2)` flips from `0` to `-1`).
- Multiplying integers in TypeScript (`price_cents * discount_bps`) silently loses precision past `Number.MAX_SAFE_INTEGER` (`2^53 - 1 = 9007199254740991`).
- Writing a PostgreSQL `FOR UPDATE USING (owner_id = auth.uid())` policy without `WITH CHECK` permits an unfiltered `UPDATE tbl SET owner_id = '<victim>'` to hijack rows across tenants.
- Using negated IAM conditions (`StringNotEquals`) or Kubernetes `resourceNames` on `create` verbs silently grants access when context keys are absent or new resources are created.

`proofvouch` lowers these local files into decidable SMT-LIB2 (`QF_LIA`, `QF_UF`, `QF_BV`) obligations and solves them with a local `z3 -in -smt2` worker pool. Either every obligation is mathematically proved (`UNSAT`, exit `0`), or `proofvouch` returns a minimal concrete counterexample witness (`SAT`, exit `1` on CLI / exit `2` in `--hook-mode`) validated in-process against the lowered AST.

**No AWS account, no Supabase account, no running database server, and no network access are required.** Every engine operates 100% locally and offline on `.ts`, `.js`, `.py`, `.sql`, `.json`, and `.yaml` files on disk or piped over stdin:

- **TypeScript, JavaScript, and Python projects**: verify `@requires` / `@ensures` contracts, division-by-zero safety, TypeScript `i53` safe-integer bounds, branch exhaustiveness, and refactor equivalence (`proofvouch verify-equiv old.py new.py`).
- **Standard PostgreSQL `.sql` files**: verify multi-tenant `CREATE TABLE` + `CREATE POLICY` files locally. Standard PostgreSQL session idioms (`current_setting('app.tenant_id', true)`, `current_user`) and Supabase helpers (`auth.uid()`, `auth.jwt()`) are both modeled symbolically without connecting to any database.
- **Static IAM `.json` and Kubernetes RBAC `.yaml` files**: optional offline engines for repositories that check infrastructure JSON or YAML manifests into Git.

## Quick Start

### 1. Prove or Refute a Python / TypeScript Refactor (`verify-equiv`)

Compare two versions of a pure function across every valid 64-bit / `i53` input without writing test cases:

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

### 2. Verify TypeScript Safe-Integer (`i53`) and Postcondition Contracts

```typescript
// pricing.ts
/**
 * @requires 0 <= price_cents <= 100_000_000
 * @requires 0 <= discount_bps <= 10_000
 * @ensures 0 <= result <= price_cents
 */
export function applyDiscount(price_cents: number, discount_bps: number): number {
  return price_cents - Math.trunc((price_cents * discount_bps) / 10000);
}
```

```bash
proofvouch verify pricing.ts
# [proofvouch] PROVED: Proved 3/3 mathematical obligations within the supported SMT fragment.
```

If `price_cents` is widened beyond `900_719_925_474`, `price_cents * 10_000` exceeds `Number.MAX_SAFE_INTEGER`, and `proofvouch` emits `TS_UNSAFE_INT_OVERFLOW` with the exact overflowing witness.

### 3. Prove Local PostgreSQL Row-Level Security (`.sql`) Without a Database

```sql
-- migrations/001_rls.sql
CREATE TABLE public.invoices (
  id uuid PRIMARY KEY,
  tenant_id uuid NOT NULL,
  amount_cents integer NOT NULL
);

ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;

CREATE POLICY invoices_tenant_isolation ON public.invoices
  FOR ALL TO authenticated
  USING (tenant_id = current_setting('app.tenant_id', true)::uuid)
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true)::uuid);
```

```bash
proofvouch verify-rls migrations/001_rls.sql
# Proves SELECT, INSERT, DELETE cross-tenant isolation and UPDATE tenant-owner immutability.
```

### 4. Audit Static IAM `.json` and Kubernetes RBAC `.yaml` Offline

```bash
proofvouch verify-iam fixtures/iam/scoped_s3.json
proofvouch verify-rbac fixtures/rbac/scoped_role.yaml

# Verify only files changed relative to git HEAD (including privilege-widening regression checks):
proofvouch verify --diff --json
```

## Architecture

![proofvouch architecture](docs/assets/architecture.svg)

1. **Sub-5ms Pre-Filter**: Non-target edits (Markdown, CSS, plain CRUD modules without `@requires`/`@ensures`, non-IAM JSON, non-RBAC YAML) exit `0` (`passthrough`) in **`2.61 ms` P50** without spawning `z3`.
2. **Pure-Rust Frontends**:
   - **TypeScript/JavaScript & Python (`oxc_parser` + `ruff_python_parser`)**: lowers pure functions, `if`/`else` chains, ternary expressions, early returns, and EBNF contract comments with exact JS `Math.trunc` + `i53` vs Python `//`/`%` floor division semantics.
   - **PostgreSQL RLS (`sqlparser` + custom PG lexer)**: tracks nested `/* ... */` comments, `$tag$...$tag$` dollar-quoting, `COPY ... FROM stdin`, Kleene 3-valued `(val, is_null)` logic, `PERMISSIVE` OR / `RESTRICTIVE` AND composition, and correlated `EXISTS`/`IN (SELECT ...)` subqueries under `SECURITY INVOKER` vs `SECURITY DEFINER`.
   - **6-Layer IAM JSON**: models explicit deny, SCPs, RCPs, permissions boundaries, session policies, same-account 3-way principal resolution (direct user/session vs role/`*` vs account-root delegation), negated missing-key conditions, `ForAllValues`/`ForAnyValue` Minterm Boolean Vectors, and 128-bit IPv4/IPv6 CIDR masks.
   - **Kubernetes RBAC YAML (`saphyr`)**: preserves 1-indexed `(line, column)` spans across multi-document YAML and matches `k8s.io/kubernetes/pkg/apis/rbac/v1/evaluation_helpers.go` (`pods/*` non-match, `*/<subresource>`, `resourceNames` ineffective on `create`/`deletecollection`, `aggregationRule`).
3. **Zelkova-Style DFA Minterm Partitioner & Persistent `z3 -in -smt2` Pool**: compiles IAM globs, ARN patterns, and SQL `LIKE` clauses into disjoint finite character-class DFAs (`regex-automata`) in `QF_LIA` (**`10.0x` faster** than raw Z3 `QF_SLIA` regex queries), solves via persistent `z3 -in -smt2` workers with post-`(reset)` `:timeout`/`:rlimit` re-assertion and `Optimize` minimal witnesses, and re-evaluates every `SAT` witness in-process before reporting a finding.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/FRAGMENTS.md](docs/FRAGMENTS.md), and [docs/SECURITY-MODEL.md](docs/SECURITY-MODEL.md) for full details.

## Empirical Benchmarks

![proofvouch benchmarks](docs/assets/benchmark-comparison.svg)

Reproduce locally with `python3 benchmarks/run_benchmarks.py && python3 benchmarks/render_assets.py` (full breakdown in [docs/BENCHMARKS.md](docs/BENCHMARKS.md)):

| Metric | Result | Notes |
| :--- | :--- | :--- |
| **80-Case Detection F1** | **`100.0%`** (`48/48` TP, `0/32` FP) | 20 TS/Py Contracts + 20 PostgreSQL RLS + 20 IAM JSON + 20 K8s RBAC YAML |
| **Differential Runtime Conformance** | **5/5 live oracle suites pass** | Verified against real `node`, `python3`, `go` (`evaluation_helpers.go` 68/68), 88-vector 6-layer IAM truth table, and PostgreSQL `18.6` |
| **Fail-Closed Fault Injection** | **`5/5`** (`exit 2`) | Missing `--offline` Z3, tampered wheel SHA-256, `:rlimit` timeout, `OUT_OF_FRAGMENT`, worker `SIGKILL` |
| **Hook Non-Target Passthrough** | **`2.61 ms` P50** / `2.93 ms` P95 | 60 cold OS process spawns (`PreToolUse` JSON on stdin, zero Z3 spawn) |
| **Persistent Z3 Obligation Solve** | **`1.52 ms` P50** / `7.95 ms` P95 | Measured across 338 live SMT-LIB2 obligations |
| **Single-File Cold End-to-End Proof** | **`20.16 ms` P50** / `120.01 ms` P95 | Full CLI parse + lowering + Z3 check-sat + witness validation |
| **DFA Minterm (`QF_LIA`) vs Raw `QF_SLIA`** | **`13.53 ms` vs `134.90 ms`** | **`10.0x` speedup** on multi-wildcard IAM/glob equivalence obligations |
| **Footprint** | **`8.81 MB` binary / `39.28 MB` RSS** | Stripped LTO release binary including `z3` child RSS |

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

- `verify_file`: auto-detect and verify a `.ts`, `.js`, `.py`, `.sql`, `.json`, or `.yaml` file or directory.
- `verify_diff`: verify changed workspace files against `git HEAD`, including privilege-widening regression proofs (`RLS_PRIVILEGE_WIDENING`, `IAM_PRIVILEGE_WIDENING`, `K8S_PRIVILEGE_WIDENING`).
- `verify_equiv`: prove or refute mathematical equivalence between `old_code` and `new_code` (`ts`, `js`, or `python`).
- `verify_rls`: verify inline SQL or a `.sql` migration file.
- `verify_iam`: verify inline IAM JSON or a `.json` policy/bundle file.
- `verify_rbac`: verify inline Kubernetes RBAC YAML or a `.yaml` manifest file.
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
proofvouch verify-equiv <old_file> <new_file> [--function <name>] [--json|--sarif] [--hook-mode]
proofvouch verify-rls <file.sql> [--baseline <old.sql>] [--model-time-as-int] [--json|--sarif]
proofvouch verify-iam <file.json> [--baseline <old.json>] [--json|--sarif]
proofvouch verify-rbac <file.yaml> [--baseline <old.yaml>] [--complete-snapshot] [--json|--sarif]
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
ignore_rules = []
```

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
