# Architecture

`proofvouch` is a single pure-Rust binary that lowers local source and policy files into decidable SMT-LIB2 obligations (`QF_LIA`, `QF_UF`, `QF_BV`) and discharges them through a persistent `z3 -in -smt2` subprocess pool. No network services, cloud APIs, or database connections are invoked during verification.

## 1. Fast Pre-Filter and Workspace Router (`src/domains/mod.rs`)

When invoked from an editor `PreToolUse` / `PostToolUse` hook (`proofvouch hook --hook-mode`), latency on unrelated edits dominates user experience. `proofvouch` classifies incoming paths and tool names before touching `z3`:

1. Read-only tool invocations (`Read`, `Grep`, `Glob`, `Bash`) return `allow` in under `1 ms`.
2. Unsupported file extensions return `passthrough` immediately (`2.61 ms` P50 cold spawn).
3. `.ts`, `.js`, and `.py` files without `@requires`, `@ensures`, or `@invariant` annotations (outside `verify-equiv`), `.json` files without IAM `Statement`/`identity_policies` keys, and `.yaml` files without `rbac.authorization.k8s.io` resources return `passthrough` without spawning `z3`.
4. Under `--diff`, `proofvouch` queries `git diff --name-only HEAD` and `git show HEAD:<path>` to run both invariant checks on new files and privilege-widening equivalence proofs (`Old => New`) on modified SQL RLS, IAM, and Kubernetes RBAC files.

## 2. Solver Core and 3-Tier Z3 Bootstrap (`src/solver/`)

Linking `z3.sys` via C++ FFI inflates compile times, breaks cross-compilation across `musl` and Windows, and exposes the host process to solver `SIGSEGV` or memory-exhaustion crashes. `proofvouch` instead isolates `z3` behind an OS process boundary:

### 3-Tier Z3 Resolution (`src/solver/bootstrap.rs`)

1. **Explicit path**: `--z3-bin` or `PROOFVOUCH_Z3_BIN` (alias `PROOFVOUCH_Z3_PATH`).
2. **System `PATH`**: probes `z3 --version` and requires `>= 4.12`.
3. **Pinned Wheel Bootstrap**: if `offline = false`, streams the platform-specific `z3-solver==5.5.0.0` wheel from GitHub Releases (`Z3Prover/z3`, falling back to PyPI CDN `files.pythonhosted.org`), verifies the 64-character outer `.whl` SHA-256 against compiled-in constants, extracts `bin/z3` (plus `z3/lib/*.dll` runtime libraries on Windows `x86_64`), verifies the 64-character inner binary SHA-256, and atomically renames into the user cache directory. Any checksum mismatch aborts before atomic placement and exits `2`.

### Persistent `z3 -in -smt2` Worker Pool (`src/solver/mod.rs`)

- **Post-`(reset)` Option Re-Assertion**: `(reset)` preserves sticky Z3 resource parameters across incremental sessions unless explicitly re-set. Before every obligation, the worker emits `(reset)`, `(set-option :timeout <ms>)`, `(set-option :rlimit <N>)`, `(set-option :produce-models true)`, and `(set-option :produce-unsat-cores false)`.
- **Two-Phase Minimal Witness Synthesis**: when `(check-sat)` returns `sat`, `proofvouch` optionally runs a time-bounded `(minimize ...)` pass so integer counterexamples prefer small human-readable witnesses (`-1`, `0`, `1`, `2`) over arbitrary machine constants, falling back cleanly to the Phase-1 model if `Optimize` times out.
- **Sentinel Framing and Watchdog Respawn**: every query ends with `(echo "__PV_END_<nonce>__")`. A dedicated reader thread streams stdout lines over an `mpsc` channel with `recv_timeout(timeout + grace)`. If a worker hangs or receives `SIGKILL`, the supervisor kills the child, respawns a clean `z3 -in -smt2` worker, and leaves the pool healthy for subsequent obligations.
- **Optional `cvc5` Cross-Check**: passing `--cross-check` runs every `UNSAT` standalone `.smt2` proof script through `cvc5 --lang smt2` and fails closed (`SOLVER_CROSS_CHECK_FAILED`) if `z3` and `cvc5` disagree.

### Zelkova-Style DFA Minterm Partitioner (`src/solver/dfa.rs`)

Passing wildcard strings (`s3:Get*`, `arn:aws:s3:::corp-*/*`, SQL `LIKE 'tenant\_%'`) directly to Z3's `QF_SLIA` string/regex theory triggers `100+ ms` regular-expression unfolding stalls. `proofvouch` compiles glob and `LIKE` patterns inside a single universe into pure-Rust deterministic finite automata via `regex-automata`:

- Partitions `[0x00..=0x7F]` + non-ASCII into minimal disjoint byte-equivalence classes (minterms).
- Models strings as bounded minterm-ID sequences in `QF_LIA` (`10.0x` faster on benchmark multi-wildcard IAM obligations: `13.53 ms` vs `134.90 ms`).
- Encodes IAM `ForAllValues` and `ForAnyValue` set operators as finite Minterm Boolean Vectors (`has_elem_0 .. has_elem_K`) over the exact DFA product-state partition so vacuous empty-set `ForAllValues` bypasses and multi-element intersections are exact.
- Splits AWS ARNs on the first 5 colons into 6 independent DFA universes (`partition`, `service`, `region`, `account`, `resource_type_prefix`, `resource_rest`) so `*` matches across `/` inside the 6th segment while preserving exact account and service boundaries.

## 3. Domain Frontends (`src/domains/`)

1. **Contracts & Refactor Equivalence (`src/domains/contracts/`)**:
   - `ts_frontend.rs` (`oxc_parser 0.163`) and `py_frontend.rs` (`ruff_python_parser 0.0.25`) lower pure functions into a shared typed `PureExpr` / `Stmt` IR (`ir.rs`), accompanied by a fixed-precedence EBNF contract parser (`grammar.rs`).
   - Every `SAT` model returned by Z3 is re-evaluated through `ir::validate_model` in Rust; a counterexample is emitted only when the concrete witness provably violates the obligation under exact language arithmetic.
2. **PostgreSQL Row-Level Security (`src/domains/rls/`)**:
   - `splitter.rs` scans raw `.sql` migrations (tracking `--`, nested `/* */`, `'...'`, `E'...'`, `"..."`, `$tag$...$tag$`, `COPY ... FROM stdin`, and psql `\...` directives), normalizes PostgreSQL idioms (`= ANY('{a,b}'::text[])`), and flags dynamic DDL (`DO $$`).
   - `schema.rs`, `lower.rs`, and `checks.rs` build table/policy/helper catalogs, lower predicates into Kleene 3-valued `(val, is_null)` formulas with bounded skolem witnesses for `EXISTS`/`IN (SELECT ...)`, and discharge cross-tenant `SELECT`/`INSERT`/`UPDATE`/`DELETE`, `NULL` bypass, `UPDATE` owner-hijack, and `--diff` privilege-widening obligations.
3. **6-Layer Static IAM (`src/domains/iam/`)**:
   - Parses standalone IAM policy JSON or 6-layer policy bundles and encodes AWS's evaluation lattice (`Deny`, `SCP`, `RCP`, `PermissionsBoundary`, `SessionPolicy`, and 3-way same-account vs cross-account `Identity` / `Resource` combination), exact missing-key negation, and 128-bit IPv4/IPv6 CIDR masks.
4. **Kubernetes RBAC (`src/domains/rbac/`)**:
   - Parses multi-document YAML via `saphyr::MarkedYaml` with 1-indexed `(line, column)` spans, rejects unrendered `{{ ... }}` templates, and implements exact `evaluation_helpers.go` matching across 10 privilege-escalation checks and `--diff` widening proofs.
