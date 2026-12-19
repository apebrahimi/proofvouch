# Security Model

## Threat Scope

`proofvouch` is designed as a deterministic local verification firewall between coding-agent file edits (`Write`, `Edit`, `MultiEdit`, pull requests) and repository state. It defends against:

1. **Silent Behavioral Regressions During Refactors**: semantic drift in integer rounding, sign handling, boundary conditions, or division-by-zero behavior across TypeScript, JavaScript, and Python functions.
2. **Authorization & Multi-Tenant Data Leaks**: missing PostgreSQL `ENABLE ROW LEVEL SECURITY`, Kleene 3-valued `NULL` tenant bypasses, unfiltered `UPDATE` tenant-owner hijacks, unrevoked `SECURITY DEFINER` helpers, wildcard IAM/PassRole escalations, missing-key negated IAM conditions, and Kubernetes RBAC privilege escalations.
3. **Adversarial Prompt Injection in Untrusted Source Files**: malicious comments, SQL identifiers, or YAML metadata crafted to hijack an LLM agent when verification findings or MCP tool outputs are injected back into the agent's context window.
4. **Silent Verification Bypass on Solver Failure**: missing `z3`, corrupted binary downloads, solver timeouts, or unsupported language constructs silently passing as "clean".

## Core Security Invariants

### 1. Zero Cloud Credentials and Zero Unsolicited Network Traffic

`proofvouch` never reads `~/.aws`, environment tokens, `SUPABASE_SERVICE_ROLE_KEY`, or `~/.kube/config`, and never opens sockets during verification once `z3` is present on `PATH` or cached. Setting `--offline` or `offline = true` in `.proofvouch.toml` disables even the one-time Z3 wheel bootstrap.

### 2. Dual-SHA-256 Verified Solver Bootstrap

When system `z3` is absent and `--offline` is not set, `src/solver/bootstrap.rs` downloads only pinned `z3-solver==5.5.0.0` wheels over HTTPS (`rustls-tls`) from `files.pythonhosted.org` and enforces two independent cryptographic checks before atomic placement:

1. Outer `.whl` archive SHA-256 must match the compiled-in platform digest.
2. Extracted inner `bin/z3` (or `bin/z3.exe`) SHA-256 must match the compiled-in binary digest.

Any mismatch aborts immediately, deletes the temporary staging directory, and returns exit code `2`.

### 3. Fail-Closed `exit 2` Invariant

In `--hook-mode` (Claude Code `PreToolUse`/`PostToolUse`, Cursor `afterFileEdit`, Antigravity `PreToolUse`), `proofvouch` exits `0` (`allow`) **only** when every obligation in the target file is mathematically `proved` (`UNSAT`) or the file has zero target obligations (`passthrough`). Counterexamples (`SAT`), out-of-fragment constructs, parse errors, `:rlimit` timeouts, malformed hook stdin JSON, and solver crashes all fail closed (`exit 2` or `{ "decision": "deny" }`).

### 4. In-Process Counterexample Validation (`validate_model`)

SMT encodings can contain lowering bugs. In the TypeScript/JavaScript and Python contract engine, every `SAT` assignment produced by `z3` is re-evaluated through an independent pure-Rust AST interpreter (`src/domains/contracts/ir.rs`). If `z3` and the Rust evaluator ever disagree, `proofvouch` flags an internal solver error (`exit 2`) rather than emitting an unverified counterexample.

### 5. Untrusted Text Sanitization (`sanitize_untrusted`)

All diagnostic titles, file spans, identifier names, and string witnesses pass through `src/output/mod.rs::sanitize_untrusted`, which strips ANSI escape sequences, ASCII control characters, zero-width and bidirectional Unicode override codepoints (`U+202A..U+202E`, `U+2066..U+2069`, `U+FEFF`), neutralizes XML/system-prompt delimiter tags, and enforces strict byte-length caps before serializing JSON, SARIF, MCP responses, or hook stderr messages.

## Out-of-Scope Limitations

- `proofvouch` does **not** execute untrusted user TypeScript, Python, or SQL code at verification time.
- `proofvouch` proves properties **within its documented SMT fragments** ([docs/FRAGMENTS.md](FRAGMENTS.md)). Runtime behaviors outside those fragments (database triggers in C extensions, Kubernetes admission webhooks, cloud provider control-plane bugs, floating-point rounding) are not modeled.

## Reporting Vulnerabilities

See [SECURITY.md](../SECURITY.md) for coordinated disclosure instructions.
