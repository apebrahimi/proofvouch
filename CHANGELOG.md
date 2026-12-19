# Changelog

All notable changes to `proofvouch` are documented in this file.

## [0.1.0] - 2026-12-19

### Added
- **Solver Core & Bootstrap (`src/solver/`)**: persistent `z3 -in -smt2` worker pool with mandatory post-`(reset)` option resets (`:timeout`, `:rlimit`, `:produce-models`, `:produce-unsat-cores`), 2-phase `Optimize` minimal counterexample synthesis, wall-clock watchdog with automatic respawn, in-process SMT-LIB2 IR witness validation, pure-Rust Zelkova-style DFA minterm partitioner (`QF_LIA`), and 3-tier SHA-256-verified Z3 `5.5.0` wheel bootstrap.
- **TypeScript & Python Contracts and Equivalence Engine (`src/domains/contracts/`)**: zero-dependency JSDoc/docstring/comment `@requires`, `@ensures`, and `@invariant` parser (`oxc_parser 0.163.0` + `ruff_python_parser 0.0.25`), exact truncated vs floored division/modulo axioms across all 4 sign quadrants, TypeScript `i53` safe-integer overflow detection, branch-guard exhaustiveness checks, division-by-zero checks, and `verify-equiv` refactor equivalence proofs.
- **PostgreSQL / Supabase RLS Engine (`src/domains/rls/`)**: deterministic dollar-quote/nested-comment SQL splitter, ordered migration state replayer, Kleene 3-valued `(val, is_null)` lowering, correlated `EXISTS` / `IN (SELECT ...)` verification, bounded `SECURITY DEFINER` / `SECURITY INVOKER` `LANGUAGE sql` helper inlining, and `--diff` privilege-widening proofs.
- **Static AWS IAM & Kubernetes RBAC Engines (`src/domains/iam/`, `src/domains/rbac/`)**: 100% offline 6-layer IAM policy evaluation (exact negated missing-key semantics, DFA Minterm Boolean Vector `ForAllValues`/`ForAnyValue`, 128-bit IPv4/IPv6 CIDRs, 6-segment `ArnLike`) and multi-document YAML 1.2 Kubernetes RBAC verification (`saphyr 0.4.1`, exact `evaluation_helpers.go` parity, 10 privilege-escalation checks).
- **Agent Hooks, MCP Server & CI Packaging**: `< 5 ms` fast-path `PreToolUse`/`PostToolUse` hook (`exit 2`) for Claude Code, Cursor, and Antigravity; `stdio` MCP server (`verify_file`, `verify_diff`, `verify_equiv`, `verify_rls`, `verify_iam`, `verify_rbac`, `emit_smt2`); SARIF 2.1.0 output; GitHub Action; Docker image; and `npm`, `PyPI`, `crates.io`, and Homebrew packaging.
