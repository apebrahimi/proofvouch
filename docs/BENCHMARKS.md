# Empirical Benchmarks

All metrics in this document are generated directly from [`benchmarks/latest-results.json`](../benchmarks/latest-results.json) by running `python3 benchmarks/run_benchmarks.py` against the stripped LTO native release binary (`proofvouch v0.1.0`).

![proofvouch empirical benchmarks](assets/benchmark-comparison.svg)

## Summary Metrics

| Metric | Measured Result | Notes |
| --- | --- | --- |
| Overall 80-case detection F1 | `100.0%` (`TP=48`, `FP=0`, `TN=32`, `FN=0`) | 48 adversarial cases + 32 benign controls across all 4 engines |
| Adversarial recall | `100.0%` (`48/48`) | Counterexamples synthesized and validated in-process |
| Benign control false positive rate | `0.0%` (`0/32`) | Sound proofs across TS, Python, PostgreSQL RLS, IAM, and RBAC |
| Fail-closed fault injection (`--hook-mode`) | `5/5` (`exit 2`) | Offline missing Z3, corrupt wheel SHA-256, rlimit, malformed JSON, OOF |
| Hook non-target fast-path passthrough | `2.84 ms` P50 / `3.23 ms` P95 | 60 cold OS spawns on non-verifiable tool invocations (zero Z3 spawn) |
| Persistent Z3 worker per-obligation solve | `1.55 ms` P50 / `8.44 ms` P95 | Incremental `z3 -in -smt2` across `332` SMT obligations |
| End-to-end single-file verification | `23.79 ms` P50 / `105.99 ms` P95 | Full CLI process spawn + AST parse + Z3 worker proof + JSON output |
| DFA minterm (`QF_LIA`) vs `QF_SLIA` regex | `14.44 ms` vs `136.69 ms` (`9.5x` faster) | Eliminates `QF_SLIA` regex timeouts and non-ASCII witness artifacts |
| Stripped release binary size / Peak RSS | `8.73 MB` / `37.48 MB` | Pure-Rust static binary (`opt-level = 3`, `lto = true`, `strip = true`) |

## Per-Domain Breakdown (80 Cases)

| Domain Engine | Total Cases | Adversarial Recall | Benign Control FP | Status |
| --- | --- | --- | --- | --- |
| TypeScript & Python Contracts / `verify-equiv` | `20` | `12/12` | `0/8` | `100%` |
| PostgreSQL / Supabase Row-Level Security (`.sql`) | `20` | `12/12` | `0/8` | `100%` |
| Static AWS IAM Policy & 6-Layer Bundles (`.json`) | `20` | `12/12` | `0/8` | `100%` |
| Static Kubernetes RBAC Manifests (`.yaml`) | `20` | `12/12` | `0/8` | `100%` |

## Reproducing Locally

```bash
cargo build --release
python3 benchmarks/run_benchmarks.py
```
