# Contributing to proofvouch

Contributions are welcome, especially SMT lowering soundness test cases, differential runtime conformance vectors, false-positive reports, and domain fixtures.

## Local Development

Requirements: Rust `1.98+`, local Z3 `4.12+` (or `proofvouch solver install`), Git, Python `3.10+`, Node `18+`, and Go `1.22+` (for Kubernetes RBAC conformance oracle tests).

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
python3 scripts/bump_version.py --check
```

## Benchmarks and Visual Assets

To re-run the 80-case adversarial/control evaluation suite, 5-class fault-injection checks, and latency benchmarks:

```bash
cargo build --release
python3 benchmarks/run_benchmarks.py
```

## Commit Style

Use Conventional Commits (`feat(rls): ...`, `fix(solver): ...`, `test: ...`, `docs: ...`). Every commit must compile cleanly and pass `cargo test --all-targets`.
