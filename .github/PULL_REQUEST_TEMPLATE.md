## Summary

Describe the verification engine, parser, or CLI change and link the relevant issue.

## Verification Checklist

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --all-targets -- -D warnings`
- [ ] `cargo test --all-targets`
- [ ] `python3 scripts/bump_version.py --check`
