<!-- mcp-name: io.github.apebrahimi/proofvouch -->

# proofvouch

Local, offline Z3 SMT mathematical verification gate for TypeScript/Python pure-function contracts and refactor equivalence (`verify-equiv`), PostgreSQL/Supabase Row-Level Security (`.sql`), static AWS IAM JSON policies, and Kubernetes RBAC YAML manifests. Requires zero cloud accounts, zero database server, and zero network credentials.

This Python package depends on `z3-solver` (providing a bundled `z3` binary automatically under `uvx`) and launches the SHA-256-verified native `proofvouch` binary from [GitHub Releases](https://github.com/apebrahimi/proofvouch/releases).

## Usage

```bash
uvx proofvouch doctor
uvx proofvouch verify src/pricing.ts
uvx proofvouch verify-equiv old.py new.py
uvx proofvouch verify-rls migrations/001_rls.sql
uvx proofvouch mcp
```

Full documentation, benchmarks, and hook configurations live at [github.com/apebrahimi/proofvouch](https://github.com/apebrahimi/proofvouch).
