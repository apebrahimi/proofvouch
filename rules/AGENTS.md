# proofvouch Formal Verification Rule

- `proofvouch` runs 100% locally and offline using SMT-LIB2 and `z3`. No AWS account, Supabase account, running database, or network connection is used.
- Before completing a pure-function refactor in TypeScript/JavaScript (`.ts`, `.js`) or Python (`.py`), prove input-output equivalence (`verify_equiv` MCP tool or `proofvouch verify-equiv <old_file> <new_file>`) and verify `@requires` / `@ensures` contracts (`verify_file` or `proofvouch verify <path>`).
- After authoring or modifying PostgreSQL `.sql` migrations with tables or `CREATE POLICY`, static IAM `.json` policies, or Kubernetes RBAC `.yaml` manifests, run `proofvouch verify --diff` (or `verify_diff` / `verify_rls` / `verify_iam` / `verify_rbac`) to rule out cross-tenant data leaks, `UPDATE` owner-hijack flaws, and privilege widening.
- If `proofvouch` blocks an edit (`status: "counterexample"` or `"out_of_fragment"`, exit code `2` in `--hook-mode`), do not bypass the hook or delete `@requires`/`@ensures` annotations. Inspect the concrete Z3 counterexample witness (`witness` fields) and fix the underlying bug or narrow the policy before retrying.
