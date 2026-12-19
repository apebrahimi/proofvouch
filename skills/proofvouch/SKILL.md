---
name: proofvouch
description: Local offline Z3 SMT formal verification gate for TypeScript/JavaScript and Python pure-function contracts and refactor equivalence, PostgreSQL Row-Level Security (.sql), static IAM policies (.json), and Kubernetes RBAC manifests (.yaml). Use before finalizing refactors, arithmetic/financial logic, SQL migrations, or authorization policies. Requires zero cloud accounts, databases, or network access.
---

# proofvouch

Use `proofvouch` to obtain mathematical proofs (`UNSAT`) or concrete counterexample witnesses (`SAT`) via local Z3 (`QF_LIA` / `QF_UF` / `QF_BV`) before shipping code refactors, PostgreSQL migrations, or static IAM / Kubernetes RBAC configs. Every engine operates 100% locally and offline on files in your workspace.

## Core Verification Workflow

1. **Pure-function refactors in TypeScript/JavaScript or Python**: prove mathematical input-output equivalence across all valid inputs before replacing an existing implementation:
   ```bash
   proofvouch verify-equiv src/billing_old.py src/billing_new.py --json
   ```
   Or via MCP: call `verify_equiv` with `old_code`, `new_code`, and `language` (`"ts"` or `"python"`).

2. **Arithmetic, bounds, and contract verification (`.ts`, `.js`, `.py`)**: annotate pure functions with `@requires` and `@ensures` in JSDoc (`/** ... */`), `//`, `#`, or Python docstrings, then verify division-by-zero safety, TypeScript IEEE-754 `i53` safe-integer bounds (`Number.MAX_SAFE_INTEGER`), branch exhaustiveness, and postconditions:
   ```bash
   proofvouch verify src/pricing.ts --json
   ```
   See [references/contracts.md](references/contracts.md) for the exact EBNF contract grammar (`Math.trunc(a / b)` vs `a // b`).

3. **Local PostgreSQL SQL & RLS migrations (`.sql`)**: prove cross-tenant isolation across `SELECT`, `INSERT`, `UPDATE`, and `DELETE`, Kleene 3-valued `NULL` handling, and `WITH CHECK` tenant-reassignment resistance without running a database server:
   ```bash
   proofvouch verify-rls migrations/001_rls.sql --json
   ```
   See [references/rls.md](references/rls.md) for PostgreSQL RLS lowering semantics and common bugs.

4. **Offline static IAM `.json` and Kubernetes RBAC `.yaml` audits & PR regression diffs**:
   ```bash
   proofvouch verify-iam infra/iam-policy.json --json
   proofvouch verify-rbac infra/rbac.yaml --json
   proofvouch verify --diff --json
   ```
   See [references/iam-rbac.md](references/iam-rbac.md) for 6-layer IAM and `evaluation_helpers.go` RBAC rules.

## Interpreting Verdicts and Exit Codes

- `status: "proved"` (exit `0`): every SMT obligation within the supported fragment returned `UNSAT`.
- `status: "passthrough"` (exit `0`): file contains no target obligations (sub-5ms fast path).
- `status: "counterexample"` (exit `1`, or exit `2` with `--hook-mode`): Z3 synthesized and in-process IR validation confirmed a concrete input/row/request witness violating a safety property.
- `status: "out_of_fragment"` or `"error"` (exit `2`): unsupported construct (such as dynamic SQL `DO $$`, floats, unbounded loops) or solver fault. Fails closed in `--hook-mode`.

## Remedying Counterexamples

Never delete `@requires`/`@ensures` contracts or weaken policies to silence a finding. Inspect `findings[].witness` and follow [references/remediation.md](references/remediation.md).
