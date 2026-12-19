# PostgreSQL Row-Level Security (RLS) Verification Fragment

`proofvouch` verifies standard PostgreSQL `.sql` schema and migration files locally without connecting to PostgreSQL or Supabase. Standard PostgreSQL session expressions (`current_setting('app.tenant_id', true)::uuid`, `current_user`) and Supabase helpers (`auth.uid()`, `auth.role()`, `auth.jwt() ->> 'org_id'`) are both lowered natively.

## Kleene 3-Valued Logic and `PERMISSIVE` vs `RESTRICTIVE`

- Every nullable column and nullable session claim is modeled as a pair `(val, is_null)` under Kleene 3-valued logic (`TRUE`, `FALSE`, `UNKNOWN`).
- An SQL policy predicate authorizes a row only when its 3-valued truth expression evaluates to `TRUE` (`val == true && !is_null`). Consequently, `owner_id != banned_uid` or `NOT (is_private)` evaluates to `UNKNOWN` when the column is `NULL`, whereas careless `COALESCE(tenant_id, caller_tid) = caller_tid` leaks `NULL`-tenant rows (`RLS_NULL_TENANT_BYPASS`).
- Effective table access for command `cmd` (`SELECT`, `INSERT`, `UPDATE`, `DELETE`) combines policies exactly as PostgreSQL `rowsecurity.c` does:
  `Effective(cmd) = (OR of PERMISSIVE policies for cmd) AND (AND of RESTRICTIVE policies for cmd)`.
  Tables with RLS enabled and zero `PERMISSIVE` policies default-deny all non-bypass callers (`RLS_DEFAULT_DENY_NO_POLICY` informational warning).

## Subqueries, Helper Functions, and `UPDATE` Owner Hijack

- Correlated `EXISTS (SELECT 1 FROM org_members ...)` and `col IN (SELECT ...)` lower via bounded skolem witness rows. When evaluated directly in a policy or inside a `SECURITY INVOKER` SQL function, the inner table's own `SELECT` RLS policies are conjoined automatically; inside a `SECURITY DEFINER` function, inner RLS is bypassed while `RLS_UNREVOKED_SECURITY_DEFINER` checks whether `PUBLIC` / `anon` execution was revoked.
- Mutual or self-referential `SECURITY INVOKER` policy dependencies emit `RLS_INVOKER_RECURSIVE_HELPER` (matching PostgreSQL `infinite recursion detected in policy for relation`).
- **`RLS_UPDATE_OWNER_HIJACK`**: in PostgreSQL `rowsecurity.c`, an `UPDATE tbl SET owner_id = '<victim>'` without a `WHERE` or `RETURNING` clause does not reference existing columns and therefore skips `FOR SELECT` policies completely. If `FOR UPDATE` omits `WITH CHECK` (or sets `WITH CHECK (true)`), an attacker can reassign ownership of their rows into a victim's tenant. Always pair `FOR UPDATE USING (...)` with an explicit `WITH CHECK (owner_id = auth.uid())` (or `FOR ALL USING (...)` without weakening `WITH CHECK`).
