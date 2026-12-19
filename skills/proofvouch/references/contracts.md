# TypeScript and Python Contract & Equivalence Fragment

`proofvouch` parses TypeScript/JavaScript via `oxc_parser` and Python via `ruff_python_parser` with zero runtime code execution.

## Annotation Placement and EBNF Grammar

Place `@requires <expr>` and `@ensures <expr>` inside JSDoc (`/** ... */`), leading `//` comments, Python `#` comments, or Python triple-quoted docstrings (`"""..."""`). Inside `@ensures`, `result` refers to the function return value.

Supported contract operators (highest to lowest precedence):
1. Literals (`int`, `true`/`false`/`True`/`False`, `100_000` underscore separators), identifiers, field projections (`obj.field`), `abs(x)`, `min(a, b)`, `max(a, b)`, `Math.trunc(a / b)` (TS/JS), parenthesized `(expr)`.
2. Unary `-x`, `!x`, `not x`.
3. Multiplicative: `*`, `//` (Python floor division), `Math.trunc(a / b)` (TS/JS truncated integer division), `%`. Bare `/` outside `Math.trunc(... / ...)` is rejected with `CONTRACT_AMBIGUOUS_FLOAT_DIV` because `/` produces IEEE-754 floats in both JS and Python 3.
4. Additive: `+`, `-`.
5. Comparisons (including chained comparisons `0 <= result <= limit`): `==`, `===`, `!=`, `!==`, `<`, `<=`, `>`, `>=`.
6. Conjunction: `&&`, `and`.
7. Disjunction: `||`, `or`.
8. Implication (right-associative): `==>`, `=>` (for example `x > 0 ==> result > 0`).

## Exact Division and Integer Semantics

- **Python (`//`, `%`)**: lowers to Euclidean floor division toward `-infinity`, where `%` takes the sign of the divisor (`-1 // 2 == -1`, `-1 % 2 == 1`).
- **TypeScript/JavaScript (`Math.trunc(a / b)`, `a / b | 0`, `%`)**: lowers to truncated division toward `0`, where `%` takes the sign of the dividend (`Math.trunc(-1 / 2) === 0`, `-1 % 2 === -1`).
- **TypeScript `i53` overflow (`TS_UNSAFE_INT_OVERFLOW`)**: under default `ts_int_model = "i53"`, every intermediate arithmetic node (`+`, `-`, `*`) generates a dedicated obligation proving the value stays within `[-9007199254740991, 9007199254740991]` (`Number.MIN_SAFE_INTEGER` .. `Number.MAX_SAFE_INTEGER`).
- **Automatic checks**:
  - `CODE_DIV_BY_ZERO`: proves divisor `!= 0` at every division/modulo site.
  - `CODE_BRANCH_EXHAUSTIVENESS_GAP`: detects TypeScript paths falling off the end of a non-void function (`undefined`) or Python implicit `return None`.
  - `CODE_VACUOUS_PRECONDITION`: checks satisfiability of `AND(@requires)` so contradictory preconditions cannot silently make every `@ensures` vacuously `UNSAT`.
  - `CODE_EQUIVALENCE_DIVERGENCE`: proves `verify-equiv` parity across return values and division-by-zero exception behavior.
