pub mod grammar;
pub mod ir;
pub mod py_frontend;
pub mod ts_frontend;

use std::fs;
use std::path::Path;

use crate::config::VerifyConfig;
use crate::domains::contracts::grammar::ContractLang;
use crate::domains::contracts::ir::{
    verify_functions_equivalence, verify_parsed_functions, ParsedFunction,
};
use crate::domains::contracts::py_frontend::parse_python_functions;
use crate::domains::contracts::ts_frontend::parse_ts_functions;
use crate::output::VerificationEnvelope;
use crate::solver::SolverPool;

pub fn detect_code_lang(path_or_label: &str) -> Option<(ContractLang, bool)> {
    let low = path_or_label.to_ascii_lowercase();
    if low.ends_with(".py") {
        Some((ContractLang::Python, false))
    } else if low.ends_with(".tsx") || low.ends_with(".jsx") {
        Some((ContractLang::TypeScript, true))
    } else if low.ends_with(".ts")
        || low.ends_with(".js")
        || low.ends_with(".mts")
        || low.ends_with(".mjs")
        || low.ends_with(".cts")
        || low.ends_with(".cjs")
    {
        Some((ContractLang::TypeScript, false))
    } else {
        None
    }
}

pub fn parse_functions_for_label(
    file_label: &str,
    source: &str,
    lang: ContractLang,
    is_tsx: bool,
) -> Result<Vec<ParsedFunction>, String> {
    match lang {
        ContractLang::TypeScript => parse_ts_functions(file_label, source, is_tsx),
        ContractLang::Python => parse_python_functions(file_label, source),
    }
}

pub fn verify_contracts_str(
    file_label: &str,
    source: &str,
    lang: ContractLang,
    is_tsx: bool,
    pool: &SolverPool,
    cfg: &VerifyConfig,
) -> VerificationEnvelope {
    match parse_functions_for_label(file_label, source, lang, is_tsx) {
        Ok(fns) => verify_parsed_functions(&fns, pool, cfg),
        Err(err) => VerificationEnvelope::error(
            "CODE_SYNTAX_PARSE_ERROR",
            file_label,
            &err,
            "Fix syntax errors in source file before running contract verification.",
        ),
    }
}

#[allow(clippy::too_many_arguments)]
pub fn verify_equiv_strs(
    file_label: &str,
    old_source: &str,
    new_source: &str,
    lang: ContractLang,
    is_tsx: bool,
    target_fn_name: Option<&str>,
    pool: &SolverPool,
    cfg: &VerifyConfig,
) -> VerificationEnvelope {
    verify_equiv_strs_with_mode(
        file_label,
        old_source,
        new_source,
        lang,
        is_tsx,
        target_fn_name,
        true,
        pool,
        cfg,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn verify_equiv_strs_with_mode(
    file_label: &str,
    old_source: &str,
    new_source: &str,
    lang: ContractLang,
    is_tsx: bool,
    target_fn_name: Option<&str>,
    strict_all_functions: bool,
    pool: &SolverPool,
    cfg: &VerifyConfig,
) -> VerificationEnvelope {
    let old_fns =
        match parse_functions_for_label(&format!("{file_label}@old"), old_source, lang, is_tsx) {
            Ok(f) => f,
            Err(err) => {
                return VerificationEnvelope::error(
                    "CODE_SYNTAX_PARSE_ERROR",
                    file_label,
                    &format!("Baseline syntax error: {err}"),
                    "Fix baseline source syntax.",
                )
            }
        };
    let new_fns = match parse_functions_for_label(file_label, new_source, lang, is_tsx) {
        Ok(f) => f,
        Err(err) => {
            return VerificationEnvelope::error(
                "CODE_SYNTAX_PARSE_ERROR",
                file_label,
                &format!("Refactored syntax error: {err}"),
                "Fix refactored source syntax.",
            )
        }
    };
    verify_functions_equivalence(
        file_label,
        &old_fns,
        &new_fns,
        target_fn_name,
        strict_all_functions,
        pool,
        cfg,
    )
}

pub fn verify_contracts_path(
    path: &Path,
    pool: &SolverPool,
    cfg: &VerifyConfig,
) -> VerificationEnvelope {
    let label = path.display().to_string();
    let Some((lang, is_tsx)) = detect_code_lang(&label) else {
        return VerificationEnvelope::passthrough("Unsupported code extension.");
    };
    match fs::read_to_string(path) {
        Ok(raw) => verify_contracts_str(&label, &raw, lang, is_tsx, pool, cfg),
        Err(err) => VerificationEnvelope::error(
            "IO_READ_ERROR",
            &label,
            &format!("Failed reading source file: {err}"),
            "Ensure file exists and is valid UTF-8.",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::output::ProofStatus;

    #[test]
    fn proves_ts_and_python_contracts_catches_i53_overflow_and_verifies_refactor_equivalence() {
        let cfg = VerifyConfig::default();
        let pool = SolverPool::new(&cfg, 1).unwrap();

        // 1. Safe TypeScript discount calculation within i53 bounds -> PROVED
        let safe_ts = r#"
/**
 * @requires 0 <= price_cents <= 1_000_000_000
 * @requires 0 <= discount_bps <= 10_000
 * @ensures 0 <= result <= price_cents
 */
export function applyDiscount(price_cents: number, discount_bps: number): number {
  const cut = Math.trunc((price_cents * discount_bps) / 10000);
  return price_cents - cut;
}
"#;
        let safe_ts_env = verify_contracts_str(
            "pricing.ts",
            safe_ts,
            ContractLang::TypeScript,
            false,
            &pool,
            &cfg,
        );
        assert_eq!(
            safe_ts_env.status,
            ProofStatus::Proved,
            "{:?}",
            safe_ts_env.findings
        );

        // 2. TypeScript i53 safe-integer overflow caught when price_cents * discount_bps exceeds 2^53 - 1
        let overflow_ts = r#"
/**
 * @requires 0 <= price_cents
 * @requires 0 <= discount_bps <= 10000
 * @ensures result >= 0
 */
export function overflowingDiscount(price_cents: number, discount_bps: number): number {
  return Math.trunc((price_cents * discount_bps) / 10000);
}
"#;
        let ov_env = verify_contracts_str(
            "overflow.ts",
            overflow_ts,
            ContractLang::TypeScript,
            false,
            &pool,
            &cfg,
        );
        assert_eq!(ov_env.status, ProofStatus::Counterexample);
        assert!(
            ov_env
                .findings
                .iter()
                .any(|f| f.id == "TS_UNSAFE_INT_OVERFLOW"),
            "{:?}",
            ov_env.findings
        );

        // 3. Python floor-division vs wrong refactor equivalence proof!
        let old_py = r#"
def split_fee(total_cents: int, ways: int) -> int:
    """
    @requires ways > 0
    """
    if total_cents >= 0:
        return total_cents // ways
    return -((-total_cents) // ways)
"#;
        // Sound refactor to `int(total_cents / ways)` (truncated toward zero) -> PROVED EQUIVALENT!
        let sound_new_py = r#"
def split_fee(total_cents: int, ways: int) -> int:
    """
    @requires ways > 0
    """
    return int(total_cents / ways)
"#;
        let eq_ok = verify_equiv_strs(
            "billing.py",
            old_py,
            sound_new_py,
            ContractLang::Python,
            false,
            Some("split_fee"),
            &pool,
            &cfg,
        );
        assert_eq!(eq_ok.status, ProofStatus::Proved, "{:?}", eq_ok.findings);

        // Unsound refactor to `total_cents // ways` (diverges on negative non-multiples like -1 // 2 == -1 vs 0!)
        let buggy_new_py = r#"
def split_fee(total_cents: int, ways: int) -> int:
    """
    @requires ways > 0
    """
    return total_cents // ways
"#;
        let eq_bad = verify_equiv_strs(
            "billing.py",
            old_py,
            buggy_new_py,
            ContractLang::Python,
            false,
            Some("split_fee"),
            &pool,
            &cfg,
        );
        assert_eq!(eq_bad.status, ProofStatus::Counterexample);
        assert_eq!(eq_bad.findings[0].id, "CODE_EQUIVALENCE_DIVERGENCE");
    }
}
