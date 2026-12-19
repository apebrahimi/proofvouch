use proofvouch::config::VerifyConfig;
use proofvouch::domains::contracts::grammar::ContractLang;
use proofvouch::domains::contracts::{verify_contracts_str, verify_equiv_strs};
use proofvouch::output::ProofStatus;
use proofvouch::solver::SolverPool;

#[test]
fn flat_record_invariants_and_algebraic_refactor_proofs() {
    let cfg = VerifyConfig::default();
    let pool = SolverPool::new(&cfg, 1).unwrap();

    // 1. Flat TypeScript interface record contract
    let ts_record = r#"
interface Order {
  subtotal: number;
  tax: number;
  coupon: number;
}

/**
 * @requires 0 <= order.subtotal <= 10_000_000
 * @requires 0 <= order.tax <= 2_000_000
 * @requires 0 <= order.coupon <= order.subtotal
 * @ensures result >= order.tax
 * @ensures result <= order.subtotal + order.tax
 */
export function computeOrderTotal(order: Order): number {
  const discounted = order.subtotal - order.coupon;
  return discounted + order.tax;
}
"#;
    let env_rec = verify_contracts_str(
        "order.ts",
        ts_record,
        ContractLang::TypeScript,
        false,
        &pool,
        &cfg,
    );
    assert_eq!(
        env_rec.status,
        ProofStatus::Proved,
        "{:?}",
        env_rec.findings
    );

    // 2. Python algebraic refactor equivalence (`min(max(x, lo), hi)` vs `if/elif/else`)
    let py_branchy = r#"
def clamp(x: int, lo: int, hi: int) -> int:
    """
    @requires lo <= hi
    """
    if x < lo:
        return lo
    elif x > hi:
        return hi
    else:
        return x
"#;
    let py_clean = r#"
def clamp(x: int, lo: int, hi: int) -> int:
    """
    @requires lo <= hi
    """
    return min(max(x, lo), hi)
"#;
    let eq_env = verify_equiv_strs(
        "clamp.py",
        py_branchy,
        py_clean,
        ContractLang::Python,
        false,
        Some("clamp"),
        &pool,
        &cfg,
    );
    assert_eq!(eq_env.status, ProofStatus::Proved, "{:?}", eq_env.findings);
}
