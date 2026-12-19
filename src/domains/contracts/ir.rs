use std::collections::{BTreeMap, BTreeSet};

use crate::config::{TsIntModel, VerifyConfig};
use crate::domains::contracts::grammar::{
    parse_contract_expr, CmpKind, ContractExpr, ContractLang, ExtractedContracts,
};
use crate::output::{
    DomainKind, Finding, ObligationOutcome, ObligationReport, Severity, SourceSpan,
    VerificationEnvelope,
};
use crate::solver::smtlib::{SmtExpr, SmtModel, SmtObligation, SmtSort};
use crate::solver::{SolveVerdict, SolverPool};

pub const JS_MAX_SAFE_INTEGER: i128 = 9_007_199_254_740_991;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParamType {
    Int,
    Bool,
    Array,
    Record(BTreeMap<String, ParamScalar>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParamScalar {
    Int,
    Bool,
}

#[derive(Debug, Clone)]
pub struct FnParam {
    pub name: String,
    pub ty: ParamType,
    pub default: Option<IrExpr>,
}

#[derive(Debug, Clone)]
pub enum IrExpr {
    Int(i128),
    Bool(bool),
    Var(String),
    Field {
        base: String,
        field: String,
    },
    ArrayLen(String),
    UnaryNeg {
        expr: Box<IrExpr>,
        span: SourceSpan,
    },
    Not(Box<IrExpr>),
    Add {
        lhs: Box<IrExpr>,
        rhs: Box<IrExpr>,
        span: SourceSpan,
    },
    Sub {
        lhs: Box<IrExpr>,
        rhs: Box<IrExpr>,
        span: SourceSpan,
    },
    Mul {
        lhs: Box<IrExpr>,
        rhs: Box<IrExpr>,
        span: SourceSpan,
    },
    FloorDiv {
        lhs: Box<IrExpr>,
        rhs: Box<IrExpr>,
        span: SourceSpan,
    },
    FloorMod {
        lhs: Box<IrExpr>,
        rhs: Box<IrExpr>,
        span: SourceSpan,
    },
    TruncDiv {
        lhs: Box<IrExpr>,
        rhs: Box<IrExpr>,
        span: SourceSpan,
    },
    TruncMod {
        lhs: Box<IrExpr>,
        rhs: Box<IrExpr>,
        span: SourceSpan,
    },
    Abs {
        expr: Box<IrExpr>,
        span: SourceSpan,
    },
    Min(Vec<IrExpr>),
    Max(Vec<IrExpr>),
    Cmp {
        op: CmpKind,
        lhs: Box<IrExpr>,
        rhs: Box<IrExpr>,
    },
    And(Box<IrExpr>, Box<IrExpr>),
    Or(Box<IrExpr>, Box<IrExpr>),
    Ite {
        cond: Box<IrExpr>,
        then_e: Box<IrExpr>,
        else_e: Box<IrExpr>,
    },
}

#[derive(Debug, Clone)]
pub enum IrStmt {
    Assign {
        name: String,
        expr: IrExpr,
    },
    If {
        cond: IrExpr,
        then_branch: Vec<IrStmt>,
        else_branch: Vec<IrStmt>,
        span: SourceSpan,
    },
    Return {
        expr: Option<IrExpr>,
        span: SourceSpan,
    },
    Raise {
        span: SourceSpan,
    },
}

#[derive(Debug, Clone)]
pub struct UnsupportedFnReason {
    pub code: &'static str,
    pub message: String,
    pub span: SourceSpan,
}

#[derive(Debug, Clone)]
pub struct ParsedFunction {
    pub name: String,
    pub lang: ContractLang,
    pub params: Vec<FnParam>,
    pub raw_contracts: ExtractedContracts,
    pub body: Result<Vec<IrStmt>, UnsupportedFnReason>,
    pub has_division_or_mod: bool,
    pub has_guarded_branches: bool,
    pub span: SourceSpan,
}

impl ParsedFunction {
    pub fn has_explicit_contracts(&self) -> bool {
        !self.raw_contracts.is_empty()
    }
}

#[derive(Debug, Clone)]
pub enum SymVal {
    Int(SmtExpr),
    Bool(SmtExpr),
}

impl SymVal {
    fn as_int(&self) -> Result<SmtExpr, UnsupportedFnReason> {
        match self {
            Self::Int(e) => Ok(e.clone()),
            Self::Bool(_) => Err(UnsupportedFnReason {
                code: "CODE_UNSUPPORTED_CONSTRUCT",
                message: "Expected integer operand, found boolean".to_string(),
                span: SourceSpan::new("<contract>", 1, 1),
            }),
        }
    }

    fn as_bool(&self) -> Result<SmtExpr, UnsupportedFnReason> {
        match self {
            Self::Bool(e) => Ok(e.clone()),
            Self::Int(e) => {
                // JS/Python truthiness fallback for numeric conditions (`if (x)` == `x != 0`)
                Ok(SmtExpr::ne(e.clone(), SmtExpr::IntLit(0)))
            }
        }
    }
}

struct SymExecOutput {
    returned_guard: SmtExpr,
    thrown_guard: SmtExpr,
    falloff_guard: SmtExpr,
    result_val: Option<SymVal>,
    div_sites: Vec<(SmtExpr, SmtExpr, SourceSpan)>,
    overflow_sites: Vec<(SmtExpr, SmtExpr, SourceSpan)>,
}

struct SymBuilder<'a> {
    lang: ContractLang,
    cfg: &'a VerifyConfig,
    ob: &'a mut SmtObligation,
    param_env: BTreeMap<String, SymVal>,
    record_fields: BTreeMap<(String, String), SymVal>,
    array_lens: BTreeMap<String, SmtExpr>,
    div_sites: Vec<(SmtExpr, SmtExpr, SourceSpan)>,
    overflow_sites: Vec<(SmtExpr, SmtExpr, SourceSpan)>,
}

impl<'a> SymBuilder<'a> {
    fn new(
        func: &ParsedFunction,
        cfg: &'a VerifyConfig,
        ob: &'a mut SmtObligation,
    ) -> Result<Self, UnsupportedFnReason> {
        // Infer any record fields referenced in contracts or body for untyped JS/Py functions.
        let mut inferred_params = func.params.clone();
        infer_param_shapes(func, &mut inferred_params);

        let mut param_env = BTreeMap::new();
        let mut record_fields = BTreeMap::new();
        let mut array_lens = BTreeMap::new();

        for p in &inferred_params {
            match &p.ty {
                ParamType::Int => {
                    let vname = format!("arg__{}", p.name);
                    ob.declare_const(&vname, SmtSort::Int);
                    if func.lang == ContractLang::TypeScript && cfg.ts_int_model == TsIntModel::I53
                    {
                        ob.assert(SmtExpr::Ge(
                            Box::new(SmtExpr::var(&vname)),
                            Box::new(SmtExpr::IntLit(-JS_MAX_SAFE_INTEGER)),
                        ));
                        ob.assert(SmtExpr::Le(
                            Box::new(SmtExpr::var(&vname)),
                            Box::new(SmtExpr::IntLit(JS_MAX_SAFE_INTEGER)),
                        ));
                    }
                    ob.minimize(SmtExpr::Abs(Box::new(SmtExpr::var(&vname))));
                    param_env.insert(p.name.clone(), SymVal::Int(SmtExpr::var(&vname)));
                }
                ParamType::Bool => {
                    let vname = format!("arg__{}", p.name);
                    ob.declare_const(&vname, SmtSort::Bool);
                    param_env.insert(p.name.clone(), SymVal::Bool(SmtExpr::var(&vname)));
                }
                ParamType::Array => {
                    let lname = format!("arg__{}__len", p.name);
                    ob.declare_const(&lname, SmtSort::Int);
                    ob.assert(SmtExpr::Ge(
                        Box::new(SmtExpr::var(&lname)),
                        Box::new(SmtExpr::IntLit(0)),
                    ));
                    if func.lang == ContractLang::TypeScript && cfg.ts_int_model == TsIntModel::I53
                    {
                        ob.assert(SmtExpr::Le(
                            Box::new(SmtExpr::var(&lname)),
                            Box::new(SmtExpr::IntLit(JS_MAX_SAFE_INTEGER)),
                        ));
                    }
                    ob.minimize(SmtExpr::var(&lname));
                    array_lens.insert(p.name.clone(), SmtExpr::var(&lname));
                }
                ParamType::Record(fields) => {
                    for (fname, fkind) in fields {
                        let vname = format!("arg__{}__{fname}", p.name);
                        match fkind {
                            ParamScalar::Int => {
                                ob.declare_const(&vname, SmtSort::Int);
                                if func.lang == ContractLang::TypeScript
                                    && cfg.ts_int_model == TsIntModel::I53
                                {
                                    ob.assert(SmtExpr::Ge(
                                        Box::new(SmtExpr::var(&vname)),
                                        Box::new(SmtExpr::IntLit(-JS_MAX_SAFE_INTEGER)),
                                    ));
                                    ob.assert(SmtExpr::Le(
                                        Box::new(SmtExpr::var(&vname)),
                                        Box::new(SmtExpr::IntLit(JS_MAX_SAFE_INTEGER)),
                                    ));
                                }
                                ob.minimize(SmtExpr::Abs(Box::new(SmtExpr::var(&vname))));
                                record_fields.insert(
                                    (p.name.clone(), fname.clone()),
                                    SymVal::Int(SmtExpr::var(&vname)),
                                );
                            }
                            ParamScalar::Bool => {
                                ob.declare_const(&vname, SmtSort::Bool);
                                record_fields.insert(
                                    (p.name.clone(), fname.clone()),
                                    SymVal::Bool(SmtExpr::var(&vname)),
                                );
                            }
                        }
                    }
                }
            }
        }

        Ok(Self {
            lang: func.lang,
            cfg,
            ob,
            param_env,
            record_fields,
            array_lens,
            div_sites: Vec::new(),
            overflow_sites: Vec::new(),
        })
    }

    fn execute_function(&mut self, stmts: &[IrStmt]) -> Result<SymExecOutput, UnsupportedFnReason> {
        let env = self.param_env.clone();
        self.execute_function_with_env(stmts, env)
    }

    fn execute_function_with_env(
        &mut self,
        stmts: &[IrStmt],
        mut env: BTreeMap<String, SymVal>,
    ) -> Result<SymExecOutput, UnsupportedFnReason> {
        let mut returns: Vec<(SmtExpr, SymVal)> = Vec::new();
        let mut throws: Vec<SmtExpr> = Vec::new();

        let rem_guard = self.exec_block(
            stmts,
            SmtExpr::BoolLit(true),
            &mut env,
            &mut returns,
            &mut throws,
        )?;

        let returned_guard = SmtExpr::or(returns.iter().map(|(g, _)| g.clone()).collect());
        let thrown_guard = SmtExpr::or(throws);

        let result_val = if returns.is_empty() {
            None
        } else {
            let mut iter = returns.into_iter().rev();
            let (_, mut acc) = iter.next().unwrap();
            for (g, val) in iter {
                acc = merge_sym_val(&g, val, acc)?;
            }
            Some(acc)
        };

        Ok(SymExecOutput {
            returned_guard,
            thrown_guard,
            falloff_guard: rem_guard,
            result_val,
            div_sites: self.div_sites.clone(),
            overflow_sites: self.overflow_sites.clone(),
        })
    }

    fn exec_block(
        &mut self,
        stmts: &[IrStmt],
        mut active_guard: SmtExpr,
        env: &mut BTreeMap<String, SymVal>,
        returns: &mut Vec<(SmtExpr, SymVal)>,
        throws: &mut Vec<SmtExpr>,
    ) -> Result<SmtExpr, UnsupportedFnReason> {
        for st in stmts {
            if active_guard == SmtExpr::BoolLit(false) {
                break;
            }
            match st {
                IrStmt::Assign { name, expr } => {
                    let val = self.eval_ir_expr(expr, &active_guard, env)?;
                    env.insert(name.clone(), val);
                }
                IrStmt::Return { expr, span } => {
                    let rval = match expr {
                        Some(e) => self.eval_ir_expr(e, &active_guard, env)?,
                        None => {
                            return Err(UnsupportedFnReason {
                                code: "CODE_UNSUPPORTED_CONSTRUCT",
                                message: "Bare void `return;` in value-returning function is outside pure contract fragment".to_string(),
                                span: span.clone(),
                            });
                        }
                    };
                    returns.push((active_guard, rval));
                    active_guard = SmtExpr::BoolLit(false);
                }
                IrStmt::Raise { .. } => {
                    throws.push(active_guard);
                    active_guard = SmtExpr::BoolLit(false);
                }
                IrStmt::If {
                    cond,
                    then_branch,
                    else_branch,
                    ..
                } => {
                    let c_bool = self.eval_ir_expr(cond, &active_guard, env)?.as_bool()?;
                    let then_guard = SmtExpr::and(vec![active_guard.clone(), c_bool.clone()]);
                    let else_guard = SmtExpr::and(vec![active_guard, SmtExpr::not(c_bool)]);

                    let mut env_then = env.clone();
                    let mut env_else = env.clone();

                    let rem_then =
                        self.exec_block(then_branch, then_guard, &mut env_then, returns, throws)?;
                    let rem_else =
                        self.exec_block(else_branch, else_guard, &mut env_else, returns, throws)?;

                    // Merge live environments along surviving fallthrough paths
                    let all_keys: BTreeSet<String> =
                        env_then.keys().chain(env_else.keys()).cloned().collect();
                    let mut merged_env = BTreeMap::new();
                    for k in all_keys {
                        match (
                            rem_then != SmtExpr::BoolLit(false),
                            rem_else != SmtExpr::BoolLit(false),
                            env_then.get(&k),
                            env_else.get(&k),
                        ) {
                            (true, false, Some(vt), _) => {
                                merged_env.insert(k, vt.clone());
                            }
                            (false, true, _, Some(ve)) => {
                                merged_env.insert(k, ve.clone());
                            }
                            (true, true, Some(vt), Some(ve)) => {
                                merged_env
                                    .insert(k, merge_sym_val(&rem_then, vt.clone(), ve.clone())?);
                            }
                            (_, _, Some(vt), None) => {
                                merged_env.insert(k, vt.clone());
                            }
                            (_, _, None, Some(ve)) => {
                                merged_env.insert(k, ve.clone());
                            }
                            _ => {}
                        }
                    }
                    *env = merged_env;
                    active_guard = SmtExpr::or(vec![rem_then, rem_else]);
                }
            }
        }
        Ok(active_guard)
    }

    fn record_ts_overflow(&mut self, reach: &SmtExpr, val: &SmtExpr, span: &SourceSpan) {
        if self.lang == ContractLang::TypeScript && self.cfg.ts_int_model == TsIntModel::I53 {
            self.overflow_sites
                .push((reach.clone(), val.clone(), span.clone()));
        }
    }

    fn eval_ir_expr(
        &mut self,
        expr: &IrExpr,
        reach: &SmtExpr,
        env: &BTreeMap<String, SymVal>,
    ) -> Result<SymVal, UnsupportedFnReason> {
        match expr {
            IrExpr::Int(n) => Ok(SymVal::Int(SmtExpr::IntLit(*n))),
            IrExpr::Bool(b) => Ok(SymVal::Bool(SmtExpr::BoolLit(*b))),
            IrExpr::Var(name) => env.get(name).cloned().ok_or_else(|| UnsupportedFnReason {
                code: "CODE_UNSUPPORTED_CONSTRUCT",
                message: format!("Reference to unresolved or external variable '{name}'"),
                span: SourceSpan::new("<contract>", 1, 1),
            }),
            IrExpr::Field { base, field } => {
                if field == "length" {
                    if let Some(le) = self.array_lens.get(base) {
                        return Ok(SymVal::Int(le.clone()));
                    }
                }
                self.record_fields
                    .get(&(base.clone(), field.clone()))
                    .cloned()
                    .ok_or_else(|| UnsupportedFnReason {
                        code: "CODE_UNSUPPORTED_CONSTRUCT",
                        message: format!("Unresolved object property '{base}.{field}'"),
                        span: SourceSpan::new("<contract>", 1, 1),
                    })
            }
            IrExpr::ArrayLen(arr) => self
                .array_lens
                .get(arr)
                .cloned()
                .map(SymVal::Int)
                .ok_or_else(|| UnsupportedFnReason {
                    code: "CODE_UNSUPPORTED_CONSTRUCT",
                    message: format!("len() / .length target '{arr}' is not an array parameter"),
                    span: SourceSpan::new("<contract>", 1, 1),
                }),
            IrExpr::UnaryNeg { expr: inner, span } => {
                let v = self.eval_ir_expr(inner, reach, env)?.as_int()?;
                let res = SmtExpr::Neg(Box::new(v));
                self.record_ts_overflow(reach, &res, span);
                Ok(SymVal::Int(res))
            }
            IrExpr::Not(inner) => {
                let b = self.eval_ir_expr(inner, reach, env)?.as_bool()?;
                Ok(SymVal::Bool(SmtExpr::not(b)))
            }
            IrExpr::Add { lhs, rhs, span } => {
                let a = self.eval_ir_expr(lhs, reach, env)?.as_int()?;
                let b = self.eval_ir_expr(rhs, reach, env)?.as_int()?;
                let res = SmtExpr::Add(vec![a, b]);
                self.record_ts_overflow(reach, &res, span);
                Ok(SymVal::Int(res))
            }
            IrExpr::Sub { lhs, rhs, span } => {
                let a = self.eval_ir_expr(lhs, reach, env)?.as_int()?;
                let b = self.eval_ir_expr(rhs, reach, env)?.as_int()?;
                let res = SmtExpr::Sub(Box::new(a), Box::new(b));
                self.record_ts_overflow(reach, &res, span);
                Ok(SymVal::Int(res))
            }
            IrExpr::Mul { lhs, rhs, span } => {
                let a = self.eval_ir_expr(lhs, reach, env)?.as_int()?;
                let b = self.eval_ir_expr(rhs, reach, env)?.as_int()?;
                let res = SmtExpr::Mul(vec![a, b]);
                self.record_ts_overflow(reach, &res, span);
                Ok(SymVal::Int(res))
            }
            IrExpr::FloorDiv { lhs, rhs, span } => {
                let a = self.eval_ir_expr(lhs, reach, env)?.as_int()?;
                let b = self.eval_ir_expr(rhs, reach, env)?.as_int()?;
                self.div_sites
                    .push((reach.clone(), b.clone(), span.clone()));
                let res = SmtExpr::py_floor_div(a, b);
                self.record_ts_overflow(reach, &res, span);
                Ok(SymVal::Int(res))
            }
            IrExpr::FloorMod { lhs, rhs, span } => {
                let a = self.eval_ir_expr(lhs, reach, env)?.as_int()?;
                let b = self.eval_ir_expr(rhs, reach, env)?.as_int()?;
                self.div_sites
                    .push((reach.clone(), b.clone(), span.clone()));
                Ok(SymVal::Int(SmtExpr::py_floor_mod(a, b)))
            }
            IrExpr::TruncDiv { lhs, rhs, span } => {
                let a = self.eval_ir_expr(lhs, reach, env)?.as_int()?;
                let b = self.eval_ir_expr(rhs, reach, env)?.as_int()?;
                self.div_sites
                    .push((reach.clone(), b.clone(), span.clone()));
                let res = SmtExpr::ts_trunc_div(a, b);
                self.record_ts_overflow(reach, &res, span);
                Ok(SymVal::Int(res))
            }
            IrExpr::TruncMod { lhs, rhs, span } => {
                let a = self.eval_ir_expr(lhs, reach, env)?.as_int()?;
                let b = self.eval_ir_expr(rhs, reach, env)?.as_int()?;
                self.div_sites
                    .push((reach.clone(), b.clone(), span.clone()));
                Ok(SymVal::Int(SmtExpr::ts_trunc_mod(a, b)))
            }
            IrExpr::Abs { expr: inner, span } => {
                let v = self.eval_ir_expr(inner, reach, env)?.as_int()?;
                let res = SmtExpr::Abs(Box::new(v));
                self.record_ts_overflow(reach, &res, span);
                Ok(SymVal::Int(res))
            }
            IrExpr::Min(items) | IrExpr::Max(items) => {
                let is_min = matches!(expr, IrExpr::Min(_));
                if items.is_empty() {
                    return Err(UnsupportedFnReason {
                        code: "CODE_UNSUPPORTED_CONSTRUCT",
                        message: "min/max called with zero arguments".to_string(),
                        span: SourceSpan::new("<contract>", 1, 1),
                    });
                }
                let mut acc = self.eval_ir_expr(&items[0], reach, env)?.as_int()?;
                for item in &items[1..] {
                    let cur = self.eval_ir_expr(item, reach, env)?.as_int()?;
                    let cond = if is_min {
                        SmtExpr::Le(Box::new(acc.clone()), Box::new(cur.clone()))
                    } else {
                        SmtExpr::Ge(Box::new(acc.clone()), Box::new(cur.clone()))
                    };
                    acc = SmtExpr::ite(cond, acc, cur);
                }
                Ok(SymVal::Int(acc))
            }
            IrExpr::Cmp { op, lhs, rhs } => {
                let lv = self.eval_ir_expr(lhs, reach, env)?;
                let rv = self.eval_ir_expr(rhs, reach, env)?;
                match (lv, rv) {
                    (SymVal::Bool(a), SymVal::Bool(b)) => match op {
                        CmpKind::Eq => Ok(SymVal::Bool(SmtExpr::eq(a, b))),
                        CmpKind::Ne => Ok(SymVal::Bool(SmtExpr::ne(a, b))),
                        _ => Err(UnsupportedFnReason {
                            code: "CODE_UNSUPPORTED_CONSTRUCT",
                            message: "Ordering comparison on boolean values".to_string(),
                            span: SourceSpan::new("<contract>", 1, 1),
                        }),
                    },
                    (a, b) => {
                        let ia = a.as_int()?;
                        let ib = b.as_int()?;
                        let cmp = match op {
                            CmpKind::Eq => SmtExpr::eq(ia, ib),
                            CmpKind::Ne => SmtExpr::ne(ia, ib),
                            CmpKind::Lt => SmtExpr::Lt(Box::new(ia), Box::new(ib)),
                            CmpKind::Le => SmtExpr::Le(Box::new(ia), Box::new(ib)),
                            CmpKind::Gt => SmtExpr::Gt(Box::new(ia), Box::new(ib)),
                            CmpKind::Ge => SmtExpr::Ge(Box::new(ia), Box::new(ib)),
                        };
                        Ok(SymVal::Bool(cmp))
                    }
                }
            }
            IrExpr::And(a, b) => {
                let la = self.eval_ir_expr(a, reach, env)?.as_bool()?;
                let rhs_reach = SmtExpr::and(vec![reach.clone(), la.clone()]);
                let rb = self.eval_ir_expr(b, &rhs_reach, env)?.as_bool()?;
                Ok(SymVal::Bool(SmtExpr::and(vec![la, rb])))
            }
            IrExpr::Or(a, b) => {
                let la = self.eval_ir_expr(a, reach, env)?.as_bool()?;
                let rhs_reach = SmtExpr::and(vec![reach.clone(), SmtExpr::not(la.clone())]);
                let rb = self.eval_ir_expr(b, &rhs_reach, env)?.as_bool()?;
                Ok(SymVal::Bool(SmtExpr::or(vec![la, rb])))
            }
            IrExpr::Ite {
                cond,
                then_e,
                else_e,
            } => {
                let c = self.eval_ir_expr(cond, reach, env)?.as_bool()?;
                let rt = SmtExpr::and(vec![reach.clone(), c.clone()]);
                let re = SmtExpr::and(vec![reach.clone(), SmtExpr::not(c.clone())]);
                let tv = self.eval_ir_expr(then_e, &rt, env)?;
                let ev = self.eval_ir_expr(else_e, &re, env)?;
                merge_sym_val(&c, tv, ev)
            }
        }
    }

    fn lower_contract_expr(
        &self,
        ce: &ContractExpr,
        result_opt: Option<&SymVal>,
    ) -> Result<SymVal, UnsupportedFnReason> {
        match ce {
            ContractExpr::Bool(b) => Ok(SymVal::Bool(SmtExpr::BoolLit(*b))),
            ContractExpr::Int(i) => Ok(SymVal::Int(SmtExpr::IntLit(*i))),
            ContractExpr::Result => result_opt.cloned().ok_or_else(|| UnsupportedFnReason {
                code: "CODE_CONTRACT_PARSE_ERROR",
                message:
                    "'result' cannot be used in @requires or on a function without return value"
                        .to_string(),
                span: SourceSpan::new("<contract>", 1, 1),
            }),
            ContractExpr::Path(segs) => match segs.as_slice() {
                [single] => {
                    self.param_env
                        .get(single)
                        .cloned()
                        .ok_or_else(|| UnsupportedFnReason {
                            code: "CODE_CONTRACT_PARSE_ERROR",
                            message: format!("Unknown parameter '{single}' in contract"),
                            span: SourceSpan::new("<contract>", 1, 1),
                        })
                }
                [base, field] if field == "length" && self.array_lens.contains_key(base) => {
                    Ok(SymVal::Int(self.array_lens[base].clone()))
                }
                [base, field] => self
                    .record_fields
                    .get(&(base.clone(), field.clone()))
                    .cloned()
                    .ok_or_else(|| UnsupportedFnReason {
                        code: "CODE_CONTRACT_PARSE_ERROR",
                        message: format!(
                            "Unknown record parameter field '{base}.{field}' in contract"
                        ),
                        span: SourceSpan::new("<contract>", 1, 1),
                    }),
                _ => Err(UnsupportedFnReason {
                    code: "CODE_UNSUPPORTED_CONSTRUCT",
                    message: format!(
                        "Nested field path '{}' exceeds flat record v0.1 fragment",
                        segs.join(".")
                    ),
                    span: SourceSpan::new("<contract>", 1, 1),
                }),
            },
            ContractExpr::UnaryNeg(e) => {
                let v = self.lower_contract_expr(e, result_opt)?.as_int()?;
                Ok(SymVal::Int(SmtExpr::Neg(Box::new(v))))
            }
            ContractExpr::Not(e) => {
                let b = self.lower_contract_expr(e, result_opt)?.as_bool()?;
                Ok(SymVal::Bool(SmtExpr::not(b)))
            }
            ContractExpr::Add(a, b) => {
                let la = self.lower_contract_expr(a, result_opt)?.as_int()?;
                let rb = self.lower_contract_expr(b, result_opt)?.as_int()?;
                Ok(SymVal::Int(SmtExpr::Add(vec![la, rb])))
            }
            ContractExpr::Sub(a, b) => {
                let la = self.lower_contract_expr(a, result_opt)?.as_int()?;
                let rb = self.lower_contract_expr(b, result_opt)?.as_int()?;
                Ok(SymVal::Int(SmtExpr::Sub(Box::new(la), Box::new(rb))))
            }
            ContractExpr::Mul(a, b) => {
                let la = self.lower_contract_expr(a, result_opt)?.as_int()?;
                let rb = self.lower_contract_expr(b, result_opt)?.as_int()?;
                Ok(SymVal::Int(SmtExpr::Mul(vec![la, rb])))
            }
            ContractExpr::FloorDiv(a, b) => {
                let la = self.lower_contract_expr(a, result_opt)?.as_int()?;
                let rb = self.lower_contract_expr(b, result_opt)?.as_int()?;
                Ok(SymVal::Int(SmtExpr::py_floor_div(la, rb)))
            }
            ContractExpr::FloorMod(a, b) => {
                let la = self.lower_contract_expr(a, result_opt)?.as_int()?;
                let rb = self.lower_contract_expr(b, result_opt)?.as_int()?;
                Ok(SymVal::Int(SmtExpr::py_floor_mod(la, rb)))
            }
            ContractExpr::TruncDiv(a, b) => {
                let la = self.lower_contract_expr(a, result_opt)?.as_int()?;
                let rb = self.lower_contract_expr(b, result_opt)?.as_int()?;
                Ok(SymVal::Int(SmtExpr::ts_trunc_div(la, rb)))
            }
            ContractExpr::TruncMod(a, b) => {
                let la = self.lower_contract_expr(a, result_opt)?.as_int()?;
                let rb = self.lower_contract_expr(b, result_opt)?.as_int()?;
                Ok(SymVal::Int(SmtExpr::ts_trunc_mod(la, rb)))
            }
            ContractExpr::Cmp(op, a, b) => {
                let lv = self.lower_contract_expr(a, result_opt)?;
                let rv = self.lower_contract_expr(b, result_opt)?;
                match (lv, rv) {
                    (SymVal::Bool(x), SymVal::Bool(y)) => match op {
                        CmpKind::Eq => Ok(SymVal::Bool(SmtExpr::eq(x, y))),
                        CmpKind::Ne => Ok(SymVal::Bool(SmtExpr::ne(x, y))),
                        _ => Err(UnsupportedFnReason {
                            code: "CODE_CONTRACT_PARSE_ERROR",
                            message: "Ordering operator on boolean in contract".to_string(),
                            span: SourceSpan::new("<contract>", 1, 1),
                        }),
                    },
                    (x, y) => {
                        let ix = x.as_int()?;
                        let iy = y.as_int()?;
                        let e = match op {
                            CmpKind::Eq => SmtExpr::eq(ix, iy),
                            CmpKind::Ne => SmtExpr::ne(ix, iy),
                            CmpKind::Lt => SmtExpr::Lt(Box::new(ix), Box::new(iy)),
                            CmpKind::Le => SmtExpr::Le(Box::new(ix), Box::new(iy)),
                            CmpKind::Gt => SmtExpr::Gt(Box::new(ix), Box::new(iy)),
                            CmpKind::Ge => SmtExpr::Ge(Box::new(ix), Box::new(iy)),
                        };
                        Ok(SymVal::Bool(e))
                    }
                }
            }
            ContractExpr::And(a, b) => {
                let la = self.lower_contract_expr(a, result_opt)?.as_bool()?;
                let rb = self.lower_contract_expr(b, result_opt)?.as_bool()?;
                Ok(SymVal::Bool(SmtExpr::and(vec![la, rb])))
            }
            ContractExpr::Or(a, b) => {
                let la = self.lower_contract_expr(a, result_opt)?.as_bool()?;
                let rb = self.lower_contract_expr(b, result_opt)?.as_bool()?;
                Ok(SymVal::Bool(SmtExpr::or(vec![la, rb])))
            }
            ContractExpr::Implies(a, b) => {
                let la = self.lower_contract_expr(a, result_opt)?.as_bool()?;
                let rb = self.lower_contract_expr(b, result_opt)?.as_bool()?;
                Ok(SymVal::Bool(SmtExpr::implies(la, rb)))
            }
            ContractExpr::Iff(a, b) => {
                let la = self.lower_contract_expr(a, result_opt)?.as_bool()?;
                let rb = self.lower_contract_expr(b, result_opt)?.as_bool()?;
                Ok(SymVal::Bool(SmtExpr::Iff(Box::new(la), Box::new(rb))))
            }
            ContractExpr::Cond {
                cond,
                then_br,
                else_br,
            } => {
                let c = self.lower_contract_expr(cond, result_opt)?.as_bool()?;
                let tv = self.lower_contract_expr(then_br, result_opt)?;
                let ev = self.lower_contract_expr(else_br, result_opt)?;
                merge_sym_val(&c, tv, ev)
            }
            ContractExpr::Builtin { name, args } => match name.as_str() {
                "len" if args.len() == 1 => {
                    if let ContractExpr::Path(segs) = &args[0] {
                        if segs.len() == 1 {
                            if let Some(le) = self.array_lens.get(&segs[0]) {
                                return Ok(SymVal::Int(le.clone()));
                            }
                        }
                    }
                    Err(UnsupportedFnReason {
                        code: "CODE_CONTRACT_PARSE_ERROR",
                        message: "len(...) argument must be an array/sequence parameter"
                            .to_string(),
                        span: SourceSpan::new("<contract>", 1, 1),
                    })
                }
                "abs" if args.len() == 1 => {
                    let v = self.lower_contract_expr(&args[0], result_opt)?.as_int()?;
                    Ok(SymVal::Int(SmtExpr::Abs(Box::new(v))))
                }
                "min" | "max" if !args.is_empty() => {
                    let is_min = name == "min";
                    let mut acc = self.lower_contract_expr(&args[0], result_opt)?.as_int()?;
                    for a in &args[1..] {
                        let cur = self.lower_contract_expr(a, result_opt)?.as_int()?;
                        let c = if is_min {
                            SmtExpr::Le(Box::new(acc.clone()), Box::new(cur.clone()))
                        } else {
                            SmtExpr::Ge(Box::new(acc.clone()), Box::new(cur.clone()))
                        };
                        acc = SmtExpr::ite(c, acc, cur);
                    }
                    Ok(SymVal::Int(acc))
                }
                _ => Err(UnsupportedFnReason {
                    code: "CODE_CONTRACT_PARSE_ERROR",
                    message: format!("Invalid arity or builtin '{name}' in contract"),
                    span: SourceSpan::new("<contract>", 1, 1),
                }),
            },
        }
    }

    fn decode_witness(
        &self,
        model: &SmtModel,
        extra_vars: &[(&str, &str)],
    ) -> BTreeMap<String, serde_json::Value> {
        let mut out = BTreeMap::new();
        for p in self.param_env.keys() {
            let k = format!("arg__{p}");
            if let Some(v) = model.get(&k) {
                out.insert(p.clone(), v.to_json_value());
            }
        }
        for (base, le_var) in &self.array_lens {
            if let SmtExpr::Var(vn) = le_var {
                if let Some(v) = model.get(vn) {
                    out.insert(format!("{base}.length"), v.to_json_value());
                }
            }
        }
        for (base, field) in self.record_fields.keys() {
            let k = format!("arg__{base}__{field}");
            if let Some(v) = model.get(&k) {
                out.insert(format!("{base}.{field}"), v.to_json_value());
            }
        }
        for &(smt_var, label) in extra_vars {
            if let Some(v) = model.get(smt_var) {
                out.insert(label.to_string(), v.to_json_value());
            }
        }
        out
    }
}

fn merge_sym_val(
    cond: &SmtExpr,
    then_v: SymVal,
    else_v: SymVal,
) -> Result<SymVal, UnsupportedFnReason> {
    match (then_v, else_v) {
        (SymVal::Int(a), SymVal::Int(b)) => Ok(SymVal::Int(SmtExpr::ite(cond.clone(), a, b))),
        (SymVal::Bool(a), SymVal::Bool(b)) => Ok(SymVal::Bool(SmtExpr::ite(cond.clone(), a, b))),
        _ => Err(UnsupportedFnReason {
            code: "CODE_UNSUPPORTED_CONSTRUCT",
            message: "Dynamic union type (mixing integer and boolean return/branch values) is outside decidable fragment".to_string(),
            span: SourceSpan::new("<contract>", 1, 1),
        }),
    }
}

/// Scans body IR + contracts to promote untyped JS/Python parameters used as
/// `arr.length` / `len(arr)` to `ParamType::Array` and `obj.field` to `ParamType::Record`.
fn infer_param_shapes(func: &ParsedFunction, params: &mut [FnParam]) {
    let mut array_names = BTreeSet::new();
    let mut record_map: BTreeMap<String, BTreeMap<String, ParamScalar>> = BTreeMap::new();

    if let Ok(stmts) = &func.body {
        for s in stmts {
            scan_stmt_shapes(s, &mut array_names, &mut record_map);
        }
    }
    for raw in func
        .raw_contracts
        .requires
        .iter()
        .chain(func.raw_contracts.ensures.iter())
        .chain(func.raw_contracts.invariants.iter())
    {
        if let Ok(ce) = parse_contract_expr(raw, func.lang) {
            scan_contract_shapes(&ce, &mut array_names, &mut record_map);
        }
    }

    for p in params.iter_mut() {
        if array_names.contains(&p.name) {
            p.ty = ParamType::Array;
        } else if let Some(fields) = record_map.remove(&p.name) {
            if let ParamType::Record(existing) = &mut p.ty {
                for (k, v) in fields {
                    existing.entry(k).or_insert(v);
                }
            } else {
                p.ty = ParamType::Record(fields);
            }
        }
    }
}

fn scan_stmt_shapes(
    st: &IrStmt,
    arrays: &mut BTreeSet<String>,
    records: &mut BTreeMap<String, BTreeMap<String, ParamScalar>>,
) {
    match st {
        IrStmt::Assign { expr, .. } => scan_expr_shapes(expr, arrays, records),
        IrStmt::Return {
            expr: Some(expr), ..
        } => scan_expr_shapes(expr, arrays, records),
        IrStmt::If {
            cond,
            then_branch,
            else_branch,
            ..
        } => {
            scan_expr_shapes(cond, arrays, records);
            for s in then_branch {
                scan_stmt_shapes(s, arrays, records);
            }
            for s in else_branch {
                scan_stmt_shapes(s, arrays, records);
            }
        }
        _ => {}
    }
}

fn scan_expr_shapes(
    e: &IrExpr,
    arrays: &mut BTreeSet<String>,
    records: &mut BTreeMap<String, BTreeMap<String, ParamScalar>>,
) {
    match e {
        IrExpr::ArrayLen(a) => {
            arrays.insert(a.clone());
        }
        IrExpr::Field { base, field } => {
            if field == "length" {
                arrays.insert(base.clone());
            } else {
                records
                    .entry(base.clone())
                    .or_default()
                    .entry(field.clone())
                    .or_insert(ParamScalar::Int);
            }
        }
        IrExpr::UnaryNeg { expr: inner, .. }
        | IrExpr::Not(inner)
        | IrExpr::Abs { expr: inner, .. } => scan_expr_shapes(inner, arrays, records),
        IrExpr::Add { lhs, rhs, .. }
        | IrExpr::Sub { lhs, rhs, .. }
        | IrExpr::Mul { lhs, rhs, .. }
        | IrExpr::FloorDiv { lhs, rhs, .. }
        | IrExpr::FloorMod { lhs, rhs, .. }
        | IrExpr::TruncDiv { lhs, rhs, .. }
        | IrExpr::TruncMod { lhs, rhs, .. }
        | IrExpr::Cmp { lhs, rhs, .. }
        | IrExpr::And(lhs, rhs)
        | IrExpr::Or(lhs, rhs) => {
            scan_expr_shapes(lhs, arrays, records);
            scan_expr_shapes(rhs, arrays, records);
        }
        IrExpr::Min(xs) | IrExpr::Max(xs) => {
            for x in xs {
                scan_expr_shapes(x, arrays, records);
            }
        }
        IrExpr::Ite {
            cond,
            then_e,
            else_e,
        } => {
            scan_expr_shapes(cond, arrays, records);
            scan_expr_shapes(then_e, arrays, records);
            scan_expr_shapes(else_e, arrays, records);
        }
        _ => {}
    }
}

fn scan_contract_shapes(
    ce: &ContractExpr,
    arrays: &mut BTreeSet<String>,
    records: &mut BTreeMap<String, BTreeMap<String, ParamScalar>>,
) {
    match ce {
        ContractExpr::Path(segs) => {
            if segs.len() == 2 {
                if segs[1] == "length" {
                    arrays.insert(segs[0].clone());
                } else {
                    records
                        .entry(segs[0].clone())
                        .or_default()
                        .entry(segs[1].clone())
                        .or_insert(ParamScalar::Int);
                }
            }
        }
        ContractExpr::Builtin { name, args } => {
            if name == "len" && args.len() == 1 {
                if let ContractExpr::Path(segs) = &args[0] {
                    if segs.len() == 1 {
                        arrays.insert(segs[0].clone());
                    }
                }
            }
            for a in args {
                scan_contract_shapes(a, arrays, records);
            }
        }
        ContractExpr::UnaryNeg(e) | ContractExpr::Not(e) => {
            scan_contract_shapes(e, arrays, records)
        }
        ContractExpr::Add(a, b)
        | ContractExpr::Sub(a, b)
        | ContractExpr::Mul(a, b)
        | ContractExpr::FloorDiv(a, b)
        | ContractExpr::FloorMod(a, b)
        | ContractExpr::TruncDiv(a, b)
        | ContractExpr::TruncMod(a, b)
        | ContractExpr::Cmp(_, a, b)
        | ContractExpr::And(a, b)
        | ContractExpr::Or(a, b)
        | ContractExpr::Implies(a, b)
        | ContractExpr::Iff(a, b) => {
            scan_contract_shapes(a, arrays, records);
            scan_contract_shapes(b, arrays, records);
        }
        ContractExpr::Cond {
            cond,
            then_br,
            else_br,
        } => {
            scan_contract_shapes(cond, arrays, records);
            scan_contract_shapes(then_br, arrays, records);
            scan_contract_shapes(else_br, arrays, records);
        }
        _ => {}
    }
}

pub fn verify_parsed_functions(
    functions: &[ParsedFunction],
    pool: &SolverPool,
    cfg: &VerifyConfig,
) -> VerificationEnvelope {
    let mut findings = Vec::new();
    let mut obligations = Vec::new();
    let mut verified_any = false;

    for func in functions {
        let has_loop_inv = matches!(
            &func.body,
            Err(r) if r.code == "CODE_LOOP_INVARIANT_V02"
        );
        let should_verify = func.has_explicit_contracts()
            || has_loop_inv
            || (func.body.is_ok() && (func.has_division_or_mod || func.has_guarded_branches));
        if !should_verify {
            continue;
        }
        verified_any = true;
        verify_single_function(func, pool, cfg, &mut findings, &mut obligations);
    }

    if !verified_any && findings.is_empty() {
        return VerificationEnvelope::passthrough(
            "No contract annotations or pure safety obligations found in source file.",
        );
    }

    VerificationEnvelope::from_parts(findings, obligations)
}

fn verify_single_function(
    func: &ParsedFunction,
    pool: &SolverPool,
    cfg: &VerifyConfig,
    findings: &mut Vec<Finding>,
    obligations: &mut Vec<ObligationReport>,
) {
    let stmts = match &func.body {
        Ok(s) => s,
        Err(reason) => {
            record_fn_oof(func, reason, cfg, findings, obligations);
            return;
        }
    };

    // Parse all @requires, @ensures, @invariant clauses first
    let mut req_asts = Vec::new();
    let mut ens_asts = Vec::new();
    for r in &func.raw_contracts.requires {
        match parse_contract_expr(r, func.lang) {
            Ok(ast) => req_asts.push(ast),
            Err(e) => {
                record_fn_oof(
                    func,
                    &UnsupportedFnReason {
                        code: e.code,
                        message: e.message,
                        span: func.span.clone(),
                    },
                    cfg,
                    findings,
                    obligations,
                );
                return;
            }
        }
    }
    for inv in &func.raw_contracts.invariants {
        match parse_contract_expr(inv, func.lang) {
            Ok(ast) => {
                req_asts.push(ast.clone());
                ens_asts.push((format!("@invariant {inv}"), ast));
            }
            Err(e) => {
                record_fn_oof(
                    func,
                    &UnsupportedFnReason {
                        code: e.code,
                        message: e.message,
                        span: func.span.clone(),
                    },
                    cfg,
                    findings,
                    obligations,
                );
                return;
            }
        }
    }
    for e_str in &func.raw_contracts.ensures {
        match parse_contract_expr(e_str, func.lang) {
            Ok(ast) => ens_asts.push((e_str.clone(), ast)),
            Err(e) => {
                record_fn_oof(
                    func,
                    &UnsupportedFnReason {
                        code: e.code,
                        message: e.message,
                        span: func.span.clone(),
                    },
                    cfg,
                    findings,
                    obligations,
                );
                return;
            }
        }
    }

    // Build canonical symbolic execution trace to discover all safety/postcondition obligations
    let mut probe_ob = SmtObligation::new(format!("probe_{}", func.name));
    let exec_info = {
        let mut builder = match SymBuilder::new(func, cfg, &mut probe_ob) {
            Ok(b) => b,
            Err(reason) => {
                record_fn_oof(func, &reason, cfg, findings, obligations);
                return;
            }
        };
        match builder.execute_function(stmts) {
            Ok(out) => out,
            Err(reason) => {
                record_fn_oof(func, &reason, cfg, findings, obligations);
                return;
            }
        }
    };

    // Check 0: Vacuous `@requires` check (contradictory preconditions)
    if !req_asts.is_empty() && !cfg.is_rule_ignored("CODE_VACUOUS_PRECONDITION") {
        let mut ob = SmtObligation::new(format!("vacuous_pre_{}", func.name));
        if let Ok(builder) = SymBuilder::new(func, cfg, &mut ob) {
            let mut pre_conj = Vec::new();
            let mut ok = true;
            for r in &req_asts {
                match builder
                    .lower_contract_expr(r, None)
                    .and_then(|v| v.as_bool())
                {
                    Ok(b) => pre_conj.push(b),
                    Err(reason) => {
                        record_fn_oof(func, &reason, cfg, findings, obligations);
                        ok = false;
                        break;
                    }
                }
            }
            if !ok {
                return;
            }
            builder.ob.assert(SmtExpr::and(pre_conj));
            if let SolveVerdict::Unsat { smt2_sha256, .. } = pool.solve(builder.ob, cfg) {
                findings.push(Finding {
                    id: "CODE_VACUOUS_PRECONDITION".to_string(),
                    domain: DomainKind::Contracts,
                    severity: Severity::Warn,
                    title: format!(
                        "Preconditions (@requires) on function '{}' are mutually contradictory (UNSAT), making postconditions vacuously true",
                        func.name
                    ),
                    span: func.span.clone(),
                    witness: None,
                    smt2_sha256: Some(smt2_sha256),
                    remediation: "Relax contradictory `@requires` bounds so at least one valid input exists.".to_string(),
                });
            }
        }
    }

    // Check 1: Division / Modulo by Zero (`CODE_DIV_BY_ZERO`)
    if !exec_info.div_sites.is_empty() && !cfg.is_rule_ignored("CODE_DIV_BY_ZERO") {
        for (d_idx, (_, _, div_span)) in exec_info.div_sites.iter().enumerate() {
            let ob_id = format!("div_zero_{}_{d_idx}", func.name);
            let mut ob = SmtObligation::new(&ob_id);
            let Ok(mut builder) = SymBuilder::new(func, cfg, &mut ob) else {
                continue;
            };
            let Ok(out) = builder.execute_function(stmts) else {
                continue;
            };
            let Ok(pre) = build_pre_expr(&builder, &req_asts) else {
                continue;
            };
            let (reach, divisor, _) = &out.div_sites[d_idx];
            builder.ob.assert(SmtExpr::and(vec![
                pre,
                reach.clone(),
                SmtExpr::eq(divisor.clone(), SmtExpr::IntLit(0)),
            ]));
            dispatch_contract_proof(
                pool,
                cfg,
                &builder,
                &[],
                ob_id,
                func.name.clone(),
                "no_division_by_zero",
                "CODE_DIV_BY_ZERO",
                Severity::High,
                format!(
                    "Division or modulo by zero reachable in '{}' under allowed inputs",
                    func.name
                ),
                "Guard the divisor against `0` or strengthen `@requires divisor != 0`.".to_string(),
                div_span.clone(),
                findings,
                obligations,
            );
        }
    }

    // Check 2: Branch-Guard Exhaustiveness Gap (`CODE_BRANCH_EXHAUSTIVENESS_GAP`)
    if exec_info.result_val.is_some()
        && exec_info.falloff_guard != SmtExpr::BoolLit(false)
        && !cfg.is_rule_ignored("CODE_BRANCH_EXHAUSTIVENESS_GAP")
    {
        let ob_id = format!("branch_exhaustive_{}", func.name);
        let mut ob = SmtObligation::new(&ob_id);
        if let Ok(mut builder) = SymBuilder::new(func, cfg, &mut ob) {
            if let Ok(out) = builder.execute_function(stmts) {
                if let Ok(pre) = build_pre_expr(&builder, &req_asts) {
                    builder
                        .ob
                        .assert(SmtExpr::and(vec![pre, out.falloff_guard]));
                    dispatch_contract_proof(
                        pool,
                        cfg,
                        &builder,
                        &[],
                        ob_id,
                        func.name.clone(),
                        "exhaustive_return_branches",
                        "CODE_BRANCH_EXHAUSTIVENESS_GAP",
                        Severity::High,
                        format!(
                            "Non-exhaustive branch guards in '{}': execution falls through without returning a value",
                            func.name
                        ),
                        "Cover the synthesized gap input with an `else` branch or explicit final `return`.".to_string(),
                        func.span.clone(),
                        findings,
                        obligations,
                    );
                }
            }
        }
    }

    // Check 3: TypeScript Safe-Integer Overflow (`TS_UNSAFE_INT_OVERFLOW`, separated from postconditions!)
    if func.lang == ContractLang::TypeScript
        && cfg.ts_int_model == TsIntModel::I53
        && !exec_info.overflow_sites.is_empty()
        && func.has_explicit_contracts()
        && !cfg.is_rule_ignored("TS_UNSAFE_INT_OVERFLOW")
    {
        let ob_id = format!("ts_i53_overflow_{}", func.name);
        let mut ob = SmtObligation::new(&ob_id);
        if let Ok(mut builder) = SymBuilder::new(func, cfg, &mut ob) {
            if let Ok(out) = builder.execute_function(stmts) {
                if let Ok(pre) = build_pre_expr(&builder, &req_asts) {
                    let no_div0 = SmtExpr::and(
                        out.div_sites
                            .iter()
                            .map(|(r, d, _)| {
                                SmtExpr::implies(
                                    r.clone(),
                                    SmtExpr::ne(d.clone(), SmtExpr::IntLit(0)),
                                )
                            })
                            .collect(),
                    );
                    let any_overflow = SmtExpr::or(
                        out.overflow_sites
                            .iter()
                            .map(|(r, v, _)| {
                                SmtExpr::and(vec![
                                    r.clone(),
                                    SmtExpr::Gt(
                                        Box::new(SmtExpr::Abs(Box::new(v.clone()))),
                                        Box::new(SmtExpr::IntLit(JS_MAX_SAFE_INTEGER)),
                                    ),
                                ])
                            })
                            .collect(),
                    );
                    builder
                        .ob
                        .assert(SmtExpr::and(vec![pre, no_div0, any_overflow]));
                    dispatch_contract_proof(
                        pool,
                        cfg,
                        &builder,
                        &[],
                        ob_id,
                        func.name.clone(),
                        "ts_safe_integer_bounds",
                        "TS_UNSAFE_INT_OVERFLOW",
                        Severity::High,
                        format!(
                            "Arithmetic in '{}' exceeds IEEE-754 Number.MAX_SAFE_INTEGER (|v| > 9007199254740991), losing integer precision",
                            func.name
                        ),
                        "Bound input ranges in `@requires`, switch to `BigInt`, or set `ts_int_model = \"unbounded\"` if intentional.".to_string(),
                        func.span.clone(),
                        findings,
                        obligations,
                    );
                }
            }
        }
    }

    // Check 4: `@ensures` & `@invariant` Postcondition Proofs (`CODE_POSTCONDITION_VIOLATION`)
    if !ens_asts.is_empty() && !cfg.is_rule_ignored("CODE_POSTCONDITION_VIOLATION") {
        for (e_idx, (raw_ens, ens_ast)) in ens_asts.iter().enumerate() {
            let ob_id = format!("ensures_{}_{e_idx}", func.name);
            let mut ob = SmtObligation::new(&ob_id);
            let mut builder = match SymBuilder::new(func, cfg, &mut ob) {
                Ok(b) => b,
                Err(r) => {
                    record_fn_oof(func, &r, cfg, findings, obligations);
                    return;
                }
            };
            let out = match builder.execute_function(stmts) {
                Ok(o) => o,
                Err(r) => {
                    record_fn_oof(func, &r, cfg, findings, obligations);
                    return;
                }
            };
            let pre = match build_pre_expr(&builder, &req_asts) {
                Ok(p) => p,
                Err(r) => {
                    record_fn_oof(func, &r, cfg, findings, obligations);
                    return;
                }
            };

            let post_bool = match builder
                .lower_contract_expr(ens_ast, out.result_val.as_ref())
                .and_then(|v| v.as_bool())
            {
                Ok(b) => b,
                Err(r) => {
                    record_fn_oof(func, &r, cfg, findings, obligations);
                    return;
                }
            };

            // Track concrete `result` variable in Z3 model for counterexample display
            let mut extra_vars: Vec<(&str, &str)> = Vec::new();
            if let Some(rv) = &out.result_val {
                match rv {
                    SymVal::Int(ie) => {
                        builder.ob.declare_const("fn__result", SmtSort::Int);
                        builder
                            .ob
                            .assert(SmtExpr::eq(SmtExpr::var("fn__result"), ie.clone()));
                        extra_vars.push(("fn__result", "result"));
                    }
                    SymVal::Bool(be) => {
                        builder.ob.declare_const("fn__result", SmtSort::Bool);
                        builder.ob.assert(SmtExpr::Iff(
                            Box::new(SmtExpr::var("fn__result")),
                            Box::new(be.clone()),
                        ));
                        extra_vars.push(("fn__result", "result"));
                    }
                }
            }

            let no_div0 = SmtExpr::and(
                out.div_sites
                    .iter()
                    .map(|(r, d, _)| {
                        SmtExpr::implies(r.clone(), SmtExpr::ne(d.clone(), SmtExpr::IntLit(0)))
                    })
                    .collect(),
            );
            // Separate TS i53 overflow from postcondition violation so precision loss isn't double-reported
            let no_overflow =
                if func.lang == ContractLang::TypeScript && cfg.ts_int_model == TsIntModel::I53 {
                    SmtExpr::and(
                        out.overflow_sites
                            .iter()
                            .map(|(r, v, _)| {
                                SmtExpr::implies(
                                    r.clone(),
                                    SmtExpr::Le(
                                        Box::new(SmtExpr::Abs(Box::new(v.clone()))),
                                        Box::new(SmtExpr::IntLit(JS_MAX_SAFE_INTEGER)),
                                    ),
                                )
                            })
                            .collect(),
                    )
                } else {
                    SmtExpr::BoolLit(true)
                };

            // Violation occurs either if function throws under valid @requires OR returns a result violating @ensures!
            let violation = SmtExpr::or(vec![
                out.thrown_guard,
                SmtExpr::and(vec![out.returned_guard, SmtExpr::not(post_bool)]),
            ]);

            builder
                .ob
                .assert(SmtExpr::and(vec![pre, no_div0, no_overflow, violation]));

            dispatch_contract_proof(
                pool,
                cfg,
                &builder,
                &extra_vars,
                ob_id,
                format!("{} (@ensures {raw_ens})", func.name),
                "postcondition",
                "CODE_POSTCONDITION_VIOLATION",
                Severity::High,
                format!(
                    "Postcondition '@ensures {raw_ens}' violated in function '{}'",
                    func.name
                ),
                format!(
                    "Fix the implementation of `{}` for the synthesized counterexample input or refine `@requires` / `@ensures`.",
                    func.name
                ),
                func.span.clone(),
                findings,
                obligations,
            );
        }
    }
}

/// Proves functional equivalence (`SAT(old(x) != new(x))`) across pairs of refactored
/// pure functions matched by name (or a single pair when both files define 1 function).
/// When `strict_all_functions` is `true` (`verify-equiv`), any out-of-fragment function
/// fails closed; when `false` (automatic `--diff` / `hook`), unannotated impure application
/// functions (e.g. `async`, `string`, I/O) are skipped unless baseline was a pure function
/// or explicit `@requires`/`@ensures`/`@invariant` annotations are present.
pub fn verify_functions_equivalence(
    file_label: &str,
    old_fns: &[ParsedFunction],
    new_fns: &[ParsedFunction],
    target_fn_name: Option<&str>,
    strict_all_functions: bool,
    pool: &SolverPool,
    cfg: &VerifyConfig,
) -> VerificationEnvelope {
    let mut findings = Vec::new();
    let mut obligations = Vec::new();

    let mut pairs: Vec<(&ParsedFunction, &ParsedFunction)> = Vec::new();
    if let Some(name) = target_fn_name {
        if let (Some(o), Some(n)) = (
            old_fns.iter().find(|f| f.name == name),
            new_fns.iter().find(|f| f.name == name),
        ) {
            pairs.push((o, n));
        } else {
            return VerificationEnvelope::error(
                "CODE_TARGET_FUNCTION_NOT_FOUND",
                file_label,
                &format!("Function '{name}' not found in both baseline and refactored inputs"),
                "Pass a function name present in both versions or omit --function to compare all matching functions.",
            );
        }
    } else if strict_all_functions && old_fns.len() == 1 && new_fns.len() == 1 {
        pairs.push((&old_fns[0], &new_fns[0]));
    } else {
        for nf in new_fns {
            if let Some(of) = old_fns.iter().find(|f| f.name == nf.name) {
                pairs.push((of, nf));
            }
        }
    }

    if pairs.is_empty() {
        return VerificationEnvelope::passthrough(
            "No matching pure functions found between baseline and updated files.",
        );
    }

    for (old_fn, new_fn) in pairs {
        let has_contracts = old_fn.has_explicit_contracts()
            || new_fn.has_explicit_contracts()
            || matches!(&old_fn.body, Err(r) if r.code == "CODE_LOOP_INVARIANT_V02")
            || matches!(&new_fn.body, Err(r) if r.code == "CODE_LOOP_INVARIANT_V02");

        let old_stmts = match &old_fn.body {
            Ok(s) => s,
            Err(r) => {
                if !strict_all_functions && !has_contracts {
                    continue;
                }
                record_fn_oof(old_fn, r, cfg, &mut findings, &mut obligations);
                continue;
            }
        };
        let new_stmts = match &new_fn.body {
            Ok(s) => s,
            Err(r) => {
                // In automatic `--diff`/`hook`, check if `old_fn` was actually a self-contained pure function first
                if !strict_all_functions && !has_contracts {
                    let mut probe_ob = SmtObligation::new("probe_old");
                    let old_was_pure = SymBuilder::new(old_fn, cfg, &mut probe_ob)
                        .and_then(|mut b| b.execute_function(old_stmts))
                        .is_ok();
                    if !old_was_pure {
                        continue;
                    }
                }
                record_fn_oof(new_fn, r, cfg, &mut findings, &mut obligations);
                continue;
            }
        };

        if old_fn.params.len() != new_fn.params.len() {
            findings.push(Finding {
                id: "CODE_EQUIVALENCE_DIVERGENCE".to_string(),
                domain: DomainKind::Contracts,
                severity: Severity::High,
                title: format!(
                    "Function '{}' changed parameter arity from {} to {}",
                    new_fn.name,
                    old_fn.params.len(),
                    new_fn.params.len()
                ),
                span: new_fn.span.clone(),
                witness: None,
                smt2_sha256: None,
                remediation: "Preserve parameter signature across behavior-preserving refactors."
                    .to_string(),
            });
            continue;
        }

        if let Some((op, np)) = old_fn
            .params
            .iter()
            .zip(new_fn.params.iter())
            .find(|(op, np)| op.default.is_some() != np.default.is_some())
        {
            findings.push(Finding {
                id: "CODE_EQUIVALENCE_DIVERGENCE".to_string(),
                domain: DomainKind::Contracts,
                severity: Severity::High,
                title: format!(
                    "Function '{}' changed optional default-argument presence on parameter '{}' ('{}')",
                    new_fn.name, np.name, op.name
                ),
                span: new_fn.span.clone(),
                witness: None,
                smt2_sha256: None,
                remediation:
                    "Preserve default parameter optionality across behavior-preserving refactors."
                        .to_string(),
            });
            continue;
        }

        // Synthesize merged parameter metadata (preserving canonical parameter names from `new_fn`
        // and aliasing `old_fn` parameter names if renamed!)
        let mut merged_fn = new_fn.clone();
        infer_param_shapes(old_fn, &mut merged_fn.params);
        infer_param_shapes(new_fn, &mut merged_fn.params);

        let ob_id = format!("equiv_{}", new_fn.name);
        let mut ob = SmtObligation::new(&ob_id);
        let mut builder = match SymBuilder::new(&merged_fn, cfg, &mut ob) {
            Ok(b) => b,
            Err(r) => {
                if !strict_all_functions && !has_contracts {
                    continue;
                }
                record_fn_oof(new_fn, &r, cfg, &mut findings, &mut obligations);
                continue;
            }
        };

        // Alias old parameter names if renamed during refactor (`function f(a)` -> `function f(x)`)
        for (op, np) in old_fn.params.iter().zip(new_fn.params.iter()) {
            if op.name != np.name {
                if let Some(sv) = builder.param_env.get(&np.name).cloned() {
                    builder.param_env.insert(op.name.clone(), sv);
                }
                if let Some(le) = builder.array_lens.get(&np.name).cloned() {
                    builder.array_lens.insert(op.name.clone(), le);
                }
                let rec_entries: Vec<_> = builder
                    .record_fields
                    .iter()
                    .filter(|((b, _), _)| b == &np.name)
                    .map(|((_, f), v)| (f.clone(), v.clone()))
                    .collect();
                for (f, v) in rec_entries {
                    builder.record_fields.insert((op.name.clone(), f), v);
                }
            }
        }

        // Model optional default parameter expressions so `f(x)` (omitted arg) and `f(x, y)` (explicit arg)
        // are both verified for behavioral equivalence!
        let mut env_old = builder.param_env.clone();
        let mut env_new = builder.param_env.clone();
        let mut default_eval_err: Option<(bool, UnsupportedFnReason)> = None;
        let mut default_omitted_vars: Vec<(String, String)> = Vec::new();

        for (op, np) in old_fn.params.iter().zip(new_fn.params.iter()) {
            if let (Some(old_def), Some(new_def)) = (&op.default, &np.default) {
                let omitted_smt = format!("arg__{}__omitted", np.name);
                builder.ob.declare_const(&omitted_smt, SmtSort::Bool);
                builder.ob.minimize(SmtExpr::ite(
                    SmtExpr::var(&omitted_smt),
                    SmtExpr::IntLit(1),
                    SmtExpr::IntLit(0),
                ));
                let omitted_guard = SmtExpr::var(&omitted_smt);
                let old_def_val = match builder.eval_ir_expr(old_def, &omitted_guard, &env_old) {
                    Ok(v) => v,
                    Err(r) => {
                        default_eval_err = Some((true, r));
                        break;
                    }
                };
                if let Some(base_old_sv) = env_old.get(&op.name).cloned() {
                    if let Ok(merged) = merge_sym_val(&omitted_guard, old_def_val, base_old_sv) {
                        env_old.insert(op.name.clone(), merged);
                    }
                }
                default_omitted_vars.push((omitted_smt, format!("{}_omitted", np.name)));
                let _ = new_def;
            }
        }
        if let Some((is_old, r)) = default_eval_err {
            if !strict_all_functions && !has_contracts {
                continue;
            }
            record_fn_oof(
                if is_old { old_fn } else { new_fn },
                &r,
                cfg,
                &mut findings,
                &mut obligations,
            );
            continue;
        }

        let out_old = match builder.execute_function_with_env(old_stmts, env_old) {
            Ok(o) => o,
            Err(r) => {
                if !strict_all_functions && !has_contracts {
                    continue;
                }
                record_fn_oof(old_fn, &r, cfg, &mut findings, &mut obligations);
                continue;
            }
        };
        builder.div_sites.clear();
        builder.overflow_sites.clear();

        let mut new_def_err: Option<UnsupportedFnReason> = None;
        for (op, np) in old_fn.params.iter().zip(new_fn.params.iter()) {
            if let (Some(_), Some(new_def)) = (&op.default, &np.default) {
                let omitted_guard = SmtExpr::var(format!("arg__{}__omitted", np.name));
                match builder.eval_ir_expr(new_def, &omitted_guard, &env_new) {
                    Ok(new_def_val) => {
                        if let Some(base_new_sv) = env_new.get(&np.name).cloned() {
                            if let Ok(merged) =
                                merge_sym_val(&omitted_guard, new_def_val, base_new_sv)
                            {
                                env_new.insert(np.name.clone(), merged);
                            }
                        }
                    }
                    Err(r) => {
                        new_def_err = Some(r);
                        break;
                    }
                }
            }
        }
        if let Some(r) = new_def_err {
            record_fn_oof(new_fn, &r, cfg, &mut findings, &mut obligations);
            continue;
        }

        let out_new = match builder.execute_function_with_env(new_stmts, env_new) {
            Ok(o) => o,
            Err(r) => {
                record_fn_oof(new_fn, &r, cfg, &mut findings, &mut obligations);
                continue;
            }
        };

        // Collect `@requires` preconditions (from `new_fn` if specified, else `old_fn`)
        let req_src = if !new_fn.raw_contracts.requires.is_empty() {
            &new_fn.raw_contracts.requires
        } else {
            &old_fn.raw_contracts.requires
        };
        let mut req_asts = Vec::new();
        let mut req_ok = true;
        for r in req_src {
            match parse_contract_expr(r, new_fn.lang) {
                Ok(a) => req_asts.push(a),
                Err(e) => {
                    record_fn_oof(
                        new_fn,
                        &UnsupportedFnReason {
                            code: e.code,
                            message: e.message,
                            span: new_fn.span.clone(),
                        },
                        cfg,
                        &mut findings,
                        &mut obligations,
                    );
                    req_ok = false;
                    break;
                }
            }
        }
        if !req_ok {
            continue;
        }
        let Ok(pre) = build_pre_expr(&builder, &req_asts) else {
            continue;
        };

        // Inputs where baseline did NOT divide by zero (and in TS i53 mode, did NOT overflow MAX_SAFE_INTEGER)
        let old_no_div0 = SmtExpr::and(
            out_old
                .div_sites
                .iter()
                .map(|(r, d, _)| {
                    SmtExpr::implies(r.clone(), SmtExpr::ne(d.clone(), SmtExpr::IntLit(0)))
                })
                .collect(),
        );
        let new_has_div0 = SmtExpr::or(
            out_new
                .div_sites
                .iter()
                .map(|(r, d, _)| {
                    SmtExpr::and(vec![r.clone(), SmtExpr::eq(d.clone(), SmtExpr::IntLit(0))])
                })
                .collect(),
        );

        let (old_no_overflow, new_has_overflow) =
            if new_fn.lang == ContractLang::TypeScript && cfg.ts_int_model == TsIntModel::I53 {
                let old_ok = SmtExpr::and(
                    out_old
                        .overflow_sites
                        .iter()
                        .map(|(r, v, _)| {
                            SmtExpr::implies(
                                r.clone(),
                                SmtExpr::Le(
                                    Box::new(SmtExpr::Abs(Box::new(v.clone()))),
                                    Box::new(SmtExpr::IntLit(JS_MAX_SAFE_INTEGER)),
                                ),
                            )
                        })
                        .collect(),
                );
                let new_ov = SmtExpr::or(
                    out_new
                        .overflow_sites
                        .iter()
                        .map(|(r, v, _)| {
                            SmtExpr::and(vec![
                                r.clone(),
                                SmtExpr::Gt(
                                    Box::new(SmtExpr::Abs(Box::new(v.clone()))),
                                    Box::new(SmtExpr::IntLit(JS_MAX_SAFE_INTEGER)),
                                ),
                            ])
                        })
                        .collect(),
                );
                (old_ok, new_ov)
            } else {
                (SmtExpr::BoolLit(true), SmtExpr::BoolLit(false))
            };

        let mut extra_vars: Vec<(&str, &str)> = default_omitted_vars
            .iter()
            .map(|(s, l)| (s.as_str(), l.as_str()))
            .collect();
        let val_mismatch = match (&out_old.result_val, &out_new.result_val) {
            (Some(SymVal::Int(ro)), Some(SymVal::Int(rn))) => {
                builder.ob.declare_const("equiv__old_result", SmtSort::Int);
                builder.ob.declare_const("equiv__new_result", SmtSort::Int);
                builder
                    .ob
                    .assert(SmtExpr::eq(SmtExpr::var("equiv__old_result"), ro.clone()));
                builder
                    .ob
                    .assert(SmtExpr::eq(SmtExpr::var("equiv__new_result"), rn.clone()));
                extra_vars.push(("equiv__old_result", "old_result"));
                extra_vars.push(("equiv__new_result", "new_result"));
                SmtExpr::ne(ro.clone(), rn.clone())
            }
            (Some(SymVal::Bool(ro)), Some(SymVal::Bool(rn))) => {
                builder.ob.declare_const("equiv__old_result", SmtSort::Bool);
                builder.ob.declare_const("equiv__new_result", SmtSort::Bool);
                builder.ob.assert(SmtExpr::Iff(
                    Box::new(SmtExpr::var("equiv__old_result")),
                    Box::new(ro.clone()),
                ));
                builder.ob.assert(SmtExpr::Iff(
                    Box::new(SmtExpr::var("equiv__new_result")),
                    Box::new(rn.clone()),
                ));
                extra_vars.push(("equiv__old_result", "old_result"));
                extra_vars.push(("equiv__new_result", "new_result"));
                SmtExpr::ne(ro.clone(), rn.clone())
            }
            (None, None) => SmtExpr::BoolLit(false),
            _ => SmtExpr::BoolLit(true),
        };

        let status_mismatch = SmtExpr::or(vec![
            SmtExpr::ne(
                out_old.returned_guard.clone(),
                out_new.returned_guard.clone(),
            ),
            SmtExpr::ne(out_old.thrown_guard, out_new.thrown_guard),
        ]);

        let diverged = SmtExpr::or(vec![
            new_has_div0,
            new_has_overflow,
            status_mismatch,
            SmtExpr::and(vec![
                out_old.returned_guard,
                out_new.returned_guard,
                val_mismatch,
            ]),
        ]);

        builder.ob.assert(SmtExpr::and(vec![
            pre,
            old_no_div0,
            old_no_overflow,
            diverged,
        ]));

        dispatch_contract_proof(
            pool,
            cfg,
            &builder,
            &extra_vars,
            ob_id,
            new_fn.name.clone(),
            "refactor_equivalence",
            "CODE_EQUIVALENCE_DIVERGENCE",
            Severity::High,
            format!(
                "Refactored function '{}' is NOT mathematically equivalent to baseline (outputs or exception behavior diverge)",
                new_fn.name
            ),
            "Inspect `old_result` vs `new_result` on the synthesized counterexample input.".to_string(),
            new_fn.span.clone(),
            &mut findings,
            &mut obligations,
        );
    }

    VerificationEnvelope::from_parts(findings, obligations)
}

fn build_pre_expr(
    builder: &SymBuilder<'_>,
    req_asts: &[ContractExpr],
) -> Result<SmtExpr, UnsupportedFnReason> {
    let mut conj = Vec::with_capacity(req_asts.len());
    for r in req_asts {
        conj.push(builder.lower_contract_expr(r, None)?.as_bool()?);
    }
    Ok(SmtExpr::and(conj))
}

fn record_fn_oof(
    func: &ParsedFunction,
    reason: &UnsupportedFnReason,
    cfg: &VerifyConfig,
    findings: &mut Vec<Finding>,
    obligations: &mut Vec<ObligationReport>,
) {
    let outcome = if reason.code.ends_with("_PARSE_ERROR") {
        ObligationOutcome::Error
    } else {
        ObligationOutcome::OutOfFragment
    };
    obligations.push(ObligationReport {
        id: format!("oof_{}", func.name),
        domain: DomainKind::Contracts,
        target: func.name.clone(),
        property: "decidable_pure_fragment".to_string(),
        outcome,
        solver_ms: 0.0,
        smt2_sha256: None,
        witness: None,
    });
    if !cfg.is_rule_ignored(reason.code) {
        findings.push(Finding {
            id: reason.code.to_string(),
            domain: DomainKind::Contracts,
            severity: Severity::High,
            title: format!("Function '{}': {}", func.name, reason.message),
            span: reason.span.clone(),
            witness: None,
            smt2_sha256: None,
            remediation: "Keep contract-verified functions pure over integer/boolean/flat-record inputs; see docs/FRAGMENTS.md.".to_string(),
        });
    }
}

#[allow(clippy::too_many_arguments)]
fn dispatch_contract_proof(
    pool: &SolverPool,
    cfg: &VerifyConfig,
    builder: &SymBuilder<'_>,
    extra_vars: &[(&str, &str)],
    ob_id: String,
    target: String,
    property: &str,
    rule_id: &str,
    severity: Severity,
    title: String,
    remediation: String,
    span: SourceSpan,
    findings: &mut Vec<Finding>,
    obligations: &mut Vec<ObligationReport>,
) {
    match pool.solve(builder.ob, cfg) {
        SolveVerdict::Unsat {
            elapsed_ms,
            smt2_sha256,
        } => {
            obligations.push(ObligationReport {
                id: ob_id,
                domain: DomainKind::Contracts,
                target,
                property: property.to_string(),
                outcome: ObligationOutcome::Proved,
                solver_ms: elapsed_ms,
                smt2_sha256: Some(smt2_sha256),
                witness: None,
            });
        }
        SolveVerdict::Sat {
            model,
            elapsed_ms,
            smt2_sha256,
            ..
        } => {
            let witness = builder.decode_witness(&model, extra_vars);
            obligations.push(ObligationReport {
                id: ob_id,
                domain: DomainKind::Contracts,
                target,
                property: property.to_string(),
                outcome: ObligationOutcome::Counterexample,
                solver_ms: elapsed_ms,
                smt2_sha256: Some(smt2_sha256.clone()),
                witness: Some(witness.clone()),
            });
            findings.push(Finding {
                id: rule_id.to_string(),
                domain: DomainKind::Contracts,
                severity,
                title,
                span,
                witness: Some(witness),
                smt2_sha256: Some(smt2_sha256),
                remediation,
            });
        }
        SolveVerdict::Unknown {
            reason,
            elapsed_ms,
            smt2_sha256,
        } => {
            obligations.push(ObligationReport {
                id: ob_id,
                domain: DomainKind::Contracts,
                target: target.clone(),
                property: property.to_string(),
                outcome: ObligationOutcome::Timeout,
                solver_ms: elapsed_ms,
                smt2_sha256: Some(smt2_sha256.clone()),
                witness: None,
            });
            findings.push(Finding {
                id: "SOLVER_TIMEOUT_OR_UNKNOWN".to_string(),
                domain: DomainKind::Contracts,
                severity: Severity::High,
                title: format!("Solver boundary reached on '{}' ({property}): {reason}", target),
                span,
                witness: None,
                smt2_sha256: Some(smt2_sha256),
                remediation: "Simplify nonlinear multiplication/division or increase timeout_ms in .proofvouch.toml.".to_string(),
            });
        }
        SolveVerdict::Error { code, message } => {
            obligations.push(ObligationReport {
                id: ob_id,
                domain: DomainKind::Contracts,
                target,
                property: property.to_string(),
                outcome: ObligationOutcome::Error,
                solver_ms: 0.0,
                smt2_sha256: None,
                witness: None,
            });
            findings.push(Finding {
                id: code.to_string(),
                domain: DomainKind::Solver,
                severity: Severity::Critical,
                title: message,
                span,
                witness: None,
                smt2_sha256: None,
                remediation: "Run `proofvouch doctor`.".to_string(),
            });
        }
    }
}
