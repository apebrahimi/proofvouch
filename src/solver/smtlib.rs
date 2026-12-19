use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SmtSort {
    Bool,
    Int,
    BitVec(u32),
}

impl SmtSort {
    pub fn to_smt(&self) -> String {
        match self {
            Self::Bool => "Bool".to_string(),
            Self::Int => "Int".to_string(),
            Self::BitVec(w) => format!("(_ BitVec {w})"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SmtVal {
    Bool(bool),
    Int(i128),
    BitVec128(u128, u32),
}

impl SmtVal {
    pub fn to_json_value(&self) -> serde_json::Value {
        match self {
            Self::Bool(b) => serde_json::Value::Bool(*b),
            Self::Int(i) => {
                if let Ok(i64v) = i64::try_from(*i) {
                    serde_json::json!(i64v)
                } else {
                    serde_json::json!(i.to_string())
                }
            }
            Self::BitVec128(v, width) => {
                if *width == 32 {
                    serde_json::json!(format!("{:#010x}", *v as u32))
                } else {
                    serde_json::json!(format!("{v:#034x}"))
                }
            }
        }
    }
}

pub type SmtModel = BTreeMap<String, SmtVal>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SmtExpr {
    BoolLit(bool),
    IntLit(i128),
    BvLit128(u128, u32),
    Var(String),
    Not(Box<SmtExpr>),
    And(Vec<SmtExpr>),
    Or(Vec<SmtExpr>),
    Implies(Box<SmtExpr>, Box<SmtExpr>),
    Iff(Box<SmtExpr>, Box<SmtExpr>),
    Eq(Box<SmtExpr>, Box<SmtExpr>),
    Distinct(Vec<SmtExpr>),
    Ite(Box<SmtExpr>, Box<SmtExpr>, Box<SmtExpr>),
    Neg(Box<SmtExpr>),
    Abs(Box<SmtExpr>),
    Add(Vec<SmtExpr>),
    Sub(Box<SmtExpr>, Box<SmtExpr>),
    Mul(Vec<SmtExpr>),
    Div(Box<SmtExpr>, Box<SmtExpr>),
    Mod(Box<SmtExpr>, Box<SmtExpr>),
    Lt(Box<SmtExpr>, Box<SmtExpr>),
    Le(Box<SmtExpr>, Box<SmtExpr>),
    Gt(Box<SmtExpr>, Box<SmtExpr>),
    Ge(Box<SmtExpr>, Box<SmtExpr>),
    BvAnd(Box<SmtExpr>, Box<SmtExpr>),
    BvOr(Box<SmtExpr>, Box<SmtExpr>),
    BvXor(Box<SmtExpr>, Box<SmtExpr>),
    BvULt(Box<SmtExpr>, Box<SmtExpr>),
    BvULe(Box<SmtExpr>, Box<SmtExpr>),
    App(String, Vec<SmtExpr>),
}

impl SmtExpr {
    pub fn var(name: impl Into<String>) -> Self {
        Self::Var(name.into())
    }

    #[allow(clippy::should_implement_trait)]
    pub fn not(e: SmtExpr) -> Self {
        match e {
            Self::BoolLit(b) => Self::BoolLit(!b),
            Self::Not(inner) => *inner,
            other => Self::Not(Box::new(other)),
        }
    }

    pub fn and(items: Vec<SmtExpr>) -> Self {
        let mut flat = Vec::new();
        for item in items {
            match item {
                Self::BoolLit(true) => {}
                Self::BoolLit(false) => return Self::BoolLit(false),
                Self::And(sub) => flat.extend(sub),
                other => flat.push(other),
            }
        }
        match flat.len() {
            0 => Self::BoolLit(true),
            1 => flat.into_iter().next().unwrap(),
            _ => Self::And(flat),
        }
    }

    pub fn or(items: Vec<SmtExpr>) -> Self {
        let mut flat = Vec::new();
        for item in items {
            match item {
                Self::BoolLit(false) => {}
                Self::BoolLit(true) => return Self::BoolLit(true),
                Self::Or(sub) => flat.extend(sub),
                other => flat.push(other),
            }
        }
        match flat.len() {
            0 => Self::BoolLit(false),
            1 => flat.into_iter().next().unwrap(),
            _ => Self::Or(flat),
        }
    }

    pub fn implies(a: SmtExpr, b: SmtExpr) -> Self {
        match (&a, &b) {
            (Self::BoolLit(false), _) | (_, Self::BoolLit(true)) => Self::BoolLit(true),
            (Self::BoolLit(true), _) => b,
            _ => Self::Implies(Box::new(a), Box::new(b)),
        }
    }

    pub fn eq(a: SmtExpr, b: SmtExpr) -> Self {
        Self::Eq(Box::new(a), Box::new(b))
    }

    pub fn ne(a: SmtExpr, b: SmtExpr) -> Self {
        Self::not(Self::eq(a, b))
    }

    pub fn ite(c: SmtExpr, t: SmtExpr, e: SmtExpr) -> Self {
        match c {
            Self::BoolLit(true) => t,
            Self::BoolLit(false) => e,
            other => Self::Ite(Box::new(other), Box::new(t), Box::new(e)),
        }
    }

    /// Python floored integer division (`a // b`), exact across all 4 sign quadrants.
    pub fn py_floor_div(a: SmtExpr, b: SmtExpr) -> Self {
        let b_pos = Self::Gt(Box::new(b.clone()), Box::new(Self::IntLit(0)));
        let pos_branch = Self::Div(Box::new(a.clone()), Box::new(b.clone()));
        let neg_branch = Self::Div(
            Box::new(Self::Neg(Box::new(a))),
            Box::new(Self::Neg(Box::new(b))),
        );
        Self::ite(b_pos, pos_branch, neg_branch)
    }

    /// Python floored modulo (`a % b`), exact across all 4 sign quadrants.
    pub fn py_floor_mod(a: SmtExpr, b: SmtExpr) -> Self {
        let q = Self::py_floor_div(a.clone(), b.clone());
        Self::Sub(Box::new(a), Box::new(Self::Mul(vec![b, q])))
    }

    /// TypeScript / JavaScript truncated division toward zero (`Math.trunc(a / b)`).
    pub fn ts_trunc_div(a: SmtExpr, b: SmtExpr) -> Self {
        let abs_q = Self::Div(
            Box::new(Self::Abs(Box::new(a.clone()))),
            Box::new(Self::Abs(Box::new(b.clone()))),
        );
        let same_sign = Self::or(vec![
            Self::and(vec![
                Self::Ge(Box::new(a.clone()), Box::new(Self::IntLit(0))),
                Self::Gt(Box::new(b.clone()), Box::new(Self::IntLit(0))),
            ]),
            Self::and(vec![
                Self::Le(Box::new(a), Box::new(Self::IntLit(0))),
                Self::Lt(Box::new(b), Box::new(Self::IntLit(0))),
            ]),
        ]);
        Self::ite(same_sign, abs_q.clone(), Self::Neg(Box::new(abs_q)))
    }

    /// TypeScript / JavaScript remainder (`a % b`).
    pub fn ts_trunc_mod(a: SmtExpr, b: SmtExpr) -> Self {
        let q = Self::ts_trunc_div(a.clone(), b.clone());
        Self::Sub(Box::new(a), Box::new(Self::Mul(vec![b, q])))
    }

    pub fn to_smt(&self) -> String {
        match self {
            Self::BoolLit(true) => "true".to_string(),
            Self::BoolLit(false) => "false".to_string(),
            Self::IntLit(n) => {
                if *n < 0 {
                    format!("(- {})", n.unsigned_abs())
                } else {
                    n.to_string()
                }
            }
            Self::BvLit128(v, width) => {
                if *width == 128 {
                    format!("#x{v:032x}")
                } else if *width == 32 {
                    format!("#x{:08x}", *v as u32)
                } else {
                    format!("(_ bv{v} {width})")
                }
            }
            Self::Var(name) => quote_symbol(name),
            Self::Not(e) => format!("(not {})", e.to_smt()),
            Self::And(xs) => {
                if xs.is_empty() {
                    "true".to_string()
                } else if xs.len() == 1 {
                    xs[0].to_smt()
                } else {
                    let body = xs.iter().map(Self::to_smt).collect::<Vec<_>>().join(" ");
                    format!("(and {body})")
                }
            }
            Self::Or(xs) => {
                if xs.is_empty() {
                    "false".to_string()
                } else if xs.len() == 1 {
                    xs[0].to_smt()
                } else {
                    let body = xs.iter().map(Self::to_smt).collect::<Vec<_>>().join(" ");
                    format!("(or {body})")
                }
            }
            Self::Implies(a, b) => format!("(=> {} {})", a.to_smt(), b.to_smt()),
            Self::Iff(a, b) => format!("(= {} {})", a.to_smt(), b.to_smt()),
            Self::Eq(a, b) => format!("(= {} {})", a.to_smt(), b.to_smt()),
            Self::Distinct(xs) => {
                if xs.len() <= 1 {
                    "true".to_string()
                } else {
                    let body = xs.iter().map(Self::to_smt).collect::<Vec<_>>().join(" ");
                    format!("(distinct {body})")
                }
            }
            Self::Ite(c, t, e) => format!("(ite {} {} {})", c.to_smt(), t.to_smt(), e.to_smt()),
            Self::Neg(e) => format!("(- {})", e.to_smt()),
            Self::Abs(e) => format!("(abs {})", e.to_smt()),
            Self::Add(xs) => {
                if xs.is_empty() {
                    "0".to_string()
                } else if xs.len() == 1 {
                    xs[0].to_smt()
                } else {
                    let body = xs.iter().map(Self::to_smt).collect::<Vec<_>>().join(" ");
                    format!("(+ {body})")
                }
            }
            Self::Sub(a, b) => format!("(- {} {})", a.to_smt(), b.to_smt()),
            Self::Mul(xs) => {
                if xs.is_empty() {
                    "1".to_string()
                } else if xs.len() == 1 {
                    xs[0].to_smt()
                } else {
                    let body = xs.iter().map(Self::to_smt).collect::<Vec<_>>().join(" ");
                    format!("(* {body})")
                }
            }
            Self::Div(a, b) => format!("(div {} {})", a.to_smt(), b.to_smt()),
            Self::Mod(a, b) => format!("(mod {} {})", a.to_smt(), b.to_smt()),
            Self::Lt(a, b) => format!("(< {} {})", a.to_smt(), b.to_smt()),
            Self::Le(a, b) => format!("(<= {} {})", a.to_smt(), b.to_smt()),
            Self::Gt(a, b) => format!("(> {} {})", a.to_smt(), b.to_smt()),
            Self::Ge(a, b) => format!("(>= {} {})", a.to_smt(), b.to_smt()),
            Self::BvAnd(a, b) => format!("(bvand {} {})", a.to_smt(), b.to_smt()),
            Self::BvOr(a, b) => format!("(bvor {} {})", a.to_smt(), b.to_smt()),
            Self::BvXor(a, b) => format!("(bvxor {} {})", a.to_smt(), b.to_smt()),
            Self::BvULt(a, b) => format!("(bvult {} {})", a.to_smt(), b.to_smt()),
            Self::BvULe(a, b) => format!("(bvule {} {})", a.to_smt(), b.to_smt()),
            Self::App(f, args) => {
                let fs = quote_symbol(f);
                if args.is_empty() {
                    fs
                } else {
                    let body = args.iter().map(Self::to_smt).collect::<Vec<_>>().join(" ");
                    format!("({fs} {body})")
                }
            }
        }
    }
}

pub fn quote_symbol(s: &str) -> String {
    let is_simple = !s.is_empty()
        && !s.chars().next().unwrap().is_ascii_digit()
        && s.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(
                    c,
                    '~' | '!'
                        | '@'
                        | '$'
                        | '%'
                        | '^'
                        | '&'
                        | '*'
                        | '_'
                        | '-'
                        | '+'
                        | '='
                        | '<'
                        | '>'
                        | '.'
                        | '?'
                        | '/'
                )
        })
        && !matches!(
            s,
            "true"
                | "false"
                | "not"
                | "and"
                | "or"
                | "ite"
                | "div"
                | "mod"
                | "abs"
                | "let"
                | "assert"
                | "check-sat"
                | "reset"
        );
    if is_simple {
        s.to_string()
    } else {
        let cleaned: String = s
            .chars()
            .map(|c| if c == '|' || c == '\\' { '_' } else { c })
            .collect();
        format!("|{cleaned}|")
    }
}

#[derive(Debug, Clone)]
pub struct FunDecl {
    pub name: String,
    pub params: Vec<SmtSort>,
    pub ret: SmtSort,
}

#[derive(Debug, Clone, Default)]
pub struct SmtObligation {
    pub id: String,
    pub consts: BTreeMap<String, SmtSort>,
    pub funs: Vec<FunDecl>,
    pub assertions: Vec<SmtExpr>,
    pub minimize_terms: Vec<SmtExpr>,
    pub tracked_vars: Vec<String>,
}

impl SmtObligation {
    pub fn new(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            ..Self::default()
        }
    }

    pub fn declare_const(&mut self, name: impl Into<String>, sort: SmtSort) {
        let n = name.into();
        if !self.consts.contains_key(&n) {
            self.tracked_vars.push(n.clone());
            self.consts.insert(n, sort);
        }
    }

    pub fn declare_aux_const(&mut self, name: impl Into<String>, sort: SmtSort) {
        self.consts.entry(name.into()).or_insert(sort);
    }

    pub fn declare_fun(&mut self, name: impl Into<String>, params: Vec<SmtSort>, ret: SmtSort) {
        let n = name.into();
        if !self.funs.iter().any(|f| f.name == n) {
            self.funs.push(FunDecl {
                name: n,
                params,
                ret,
            });
        }
    }

    pub fn assert(&mut self, expr: SmtExpr) {
        self.assertions.push(expr);
    }

    pub fn minimize(&mut self, expr: SmtExpr) {
        self.minimize_terms.push(expr);
    }

    pub fn render_script(&self, include_optimize: bool) -> String {
        let mut lines = Vec::new();
        lines.push(format!("; proofvouch obligation: {}", self.id));
        for (name, sort) in &self.consts {
            lines.push(format!(
                "(declare-const {} {})",
                quote_symbol(name),
                sort.to_smt()
            ));
        }
        for f in &self.funs {
            let p_str = f
                .params
                .iter()
                .map(SmtSort::to_smt)
                .collect::<Vec<_>>()
                .join(" ");
            lines.push(format!(
                "(declare-fun {} ({p_str}) {})",
                quote_symbol(&f.name),
                f.ret.to_smt()
            ));
        }
        for a in &self.assertions {
            lines.push(format!("(assert {})", a.to_smt()));
        }
        if include_optimize {
            for m in &self.minimize_terms {
                lines.push(format!("(minimize {})", m.to_smt()));
            }
        }
        lines.join("\n")
    }

    pub fn render_standalone_smt2(&self, include_get_value: bool) -> (String, String) {
        let mut out = String::new();
        out.push_str("(set-logic ALL)\n");
        if include_get_value {
            out.push_str("(set-option :produce-models true)\n");
        }
        out.push_str(&self.render_script(false));
        out.push_str("\n(check-sat)\n");
        if include_get_value && !self.tracked_vars.is_empty() {
            let vars = self
                .tracked_vars
                .iter()
                .map(|v| quote_symbol(v))
                .collect::<Vec<_>>()
                .join(" ");
            out.push_str(&format!("(get-value ({vars}))\n"));
        }
        let mut hasher = Sha256::new();
        hasher.update(out.as_bytes());
        let sha = hex::encode(hasher.finalize());
        (out, sha)
    }

    /// Evaluates all ground assertions against `model` in pure Rust to guard
    /// against unsound or corrupted solver output. Expressions calling
    /// uninterpreted functions return `None` (indeterminate) and are not rejected.
    pub fn validate_model(&self, model: &SmtModel) -> Result<(), String> {
        for (idx, assertion) in self.assertions.iter().enumerate() {
            if let Some(SmtVal::Bool(false)) = eval_expr(assertion, model) {
                return Err(format!(
                    "In-process IR validator rejected solver model on assertion #{idx}: {}",
                    assertion.to_smt()
                ));
            }
        }
        Ok(())
    }
}

pub fn eval_expr(expr: &SmtExpr, model: &SmtModel) -> Option<SmtVal> {
    match expr {
        SmtExpr::BoolLit(b) => Some(SmtVal::Bool(*b)),
        SmtExpr::IntLit(i) => Some(SmtVal::Int(*i)),
        SmtExpr::BvLit128(v, w) => Some(SmtVal::BitVec128(*v, *w)),
        SmtExpr::Var(name) => model.get(name).cloned(),
        SmtExpr::Not(e) => match eval_expr(e, model)? {
            SmtVal::Bool(b) => Some(SmtVal::Bool(!b)),
            _ => None,
        },
        SmtExpr::And(xs) => {
            let mut indeterminate = false;
            for x in xs {
                match eval_expr(x, model) {
                    Some(SmtVal::Bool(false)) => return Some(SmtVal::Bool(false)),
                    Some(SmtVal::Bool(true)) => {}
                    _ => indeterminate = true,
                }
            }
            if indeterminate {
                None
            } else {
                Some(SmtVal::Bool(true))
            }
        }
        SmtExpr::Or(xs) => {
            let mut indeterminate = false;
            for x in xs {
                match eval_expr(x, model) {
                    Some(SmtVal::Bool(true)) => return Some(SmtVal::Bool(true)),
                    Some(SmtVal::Bool(false)) => {}
                    _ => indeterminate = true,
                }
            }
            if indeterminate {
                None
            } else {
                Some(SmtVal::Bool(false))
            }
        }
        SmtExpr::Implies(a, b) => {
            let av = eval_expr(a, model);
            if matches!(av, Some(SmtVal::Bool(false))) {
                return Some(SmtVal::Bool(true));
            }
            let bv = eval_expr(b, model);
            if matches!(bv, Some(SmtVal::Bool(true))) {
                return Some(SmtVal::Bool(true));
            }
            match (av, bv) {
                (Some(SmtVal::Bool(true)), Some(SmtVal::Bool(false))) => Some(SmtVal::Bool(false)),
                _ => None,
            }
        }
        SmtExpr::Iff(a, b) | SmtExpr::Eq(a, b) => {
            let av = eval_expr(a, model)?;
            let bv = eval_expr(b, model)?;
            Some(SmtVal::Bool(av == bv))
        }
        SmtExpr::Distinct(xs) => {
            let mut vals = Vec::with_capacity(xs.len());
            for x in xs {
                vals.push(eval_expr(x, model)?);
            }
            for i in 0..vals.len() {
                for j in (i + 1)..vals.len() {
                    if vals[i] == vals[j] {
                        return Some(SmtVal::Bool(false));
                    }
                }
            }
            Some(SmtVal::Bool(true))
        }
        SmtExpr::Ite(c, t, e) => match eval_expr(c, model)? {
            SmtVal::Bool(true) => eval_expr(t, model),
            SmtVal::Bool(false) => eval_expr(e, model),
            _ => None,
        },
        SmtExpr::Neg(e) => match eval_expr(e, model)? {
            SmtVal::Int(v) => v.checked_neg().map(SmtVal::Int),
            _ => None,
        },
        SmtExpr::Abs(e) => match eval_expr(e, model)? {
            SmtVal::Int(v) => v.checked_abs().map(SmtVal::Int),
            _ => None,
        },
        SmtExpr::Add(xs) => {
            let mut acc: i128 = 0;
            for x in xs {
                if let SmtVal::Int(v) = eval_expr(x, model)? {
                    acc = acc.checked_add(v)?;
                } else {
                    return None;
                }
            }
            Some(SmtVal::Int(acc))
        }
        SmtExpr::Sub(a, b) => match (eval_expr(a, model)?, eval_expr(b, model)?) {
            (SmtVal::Int(x), SmtVal::Int(y)) => x.checked_sub(y).map(SmtVal::Int),
            _ => None,
        },
        SmtExpr::Mul(xs) => {
            let mut acc: i128 = 1;
            for x in xs {
                if let SmtVal::Int(v) = eval_expr(x, model)? {
                    acc = acc.checked_mul(v)?;
                } else {
                    return None;
                }
            }
            Some(SmtVal::Int(acc))
        }
        SmtExpr::Div(a, b) => match (eval_expr(a, model)?, eval_expr(b, model)?) {
            (SmtVal::Int(_), SmtVal::Int(0)) => None,
            (SmtVal::Int(x), SmtVal::Int(y)) => x.checked_div_euclid(y).map(SmtVal::Int),
            _ => None,
        },
        SmtExpr::Mod(a, b) => match (eval_expr(a, model)?, eval_expr(b, model)?) {
            (SmtVal::Int(_), SmtVal::Int(0)) => None,
            (SmtVal::Int(x), SmtVal::Int(y)) => x.checked_rem_euclid(y).map(SmtVal::Int),
            _ => None,
        },
        SmtExpr::Lt(a, b) => match (eval_expr(a, model)?, eval_expr(b, model)?) {
            (SmtVal::Int(x), SmtVal::Int(y)) => Some(SmtVal::Bool(x < y)),
            _ => None,
        },
        SmtExpr::Le(a, b) => match (eval_expr(a, model)?, eval_expr(b, model)?) {
            (SmtVal::Int(x), SmtVal::Int(y)) => Some(SmtVal::Bool(x <= y)),
            _ => None,
        },
        SmtExpr::Gt(a, b) => match (eval_expr(a, model)?, eval_expr(b, model)?) {
            (SmtVal::Int(x), SmtVal::Int(y)) => Some(SmtVal::Bool(x > y)),
            _ => None,
        },
        SmtExpr::Ge(a, b) => match (eval_expr(a, model)?, eval_expr(b, model)?) {
            (SmtVal::Int(x), SmtVal::Int(y)) => Some(SmtVal::Bool(x >= y)),
            _ => None,
        },
        SmtExpr::BvAnd(a, b) => match (eval_expr(a, model)?, eval_expr(b, model)?) {
            (SmtVal::BitVec128(x, wx), SmtVal::BitVec128(y, wy)) if wx == wy => {
                Some(SmtVal::BitVec128(x & y, wx))
            }
            _ => None,
        },
        SmtExpr::BvOr(a, b) => match (eval_expr(a, model)?, eval_expr(b, model)?) {
            (SmtVal::BitVec128(x, wx), SmtVal::BitVec128(y, wy)) if wx == wy => {
                Some(SmtVal::BitVec128(x | y, wx))
            }
            _ => None,
        },
        SmtExpr::BvXor(a, b) => match (eval_expr(a, model)?, eval_expr(b, model)?) {
            (SmtVal::BitVec128(x, wx), SmtVal::BitVec128(y, wy)) if wx == wy => {
                Some(SmtVal::BitVec128(x ^ y, wx))
            }
            _ => None,
        },
        SmtExpr::BvULt(a, b) => match (eval_expr(a, model)?, eval_expr(b, model)?) {
            (SmtVal::BitVec128(x, wx), SmtVal::BitVec128(y, wy)) if wx == wy => {
                Some(SmtVal::Bool(x < y))
            }
            _ => None,
        },
        SmtExpr::BvULe(a, b) => match (eval_expr(a, model)?, eval_expr(b, model)?) {
            (SmtVal::BitVec128(x, wx), SmtVal::BitVec128(y, wy)) if wx == wy => {
                Some(SmtVal::Bool(x <= y))
            }
            _ => None,
        },
        SmtExpr::App(_, _) => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Sexp {
    Atom(String),
    List(Vec<Sexp>),
}

fn parse_sexp(input: &str) -> Result<Sexp, String> {
    let tokens = tokenize_sexp(input)?;
    let (node, rest) = parse_sexp_tokens(&tokens)?;
    if !rest.is_empty() {
        return Err("Trailing tokens in S-expression".to_string());
    }
    Ok(node)
}

fn tokenize_sexp(input: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut chars = input.chars().peekable();
    while let Some(&ch) = chars.peek() {
        if ch.is_whitespace() {
            let _ = chars.next();
        } else if ch == ';' {
            for c in chars.by_ref() {
                if c == '\n' {
                    break;
                }
            }
        } else if ch == '(' || ch == ')' {
            out.push(ch.to_string());
            let _ = chars.next();
        } else if ch == '|' {
            let _ = chars.next();
            let mut sym = String::new();
            let mut closed = false;
            for c in chars.by_ref() {
                if c == '|' {
                    closed = true;
                    break;
                }
                sym.push(c);
            }
            if !closed {
                return Err("Unclosed quoted symbol in solver output".to_string());
            }
            out.push(sym);
        } else if ch == '"' {
            let _ = chars.next();
            let mut s = String::from("\"");
            while let Some(c) = chars.next() {
                s.push(c);
                if c == '"' {
                    if chars.peek() == Some(&'"') {
                        let _ = chars.next();
                    } else {
                        break;
                    }
                }
            }
            out.push(s);
        } else {
            let mut atom = String::new();
            while let Some(&c) = chars.peek() {
                if c.is_whitespace() || c == '(' || c == ')' {
                    break;
                }
                atom.push(c);
                let _ = chars.next();
            }
            out.push(atom);
        }
    }
    Ok(out)
}

fn parse_sexp_tokens(tokens: &[String]) -> Result<(Sexp, &[String]), String> {
    let first = tokens.first().ok_or("Unexpected EOF in S-expression")?;
    if first == "(" {
        let mut items = Vec::new();
        let mut cur = &tokens[1..];
        loop {
            let head = cur.first().ok_or("Unclosed '(' in S-expression")?;
            if head == ")" {
                return Ok((Sexp::List(items), &cur[1..]));
            }
            let (elem, next) = parse_sexp_tokens(cur)?;
            items.push(elem);
            cur = next;
        }
    } else if first == ")" {
        Err("Unexpected ')' in S-expression".to_string())
    } else {
        Ok((Sexp::Atom(first.clone()), &tokens[1..]))
    }
}

fn sexp_to_val(node: &Sexp) -> Option<SmtVal> {
    match node {
        Sexp::Atom(a) => {
            if a == "true" {
                Some(SmtVal::Bool(true))
            } else if a == "false" {
                Some(SmtVal::Bool(false))
            } else if let Some(hex_str) = a.strip_prefix("#x") {
                let width = (hex_str.len() * 4) as u32;
                let v = u128::from_str_radix(hex_str, 16).ok()?;
                Some(SmtVal::BitVec128(v, width))
            } else if let Some(bin_str) = a.strip_prefix("#b") {
                let width = bin_str.len() as u32;
                let v = u128::from_str_radix(bin_str, 2).ok()?;
                Some(SmtVal::BitVec128(v, width))
            } else {
                a.parse::<i128>().ok().map(SmtVal::Int)
            }
        }
        Sexp::List(items) => {
            if items.len() == 2 && items[0] == Sexp::Atom("-".to_string()) {
                if let Some(SmtVal::Int(v)) = sexp_to_val(&items[1]) {
                    return v.checked_neg().map(SmtVal::Int);
                }
            }
            if items.len() == 3 && items[0] == Sexp::Atom("_".to_string()) {
                if let (Sexp::Atom(bv_tok), Sexp::Atom(w_tok)) = (&items[1], &items[2]) {
                    if let Some(num_str) = bv_tok.strip_prefix("bv") {
                        let v = num_str.parse::<u128>().ok()?;
                        let w = w_tok.parse::<u32>().ok()?;
                        return Some(SmtVal::BitVec128(v, w));
                    }
                }
            }
            None
        }
    }
}

/// Parses Z3 `(get-value ((x (- 6)) (b true) ...))` response into `SmtModel`.
pub fn parse_get_value_response(raw: &str) -> Result<SmtModel, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(BTreeMap::new());
    }
    let root = parse_sexp(trimmed)?;
    let Sexp::List(pairs) = root else {
        return Err(format!(
            "Expected list in get-value response, got: {trimmed}"
        ));
    };
    let mut model = BTreeMap::new();
    for pair in pairs {
        if let Sexp::List(kv) = pair {
            if kv.len() == 2 {
                if let Sexp::Atom(var_name) = &kv[0] {
                    if let Some(val) = sexp_to_val(&kv[1]) {
                        model.insert(var_name.clone(), val);
                    }
                }
            }
        }
    }
    Ok(model)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_z3_get_value_output_and_validates_ir() {
        let raw =
            "((x (- 6))\n (|user.id| 42)\n (flag true)\n (ip #x00000000000000000000ffffc0a80101))";
        let m = parse_get_value_response(raw).unwrap();
        assert_eq!(m.get("x"), Some(&SmtVal::Int(-6)));
        assert_eq!(m.get("user.id"), Some(&SmtVal::Int(42)));
        assert_eq!(m.get("flag"), Some(&SmtVal::Bool(true)));
        assert_eq!(
            m.get("ip"),
            Some(&SmtVal::BitVec128(0x00000000000000000000ffffc0a80101, 128))
        );

        let mut ob = SmtObligation::new("test");
        ob.declare_const("x", SmtSort::Int);
        ob.declare_const("flag", SmtSort::Bool);
        ob.assert(SmtExpr::Lt(
            Box::new(SmtExpr::var("x")),
            Box::new(SmtExpr::IntLit(-5)),
        ));
        ob.assert(SmtExpr::var("flag"));
        ob.validate_model(&m).unwrap();
    }

    #[test]
    fn floor_and_trunc_division_match_python_and_js_across_all_quadrants() {
        let cases = [
            (7_i128, 3_i128),
            (-7, 3),
            (7, -3),
            (-7, -3),
            (0, -5),
            (-9, 3),
        ];
        let py_expected = [(2, 1), (-3, 2), (-3, -2), (2, -1), (0, 0), (-3, 0)];
        let ts_expected = [(2, 1), (-2, -1), (-2, 1), (2, -1), (0, 0), (-3, 0)];

        for (idx, &(a, b)) in cases.iter().enumerate() {
            let mut m = SmtModel::new();
            m.insert("a".into(), SmtVal::Int(a));
            m.insert("b".into(), SmtVal::Int(b));

            let pq = eval_expr(
                &SmtExpr::py_floor_div(SmtExpr::var("a"), SmtExpr::var("b")),
                &m,
            );
            let pr = eval_expr(
                &SmtExpr::py_floor_mod(SmtExpr::var("a"), SmtExpr::var("b")),
                &m,
            );
            assert_eq!(
                pq,
                Some(SmtVal::Int(py_expected[idx].0)),
                "py div case {idx}"
            );
            assert_eq!(
                pr,
                Some(SmtVal::Int(py_expected[idx].1)),
                "py mod case {idx}"
            );

            let tq = eval_expr(
                &SmtExpr::ts_trunc_div(SmtExpr::var("a"), SmtExpr::var("b")),
                &m,
            );
            let tr = eval_expr(
                &SmtExpr::ts_trunc_mod(SmtExpr::var("a"), SmtExpr::var("b")),
                &m,
            );
            assert_eq!(
                tq,
                Some(SmtVal::Int(ts_expected[idx].0)),
                "ts div case {idx}"
            );
            assert_eq!(
                tr,
                Some(SmtVal::Int(ts_expected[idx].1)),
                "ts mod case {idx}"
            );
        }
    }
}
