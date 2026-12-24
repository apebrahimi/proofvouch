use std::collections::{BTreeMap, BTreeSet};

use sqlparser::ast::{
    BinaryOperator, CastKind, Expr, FunctionArg, FunctionArgExpr, FunctionArguments, InTarget,
    JsonPathElem, Query, SelectItem, SetExpr, TableFactor, UnaryOperator, Value,
};

use crate::config::VerifyConfig;
use crate::domains::rls::schema::{
    normalize_obj_name, ColScalarKind, ColumnMeta, RlsCommand, RlsSchemaState, TableMeta,
};
use crate::solver::dfa::{DfaError, MintermPartition, PatternSpec};
use crate::solver::smtlib::{SmtExpr, SmtModel, SmtObligation, SmtSort, SmtVal};

pub const UUID_WITNESS_1: &str = "00000000-0000-0000-0000-000000000001";
pub const UUID_WITNESS_2: &str = "00000000-0000-0000-0000-000000000002";

#[derive(Debug, Clone)]
pub struct RlsLowerError {
    pub code: &'static str,
    pub message: String,
}

/// Kleene 3-valued SQL expression (`val`, `is_null`).
/// For booleans:
///   TRUE    = (val = true,  is_null = false)
///   FALSE   = (val = false, is_null = false)
///   UNKNOWN = (val = false, is_null = true)
#[derive(Debug, Clone)]
pub enum KleeneVal {
    Bool {
        val: SmtExpr,
        is_null: SmtExpr,
    },
    Scalar {
        val: SmtExpr,
        is_null: SmtExpr,
        is_string_pool: bool,
    },
    JsonRoot,
}

impl KleeneVal {
    pub fn sql_true() -> Self {
        Self::Bool {
            val: SmtExpr::BoolLit(true),
            is_null: SmtExpr::BoolLit(false),
        }
    }

    pub fn sql_false() -> Self {
        Self::Bool {
            val: SmtExpr::BoolLit(false),
            is_null: SmtExpr::BoolLit(false),
        }
    }

    pub fn sql_null_bool() -> Self {
        Self::Bool {
            val: SmtExpr::BoolLit(false),
            is_null: SmtExpr::BoolLit(true),
        }
    }

    /// SQL RLS `USING` and `WITH CHECK` grant access iff the predicate evaluates to `TRUE`
    /// (`!is_null && val`). Both `FALSE` and `NULL` deny access.
    pub fn is_sql_true(&self) -> Result<SmtExpr, RlsLowerError> {
        match self {
            Self::Bool { val, is_null } => Ok(SmtExpr::and(vec![
                SmtExpr::not(is_null.clone()),
                val.clone(),
            ])),
            _ => Err(RlsLowerError {
                code: "RLS_SQL_PARSE_ERROR",
                message: "Expected boolean SQL predicate in RLS policy".to_string(),
            }),
        }
    }

    pub fn kleene_not(self) -> Result<Self, RlsLowerError> {
        match self {
            Self::Bool { val, is_null } => Ok(Self::Bool {
                val: SmtExpr::and(vec![SmtExpr::not(is_null.clone()), SmtExpr::not(val)]),
                is_null,
            }),
            _ => Err(RlsLowerError {
                code: "RLS_SQL_PARSE_ERROR",
                message: "NOT applied to non-boolean SQL value".to_string(),
            }),
        }
    }

    pub fn kleene_and(self, rhs: Self) -> Result<Self, RlsLowerError> {
        match (self, rhs) {
            (
                Self::Bool {
                    val: v1,
                    is_null: n1,
                },
                Self::Bool {
                    val: v2,
                    is_null: n2,
                },
            ) => {
                let t1 = SmtExpr::and(vec![SmtExpr::not(n1.clone()), v1.clone()]);
                let f1 = SmtExpr::and(vec![SmtExpr::not(n1), SmtExpr::not(v1)]);
                let t2 = SmtExpr::and(vec![SmtExpr::not(n2.clone()), v2.clone()]);
                let f2 = SmtExpr::and(vec![SmtExpr::not(n2), SmtExpr::not(v2)]);

                let def_true = SmtExpr::and(vec![t1, t2]);
                let def_false = SmtExpr::or(vec![f1, f2]);
                let is_null = SmtExpr::and(vec![
                    SmtExpr::not(def_true.clone()),
                    SmtExpr::not(def_false),
                ]);
                Ok(Self::Bool {
                    val: def_true,
                    is_null,
                })
            }
            _ => Err(RlsLowerError {
                code: "RLS_SQL_PARSE_ERROR",
                message: "AND applied to non-boolean SQL operand".to_string(),
            }),
        }
    }

    pub fn kleene_or(self, rhs: Self) -> Result<Self, RlsLowerError> {
        match (self, rhs) {
            (
                Self::Bool {
                    val: v1,
                    is_null: n1,
                },
                Self::Bool {
                    val: v2,
                    is_null: n2,
                },
            ) => {
                let t1 = SmtExpr::and(vec![SmtExpr::not(n1.clone()), v1.clone()]);
                let f1 = SmtExpr::and(vec![SmtExpr::not(n1), SmtExpr::not(v1)]);
                let t2 = SmtExpr::and(vec![SmtExpr::not(n2.clone()), v2.clone()]);
                let f2 = SmtExpr::and(vec![SmtExpr::not(n2), SmtExpr::not(v2)]);

                let def_true = SmtExpr::or(vec![t1, t2]);
                let def_false = SmtExpr::and(vec![f1, f2]);
                let is_null = SmtExpr::and(vec![
                    SmtExpr::not(def_true.clone()),
                    SmtExpr::not(def_false),
                ]);
                Ok(Self::Bool {
                    val: def_true,
                    is_null,
                })
            }
            _ => Err(RlsLowerError {
                code: "RLS_SQL_PARSE_ERROR",
                message: "OR applied to non-boolean SQL operand".to_string(),
            }),
        }
    }

    pub fn is_null_expr(&self) -> SmtExpr {
        match self {
            Self::Bool { is_null, .. } | Self::Scalar { is_null, .. } => is_null.clone(),
            Self::JsonRoot => SmtExpr::BoolLit(false),
        }
    }
}

pub struct StringArena {
    specs: Vec<PatternSpec>,
    exact_map: BTreeMap<String, usize>,
    pub partition: Option<MintermPartition>,
}

impl StringArena {
    pub fn new() -> Self {
        let mut s = Self {
            specs: Vec::new(),
            exact_map: BTreeMap::new(),
            partition: None,
        };
        for seed in [
            "anon",
            "authenticated",
            "service_role",
            "public",
            "true",
            "false",
            UUID_WITNESS_1,
            UUID_WITNESS_2,
        ] {
            s.register_exact(seed);
        }
        s
    }

    pub fn register_exact(&mut self, lit: &str) -> usize {
        if let Some(&idx) = self.exact_map.get(lit) {
            return idx;
        }
        let idx = self.specs.len();
        self.specs.push(PatternSpec::Exact {
            value: lit.to_string(),
            case_insensitive: false,
        });
        self.exact_map.insert(lit.to_string(), idx);
        idx
    }

    pub fn register_pattern(&mut self, spec: PatternSpec) -> usize {
        if let Some(pos) = self.specs.iter().position(|p| p == &spec) {
            return pos;
        }
        let idx = self.specs.len();
        self.specs.push(spec);
        idx
    }

    pub fn compile(&mut self) -> Result<(), RlsLowerError> {
        let part = MintermPartition::build(&self.specs).map_err(|e| match e {
            DfaError::NonRegularOrInvalidRegex(m) => RlsLowerError {
                code: "RLS_REGEX_NON_REGULAR",
                message: m,
            },
            DfaError::TooManyPatterns(n) => RlsLowerError {
                code: "DFA_STATE_CAP_EXCEEDED",
                message: format!("Too many string patterns ({n}) in single obligation"),
            },
            DfaError::StateCapExceeded(c) => RlsLowerError {
                code: "DFA_STATE_CAP_EXCEEDED",
                message: format!("String DFA product exceeded {c} states"),
            },
        })?;
        self.partition = Some(part);
        Ok(())
    }

    pub fn exact_class_index(&self, lit: &str) -> Option<i128> {
        let pat_idx = *self.exact_map.get(lit)?;
        let part = self.partition.as_ref()?;
        let bit = 1_u64 << pat_idx;
        part.classes
            .iter()
            .find(|c| (c.mask & bit) != 0)
            .map(|c| c.index as i128)
    }

    pub fn pattern_match_on_val(&self, val_expr: &SmtExpr, pat_idx: usize) -> SmtExpr {
        let Some(part) = &self.partition else {
            return SmtExpr::BoolLit(false);
        };
        let bit = 1_u64 << pat_idx;
        let matching: Vec<SmtExpr> = part
            .classes
            .iter()
            .filter(|c| (c.mask & bit) != 0)
            .map(|c| SmtExpr::eq(val_expr.clone(), SmtExpr::IntLit(c.index as i128)))
            .collect();
        SmtExpr::or(matching)
    }

    pub fn max_class_index(&self) -> i128 {
        self.partition
            .as_ref()
            .map(|p| (p.classes.len().saturating_sub(1)) as i128)
            .unwrap_or(0)
    }

    pub fn decode_val(&self, v: i128) -> Option<String> {
        let part = self.partition.as_ref()?;
        let u = usize::try_from(v).ok()?;
        part.classes.get(u).map(|c| c.witness.clone())
    }
}

impl Default for StringArena {
    fn default() -> Self {
        Self::new()
    }
}

pub fn collect_patterns_from_expr(
    expr: &Expr,
    schema: &RlsSchemaState,
    arena: &mut StringArena,
    visited_fns: &mut BTreeSet<String>,
) -> Result<(), RlsLowerError> {
    match expr {
        Expr::Value(v) => {
            if let Value::SingleQuotedString(s)
            | Value::DollarQuotedString(sqlparser::ast::DollarQuotedString {
                value: s, ..
            }) = &v.value
            {
                arena.register_exact(s);
            }
        }
        Expr::Nested(inner)
        | Expr::UnaryOp { expr: inner, .. }
        | Expr::IsNull(inner)
        | Expr::IsNotNull(inner)
        | Expr::IsTrue(inner)
        | Expr::IsNotTrue(inner)
        | Expr::IsFalse(inner)
        | Expr::IsNotFalse(inner)
        | Expr::Cast { expr: inner, .. } => {
            collect_patterns_from_expr(inner, schema, arena, visited_fns)?;
        }
        Expr::BinaryOp { left, op, right } => {
            collect_patterns_from_expr(left, schema, arena, visited_fns)?;
            collect_patterns_from_expr(right, schema, arena, visited_fns)?;
            if matches!(
                op,
                BinaryOperator::PGRegexMatch
                    | BinaryOperator::PGRegexIMatch
                    | BinaryOperator::PGRegexNotMatch
                    | BinaryOperator::PGRegexNotIMatch
            ) {
                if let Some(pat_str) = extract_string_literal(right) {
                    let ci = matches!(
                        op,
                        BinaryOperator::PGRegexIMatch | BinaryOperator::PGRegexNotIMatch
                    );
                    arena.register_pattern(PatternSpec::Regex {
                        pattern: pat_str,
                        case_insensitive: ci,
                    });
                }
            }
        }
        Expr::IsDistinctFrom(a, b) | Expr::IsNotDistinctFrom(a, b) => {
            collect_patterns_from_expr(a, schema, arena, visited_fns)?;
            collect_patterns_from_expr(b, schema, arena, visited_fns)?;
        }
        Expr::Between {
            expr: e, low, high, ..
        } => {
            collect_patterns_from_expr(e, schema, arena, visited_fns)?;
            collect_patterns_from_expr(low, schema, arena, visited_fns)?;
            collect_patterns_from_expr(high, schema, arena, visited_fns)?;
        }
        Expr::Like {
            expr: e,
            pattern,
            escape_char,
            ..
        } => {
            collect_patterns_from_expr(e, schema, arena, visited_fns)?;
            if let Some(p) = extract_string_literal(pattern) {
                let esc = escape_char
                    .as_deref()
                    .and_then(extract_string_literal)
                    .and_then(|s| s.chars().next());
                arena.register_pattern(PatternSpec::SqlLike {
                    pattern: p,
                    case_insensitive: false,
                    escape: esc,
                });
            }
        }
        Expr::ILike {
            expr: e,
            pattern,
            escape_char,
            ..
        } => {
            collect_patterns_from_expr(e, schema, arena, visited_fns)?;
            if let Some(p) = extract_string_literal(pattern) {
                let esc = escape_char
                    .as_deref()
                    .and_then(extract_string_literal)
                    .and_then(|s| s.chars().next());
                arena.register_pattern(PatternSpec::SqlLike {
                    pattern: p,
                    case_insensitive: true,
                    escape: esc,
                });
            }
        }
        Expr::In {
            expr: e, target, ..
        } => {
            collect_patterns_from_expr(e, schema, arena, visited_fns)?;
            match target {
                InTarget::List(list) => {
                    for item in list {
                        collect_patterns_from_expr(item, schema, arena, visited_fns)?;
                    }
                }
                InTarget::Subquery(subquery) => {
                    collect_patterns_from_query(subquery, schema, arena, visited_fns)?;
                }
                InTarget::Unnest(arr) => {
                    collect_patterns_from_expr(arr, schema, arena, visited_fns)?;
                }
                _ => {}
            }
        }
        Expr::AnyOp { left, right, .. } => {
            collect_patterns_from_expr(left, schema, arena, visited_fns)?;
            collect_patterns_from_expr(right, schema, arena, visited_fns)?;
        }
        Expr::Array(arr) => {
            for item in &arr.elem {
                collect_patterns_from_expr(item, schema, arena, visited_fns)?;
            }
        }
        Expr::Case {
            operand,
            conditions,
            else_result,
            ..
        } => {
            if let Some(op) = operand {
                collect_patterns_from_expr(op, schema, arena, visited_fns)?;
            }
            for cw in conditions {
                collect_patterns_from_expr(&cw.condition, schema, arena, visited_fns)?;
                collect_patterns_from_expr(&cw.result, schema, arena, visited_fns)?;
            }
            if let Some(el) = else_result {
                collect_patterns_from_expr(el, schema, arena, visited_fns)?;
            }
        }
        Expr::Exists { subquery, .. } | Expr::Subquery(subquery) => {
            collect_patterns_from_query(subquery, schema, arena, visited_fns)?;
        }
        Expr::Function(func) => {
            let fname = func.name.to_string().to_ascii_lowercase();
            if let FunctionArguments::List(arg_list) = &func.args {
                for a in &arg_list.args {
                    if let FunctionArg::Unnamed(FunctionArgExpr::Expr(ae))
                    | FunctionArg::Named {
                        arg: FunctionArgExpr::Expr(ae),
                        ..
                    } = a
                    {
                        collect_patterns_from_expr(ae, schema, arena, visited_fns)?;
                    }
                }
            }
            if let Some(meta) = schema.lookup_function(&fname) {
                if let Some(body) = &meta.sql_body_expr {
                    if visited_fns.insert(meta.qualified_name.clone()) {
                        collect_patterns_from_expr(body, schema, arena, visited_fns)?;
                        visited_fns.remove(&meta.qualified_name);
                    }
                }
            }
        }
        _ => {}
    }
    Ok(())
}

fn collect_patterns_from_query(
    q: &Query,
    schema: &RlsSchemaState,
    arena: &mut StringArena,
    visited_fns: &mut BTreeSet<String>,
) -> Result<(), RlsLowerError> {
    if let SetExpr::Select(sel) = q.body.as_ref() {
        for item in &sel.projection {
            if let SelectItem::UnnamedExpr(e) | SelectItem::ExprWithAlias { expr: e, .. } = item {
                collect_patterns_from_expr(e, schema, arena, visited_fns)?;
            }
        }
        if let Some(selection) = &sel.selection {
            collect_patterns_from_expr(selection, schema, arena, visited_fns)?;
        }
        for twj in &sel.from {
            if let TableFactor::Table { name, .. } = &twj.relation {
                let (_, _, qname) = normalize_obj_name(name);
                if let Some(inner_tbl) = schema.tables.get(&qname) {
                    for pol in inner_tbl.policies.values() {
                        if let Some(u) = &pol.using_expr {
                            if visited_fns.insert(format!("tbl:{qname}:{}", pol.name)) {
                                collect_patterns_from_expr(u, schema, arena, visited_fns)?;
                                visited_fns.remove(&format!("tbl:{qname}:{}", pol.name));
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

pub fn extract_string_literal(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Value(v) => match &v.value {
            Value::SingleQuotedString(s) => Some(s.clone()),
            Value::DollarQuotedString(d) => Some(d.value.clone()),
            _ => None,
        },
        Expr::Cast { expr: inner, .. } | Expr::Nested(inner) => extract_string_literal(inner),
        _ => None,
    }
}

#[derive(Clone)]
pub struct RowBinding {
    pub table_qname: String,
    pub alias: String,
    pub row_prefix: String,
}

pub struct RlsLoweringCtx<'a> {
    pub schema: &'a RlsSchemaState,
    pub cfg: &'a VerifyConfig,
    pub arena: &'a StringArena,
    pub ob: &'a mut SmtObligation,
    pub session_role: String,
    pub declared_cols: BTreeMap<String, (ColScalarKind, bool)>,
    pub declared_jwt_claims: BTreeSet<String>,
    pub skolem_counter: usize,
    pub active_invoker_stack: Vec<String>,
    pub bypass_inner_rls: bool,
    pub param_bindings: BTreeMap<String, KleeneVal>,
}

impl<'a> RlsLoweringCtx<'a> {
    pub fn new(
        schema: &'a RlsSchemaState,
        cfg: &'a VerifyConfig,
        arena: &'a StringArena,
        ob: &'a mut SmtObligation,
        session_role: &str,
    ) -> Self {
        let mut ctx = Self {
            schema,
            cfg,
            arena,
            ob,
            session_role: session_role.to_string(),
            declared_cols: BTreeMap::new(),
            declared_jwt_claims: BTreeSet::new(),
            skolem_counter: 0,
            active_invoker_stack: Vec::new(),
            bypass_inner_rls: false,
            param_bindings: BTreeMap::new(),
        };
        ctx.init_session_vars();
        ctx
    }

    fn init_session_vars(&mut self) {
        // Session role
        self.declare_string_pool_var("session__role", true);
        if let Some(role_idx) = self.arena.exact_class_index(&self.session_role) {
            self.ob.assert(SmtExpr::eq(
                SmtExpr::var("session__role__val"),
                SmtExpr::IntLit(role_idx),
            ));
        }

        // Session auth.uid()
        self.declare_string_pool_var("session__uid", false);
        if self.session_role == "anon" {
            self.ob.assert(SmtExpr::var("session__uid__null"));
        }
    }

    pub fn declare_string_pool_var(&mut self, prefix: &str, not_null: bool) {
        let val_name = format!("{prefix}__val");
        let null_name = format!("{prefix}__null");
        self.ob.declare_const(&val_name, SmtSort::Int);
        self.ob.declare_const(&null_name, SmtSort::Bool);
        let max_c = self.arena.max_class_index();
        self.ob.assert(SmtExpr::Ge(
            Box::new(SmtExpr::var(&val_name)),
            Box::new(SmtExpr::IntLit(0)),
        ));
        self.ob.assert(SmtExpr::Le(
            Box::new(SmtExpr::var(&val_name)),
            Box::new(SmtExpr::IntLit(max_c)),
        ));
        if not_null {
            self.ob.assert(SmtExpr::not(SmtExpr::var(&null_name)));
        }
        let target_idx = self.arena.exact_class_index(UUID_WITNESS_1).unwrap_or(0);
        self.ob.minimize(SmtExpr::Abs(Box::new(SmtExpr::Sub(
            Box::new(SmtExpr::var(&val_name)),
            Box::new(SmtExpr::IntLit(target_idx)),
        ))));
    }

    pub fn ensure_row_column(
        &mut self,
        row: &RowBinding,
        col_name: &str,
        hint_kind: Option<ColScalarKind>,
    ) -> KleeneVal {
        let cname = col_name.to_ascii_lowercase();
        let prefix = format!("{}__col__{cname}", row.row_prefix);

        let meta_opt = self
            .schema
            .tables
            .get(&row.table_qname)
            .and_then(|t| t.columns.get(&cname));

        let kind = meta_opt
            .map(|m| m.kind)
            .or(hint_kind)
            .unwrap_or(ColScalarKind::Uuid);
        let not_null = meta_opt.map(|m| m.not_null).unwrap_or(false);

        if !self.declared_cols.contains_key(&prefix) {
            self.declared_cols.insert(prefix.clone(), (kind, not_null));
            let val_name = format!("{prefix}__val");
            let null_name = format!("{prefix}__null");
            match kind {
                ColScalarKind::Bool => {
                    self.ob.declare_const(&val_name, SmtSort::Bool);
                    self.ob.declare_const(&null_name, SmtSort::Bool);
                }
                ColScalarKind::Int | ColScalarKind::Timestamp => {
                    self.ob.declare_const(&val_name, SmtSort::Int);
                    self.ob.declare_const(&null_name, SmtSort::Bool);
                    self.ob
                        .minimize(SmtExpr::Abs(Box::new(SmtExpr::var(&val_name))));
                }
                _ => {
                    self.declare_string_pool_var(&prefix, not_null);
                }
            }
            if not_null {
                self.ob.assert(SmtExpr::not(SmtExpr::var(&null_name)));
            }
        }

        let (actual_kind, _) = self.declared_cols[&prefix];
        let val_expr = SmtExpr::var(format!("{prefix}__val"));
        let null_expr = SmtExpr::var(format!("{prefix}__null"));
        match actual_kind {
            ColScalarKind::Bool => KleeneVal::Bool {
                val: val_expr,
                is_null: null_expr,
            },
            ColScalarKind::Int | ColScalarKind::Timestamp => KleeneVal::Scalar {
                val: val_expr,
                is_null: null_expr,
                is_string_pool: false,
            },
            _ => KleeneVal::Scalar {
                val: val_expr,
                is_null: null_expr,
                is_string_pool: true,
            },
        }
    }

    pub fn ensure_jwt_claim(&mut self, claim_key: &str) -> KleeneVal {
        let key_clean: String = claim_key
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .collect();
        if key_clean == "sub" {
            return KleeneVal::Scalar {
                val: SmtExpr::var("session__uid__val"),
                is_null: SmtExpr::var("session__uid__null"),
                is_string_pool: true,
            };
        }
        if key_clean == "role" {
            return KleeneVal::Scalar {
                val: SmtExpr::var("session__role__val"),
                is_null: SmtExpr::var("session__role__null"),
                is_string_pool: true,
            };
        }
        let prefix = format!("jwt__{key_clean}");
        if self.declared_jwt_claims.insert(key_clean) {
            self.declare_string_pool_var(&prefix, false);
        }
        KleeneVal::Scalar {
            val: SmtExpr::var(format!("{prefix}__val")),
            is_null: SmtExpr::var(format!("{prefix}__null")),
            is_string_pool: true,
        }
    }

    /// Computes PostgreSQL effective RLS boolean (`Eff`) for `(table, cmd, role)` on `row`.
    /// `use_with_check`: false uses `USING` predicates, true uses `WITH CHECK` predicates.
    pub fn effective_table_rls(
        &mut self,
        table: &TableMeta,
        cmd: RlsCommand,
        use_with_check: bool,
        row: &RowBinding,
    ) -> Result<SmtExpr, RlsLowerError> {
        if !table.rls_enabled {
            return Ok(SmtExpr::BoolLit(true));
        }

        let mut perm_disj = Vec::new();
        let mut rest_conj = Vec::new();
        let scope = vec![row.clone()];

        for pol in table.policies.values() {
            if !pol.matches_command(cmd)
                || !self.schema.policy_applies_to_role(pol, &self.session_role)
            {
                continue;
            }
            let expr_opt = if use_with_check {
                pol.effective_with_check(cmd)
            } else {
                pol.effective_using(cmd)
            };
            let pred_smt = match expr_opt {
                Some(e) => self.lower_expr(e, &scope)?.is_sql_true()?,
                None => SmtExpr::BoolLit(true),
            };
            if pol.permissive {
                perm_disj.push(pred_smt);
            } else {
                rest_conj.push(pred_smt);
            }
        }

        if perm_disj.is_empty() {
            return Ok(SmtExpr::BoolLit(false));
        }
        let mut all = vec![SmtExpr::or(perm_disj)];
        all.extend(rest_conj);
        Ok(SmtExpr::and(all))
    }

    pub fn lower_expr(
        &mut self,
        expr: &Expr,
        scopes: &[RowBinding],
    ) -> Result<KleeneVal, RlsLowerError> {
        match expr {
            Expr::Nested(inner) => self.lower_expr(inner, scopes),
            Expr::Value(v) => match &v.value {
                Value::Boolean(b) => Ok(KleeneVal::Bool {
                    val: SmtExpr::BoolLit(*b),
                    is_null: SmtExpr::BoolLit(false),
                }),
                Value::Null => Ok(KleeneVal::Scalar {
                    val: SmtExpr::IntLit(0),
                    is_null: SmtExpr::BoolLit(true),
                    is_string_pool: true,
                }),
                Value::Number(n, _) => {
                    let parsed = n.parse::<i128>().map_err(|_| RlsLowerError {
                        code: "CODE_UNSUPPORTED_CONSTRUCT",
                        message: format!("Non-integer numeric literal '{n}' in RLS predicate"),
                    })?;
                    Ok(KleeneVal::Scalar {
                        val: SmtExpr::IntLit(parsed),
                        is_null: SmtExpr::BoolLit(false),
                        is_string_pool: false,
                    })
                }
                Value::SingleQuotedString(s) => {
                    let idx = self.arena.exact_class_index(s).unwrap_or(0);
                    Ok(KleeneVal::Scalar {
                        val: SmtExpr::IntLit(idx),
                        is_null: SmtExpr::BoolLit(false),
                        is_string_pool: true,
                    })
                }
                Value::DollarQuotedString(d) => {
                    let idx = self.arena.exact_class_index(&d.value).unwrap_or(0);
                    Ok(KleeneVal::Scalar {
                        val: SmtExpr::IntLit(idx),
                        is_null: SmtExpr::BoolLit(false),
                        is_string_pool: true,
                    })
                }
                other => Err(RlsLowerError {
                    code: "RLS_SQL_PARSE_ERROR",
                    message: format!("Unsupported literal {other} in RLS predicate"),
                }),
            },
            Expr::Identifier(id) => {
                let name = id.value.to_ascii_lowercase();
                if matches!(
                    name.as_str(),
                    "current_timestamp"
                        | "current_date"
                        | "current_time"
                        | "localtime"
                        | "localtimestamp"
                ) {
                    return self.lower_temporal_now();
                }
                if matches!(
                    name.as_str(),
                    "current_user" | "current_role" | "session_user"
                ) {
                    return Ok(KleeneVal::Scalar {
                        val: SmtExpr::var("session__role__val"),
                        is_null: SmtExpr::var("session__role__null"),
                        is_string_pool: true,
                    });
                }
                if let Some(bound) = self.param_bindings.get(&name) {
                    return Ok(bound.clone());
                }
                // Resolve against innermost scope whose table defines `name`, falling back to innermost scope
                for sc in scopes.iter().rev() {
                    if let Some(tbl) = self.schema.tables.get(&sc.table_qname) {
                        if tbl.columns.contains_key(&name) {
                            return Ok(self.ensure_row_column(sc, &name, None));
                        }
                    }
                }
                let target = scopes.last().ok_or_else(|| RlsLowerError {
                    code: "RLS_SQL_PARSE_ERROR",
                    message: format!("Unbound column identifier '{name}'"),
                })?;
                Ok(self.ensure_row_column(target, &name, None))
            }
            Expr::CompoundIdentifier(parts) => {
                if parts.len() >= 2 {
                    let col = parts.last().unwrap().value.to_ascii_lowercase();
                    let qualifier = parts[parts.len() - 2].value.to_ascii_lowercase();
                    if let Some(bound) = self.param_bindings.get(&format!("{qualifier}.{col}")) {
                        return Ok(bound.clone());
                    }
                    for sc in scopes.iter().rev() {
                        let short_tbl = sc
                            .table_qname
                            .split('.')
                            .next_back()
                            .unwrap_or(&sc.table_qname);
                        if sc.alias == qualifier
                            || short_tbl == qualifier
                            || sc.table_qname == qualifier
                        {
                            return Ok(self.ensure_row_column(sc, &col, None));
                        }
                    }
                    if let Some(sc) = scopes.last() {
                        return Ok(self.ensure_row_column(sc, &col, None));
                    }
                }
                Err(RlsLowerError {
                    code: "RLS_SQL_PARSE_ERROR",
                    message: "Unable to resolve compound identifier".to_string(),
                })
            }
            Expr::Cast {
                kind: CastKind::Cast | CastKind::DoubleColon,
                expr: inner,
                data_type,
                ..
            } => {
                let dt = data_type.to_string().to_ascii_lowercase();
                let val = self.lower_expr(inner, scopes)?;
                if dt.starts_with("bool") {
                    if let KleeneVal::Scalar {
                        val: ref sv,
                        ref is_null,
                        is_string_pool: true,
                    } = val
                    {
                        if let Some(true_idx) = self.arena.exact_class_index("true") {
                            return Ok(KleeneVal::Bool {
                                val: SmtExpr::eq(sv.clone(), SmtExpr::IntLit(true_idx)),
                                is_null: is_null.clone(),
                            });
                        }
                    }
                }
                if dt.contains("int") || dt == "numeric" || dt == "serial" || dt == "bigserial" {
                    if let KleeneVal::Scalar {
                        val: sv,
                        is_null,
                        is_string_pool: true,
                    } = val
                    {
                        return Ok(KleeneVal::Scalar {
                            val: sv,
                            is_null,
                            is_string_pool: false,
                        });
                    }
                }
                Ok(val)
            }
            Expr::UnaryOp { op, expr: inner } => match op {
                UnaryOperator::Not => self.lower_expr(inner, scopes)?.kleene_not(),
                UnaryOperator::Minus => {
                    let v = self.lower_expr(inner, scopes)?;
                    match v {
                        KleeneVal::Scalar {
                            val,
                            is_null,
                            is_string_pool: false,
                        } => Ok(KleeneVal::Scalar {
                            val: SmtExpr::Neg(Box::new(val)),
                            is_null,
                            is_string_pool: false,
                        }),
                        _ => Err(RlsLowerError {
                            code: "RLS_SQL_PARSE_ERROR",
                            message: "Unary minus on non-numeric SQL operand".to_string(),
                        }),
                    }
                }
                UnaryOperator::Plus => self.lower_expr(inner, scopes),
                _ => Err(RlsLowerError {
                    code: "RLS_COMPLEX_COLLECTION_OP",
                    message: format!("Unsupported unary operator {op}"),
                }),
            },
            Expr::IsNull(inner) => {
                let v = self.lower_expr(inner, scopes)?;
                Ok(KleeneVal::Bool {
                    val: v.is_null_expr(),
                    is_null: SmtExpr::BoolLit(false),
                })
            }
            Expr::IsNotNull(inner) => {
                let v = self.lower_expr(inner, scopes)?;
                Ok(KleeneVal::Bool {
                    val: SmtExpr::not(v.is_null_expr()),
                    is_null: SmtExpr::BoolLit(false),
                })
            }
            Expr::IsTrue(inner) => {
                let t = self.lower_expr(inner, scopes)?.is_sql_true()?;
                Ok(KleeneVal::Bool {
                    val: t,
                    is_null: SmtExpr::BoolLit(false),
                })
            }
            Expr::IsNotTrue(inner) => {
                let t = self.lower_expr(inner, scopes)?.is_sql_true()?;
                Ok(KleeneVal::Bool {
                    val: SmtExpr::not(t),
                    is_null: SmtExpr::BoolLit(false),
                })
            }
            Expr::IsFalse(inner) => match self.lower_expr(inner, scopes)? {
                KleeneVal::Bool { val, is_null } => Ok(KleeneVal::Bool {
                    val: SmtExpr::and(vec![SmtExpr::not(is_null), SmtExpr::not(val)]),
                    is_null: SmtExpr::BoolLit(false),
                }),
                _ => Err(RlsLowerError {
                    code: "RLS_SQL_PARSE_ERROR",
                    message: "IS FALSE requires boolean operand".to_string(),
                }),
            },
            Expr::IsNotFalse(inner) => match self.lower_expr(inner, scopes)? {
                KleeneVal::Bool { val, is_null } => Ok(KleeneVal::Bool {
                    val: SmtExpr::or(vec![is_null, val]),
                    is_null: SmtExpr::BoolLit(false),
                }),
                _ => Err(RlsLowerError {
                    code: "RLS_SQL_PARSE_ERROR",
                    message: "IS NOT FALSE requires boolean operand".to_string(),
                }),
            },
            Expr::IsDistinctFrom(a, b) => {
                let eq_not_distinct = self.lower_is_not_distinct_from(a, b, scopes)?;
                eq_not_distinct.kleene_not()
            }
            Expr::IsNotDistinctFrom(a, b) => self.lower_is_not_distinct_from(a, b, scopes),
            Expr::Between {
                expr: e,
                negated,
                low,
                high,
            } => {
                let ge = Expr::BinaryOp {
                    left: e.clone(),
                    op: BinaryOperator::GtEq,
                    right: low.clone(),
                };
                let le = Expr::BinaryOp {
                    left: e.clone(),
                    op: BinaryOperator::LtEq,
                    right: high.clone(),
                };
                let conj = self
                    .lower_expr(&ge, scopes)?
                    .kleene_and(self.lower_expr(&le, scopes)?)?;
                if *negated {
                    conj.kleene_not()
                } else {
                    Ok(conj)
                }
            }
            Expr::Like {
                negated,
                expr: target,
                pattern,
                escape_char,
                ..
            } => {
                let esc = escape_char
                    .as_deref()
                    .and_then(extract_string_literal)
                    .and_then(|s| s.chars().next());
                self.lower_like(target, pattern, false, esc, *negated, scopes)
            }
            Expr::ILike {
                negated,
                expr: target,
                pattern,
                escape_char,
                ..
            } => {
                let esc = escape_char
                    .as_deref()
                    .and_then(extract_string_literal)
                    .and_then(|s| s.chars().next());
                self.lower_like(target, pattern, true, esc, *negated, scopes)
            }
            Expr::In {
                expr: target,
                target: in_target,
                negated,
                ..
            } => match in_target {
                InTarget::List(list) => {
                    if list.is_empty() {
                        return Ok(if *negated {
                            KleeneVal::sql_true()
                        } else {
                            KleeneVal::sql_false()
                        });
                    }
                    let mut acc: Option<KleeneVal> = None;
                    for item in list {
                        let cmp_expr = Expr::BinaryOp {
                            left: target.clone(),
                            op: BinaryOperator::Eq,
                            right: Box::new(item.clone()),
                        };
                        let step = self.lower_expr(&cmp_expr, scopes)?;
                        acc = Some(match acc {
                            None => step,
                            Some(prev) => prev.kleene_or(step)?,
                        });
                    }
                    let disj = acc.unwrap_or_else(KleeneVal::sql_false);
                    if *negated {
                        disj.kleene_not()
                    } else {
                        Ok(disj)
                    }
                }
                InTarget::Subquery(subquery) => {
                    self.lower_in_subquery(target, subquery, *negated, scopes)
                }
                InTarget::Unnest(arr) => {
                    let elems = extract_array_elements(arr).ok_or_else(|| RlsLowerError {
                        code: "RLS_COMPLEX_COLLECTION_OP",
                        message: "Dynamic UNNEST array in RLS policy".to_string(),
                    })?;
                    let mut acc: Option<KleeneVal> = None;
                    for item in elems {
                        let cmp_expr = Expr::BinaryOp {
                            left: target.clone(),
                            op: BinaryOperator::Eq,
                            right: Box::new(item),
                        };
                        let step = self.lower_expr(&cmp_expr, scopes)?;
                        acc = Some(match acc {
                            None => step,
                            Some(prev) => prev.kleene_or(step)?,
                        });
                    }
                    let disj = acc.unwrap_or_else(KleeneVal::sql_false);
                    if *negated {
                        disj.kleene_not()
                    } else {
                        Ok(disj)
                    }
                }
                _ => Err(RlsLowerError {
                    code: "RLS_UNSUPPORTED_SUBQUERY_FEATURE",
                    message: "Table-target IN clause is outside RLS fragment".to_string(),
                }),
            },
            Expr::AnyOp {
                left,
                compare_op,
                right,
                ..
            } => {
                let elems = extract_array_elements(right).ok_or_else(|| RlsLowerError {
                    code: "RLS_COMPLEX_COLLECTION_OP",
                    message: "Dynamic non-literal array operand in ANY(...)".to_string(),
                })?;
                if elems.is_empty() {
                    return Ok(KleeneVal::sql_false());
                }
                let mut acc: Option<KleeneVal> = None;
                for item in elems {
                    let cmp = Expr::BinaryOp {
                        left: left.clone(),
                        op: compare_op.clone(),
                        right: Box::new(item.clone()),
                    };
                    let step = self.lower_expr(&cmp, scopes)?;
                    acc = Some(match acc {
                        None => step,
                        Some(prev) => prev.kleene_or(step)?,
                    });
                }
                Ok(acc.unwrap_or_else(KleeneVal::sql_false))
            }
            Expr::Case {
                operand,
                conditions,
                else_result,
                ..
            } => {
                let mut cur = match else_result {
                    Some(el) => self.lower_expr(el, scopes)?,
                    None => KleeneVal::sql_null_bool(),
                };
                for cw in conditions.iter().rev() {
                    let cond_expr = if let Some(op) = operand {
                        Expr::BinaryOp {
                            left: op.clone(),
                            op: BinaryOperator::Eq,
                            right: Box::new(cw.condition.clone()),
                        }
                    } else {
                        cw.condition.clone()
                    };
                    let cond_true = self.lower_expr(&cond_expr, scopes)?.is_sql_true()?;
                    let then_val = self.lower_expr(&cw.result, scopes)?;
                    cur = ite_kleene(cond_true, then_val, cur)?;
                }
                Ok(cur)
            }
            Expr::JsonAccess { value, path } => {
                let base = self.lower_expr(value, scopes)?;
                if matches!(base, KleeneVal::JsonRoot) {
                    if let Some(JsonPathElem::Dot { key, .. }) = path.path.last() {
                        return Ok(self.ensure_jwt_claim(key));
                    }
                }
                Err(RlsLowerError {
                    code: "RLS_COMPLEX_COLLECTION_OP",
                    message: "Arbitrary JSON path extraction outside auth.jwt()".to_string(),
                })
            }
            Expr::BinaryOp { left, op, right } => self.lower_binary_op(left, op, right, scopes),
            Expr::Exists { subquery, negated } => {
                let exists_bool = self.lower_exists_subquery(subquery, scopes)?;
                let kv = KleeneVal::Bool {
                    val: exists_bool,
                    is_null: SmtExpr::BoolLit(false),
                };
                if *negated {
                    kv.kleene_not()
                } else {
                    Ok(kv)
                }
            }
            Expr::Function(func) => self.lower_function(func, scopes),
            Expr::Interval(_) => Err(RlsLowerError {
                code: "RLS_TEMPORAL_PREDICATE",
                message:
                    "SQL INTERVAL arithmetic requires temporal theory outside default fragment"
                        .to_string(),
            }),
            other => Err(RlsLowerError {
                code: "RLS_COMPLEX_COLLECTION_OP",
                message: format!("Unsupported SQL expression construct in RLS: {other}"),
            }),
        }
    }

    fn lower_temporal_now(&mut self) -> Result<KleeneVal, RlsLowerError> {
        if !self.cfg.model_time_as_int {
            return Err(RlsLowerError {
                code: "RLS_TEMPORAL_PREDICATE",
                message: "Temporal function (now/current_timestamp) encountered; pass --model-time-as-int to model timestamps as integers".to_string(),
            });
        }
        self.ob.declare_const("session__now", SmtSort::Int);
        Ok(KleeneVal::Scalar {
            val: SmtExpr::var("session__now"),
            is_null: SmtExpr::BoolLit(false),
            is_string_pool: false,
        })
    }

    fn lower_is_not_distinct_from(
        &mut self,
        a: &Expr,
        b: &Expr,
        scopes: &[RowBinding],
    ) -> Result<KleeneVal, RlsLowerError> {
        // Handle `x IS NOT DISTINCT FROM NULL` cleanly before general lowering
        let lv = self.lower_expr(a, scopes)?;
        let rv = self.lower_expr(b, scopes)?;
        let (v1, n1, v2, n2) = align_comparable_pair(lv, rv)?;
        let both_null = SmtExpr::and(vec![n1.clone(), n2.clone()]);
        let both_non_null_eq = SmtExpr::and(vec![
            SmtExpr::not(n1),
            SmtExpr::not(n2),
            SmtExpr::eq(v1, v2),
        ]);
        Ok(KleeneVal::Bool {
            val: SmtExpr::or(vec![both_null, both_non_null_eq]),
            is_null: SmtExpr::BoolLit(false),
        })
    }

    fn lower_like(
        &mut self,
        target: &Expr,
        pattern: &Expr,
        case_insensitive: bool,
        escape: Option<char>,
        negated: bool,
        scopes: &[RowBinding],
    ) -> Result<KleeneVal, RlsLowerError> {
        let tv = self.lower_expr(target, scopes)?;
        let pat_str = extract_string_literal(pattern).ok_or_else(|| RlsLowerError {
            code: "RLS_DYNAMIC_STRING_SPLIT",
            message: "Non-literal LIKE/ILIKE pattern in RLS policy".to_string(),
        })?;
        let spec = PatternSpec::SqlLike {
            pattern: pat_str,
            case_insensitive,
            escape,
        };
        let pat_idx = self
            .arena
            .specs
            .iter()
            .position(|s| s == &spec)
            .ok_or_else(|| RlsLowerError {
                code: "RLS_SQL_PARSE_ERROR",
                message: "Unregistered LIKE pattern in StringArena".to_string(),
            })?;

        let KleeneVal::Scalar {
            val,
            is_null,
            is_string_pool: true,
        } = tv
        else {
            return Err(RlsLowerError {
                code: "RLS_SQL_PARSE_ERROR",
                message: "LIKE/ILIKE target must be text/string scalar".to_string(),
            });
        };

        let m = self.arena.pattern_match_on_val(&val, pat_idx);
        let base = KleeneVal::Bool {
            val: SmtExpr::and(vec![SmtExpr::not(is_null.clone()), m]),
            is_null,
        };
        if negated {
            base.kleene_not()
        } else {
            Ok(base)
        }
    }

    fn lower_binary_op(
        &mut self,
        left: &Expr,
        op: &BinaryOperator,
        right: &Expr,
        scopes: &[RowBinding],
    ) -> Result<KleeneVal, RlsLowerError> {
        match op {
            BinaryOperator::And => {
                let l = self.lower_expr(left, scopes)?;
                let r = self.lower_expr(right, scopes)?;
                l.kleene_and(r)
            }
            BinaryOperator::Or => {
                let l = self.lower_expr(left, scopes)?;
                let r = self.lower_expr(right, scopes)?;
                l.kleene_or(r)
            }
            BinaryOperator::Arrow | BinaryOperator::LongArrow => {
                let base = self.lower_expr(left, scopes)?;
                if matches!(base, KleeneVal::JsonRoot) {
                    if let Some(key) = extract_string_literal(right) {
                        if matches!(key.as_str(), "app_metadata" | "user_metadata" | "claims")
                            && matches!(op, BinaryOperator::Arrow)
                        {
                            return Ok(KleeneVal::JsonRoot);
                        }
                        return Ok(self.ensure_jwt_claim(&key));
                    }
                }
                Err(RlsLowerError {
                    code: "RLS_COMPLEX_COLLECTION_OP",
                    message: "Unsupported JSON arrow extraction on non-JWT column".to_string(),
                })
            }
            BinaryOperator::HashLongArrow | BinaryOperator::HashArrow => {
                let base = self.lower_expr(left, scopes)?;
                if matches!(base, KleeneVal::JsonRoot) {
                    if let Some(elems) = extract_array_elements(right) {
                        if let Some(last_key) = elems.last().and_then(extract_string_literal) {
                            return Ok(self.ensure_jwt_claim(&last_key));
                        }
                    }
                    if let Some(brace_lit) = extract_string_literal(right) {
                        let clean = brace_lit.trim_matches(|c| c == '{' || c == '}');
                        if let Some(last_seg) = clean.split(',').next_back() {
                            return Ok(self.ensure_jwt_claim(last_seg.trim()));
                        }
                    }
                }
                Err(RlsLowerError {
                    code: "RLS_COMPLEX_COLLECTION_OP",
                    message: "Unsupported JSON #>> path extraction".to_string(),
                })
            }
            BinaryOperator::AtArrow
            | BinaryOperator::ArrowAt
            | BinaryOperator::PGOverlap
            | BinaryOperator::Question
            | BinaryOperator::QuestionAnd
            | BinaryOperator::QuestionPipe => Err(RlsLowerError {
                code: "RLS_COMPLEX_COLLECTION_OP",
                message: format!(
                    "Collection/JSONB operator '{op}' is outside decidable RLS fragment"
                ),
            }),
            BinaryOperator::PGRegexMatch
            | BinaryOperator::PGRegexIMatch
            | BinaryOperator::PGRegexNotMatch
            | BinaryOperator::PGRegexNotIMatch => {
                let tv = self.lower_expr(left, scopes)?;
                let pat_str = extract_string_literal(right).ok_or_else(|| RlsLowerError {
                    code: "RLS_DYNAMIC_STRING_SPLIT",
                    message: "Non-literal regex pattern in RLS policy".to_string(),
                })?;
                let ci = matches!(
                    op,
                    BinaryOperator::PGRegexIMatch | BinaryOperator::PGRegexNotIMatch
                );
                let negated = matches!(
                    op,
                    BinaryOperator::PGRegexNotMatch | BinaryOperator::PGRegexNotIMatch
                );
                let spec = PatternSpec::Regex {
                    pattern: pat_str,
                    case_insensitive: ci,
                };
                let pat_idx = self
                    .arena
                    .specs
                    .iter()
                    .position(|s| s == &spec)
                    .ok_or_else(|| RlsLowerError {
                        code: "RLS_REGEX_NON_REGULAR",
                        message: "Unregistered regex pattern".to_string(),
                    })?;
                let KleeneVal::Scalar {
                    val,
                    is_null,
                    is_string_pool: true,
                } = tv
                else {
                    return Err(RlsLowerError {
                        code: "RLS_SQL_PARSE_ERROR",
                        message: "Regex match target must be string scalar".to_string(),
                    });
                };
                let m = self.arena.pattern_match_on_val(&val, pat_idx);
                let base = KleeneVal::Bool {
                    val: SmtExpr::and(vec![SmtExpr::not(is_null.clone()), m]),
                    is_null,
                };
                if negated {
                    base.kleene_not()
                } else {
                    Ok(base)
                }
            }
            BinaryOperator::Eq | BinaryOperator::NotEq => {
                // Propagate column type hint when comparing `col = 42`
                let hint_l = infer_literal_kind(right);
                let hint_r = infer_literal_kind(left);
                let lv = self.lower_expr_with_hint(left, scopes, hint_l)?;
                let rv = self.lower_expr_with_hint(right, scopes, hint_r)?;
                let (v1, n1, v2, n2) = align_comparable_pair(lv, rv)?;
                let is_null = SmtExpr::or(vec![n1, n2]);
                let raw_cmp = if *op == BinaryOperator::Eq {
                    SmtExpr::eq(v1, v2)
                } else {
                    SmtExpr::ne(v1, v2)
                };
                Ok(KleeneVal::Bool {
                    val: SmtExpr::and(vec![SmtExpr::not(is_null.clone()), raw_cmp]),
                    is_null,
                })
            }
            BinaryOperator::Lt
            | BinaryOperator::LtEq
            | BinaryOperator::Gt
            | BinaryOperator::GtEq => {
                let lv = self.lower_expr_with_hint(left, scopes, Some(ColScalarKind::Int))?;
                let rv = self.lower_expr_with_hint(right, scopes, Some(ColScalarKind::Int))?;
                match (lv, rv) {
                    (
                        KleeneVal::Scalar {
                            val: v1,
                            is_null: n1,
                            is_string_pool: false,
                        },
                        KleeneVal::Scalar {
                            val: v2,
                            is_null: n2,
                            is_string_pool: false,
                        },
                    ) => {
                        let is_null = SmtExpr::or(vec![n1, n2]);
                        let cmp = match op {
                            BinaryOperator::Lt => SmtExpr::Lt(Box::new(v1), Box::new(v2)),
                            BinaryOperator::LtEq => SmtExpr::Le(Box::new(v1), Box::new(v2)),
                            BinaryOperator::Gt => SmtExpr::Gt(Box::new(v1), Box::new(v2)),
                            _ => SmtExpr::Ge(Box::new(v1), Box::new(v2)),
                        };
                        Ok(KleeneVal::Bool {
                            val: SmtExpr::and(vec![SmtExpr::not(is_null.clone()), cmp]),
                            is_null,
                        })
                    }
                    _ => Err(RlsLowerError {
                        code: "RLS_SQL_PARSE_ERROR",
                        message:
                            "Ordering operator (<, <=, >, >=) requires integer/timestamp operands"
                                .to_string(),
                    }),
                }
            }
            BinaryOperator::Plus | BinaryOperator::Minus | BinaryOperator::Multiply => {
                let lv = self.lower_expr_with_hint(left, scopes, Some(ColScalarKind::Int))?;
                let rv = self.lower_expr_with_hint(right, scopes, Some(ColScalarKind::Int))?;
                match (lv, rv) {
                    (
                        KleeneVal::Scalar {
                            val: v1,
                            is_null: n1,
                            is_string_pool: false,
                        },
                        KleeneVal::Scalar {
                            val: v2,
                            is_null: n2,
                            is_string_pool: false,
                        },
                    ) => {
                        let arith = match op {
                            BinaryOperator::Plus => SmtExpr::Add(vec![v1, v2]),
                            BinaryOperator::Minus => SmtExpr::Sub(Box::new(v1), Box::new(v2)),
                            _ => SmtExpr::Mul(vec![v1, v2]),
                        };
                        Ok(KleeneVal::Scalar {
                            val: arith,
                            is_null: SmtExpr::or(vec![n1, n2]),
                            is_string_pool: false,
                        })
                    }
                    _ => Err(RlsLowerError {
                        code: "RLS_SQL_PARSE_ERROR",
                        message: "Arithmetic requires integer operands".to_string(),
                    }),
                }
            }
            _ => Err(RlsLowerError {
                code: "RLS_COMPLEX_COLLECTION_OP",
                message: format!("Unsupported binary operator '{op}' in RLS policy"),
            }),
        }
    }

    fn lower_expr_with_hint(
        &mut self,
        expr: &Expr,
        scopes: &[RowBinding],
        hint: Option<ColScalarKind>,
    ) -> Result<KleeneVal, RlsLowerError> {
        if let Some(hk) = hint {
            if let Expr::Identifier(id) = expr {
                let name = id.value.to_ascii_lowercase();
                if !self.param_bindings.contains_key(&name)
                    && !matches!(
                        name.as_str(),
                        "current_user"
                            | "current_role"
                            | "session_user"
                            | "current_timestamp"
                            | "current_date"
                            | "current_time"
                            | "localtime"
                            | "localtimestamp"
                    )
                {
                    for sc in scopes.iter().rev() {
                        if let Some(tbl) = self.schema.tables.get(&sc.table_qname) {
                            if tbl.columns.contains_key(&name) {
                                return Ok(self.ensure_row_column(sc, &name, Some(hk)));
                            }
                        }
                    }
                    if let Some(sc) = scopes.last() {
                        return Ok(self.ensure_row_column(sc, &name, Some(hk)));
                    }
                }
            }
        }
        self.lower_expr(expr, scopes)
    }

    fn lower_function(
        &mut self,
        func: &sqlparser::ast::Function,
        scopes: &[RowBinding],
    ) -> Result<KleeneVal, RlsLowerError> {
        if func.over.is_some() {
            return Err(RlsLowerError {
                code: "RLS_UNSUPPORTED_SUBQUERY_FEATURE",
                message: "Window function (OVER ...) is outside decidable RLS fragment".to_string(),
            });
        }
        let raw_name = func.name.to_string().to_ascii_lowercase();
        let short_name = raw_name.split('.').next_back().unwrap_or(&raw_name);
        let args = extract_fn_args(&func.args)?;

        // 1. Built-in Supabase & PostgreSQL session/null helpers
        match (raw_name.as_str(), short_name) {
            ("auth.uid", _) | (_, "uid") if raw_name.contains("auth") => {
                return Ok(KleeneVal::Scalar {
                    val: SmtExpr::var("session__uid__val"),
                    is_null: SmtExpr::var("session__uid__null"),
                    is_string_pool: true,
                });
            }
            ("auth.role", _) | (_, "role") if raw_name.contains("auth") => {
                return Ok(KleeneVal::Scalar {
                    val: SmtExpr::var("session__role__val"),
                    is_null: SmtExpr::var("session__role__null"),
                    is_string_pool: true,
                });
            }
            ("auth.jwt", _) | (_, "jwt") if raw_name.contains("auth") => {
                return Ok(KleeneVal::JsonRoot);
            }
            (_, "current_setting") => {
                if let Some(first) = args.first().and_then(extract_string_literal) {
                    let low = first.to_ascii_lowercase();
                    if low.ends_with(".sub") || low.ends_with(".user_id") {
                        return Ok(KleeneVal::Scalar {
                            val: SmtExpr::var("session__uid__val"),
                            is_null: SmtExpr::var("session__uid__null"),
                            is_string_pool: true,
                        });
                    }
                    if low.ends_with(".role") {
                        return Ok(KleeneVal::Scalar {
                            val: SmtExpr::var("session__role__val"),
                            is_null: SmtExpr::var("session__role__null"),
                            is_string_pool: true,
                        });
                    }
                    let claim = low.split('.').next_back().unwrap_or(&low);
                    return Ok(self.ensure_jwt_claim(claim));
                }
                return Err(RlsLowerError {
                    code: "RLS_DYNAMIC_STRING_SPLIT",
                    message: "Dynamic non-literal current_setting(...) key".to_string(),
                });
            }
            (_, "coalesce") => {
                if args.is_empty() {
                    return Ok(KleeneVal::sql_null_bool());
                }
                let mut lowered = Vec::with_capacity(args.len());
                for a in &args {
                    lowered.push(self.lower_expr(a, scopes)?);
                }
                let mut cur = lowered.pop().unwrap();
                while let Some(prev) = lowered.pop() {
                    let not_null = SmtExpr::not(prev.is_null_expr());
                    cur = ite_kleene(not_null, prev, cur)?;
                }
                return Ok(cur);
            }
            (_, "nullif") if args.len() == 2 => {
                let a = self.lower_expr(&args[0], scopes)?;
                let b = self.lower_expr(&args[1], scopes)?;
                let eq_expr = Expr::BinaryOp {
                    left: Box::new(args[0].clone()),
                    op: BinaryOperator::Eq,
                    right: Box::new(args[1].clone()),
                };
                let is_eq = self.lower_expr(&eq_expr, scopes)?.is_sql_true()?;
                let _ = b;
                return Ok(match a {
                    KleeneVal::Bool { val, is_null } => KleeneVal::Bool {
                        val: SmtExpr::and(vec![SmtExpr::not(is_eq.clone()), val]),
                        is_null: SmtExpr::or(vec![is_null, is_eq]),
                    },
                    KleeneVal::Scalar {
                        val,
                        is_null,
                        is_string_pool,
                    } => KleeneVal::Scalar {
                        val,
                        is_null: SmtExpr::or(vec![is_null, is_eq]),
                        is_string_pool,
                    },
                    KleeneVal::JsonRoot => KleeneVal::JsonRoot,
                });
            }
            (
                _,
                "now"
                | "current_timestamp"
                | "current_date"
                | "current_time"
                | "localtime"
                | "localtimestamp"
                | "clock_timestamp"
                | "statement_timestamp"
                | "transaction_timestamp"
                | "age",
            ) => {
                return self.lower_temporal_now();
            }
            (
                _,
                "split_part"
                | "regexp_split_to_table"
                | "regexp_split_to_array"
                | "regexp_replace"
                | "substring"
                | "substr",
            ) => {
                return Err(RlsLowerError {
                    code: "RLS_DYNAMIC_STRING_SPLIT",
                    message: format!("Dynamic string manipulation '{short_name}()' is outside decidable RLS fragment"),
                });
            }
            (_, "count" | "sum" | "avg" | "min" | "max" | "array_agg" | "jsonb_agg") => {
                return Err(RlsLowerError {
                    code: "RLS_UNSUPPORTED_SUBQUERY_FEATURE",
                    message: format!(
                        "Aggregate function '{short_name}()' is outside decidable RLS fragment"
                    ),
                });
            }
            _ => {}
        }

        // 2. User-defined helper function lookup & bounded inlining
        let Some(meta) = self.schema.lookup_function(&raw_name) else {
            return Err(RlsLowerError {
                code: "RLS_OPAQUE_HELPER_FUNCTION",
                message: format!(
                    "Unresolved or opaque helper function '{raw_name}()' referenced in RLS policy"
                ),
            });
        };

        if meta.language != "sql" || meta.is_volatile || meta.sql_body_expr.is_none() {
            return Err(RlsLowerError {
                code: "RLS_OPAQUE_HELPER_FUNCTION",
                message: format!(
                    "Helper function '{}' (language={}, volatile={}) cannot be soundly inlined",
                    meta.qualified_name, meta.language, meta.is_volatile
                ),
            });
        }

        let cycle_key = format!("fn:{}", meta.qualified_name);
        if self.active_invoker_stack.contains(&cycle_key) {
            return Err(RlsLowerError {
                code: "RLS_INVOKER_RECURSIVE_HELPER",
                message: format!(
                    "Recursive helper cycle detected through '{}'",
                    meta.qualified_name
                ),
            });
        }
        if self.active_invoker_stack.len() >= 6 {
            return Err(RlsLowerError {
                code: "RLS_INVOKER_RECURSIVE_HELPER",
                message: "Helper inlining depth limit (6) exceeded".to_string(),
            });
        }

        let mut arg_vals = Vec::with_capacity(args.len());
        for a in &args {
            arg_vals.push(self.lower_expr(a, scopes)?);
        }

        let prev_params = self.param_bindings.clone();
        let prev_bypass = self.bypass_inner_rls;
        for (idx, val) in arg_vals.into_iter().enumerate() {
            self.param_bindings
                .insert(format!("${}", idx + 1), val.clone());
            if let Some(pname) = meta.param_names.get(idx) {
                self.param_bindings.insert(pname.clone(), val.clone());
                self.param_bindings
                    .insert(format!("{}.{pname}", meta.short_name), val);
            }
        }
        if meta.security_definer {
            self.bypass_inner_rls = true;
        }
        self.active_invoker_stack.push(cycle_key);

        let body_expr = meta.sql_body_expr.clone().unwrap();
        let lowered_res = self.lower_expr(&body_expr, scopes);

        self.active_invoker_stack.pop();
        self.bypass_inner_rls = prev_bypass;
        self.param_bindings = prev_params;

        lowered_res
    }

    fn lower_exists_subquery(
        &mut self,
        q: &Query,
        outer_scopes: &[RowBinding],
    ) -> Result<SmtExpr, RlsLowerError> {
        validate_subquery_fragment(q)?;
        let SetExpr::Select(sel) = q.body.as_ref() else {
            return Err(RlsLowerError {
                code: "RLS_UNSUPPORTED_SUBQUERY_FEATURE",
                message: "Non-SELECT set operation in subquery".to_string(),
            });
        };
        if sel.from.len() != 1 || !sel.from[0].joins.is_empty() {
            if sel.from.is_empty() {
                return match &sel.selection {
                    Some(w) => self.lower_expr(w, outer_scopes)?.is_sql_true(),
                    None => Ok(SmtExpr::BoolLit(true)),
                };
            }
            return Err(RlsLowerError {
                code: "RLS_UNSUPPORTED_SUBQUERY_FEATURE",
                message: "Multi-table JOIN inside policy subquery is outside v0.1 fragment"
                    .to_string(),
            });
        }

        let (inner_qname, inner_alias) = match &sel.from[0].relation {
            TableFactor::Table { name, alias, .. } => {
                let (_, tbl, qn) = normalize_obj_name(name);
                let al = alias
                    .as_ref()
                    .map(|a| a.name.value.to_ascii_lowercase())
                    .unwrap_or(tbl);
                (qn, al)
            }
            _ => {
                return Err(RlsLowerError {
                    code: "RLS_UNSUPPORTED_SUBQUERY_FEATURE",
                    message: "Derived/lateral table inside EXISTS subquery".to_string(),
                });
            }
        };

        // Detect SECURITY INVOKER recursion (e.g. policy on T queries T without SECURITY DEFINER)
        let tbl_cycle_key = format!("tbl:{inner_qname}");
        if !self.bypass_inner_rls && self.active_invoker_stack.contains(&tbl_cycle_key) {
            return Err(RlsLowerError {
                code: "RLS_INVOKER_RECURSIVE_HELPER",
                message: format!(
                    "Infinite recursion in RLS policy: SECURITY INVOKER query references '{inner_qname}' whose SELECT RLS re-enters '{inner_qname}'"
                ),
            });
        }

        // Instantiate 2 shared symbolic candidate rows for `(inner_qname, self_join_depth)`
        // so existential, negated, and `--diff` obligations share a sound database relation.
        let depth = outer_scopes
            .iter()
            .filter(|s| s.table_qname == inner_qname && s.row_prefix.starts_with("db_sub_"))
            .count();
        self.skolem_counter += 1;

        let mut row_disj = Vec::with_capacity(2);
        for slot in 0..2 {
            let row_prefix = format!("db_sub_d{depth}__{}_r{slot}", inner_qname.replace('.', "_"));
            let present_var = format!("{row_prefix}__present");
            let newly_declared = !self.ob.consts.contains_key(&present_var);
            self.ob.declare_const(&present_var, SmtSort::Bool);
            if newly_declared {
                self.ob.minimize(SmtExpr::ite(
                    SmtExpr::var(&present_var),
                    SmtExpr::IntLit(1),
                    SmtExpr::IntLit(0),
                ));
            }

            let binding = RowBinding {
                table_qname: inner_qname.clone(),
                alias: inner_alias.clone(),
                row_prefix,
            };

            let mut nested_scopes = outer_scopes.to_vec();
            nested_scopes.push(binding.clone());

            let where_true = match &sel.selection {
                Some(w) => self.lower_expr(w, &nested_scopes)?.is_sql_true()?,
                None => SmtExpr::BoolLit(true),
            };

            // Under SECURITY INVOKER (default policy execution), inner table SELECT RLS also applies!
            let inner_rls_ok = if self.bypass_inner_rls {
                SmtExpr::BoolLit(true)
            } else if let Some(inner_meta) = self.schema.tables.get(&inner_qname) {
                self.active_invoker_stack.push(tbl_cycle_key.clone());
                let eff = self.effective_table_rls(inner_meta, RlsCommand::Select, false, &binding);
                self.active_invoker_stack.pop();
                eff?
            } else {
                SmtExpr::BoolLit(true)
            };

            row_disj.push(SmtExpr::and(vec![
                SmtExpr::var(&present_var),
                inner_rls_ok,
                where_true,
            ]));
        }

        Ok(SmtExpr::or(row_disj))
    }

    fn lower_in_subquery(
        &mut self,
        lhs: &Expr,
        q: &Query,
        negated: bool,
        outer_scopes: &[RowBinding],
    ) -> Result<KleeneVal, RlsLowerError> {
        validate_subquery_fragment(q)?;
        let SetExpr::Select(sel) = q.body.as_ref() else {
            return Err(RlsLowerError {
                code: "RLS_UNSUPPORTED_SUBQUERY_FEATURE",
                message: "Non-SELECT set operation in IN (SELECT ...)".to_string(),
            });
        };
        if sel.projection.len() != 1 || sel.from.len() != 1 || !sel.from[0].joins.is_empty() {
            return Err(RlsLowerError {
                code: "RLS_UNSUPPORTED_SUBQUERY_FEATURE",
                message: "IN (SELECT ...) requires single projected column and single FROM table"
                    .to_string(),
            });
        }
        let proj_expr = match &sel.projection[0] {
            SelectItem::UnnamedExpr(e) | SelectItem::ExprWithAlias { expr: e, .. } => e.clone(),
            _ => {
                return Err(RlsLowerError {
                    code: "RLS_UNSUPPORTED_SUBQUERY_FEATURE",
                    message: "Wildcard projection in IN (SELECT *)".to_string(),
                });
            }
        };
        let (inner_qname, inner_alias) = match &sel.from[0].relation {
            TableFactor::Table { name, alias, .. } => {
                let (_, tbl, qn) = normalize_obj_name(name);
                let al = alias
                    .as_ref()
                    .map(|a| a.name.value.to_ascii_lowercase())
                    .unwrap_or(tbl);
                (qn, al)
            }
            _ => {
                return Err(RlsLowerError {
                    code: "RLS_UNSUPPORTED_SUBQUERY_FEATURE",
                    message: "Derived table in IN (SELECT ...)".to_string(),
                });
            }
        };

        let tbl_cycle_key = format!("tbl:{inner_qname}");
        if !self.bypass_inner_rls && self.active_invoker_stack.contains(&tbl_cycle_key) {
            return Err(RlsLowerError {
                code: "RLS_INVOKER_RECURSIVE_HELPER",
                message: format!(
                    "Infinite recursion in RLS policy: IN (SELECT ... FROM {inner_qname}) re-enters '{inner_qname}'"
                ),
            });
        }

        let depth = outer_scopes
            .iter()
            .filter(|s| s.table_qname == inner_qname && s.row_prefix.starts_with("db_sub_"))
            .count();
        self.skolem_counter += 1;

        let mut acc: KleeneVal = KleeneVal::sql_false();
        for slot in 0..2 {
            let row_prefix = format!("db_sub_d{depth}__{}_r{slot}", inner_qname.replace('.', "_"));
            let present_var = format!("{row_prefix}__present");
            let newly_declared = !self.ob.consts.contains_key(&present_var);
            self.ob.declare_const(&present_var, SmtSort::Bool);
            if newly_declared {
                self.ob.minimize(SmtExpr::ite(
                    SmtExpr::var(&present_var),
                    SmtExpr::IntLit(1),
                    SmtExpr::IntLit(0),
                ));
            }

            let binding = RowBinding {
                table_qname: inner_qname.clone(),
                alias: inner_alias.clone(),
                row_prefix,
            };
            let mut nested_scopes = outer_scopes.to_vec();
            nested_scopes.push(binding.clone());

            let where_true = match &sel.selection {
                Some(w) => self.lower_expr(w, &nested_scopes)?.is_sql_true()?,
                None => SmtExpr::BoolLit(true),
            };
            let inner_rls_ok = if self.bypass_inner_rls {
                SmtExpr::BoolLit(true)
            } else if let Some(inner_meta) = self.schema.tables.get(&inner_qname) {
                self.active_invoker_stack.push(tbl_cycle_key.clone());
                let eff = self.effective_table_rls(inner_meta, RlsCommand::Select, false, &binding);
                self.active_invoker_stack.pop();
                eff?
            } else {
                SmtExpr::BoolLit(true)
            };

            let row_active =
                SmtExpr::and(vec![SmtExpr::var(&present_var), inner_rls_ok, where_true]);
            let lhs_v = self.lower_expr(lhs, outer_scopes)?;
            let rhs_v = self.lower_expr(&proj_expr, &nested_scopes)?;
            let (v1, n1, v2, n2) = align_comparable_pair(lhs_v, rhs_v)?;
            let cmp_null = SmtExpr::or(vec![n1, n2]);
            let cmp_kv = KleeneVal::Bool {
                val: SmtExpr::and(vec![SmtExpr::not(cmp_null.clone()), SmtExpr::eq(v1, v2)]),
                is_null: cmp_null,
            };
            let step = ite_kleene(row_active, cmp_kv, KleeneVal::sql_false())?;
            acc = acc.kleene_or(step)?;
        }

        if negated {
            acc.kleene_not()
        } else {
            Ok(acc)
        }
    }

    pub fn decode_witness(&self, model: &SmtModel) -> BTreeMap<String, serde_json::Value> {
        let mut out = BTreeMap::new();

        // Session fields
        if let Some(SmtVal::Int(r)) = model.get("session__role__val") {
            if let Some(s) = self.arena.decode_val(*r) {
                out.insert("session.role".to_string(), serde_json::json!(s));
            }
        }
        if matches!(model.get("session__uid__null"), Some(SmtVal::Bool(true))) {
            out.insert("auth.uid()".to_string(), serde_json::Value::Null);
        } else if let Some(SmtVal::Int(u)) = model.get("session__uid__val") {
            if let Some(s) = self.arena.decode_val(*u) {
                out.insert("auth.uid()".to_string(), serde_json::json!(s));
            }
        }

        for claim in &self.declared_jwt_claims {
            let n_key = format!("jwt__{claim}__null");
            let v_key = format!("jwt__{claim}__val");
            if matches!(model.get(&n_key), Some(SmtVal::Bool(true))) {
                out.insert(format!("jwt.{claim}"), serde_json::Value::Null);
            } else if let Some(SmtVal::Int(v)) = model.get(&v_key) {
                if let Some(s) = self.arena.decode_val(*v) {
                    out.insert(format!("jwt.{claim}"), serde_json::json!(s));
                }
            }
        }

        for (prefix, (kind, _)) in &self.declared_cols {
            let pretty = prefix.replace("__col__", ".");
            let n_key = format!("{prefix}__null");
            let v_key = format!("{prefix}__val");
            if matches!(model.get(&n_key), Some(SmtVal::Bool(true))) {
                out.insert(pretty, serde_json::Value::Null);
            } else if let Some(val) = model.get(&v_key) {
                let jv = match (kind, val) {
                    (ColScalarKind::Bool, SmtVal::Bool(b)) => serde_json::json!(b),
                    (ColScalarKind::Int | ColScalarKind::Timestamp, SmtVal::Int(_)) => {
                        val.to_json_value()
                    }
                    (_, SmtVal::Int(i)) => self
                        .arena
                        .decode_val(*i)
                        .map(|s| serde_json::json!(s))
                        .unwrap_or_else(|| val.to_json_value()),
                    _ => val.to_json_value(),
                };
                out.insert(pretty, jv);
            }
        }

        out
    }
}

fn validate_subquery_fragment(q: &Query) -> Result<(), RlsLowerError> {
    if let Some(with) = &q.with {
        let kind = if with.recursive {
            "WITH RECURSIVE CTE"
        } else {
            "WITH CTE"
        };
        return Err(RlsLowerError {
            code: "RLS_UNSUPPORTED_SUBQUERY_FEATURE",
            message: format!(
                "{kind} inside RLS policy subquery is outside decidable v0.1 fragment"
            ),
        });
    }
    if q.limit_clause.is_some() {
        return Err(RlsLowerError {
            code: "RLS_UNSUPPORTED_SUBQUERY_FEATURE",
            message: "LIMIT/OFFSET inside RLS policy subquery is outside decidable fragment"
                .to_string(),
        });
    }
    if let SetExpr::Select(sel) = q.body.as_ref() {
        let has_group_by = match &sel.group_by {
            sqlparser::ast::GroupByExpr::All(_) => true,
            sqlparser::ast::GroupByExpr::Expressions(exprs, _) => !exprs.is_empty(),
        };
        if has_group_by || sel.having.is_some() {
            return Err(RlsLowerError {
                code: "RLS_UNSUPPORTED_SUBQUERY_FEATURE",
                message:
                    "GROUP BY / HAVING inside RLS policy subquery is outside decidable fragment"
                        .to_string(),
            });
        }
    }
    Ok(())
}

fn extract_fn_args(args: &FunctionArguments) -> Result<Vec<Expr>, RlsLowerError> {
    match args {
        FunctionArguments::None => Ok(Vec::new()),
        FunctionArguments::Subquery(_) => Err(RlsLowerError {
            code: "RLS_UNSUPPORTED_SUBQUERY_FEATURE",
            message: "Subquery function argument".to_string(),
        }),
        FunctionArguments::List(list) => {
            let mut out = Vec::with_capacity(list.args.len());
            for a in &list.args {
                match a {
                    FunctionArg::Unnamed(FunctionArgExpr::Expr(e))
                    | FunctionArg::Named {
                        arg: FunctionArgExpr::Expr(e),
                        ..
                    } => out.push(e.clone()),
                    _ => {
                        return Err(RlsLowerError {
                            code: "RLS_UNSUPPORTED_SUBQUERY_FEATURE",
                            message: "Wildcard argument in function call".to_string(),
                        });
                    }
                }
            }
            Ok(out)
        }
    }
}

fn extract_array_elements(expr: &Expr) -> Option<Vec<Expr>> {
    match expr {
        Expr::Array(arr) => Some(arr.elem.clone()),
        Expr::Cast { expr: inner, .. } | Expr::Nested(inner) => extract_array_elements(inner),
        _ => None,
    }
}

fn infer_literal_kind(expr: &Expr) -> Option<ColScalarKind> {
    match expr {
        Expr::Value(v) => match &v.value {
            Value::Boolean(_) => Some(ColScalarKind::Bool),
            Value::Number(_, _) => Some(ColScalarKind::Int),
            Value::SingleQuotedString(_) | Value::DollarQuotedString(_) => {
                Some(ColScalarKind::Text)
            }
            _ => None,
        },
        Expr::UnaryOp {
            op: UnaryOperator::Minus,
            expr: inner,
        } => infer_literal_kind(inner),
        Expr::Cast { data_type, .. } => Some(ColScalarKind::from_pg_type(&data_type.to_string())),
        _ => None,
    }
}

fn align_comparable_pair(
    a: KleeneVal,
    b: KleeneVal,
) -> Result<(SmtExpr, SmtExpr, SmtExpr, SmtExpr), RlsLowerError> {
    match (a, b) {
        (
            KleeneVal::Bool {
                val: v1,
                is_null: n1,
            },
            KleeneVal::Bool {
                val: v2,
                is_null: n2,
            },
        ) => Ok((v1, n1, v2, n2)),
        (
            KleeneVal::Scalar {
                val: v1,
                is_null: n1,
                is_string_pool: sp1,
            },
            KleeneVal::Scalar {
                val: v2,
                is_null: n2,
                is_string_pool: sp2,
            },
        ) => {
            // Note: literal NULL defaults to `is_string_pool: true, is_null: BoolLit(true)`;
            // align its dummy val sort if the other side is integer/bool.
            if n1 == SmtExpr::BoolLit(true) || n2 == SmtExpr::BoolLit(true) || sp1 == sp2 {
                Ok((v1, n1, v2, n2))
            } else {
                Err(RlsLowerError {
                    code: "RLS_SQL_PARSE_ERROR",
                    message: "Type mismatch comparing integer scalar with text/UUID scalar"
                        .to_string(),
                })
            }
        }
        (
            KleeneVal::Bool {
                val: bv,
                is_null: bn,
            },
            KleeneVal::Scalar { is_null: sn, .. },
        ) if sn == SmtExpr::BoolLit(true) => Ok((bv, bn, SmtExpr::BoolLit(false), sn)),
        (
            KleeneVal::Scalar { is_null: sn, .. },
            KleeneVal::Bool {
                val: bv,
                is_null: bn,
            },
        ) if sn == SmtExpr::BoolLit(true) => Ok((SmtExpr::BoolLit(false), sn, bv, bn)),
        _ => Err(RlsLowerError {
            code: "RLS_SQL_PARSE_ERROR",
            message: "Incompatible operand types in SQL equality comparison".to_string(),
        }),
    }
}

fn ite_kleene(
    cond: SmtExpr,
    then_v: KleeneVal,
    else_v: KleeneVal,
) -> Result<KleeneVal, RlsLowerError> {
    match (then_v, else_v) {
        (
            KleeneVal::Bool {
                val: v1,
                is_null: n1,
            },
            KleeneVal::Bool {
                val: v2,
                is_null: n2,
            },
        ) => Ok(KleeneVal::Bool {
            val: SmtExpr::ite(cond.clone(), v1, v2),
            is_null: SmtExpr::ite(cond, n1, n2),
        }),
        (
            KleeneVal::Scalar {
                val: v1,
                is_null: n1,
                is_string_pool: sp1,
            },
            KleeneVal::Scalar {
                val: v2,
                is_null: n2,
                is_string_pool: sp2,
            },
        ) => Ok(KleeneVal::Scalar {
            val: SmtExpr::ite(cond.clone(), v1, v2),
            is_null: SmtExpr::ite(cond, n1, n2),
            is_string_pool: sp1 && sp2,
        }),
        _ => Err(RlsLowerError {
            code: "RLS_SQL_PARSE_ERROR",
            message: "Mismatched branch types in COALESCE / CASE".to_string(),
        }),
    }
}

pub fn is_tenant_or_owner_column(col: &str) -> bool {
    matches!(
        col,
        "user_id"
            | "owner_id"
            | "tenant_id"
            | "org_id"
            | "organization_id"
            | "account_id"
            | "workspace_id"
            | "customer_id"
            | "author_id"
            | "created_by"
            | "profile_id"
            | "team_id"
            | "company_id"
            | "project_id"
            | "client_id"
            | "member_id"
            | "group_id"
            | "business_id"
            | "merchant_id"
            | "store_id"
            | "shop_id"
            | "department_id"
            | "creator_id"
            | "owner_uid"
            | "tenant_uid"
            | "org_uid"
            | "workspace_uid"
    )
}

pub fn is_public_visibility_column(col: &str, meta: &ColumnMeta) -> bool {
    meta.kind == ColScalarKind::Bool
        && matches!(col, "is_public" | "public" | "published" | "is_published")
}

/// Dynamically infers tenant/owner identity columns on `table` from its RLS policy ASTs:
/// any non-boolean/non-timestamp column on `table` compared to a session identity expression
/// (`auth.uid()`, `auth.jwt()`, `current_setting(...)`, `current_user`, `session_user`) or
/// correlated into an `EXISTS` / `IN (SELECT ...)` membership subquery is inferred even if
/// its column name is completely custom (e.g. `team_id`, `company_id`, `corp_uuid`).
pub fn infer_policy_identity_columns(
    table: &TableMeta,
    schema: &RlsSchemaState,
) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut visited_fns = BTreeSet::new();
    for pol in table.policies.values() {
        if let Some(u) = &pol.using_expr {
            collect_identity_cols_from_expr(u, table, schema, false, &mut visited_fns, &mut out);
        }
        if let Some(wc) = &pol.with_check_expr {
            collect_identity_cols_from_expr(wc, table, schema, false, &mut visited_fns, &mut out);
        }
    }
    out
}

fn is_candidate_identity_col(table: &TableMeta, col: &str) -> bool {
    if let Some(meta) = table.columns.get(col) {
        !matches!(meta.kind, ColScalarKind::Bool | ColScalarKind::Timestamp)
    } else {
        false
    }
}

fn expr_references_session_identity(expr: &Expr) -> bool {
    match expr {
        Expr::Nested(inner)
        | Expr::Cast { expr: inner, .. }
        | Expr::UnaryOp { expr: inner, .. } => expr_references_session_identity(inner),
        Expr::Identifier(id) => matches!(
            id.value.to_ascii_lowercase().as_str(),
            "current_user" | "current_role" | "session_user"
        ),
        Expr::Function(f) => {
            let raw = f.name.to_string().to_ascii_lowercase();
            let short = raw.split('.').next_back().unwrap_or(&raw);
            if matches!(
                (raw.as_str(), short),
                ("auth.uid", _) | ("auth.jwt", _) | ("auth.role", _) | (_, "current_setting")
            ) {
                return true;
            }
            if let Ok(args) = extract_fn_args(&f.args) {
                return args.iter().any(expr_references_session_identity);
            }
            false
        }
        Expr::BinaryOp { left, right, .. }
        | Expr::IsDistinctFrom(left, right)
        | Expr::IsNotDistinctFrom(left, right) => {
            expr_references_session_identity(left) || expr_references_session_identity(right)
        }
        Expr::JsonAccess { value, .. } => expr_references_session_identity(value),
        Expr::Case {
            operand,
            conditions,
            else_result,
            ..
        } => {
            operand
                .as_deref()
                .map(expr_references_session_identity)
                .unwrap_or(false)
                || conditions.iter().any(|cw| {
                    expr_references_session_identity(&cw.condition)
                        || expr_references_session_identity(&cw.result)
                })
                || else_result
                    .as_deref()
                    .map(expr_references_session_identity)
                    .unwrap_or(false)
        }
        _ => false,
    }
}

fn extract_outer_table_columns(expr: &Expr, table: &TableMeta, in_subquery: bool) -> Vec<String> {
    let mut cols = Vec::new();
    match expr {
        Expr::Nested(inner) | Expr::Cast { expr: inner, .. } => {
            cols.extend(extract_outer_table_columns(inner, table, in_subquery));
        }
        Expr::Identifier(id) => {
            let name = id.value.to_ascii_lowercase();
            if !in_subquery && is_candidate_identity_col(table, &name) {
                cols.push(name);
            }
        }
        Expr::CompoundIdentifier(parts) if parts.len() >= 2 => {
            let col = parts.last().unwrap().value.to_ascii_lowercase();
            let qual = parts[parts.len() - 2].value.to_ascii_lowercase();
            if (qual == table.table || qual == table.qualified_name)
                && is_candidate_identity_col(table, &col)
            {
                cols.push(col);
            }
        }
        Expr::Function(f) => {
            let raw = f.name.to_string().to_ascii_lowercase();
            let short = raw.split('.').next_back().unwrap_or(&raw);
            if matches!(
                short,
                "coalesce" | "nullif" | "lower" | "upper" | "btrim" | "trim"
            ) {
                if let Ok(args) = extract_fn_args(&f.args) {
                    for a in &args {
                        cols.extend(extract_outer_table_columns(a, table, in_subquery));
                    }
                }
            }
        }
        Expr::Case {
            operand,
            conditions,
            else_result,
            ..
        } => {
            if let Some(op) = operand {
                cols.extend(extract_outer_table_columns(op, table, in_subquery));
            }
            for cw in conditions {
                cols.extend(extract_outer_table_columns(&cw.result, table, in_subquery));
            }
            if let Some(el) = else_result {
                cols.extend(extract_outer_table_columns(el, table, in_subquery));
            }
        }
        _ => {}
    }
    cols
}

fn collect_identity_cols_from_expr(
    expr: &Expr,
    table: &TableMeta,
    schema: &RlsSchemaState,
    in_subquery: bool,
    visited_fns: &mut BTreeSet<String>,
    out: &mut BTreeSet<String>,
) {
    match expr {
        Expr::Nested(inner)
        | Expr::UnaryOp { expr: inner, .. }
        | Expr::IsNull(inner)
        | Expr::IsNotNull(inner)
        | Expr::IsTrue(inner)
        | Expr::IsNotTrue(inner)
        | Expr::IsFalse(inner)
        | Expr::IsNotFalse(inner)
        | Expr::Cast { expr: inner, .. } => {
            collect_identity_cols_from_expr(inner, table, schema, in_subquery, visited_fns, out);
        }
        Expr::BinaryOp { left, op, right } => {
            if matches!(op, BinaryOperator::Eq | BinaryOperator::NotEq) {
                let left_cols = extract_outer_table_columns(left, table, in_subquery);
                let right_cols = extract_outer_table_columns(right, table, in_subquery);
                let left_sess = expr_references_session_identity(left);
                let right_sess = expr_references_session_identity(right);
                if right_sess || in_subquery {
                    for c in &left_cols {
                        out.insert(c.clone());
                    }
                }
                if left_sess || in_subquery {
                    for c in &right_cols {
                        out.insert(c.clone());
                    }
                }
            }
            collect_identity_cols_from_expr(left, table, schema, in_subquery, visited_fns, out);
            collect_identity_cols_from_expr(right, table, schema, in_subquery, visited_fns, out);
        }
        Expr::IsDistinctFrom(left, right) | Expr::IsNotDistinctFrom(left, right) => {
            let left_cols = extract_outer_table_columns(left, table, in_subquery);
            let right_cols = extract_outer_table_columns(right, table, in_subquery);
            if expr_references_session_identity(right) || in_subquery {
                for c in &left_cols {
                    out.insert(c.clone());
                }
            }
            if expr_references_session_identity(left) || in_subquery {
                for c in &right_cols {
                    out.insert(c.clone());
                }
            }
            collect_identity_cols_from_expr(left, table, schema, in_subquery, visited_fns, out);
            collect_identity_cols_from_expr(right, table, schema, in_subquery, visited_fns, out);
        }
        Expr::In {
            expr: target,
            target: in_target,
            ..
        } => {
            match in_target {
                InTarget::Subquery(subq) => {
                    for c in extract_outer_table_columns(target, table, in_subquery) {
                        out.insert(c);
                    }
                    collect_identity_cols_from_query(subq, table, schema, visited_fns, out);
                }
                InTarget::List(list) => {
                    if list.iter().any(expr_references_session_identity) {
                        for c in extract_outer_table_columns(target, table, in_subquery) {
                            out.insert(c);
                        }
                    }
                    for item in list {
                        collect_identity_cols_from_expr(
                            item,
                            table,
                            schema,
                            in_subquery,
                            visited_fns,
                            out,
                        );
                    }
                }
                InTarget::Unnest(arr) if expr_references_session_identity(arr) => {
                    for c in extract_outer_table_columns(target, table, in_subquery) {
                        out.insert(c);
                    }
                }
                _ => {}
            }
            collect_identity_cols_from_expr(target, table, schema, in_subquery, visited_fns, out);
        }
        Expr::AnyOp { left, right, .. } => {
            if expr_references_session_identity(right) {
                for c in extract_outer_table_columns(left, table, in_subquery) {
                    out.insert(c);
                }
            }
            if expr_references_session_identity(left) {
                for c in extract_outer_table_columns(right, table, in_subquery) {
                    out.insert(c);
                }
            }
        }
        Expr::Exists { subquery, .. } | Expr::Subquery(subquery) => {
            collect_identity_cols_from_query(subquery, table, schema, visited_fns, out);
        }
        Expr::Case {
            operand,
            conditions,
            else_result,
            ..
        } => {
            if let Some(op) = operand {
                collect_identity_cols_from_expr(op, table, schema, in_subquery, visited_fns, out);
            }
            for cw in conditions {
                collect_identity_cols_from_expr(
                    &cw.condition,
                    table,
                    schema,
                    in_subquery,
                    visited_fns,
                    out,
                );
                collect_identity_cols_from_expr(
                    &cw.result,
                    table,
                    schema,
                    in_subquery,
                    visited_fns,
                    out,
                );
            }
            if let Some(el) = else_result {
                collect_identity_cols_from_expr(el, table, schema, in_subquery, visited_fns, out);
            }
        }
        Expr::Function(f) => {
            let raw = f.name.to_string().to_ascii_lowercase();
            if let Ok(args) = extract_fn_args(&f.args) {
                if let Some(func_meta) = schema.lookup_function(&raw) {
                    // Any table column passed into a user-defined authorization helper function
                    // (e.g. `is_team_member(team_id)`) is an identity boundary column.
                    for a in &args {
                        for c in extract_outer_table_columns(a, table, in_subquery) {
                            out.insert(c);
                        }
                    }
                    if visited_fns.insert(func_meta.qualified_name.clone()) {
                        if let Some(body) = &func_meta.sql_body_expr {
                            collect_identity_cols_from_expr(
                                body,
                                table,
                                schema,
                                true,
                                visited_fns,
                                out,
                            );
                        }
                        visited_fns.remove(&func_meta.qualified_name);
                    }
                } else {
                    for a in &args {
                        collect_identity_cols_from_expr(
                            a,
                            table,
                            schema,
                            in_subquery,
                            visited_fns,
                            out,
                        );
                    }
                }
            }
        }
        _ => {}
    }
}

fn collect_identity_cols_from_query(
    q: &Query,
    table: &TableMeta,
    schema: &RlsSchemaState,
    visited_fns: &mut BTreeSet<String>,
    out: &mut BTreeSet<String>,
) {
    if let SetExpr::Select(sel) = q.body.as_ref() {
        if let Some(selection) = &sel.selection {
            collect_identity_cols_from_expr(selection, table, schema, true, visited_fns, out);
        }
        for twj in &sel.from {
            for j in &twj.joins {
                if let sqlparser::ast::JoinOperator::Inner(sqlparser::ast::JoinConstraint::On(e))
                | sqlparser::ast::JoinOperator::LeftOuter(
                    sqlparser::ast::JoinConstraint::On(e),
                )
                | sqlparser::ast::JoinOperator::Join(sqlparser::ast::JoinConstraint::On(e)) =
                    &j.join_operator
                {
                    collect_identity_cols_from_expr(e, table, schema, true, visited_fns, out);
                }
            }
        }
    }
}
