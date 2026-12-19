use std::collections::BTreeMap;

use ruff_python_ast::{
    BoolOp, CmpOp, ElifElseClause, Expr, Number, Operator, Parameters, Stmt, StmtFunctionDef,
    UnaryOp,
};
use ruff_python_parser::parse_module;
use ruff_text_size::{Ranged, TextRange};

use crate::domains::contracts::grammar::{
    extract_contract_tags, CmpKind, ContractLang, ExtractedContracts,
};
use crate::domains::contracts::ir::{
    FnParam, IrExpr, IrStmt, ParamScalar, ParamType, ParsedFunction, UnsupportedFnReason,
};
use crate::output::SourceSpan;

pub fn parse_python_functions(
    file_label: &str,
    source: &str,
) -> Result<Vec<ParsedFunction>, String> {
    let parsed = parse_module(source).map_err(|e| format!("Python syntax error: {e}"))?;

    let module = parsed.syntax();

    // Collect flat `@dataclass` / `TypedDict` / class field annotations for parameter record typing
    let mut class_records: BTreeMap<String, BTreeMap<String, ParamScalar>> = BTreeMap::new();
    for st in &module.body {
        if let Stmt::ClassDef(cls) = st {
            let mut fields = BTreeMap::new();
            for item in &cls.body {
                if let Stmt::AnnAssign(ann) = item {
                    if let Expr::Name(fid) = ann.target.as_ref() {
                        let sc = py_annotation_scalar(&ann.annotation);
                        fields.insert(fid.id.to_string(), sc);
                    }
                }
            }
            if !fields.is_empty() {
                class_records.insert(cls.name.id.to_string(), fields);
            }
        }
    }

    let mut out = Vec::new();
    let mut prev_end = 0usize;
    for st in &module.body {
        let st_start = usize::from(st.range().start());
        let st_end = usize::from(st.range().end());
        if let Stmt::FunctionDef(fdef) = st {
            let leading_slice = &source[prev_end..st_start.min(source.len())];
            let mut contracts = ExtractedContracts::default();
            extract_hash_comment_contracts(leading_slice, &mut contracts);
            out.push(lower_py_function(
                fdef,
                file_label,
                source,
                &class_records,
                contracts,
            ));
        }
        prev_end = st_end.min(source.len());
    }

    Ok(out)
}

fn extract_hash_comment_contracts(slice: &str, out: &mut ExtractedContracts) {
    for line in slice.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') {
            extract_contract_tags(trimmed, out);
        }
    }
}

fn py_annotation_scalar(expr: &Expr) -> ParamScalar {
    if let Expr::Name(n) = expr {
        if n.id.as_str() == "bool" {
            return ParamScalar::Bool;
        }
    }
    ParamScalar::Int
}

fn lower_py_function(
    fdef: &StmtFunctionDef,
    file_label: &str,
    source: &str,
    class_records: &BTreeMap<String, BTreeMap<String, ParamScalar>>,
    mut contracts: ExtractedContracts,
) -> ParsedFunction {
    let name = fdef.name.id.to_string();
    let fn_span = range_to_span(file_label, source, fdef.range);

    // Extract contracts from leading docstring AND leading `# @requires` comments inside function header/body
    let mut body_slice: &[Stmt] = &fdef.body;
    if let Some(Stmt::Expr(first_expr)) = body_slice.first() {
        if let Expr::StringLiteral(slit) = first_expr.value.as_ref() {
            extract_contract_tags(&slit.value.to_string(), &mut contracts);
            body_slice = &body_slice[1..];
        }
    }
    // Also inspect `# @requires` comments between `def ...:` and the first executable statement
    let header_start = usize::from(fdef.range.start()).min(source.len());
    let first_body_byte = body_slice
        .first()
        .map(|s| usize::from(s.range().start()).min(source.len()))
        .unwrap_or_else(|| usize::from(fdef.range.end()).min(source.len()));
    if header_start < first_body_byte {
        extract_hash_comment_contracts(&source[header_start..first_body_byte], &mut contracts);
    }

    if fdef.is_async {
        return ParsedFunction {
            name,
            lang: ContractLang::Python,
            params: Vec::new(),
            raw_contracts: contracts,
            body: Err(UnsupportedFnReason {
                code: "CODE_UNSUPPORTED_CONSTRUCT",
                message: "`async def` functions are outside synchronous pure-function SMT fragment"
                    .to_string(),
                span: fn_span.clone(),
            }),
            has_division_or_mod: false,
            has_guarded_branches: false,
            span: fn_span,
        };
    }

    let mut flags = PyLowerFlags::default();
    let params = match lower_py_params(
        &fdef.parameters,
        class_records,
        file_label,
        source,
        &mut flags,
    ) {
        Ok(p) => p,
        Err(reason) => {
            return ParsedFunction {
                name,
                lang: ContractLang::Python,
                params: Vec::new(),
                raw_contracts: contracts,
                body: Err(reason),
                has_division_or_mod: false,
                has_guarded_branches: false,
                span: fn_span,
            };
        }
    };

    let lowered_body = lower_py_stmts(body_slice, file_label, source, &mut flags);

    ParsedFunction {
        name,
        lang: ContractLang::Python,
        params,
        raw_contracts: contracts,
        body: lowered_body,
        has_division_or_mod: flags.has_div_or_mod,
        has_guarded_branches: flags.has_if_branch,
        span: fn_span,
    }
}

fn lower_py_params(
    params: &Parameters,
    class_records: &BTreeMap<String, BTreeMap<String, ParamScalar>>,
    file_label: &str,
    source: &str,
    flags: &mut PyLowerFlags,
) -> Result<Vec<FnParam>, UnsupportedFnReason> {
    if params.vararg.is_some() || params.kwarg.is_some() {
        return Err(UnsupportedFnReason {
            code: "CODE_UNSUPPORTED_CONSTRUCT",
            message: "*args / **kwargs variadic parameters are outside v0.1 contract fragment"
                .to_string(),
            span: range_to_span(file_label, source, params.range),
        });
    }

    let mut out = Vec::new();
    for pwd in params
        .posonlyargs
        .iter()
        .chain(params.args.iter())
        .chain(params.kwonlyargs.iter())
    {
        let pname = pwd.parameter.name.id.to_string();
        if pname == "self" || pname == "cls" {
            continue;
        }
        let default = match pwd.default.as_deref() {
            Some(def_expr) => Some(lower_py_expr(def_expr, file_label, source, flags)?),
            None => None,
        };
        let ty = match pwd.parameter.annotation.as_deref() {
            Some(Expr::Name(n)) => match n.id.as_str() {
                "bool" => ParamType::Bool,
                "list" | "tuple" | "Sequence" | "List" => ParamType::Array,
                "str" | "bytes" | "float" => {
                    return Err(UnsupportedFnReason {
                        code: "CODE_UNSUPPORTED_CONSTRUCT",
                        message: format!(
                            "Parameter '{pname}: {}' is outside pure integer/boolean SMT fragment",
                            n.id
                        ),
                        span: range_to_span(file_label, source, pwd.parameter.range),
                    });
                }
                other => {
                    if let Some(fields) = class_records.get(other) {
                        ParamType::Record(fields.clone())
                    } else {
                        ParamType::Int
                    }
                }
            },
            Some(Expr::Subscript(sub)) => {
                if let Expr::Name(base) = sub.value.as_ref() {
                    if matches!(
                        base.id.as_str(),
                        "list" | "List" | "Sequence" | "tuple" | "Tuple"
                    ) {
                        ParamType::Array
                    } else {
                        ParamType::Int
                    }
                } else {
                    ParamType::Int
                }
            }
            _ => ParamType::Int,
        };
        out.push(FnParam {
            name: pname,
            ty,
            default,
        });
    }
    Ok(out)
}

#[derive(Default)]
struct PyLowerFlags {
    has_div_or_mod: bool,
    has_if_branch: bool,
}

fn lower_py_stmts(
    stmts: &[Stmt],
    file_label: &str,
    source: &str,
    flags: &mut PyLowerFlags,
) -> Result<Vec<IrStmt>, UnsupportedFnReason> {
    let mut out = Vec::new();
    for st in stmts {
        let sp = range_to_span(file_label, source, st.range());
        match st {
            Stmt::Pass(_) => {}
            Stmt::Assign(assign) => {
                if assign.targets.len() != 1 {
                    return Err(UnsupportedFnReason {
                        code: "CODE_UNSUPPORTED_CONSTRUCT",
                        message: "Chained/multi-target assignment is outside v0.1 pure fragment"
                            .to_string(),
                        span: sp,
                    });
                }
                let Expr::Name(id) = &assign.targets[0] else {
                    return Err(UnsupportedFnReason {
                        code: "CODE_UNSUPPORTED_CONSTRUCT",
                        message: "Destructuring or object attribute mutation is outside pure-function SMT fragment".to_string(),
                        span: sp,
                    });
                };
                let rhs = lower_py_expr(&assign.value, file_label, source, flags)?;
                out.push(IrStmt::Assign {
                    name: id.id.to_string(),
                    expr: rhs,
                });
            }
            Stmt::AnnAssign(ann) => {
                let Expr::Name(id) = ann.target.as_ref() else {
                    return Err(UnsupportedFnReason {
                        code: "CODE_UNSUPPORTED_CONSTRUCT",
                        message: "Attribute annotated assignment is outside pure fragment"
                            .to_string(),
                        span: sp,
                    });
                };
                if let Some(val) = &ann.value {
                    let rhs = lower_py_expr(val, file_label, source, flags)?;
                    out.push(IrStmt::Assign {
                        name: id.id.to_string(),
                        expr: rhs,
                    });
                }
            }
            Stmt::AugAssign(aug) => {
                let Expr::Name(id) = aug.target.as_ref() else {
                    return Err(UnsupportedFnReason {
                        code: "CODE_UNSUPPORTED_CONSTRUCT",
                        message:
                            "In-place mutation of subscript/attribute is outside pure fragment"
                                .to_string(),
                        span: sp,
                    });
                };
                let vname = id.id.to_string();
                let rhs = Box::new(lower_py_expr(&aug.value, file_label, source, flags)?);
                let lhs = Box::new(IrExpr::Var(vname.clone()));
                let combined = match aug.op {
                    Operator::Add => IrExpr::Add { lhs, rhs, span: sp },
                    Operator::Sub => IrExpr::Sub { lhs, rhs, span: sp },
                    Operator::Mult => IrExpr::Mul { lhs, rhs, span: sp },
                    Operator::FloorDiv => {
                        flags.has_div_or_mod = true;
                        IrExpr::FloorDiv { lhs, rhs, span: sp }
                    }
                    Operator::Mod => {
                        flags.has_div_or_mod = true;
                        IrExpr::FloorMod { lhs, rhs, span: sp }
                    }
                    Operator::Div => {
                        return Err(UnsupportedFnReason {
                            code: "CODE_FLOAT_DIVISION_FORBIDDEN",
                            message: "Python float division `/=` is outside integer SMT fragment; use `//=`"
                                .to_string(),
                            span: sp,
                        });
                    }
                    _ => {
                        return Err(UnsupportedFnReason {
                            code: "CODE_UNSUPPORTED_CONSTRUCT",
                            message: "Unsupported augmented assignment operator".to_string(),
                            span: sp,
                        });
                    }
                };
                out.push(IrStmt::Assign {
                    name: vname,
                    expr: combined,
                });
            }
            Stmt::If(ifs) => {
                flags.has_if_branch = true;
                let cond = lower_py_expr(&ifs.test, file_label, source, flags)?;
                let then_branch = lower_py_stmts(&ifs.body, file_label, source, flags)?;
                let else_branch =
                    lower_py_elif_clauses(&ifs.elif_else_clauses, file_label, source, flags)?;
                out.push(IrStmt::If {
                    cond,
                    then_branch,
                    else_branch,
                    span: sp,
                });
            }
            Stmt::Return(ret) => {
                let expr = match &ret.value {
                    Some(v) => Some(lower_py_expr(v, file_label, source, flags)?),
                    None => None,
                };
                out.push(IrStmt::Return { expr, span: sp });
            }
            Stmt::Raise(_) => {
                out.push(IrStmt::Raise { span: sp });
            }
            Stmt::Assert(asrt) => {
                // `assert cond` lowers to `if not cond: raise AssertionError`
                let cond = lower_py_expr(&asrt.test, file_label, source, flags)?;
                out.push(IrStmt::If {
                    cond: IrExpr::Not(Box::new(cond)),
                    then_branch: vec![IrStmt::Raise { span: sp.clone() }],
                    else_branch: Vec::new(),
                    span: sp,
                });
            }
            Stmt::For(_) | Stmt::While(_) => {
                let s_idx = usize::from(st.range().start()).saturating_sub(140);
                let e_idx = usize::from(st.range().end()).min(source.len());
                if source[s_idx..e_idx].contains("@invariant") {
                    return Err(UnsupportedFnReason {
                        code: "CODE_LOOP_INVARIANT_V02",
                        message: "Inductive loop @invariant verification is scheduled for v0.2; unbounded loops are outside v0.1 pure fragment".to_string(),
                        span: sp,
                    });
                }
                return Err(UnsupportedFnReason {
                    code: "CODE_UNSUPPORTED_CONSTRUCT",
                    message:
                        "Unbounded loops (for/while) are outside v0.1 loop-free pure SMT fragment"
                            .to_string(),
                    span: sp,
                });
            }
            _ => {
                return Err(UnsupportedFnReason {
                    code: "CODE_UNSUPPORTED_CONSTRUCT",
                    message: "Python statement construct is outside pure-function SMT fragment"
                        .to_string(),
                    span: sp,
                });
            }
        }
    }
    Ok(out)
}

fn lower_py_elif_clauses(
    clauses: &[ElifElseClause],
    file_label: &str,
    source: &str,
    flags: &mut PyLowerFlags,
) -> Result<Vec<IrStmt>, UnsupportedFnReason> {
    let Some((first, rest)) = clauses.split_first() else {
        return Ok(Vec::new());
    };
    let sp = range_to_span(file_label, source, first.range);
    let body = lower_py_stmts(&first.body, file_label, source, flags)?;
    if let Some(test) = &first.test {
        let cond = lower_py_expr(test, file_label, source, flags)?;
        let else_branch = lower_py_elif_clauses(rest, file_label, source, flags)?;
        Ok(vec![IrStmt::If {
            cond,
            then_branch: body,
            else_branch,
            span: sp,
        }])
    } else {
        Ok(body)
    }
}

fn lower_py_expr(
    expr: &Expr,
    file_label: &str,
    source: &str,
    flags: &mut PyLowerFlags,
) -> Result<IrExpr, UnsupportedFnReason> {
    let sp = range_to_span(file_label, source, expr.range());
    match expr {
        Expr::BooleanLiteral(b) => Ok(IrExpr::Bool(b.value)),
        Expr::NumberLiteral(num) => match &num.value {
            Number::Int(i) => {
                let parsed = i
                    .to_string()
                    .parse::<i128>()
                    .map_err(|_| UnsupportedFnReason {
                        code: "CODE_UNSUPPORTED_CONSTRUCT",
                        message: "Integer literal exceeds 128-bit solver parsing bound".to_string(),
                        span: sp.clone(),
                    })?;
                Ok(IrExpr::Int(parsed))
            }
            Number::Float(_) | Number::Complex { .. } => Err(UnsupportedFnReason {
                code: "CODE_UNSUPPORTED_CONSTRUCT",
                message: "Floating-point/complex literal is outside exact integer SMT fragment"
                    .to_string(),
                span: sp,
            }),
        },
        Expr::Name(n) => Ok(IrExpr::Var(n.id.to_string())),
        Expr::Attribute(attr) => {
            if let Expr::Name(base) = attr.value.as_ref() {
                return Ok(IrExpr::Field {
                    base: base.id.to_string(),
                    field: attr.attr.id.to_string(),
                });
            }
            Err(UnsupportedFnReason {
                code: "CODE_UNSUPPORTED_CONSTRUCT",
                message: "Nested attribute chain exceeds flat-record v0.1 fragment".to_string(),
                span: sp,
            })
        }
        Expr::Subscript(sub) => {
            // Support flat dict/TypedDict string key lookup `order["subtotal"]`
            if let (Expr::Name(base), Expr::StringLiteral(key)) =
                (sub.value.as_ref(), sub.slice.as_ref())
            {
                return Ok(IrExpr::Field {
                    base: base.id.to_string(),
                    field: key.value.to_string(),
                });
            }
            Err(UnsupportedFnReason {
                code: "CODE_UNSUPPORTED_CONSTRUCT",
                message: "Arbitrary sequence/dict indexing is outside v0.1 pure integer fragment"
                    .to_string(),
                span: sp,
            })
        }
        Expr::UnaryOp(u) => match u.op {
            UnaryOp::USub => Ok(IrExpr::UnaryNeg {
                expr: Box::new(lower_py_expr(&u.operand, file_label, source, flags)?),
                span: sp,
            }),
            UnaryOp::UAdd => lower_py_expr(&u.operand, file_label, source, flags),
            UnaryOp::Not => Ok(IrExpr::Not(Box::new(lower_py_expr(
                &u.operand, file_label, source, flags,
            )?))),
            UnaryOp::Invert => Err(UnsupportedFnReason {
                code: "CODE_UNSUPPORTED_CONSTRUCT",
                message: "Bitwise invert `~` is outside integer arithmetic fragment".to_string(),
                span: sp,
            }),
        },
        Expr::BoolOp(bop) => {
            let mut iter = bop.values.iter();
            let first = iter.next().ok_or_else(|| UnsupportedFnReason {
                code: "CODE_UNSUPPORTED_CONSTRUCT",
                message: "Empty boolean operation".to_string(),
                span: sp.clone(),
            })?;
            let mut acc = lower_py_expr(first, file_label, source, flags)?;
            for item in iter {
                let rhs = lower_py_expr(item, file_label, source, flags)?;
                acc = match bop.op {
                    BoolOp::And => IrExpr::And(Box::new(acc), Box::new(rhs)),
                    BoolOp::Or => IrExpr::Or(Box::new(acc), Box::new(rhs)),
                };
            }
            Ok(acc)
        }
        Expr::If(if_expr) => Ok(IrExpr::Ite {
            cond: Box::new(lower_py_expr(&if_expr.test, file_label, source, flags)?),
            then_e: Box::new(lower_py_expr(&if_expr.body, file_label, source, flags)?),
            else_e: Box::new(lower_py_expr(&if_expr.orelse, file_label, source, flags)?),
        }),
        Expr::BinOp(bin) => {
            let lhs = Box::new(lower_py_expr(&bin.left, file_label, source, flags)?);
            let rhs = Box::new(lower_py_expr(&bin.right, file_label, source, flags)?);
            match bin.op {
                Operator::Add => Ok(IrExpr::Add { lhs, rhs, span: sp }),
                Operator::Sub => Ok(IrExpr::Sub { lhs, rhs, span: sp }),
                Operator::Mult => Ok(IrExpr::Mul { lhs, rhs, span: sp }),
                Operator::FloorDiv => {
                    flags.has_div_or_mod = true;
                    Ok(IrExpr::FloorDiv { lhs, rhs, span: sp })
                }
                Operator::Mod => {
                    flags.has_div_or_mod = true;
                    Ok(IrExpr::FloorMod { lhs, rhs, span: sp })
                }
                Operator::Div => Err(UnsupportedFnReason {
                    code: "CODE_FLOAT_DIVISION_FORBIDDEN",
                    message: "Python float division `/` returns IEEE-754 float; use integer floor division `//` or `math.trunc`".to_string(),
                    span: sp,
                }),
                _ => Err(UnsupportedFnReason {
                    code: "CODE_UNSUPPORTED_CONSTRUCT",
                    message: format!("Python operator '{}' is outside v0.1 integer SMT fragment", bin.op.as_str()),
                    span: sp,
                }),
            }
        }
        Expr::Compare(cmp) => {
            if cmp.ops.is_empty() || cmp.operands.len() != cmp.ops.len() + 1 {
                return Err(UnsupportedFnReason {
                    code: "CODE_UNSUPPORTED_CONSTRUCT",
                    message: "Malformed Python comparison chain".to_string(),
                    span: sp,
                });
            }
            let mut lowered_ops = Vec::with_capacity(cmp.operands.len());
            for opnd in &cmp.operands {
                lowered_ops.push(lower_py_expr(opnd, file_label, source, flags)?);
            }
            let mut acc: Option<IrExpr> = None;
            for (idx, cop) in cmp.ops.iter().enumerate() {
                let kind = match cop {
                    CmpOp::Eq => CmpKind::Eq,
                    CmpOp::NotEq => CmpKind::Ne,
                    CmpOp::Lt => CmpKind::Lt,
                    CmpOp::LtE => CmpKind::Le,
                    CmpOp::Gt => CmpKind::Gt,
                    CmpOp::GtE => CmpKind::Ge,
                    _ => {
                        return Err(UnsupportedFnReason {
                            code: "CODE_UNSUPPORTED_CONSTRUCT",
                            message: "Membership/identity comparison (`in` / `is`) is outside integer SMT fragment".to_string(),
                            span: sp,
                        });
                    }
                };
                let step = IrExpr::Cmp {
                    op: kind,
                    lhs: Box::new(lowered_ops[idx].clone()),
                    rhs: Box::new(lowered_ops[idx + 1].clone()),
                };
                acc = Some(match acc {
                    None => step,
                    Some(prev) => IrExpr::And(Box::new(prev), Box::new(step)),
                });
            }
            Ok(acc.unwrap())
        }
        Expr::Call(call) => {
            if !call.arguments.keywords.is_empty() {
                return Err(UnsupportedFnReason {
                    code: "CODE_UNSUPPORTED_CONSTRUCT",
                    message: "Keyword arguments in function call are outside builtin pure fragment"
                        .to_string(),
                    span: sp,
                });
            }
            let args = &call.arguments.args;
            if let Expr::Name(fn_id) = call.func.as_ref() {
                match fn_id.id.as_str() {
                    "abs" if args.len() == 1 => {
                        let inner = lower_py_expr(&args[0], file_label, source, flags)?;
                        return Ok(IrExpr::Abs {
                            expr: Box::new(inner),
                            span: sp,
                        });
                    }
                    "len" if args.len() == 1 => {
                        if let Expr::Name(arr_id) = &args[0] {
                            return Ok(IrExpr::ArrayLen(arr_id.id.to_string()));
                        }
                    }
                    "min" | "max" if !args.is_empty() => {
                        let mut lowered = Vec::with_capacity(args.len());
                        for a in args {
                            lowered.push(lower_py_expr(a, file_label, source, flags)?);
                        }
                        return if fn_id.id.as_str() == "min" {
                            Ok(IrExpr::Min(lowered))
                        } else {
                            Ok(IrExpr::Max(lowered))
                        };
                    }
                    "int" if args.len() == 1 => {
                        // `int(a / b)` in Python truncates toward zero (when within float precision); support explicit `int(a / b)` as TruncDiv!
                        if let Expr::BinOp(bin) = &args[0] {
                            if bin.op == Operator::Div {
                                flags.has_div_or_mod = true;
                                let lhs =
                                    Box::new(lower_py_expr(&bin.left, file_label, source, flags)?);
                                let rhs =
                                    Box::new(lower_py_expr(&bin.right, file_label, source, flags)?);
                                return Ok(IrExpr::TruncDiv { lhs, rhs, span: sp });
                            }
                        }
                    }
                    _ => {}
                }
            }
            Err(UnsupportedFnReason {
                code: "CODE_UNSUPPORTED_CONSTRUCT",
                message: "Opaque or external Python function call is outside self-contained pure SMT fragment".to_string(),
                span: sp,
            })
        }
        Expr::Await(_) | Expr::Yield(_) | Expr::YieldFrom(_) => Err(UnsupportedFnReason {
            code: "CODE_UNSUPPORTED_CONSTRUCT",
            message: "await/yield expression is outside synchronous pure-function SMT fragment"
                .to_string(),
            span: sp,
        }),
        _ => Err(UnsupportedFnReason {
            code: "CODE_UNSUPPORTED_CONSTRUCT",
            message: "Python expression construct is outside pure integer/boolean SMT fragment"
                .to_string(),
            span: sp,
        }),
    }
}

fn range_to_span(file_label: &str, source: &str, range: TextRange) -> SourceSpan {
    let idx = usize::from(range.start()).min(source.len());
    let prefix = &source[..idx];
    let line = prefix.bytes().filter(|&b| b == b'\n').count() + 1;
    let col = match prefix.rfind('\n') {
        Some(nl) => idx - nl,
        None => idx + 1,
    };
    SourceSpan::new(file_label, line, col)
}
