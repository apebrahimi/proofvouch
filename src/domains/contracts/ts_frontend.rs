use std::collections::BTreeMap;

use oxc_allocator::Allocator;
use oxc_ast::ast::{
    Argument, ArrowFunctionBody, AssignmentOperator, AssignmentTarget, BinaryOperator,
    BindingPattern, Comment, Declaration, Expression, FormalParameters, Function, LogicalOperator,
    Statement, TSType, UnaryOperator, VariableDeclarationKind,
};
use oxc_parser::Parser;
use oxc_span::{GetSpan, SourceType, Span};

use crate::domains::contracts::grammar::{
    extract_contract_tags, CmpKind, ContractLang, ExtractedContracts,
};
use crate::domains::contracts::ir::{
    FnParam, IrExpr, IrStmt, ParamScalar, ParamType, ParsedFunction, UnsupportedFnReason,
};
use crate::output::SourceSpan;

pub fn parse_ts_functions(
    file_label: &str,
    source: &str,
    is_tsx: bool,
) -> Result<Vec<ParsedFunction>, String> {
    let allocator = Allocator::default();
    let source_type = if is_tsx {
        SourceType::tsx()
    } else {
        SourceType::ts()
    };
    let ret = Parser::new(&allocator, source, source_type).parse();
    if !ret.diagnostics.is_empty() {
        let first = &ret.diagnostics[0];
        return Err(format!("TypeScript/JavaScript syntax error: {first}"));
    }

    let comments: &[Comment] = &ret.program.comments;
    let mut type_aliases: BTreeMap<String, BTreeMap<String, ParamScalar>> = BTreeMap::new();

    // Pass 1: Collect flat `interface` and `type` record definitions for parameter typing
    for stmt in &ret.program.body {
        collect_ts_type_defs(stmt, &mut type_aliases);
    }

    // Pass 2: Extract top-level & exported functions and arrow functions
    let mut functions = Vec::new();
    let mut prev_stmt_end = 0u32;
    for stmt in &ret.program.body {
        let stmt_span = stmt.span();
        let contracts = collect_leading_contracts(source, comments, prev_stmt_end, stmt_span.start);
        extract_functions_from_stmt(
            stmt,
            file_label,
            source,
            comments,
            &type_aliases,
            contracts,
            &mut functions,
        );
        prev_stmt_end = stmt_span.end;
    }

    Ok(functions)
}

fn collect_ts_type_defs(
    stmt: &Statement<'_>,
    out: &mut BTreeMap<String, BTreeMap<String, ParamScalar>>,
) {
    match stmt {
        Statement::TSInterfaceDeclaration(iface) => {
            if let Some(fields) = extract_interface_fields(&iface.body.body) {
                out.insert(iface.id.name.to_string(), fields);
            }
        }
        Statement::TSTypeAliasDeclaration(ta) => {
            if let TSType::TSTypeLiteral(lit) = &ta.type_annotation {
                if let Some(fields) = extract_interface_fields(&lit.members) {
                    out.insert(ta.id.name.to_string(), fields);
                }
            }
        }
        Statement::ExportDeclaration(exp) => match &exp.declaration {
            Declaration::TSInterfaceDeclaration(iface) => {
                if let Some(fields) = extract_interface_fields(&iface.body.body) {
                    out.insert(iface.id.name.to_string(), fields);
                }
            }
            Declaration::TSTypeAliasDeclaration(ta) => {
                if let TSType::TSTypeLiteral(lit) = &ta.type_annotation {
                    if let Some(fields) = extract_interface_fields(&lit.members) {
                        out.insert(ta.id.name.to_string(), fields);
                    }
                }
            }
            _ => {}
        },
        _ => {}
    }
}

fn extract_interface_fields(
    members: &[oxc_ast::ast::TSSignature<'_>],
) -> Option<BTreeMap<String, ParamScalar>> {
    let mut map = BTreeMap::new();
    for m in members {
        if let oxc_ast::ast::TSSignature::TSPropertySignature(prop) = m {
            let key_name = prop.key.static_name()?;
            let key_str = key_name.as_str()?.to_string();
            let scalar = match prop.type_annotation.as_ref().map(|a| &a.type_annotation) {
                Some(TSType::TSBooleanKeyword(_)) => ParamScalar::Bool,
                _ => ParamScalar::Int,
            };
            map.insert(key_str, scalar);
        }
    }
    if map.is_empty() {
        None
    } else {
        Some(map)
    }
}

fn collect_leading_contracts(
    source: &str,
    comments: &[Comment],
    after_byte: u32,
    before_byte: u32,
) -> ExtractedContracts {
    let mut out = ExtractedContracts::default();
    for c in comments {
        if c.span.start >= after_byte && c.span.end <= before_byte {
            let start = c.span.start as usize;
            let end = (c.span.end as usize).min(source.len());
            if start < end {
                extract_contract_tags(&source[start..end], &mut out);
            }
        }
    }
    out
}

fn has_loop_invariant_comment(source: &str, comments: &[Comment], loop_span: Span) -> bool {
    for c in comments {
        if c.span.end <= loop_span.end && c.span.end.saturating_add(160) >= loop_span.start {
            let s = (c.span.start as usize).min(source.len());
            let e = (c.span.end as usize).min(source.len());
            if source[s..e].contains("@invariant") {
                return true;
            }
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn extract_functions_from_stmt(
    stmt: &Statement<'_>,
    file_label: &str,
    source: &str,
    comments: &[Comment],
    type_aliases: &BTreeMap<String, BTreeMap<String, ParamScalar>>,
    contracts: ExtractedContracts,
    out: &mut Vec<ParsedFunction>,
) {
    match stmt {
        Statement::FunctionDeclaration(func) => {
            if let Some(pf) =
                lower_ts_function_decl(func, file_label, source, comments, type_aliases, contracts)
            {
                out.push(pf);
            }
        }
        Statement::VariableDeclaration(vdecl) => {
            for declarator in &vdecl.declarations {
                if let (
                    BindingPattern::BindingIdentifier(id),
                    Some(Expression::ArrowFunctionExpression(arrow)),
                ) = (&declarator.id, &declarator.init)
                {
                    out.push(lower_ts_arrow_fn(
                        id.name.as_str(),
                        arrow,
                        file_label,
                        source,
                        comments,
                        type_aliases,
                        contracts.clone(),
                    ));
                }
            }
        }
        Statement::ExportDeclaration(exp) => match &exp.declaration {
            Declaration::FunctionDeclaration(func) => {
                if let Some(pf) = lower_ts_function_decl(
                    func,
                    file_label,
                    source,
                    comments,
                    type_aliases,
                    contracts,
                ) {
                    out.push(pf);
                }
            }
            Declaration::VariableDeclaration(vdecl) => {
                for declarator in &vdecl.declarations {
                    if let (
                        BindingPattern::BindingIdentifier(id),
                        Some(Expression::ArrowFunctionExpression(arrow)),
                    ) = (&declarator.id, &declarator.init)
                    {
                        out.push(lower_ts_arrow_fn(
                            id.name.as_str(),
                            arrow,
                            file_label,
                            source,
                            comments,
                            type_aliases,
                            contracts.clone(),
                        ));
                    }
                }
            }
            _ => {}
        },
        _ => {}
    }
}

fn lower_ts_function_decl(
    func: &Function<'_>,
    file_label: &str,
    source: &str,
    comments: &[Comment],
    type_aliases: &BTreeMap<String, BTreeMap<String, ParamScalar>>,
    mut contracts: ExtractedContracts,
) -> Option<ParsedFunction> {
    let name = func.id.as_ref()?.name.to_string();
    let fn_span = byte_to_span(file_label, source, func.span.start);
    let Some(body) = &func.body else {
        return None;
    };

    // Also pick up contract comments at the very top of function body
    if let Some(first_st) = body.statements.first() {
        let inner =
            collect_leading_contracts(source, comments, body.span.start, first_st.span().start);
        contracts.requires.extend(inner.requires);
        contracts.ensures.extend(inner.ensures);
        contracts.invariants.extend(inner.invariants);
    }

    if func.r#async || func.generator {
        return Some(ParsedFunction {
            name,
            lang: ContractLang::TypeScript,
            params: Vec::new(),
            raw_contracts: contracts,
            body: Err(UnsupportedFnReason {
                code: "CODE_UNSUPPORTED_CONSTRUCT",
                message: "async/generator functions are outside the synchronous pure-function SMT fragment".to_string(),
                span: fn_span.clone(),
            }),
            has_division_or_mod: false,
            has_guarded_branches: false,
            span: fn_span,
        });
    }

    let mut flags = LowerFlags::default();
    let params =
        match lower_formal_params(&func.params, type_aliases, file_label, source, &mut flags) {
            Ok(p) => p,
            Err(reason) => {
                return Some(ParsedFunction {
                    name,
                    lang: ContractLang::TypeScript,
                    params: Vec::new(),
                    raw_contracts: contracts,
                    body: Err(reason),
                    has_division_or_mod: false,
                    has_guarded_branches: false,
                    span: fn_span,
                });
            }
        };

    let lowered_body =
        lower_ts_stmt_list(&body.statements, file_label, source, comments, &mut flags);

    Some(ParsedFunction {
        name,
        lang: ContractLang::TypeScript,
        params,
        raw_contracts: contracts,
        body: lowered_body,
        has_division_or_mod: flags.has_div_or_mod,
        has_guarded_branches: flags.has_if_branch,
        span: fn_span,
    })
}

fn lower_ts_arrow_fn(
    name: &str,
    arrow: &oxc_ast::ast::ArrowFunctionExpression<'_>,
    file_label: &str,
    source: &str,
    comments: &[Comment],
    type_aliases: &BTreeMap<String, BTreeMap<String, ParamScalar>>,
    contracts: ExtractedContracts,
) -> ParsedFunction {
    let fn_span = byte_to_span(file_label, source, arrow.span.start);
    if arrow.r#async {
        return ParsedFunction {
            name: name.to_string(),
            lang: ContractLang::TypeScript,
            params: Vec::new(),
            raw_contracts: contracts,
            body: Err(UnsupportedFnReason {
                code: "CODE_UNSUPPORTED_CONSTRUCT",
                message: "async arrow functions are outside the pure-function SMT fragment"
                    .to_string(),
                span: fn_span.clone(),
            }),
            has_division_or_mod: false,
            has_guarded_branches: false,
            span: fn_span,
        };
    }

    let mut flags = LowerFlags::default();
    let params =
        match lower_formal_params(&arrow.params, type_aliases, file_label, source, &mut flags) {
            Ok(p) => p,
            Err(reason) => {
                return ParsedFunction {
                    name: name.to_string(),
                    lang: ContractLang::TypeScript,
                    params: Vec::new(),
                    raw_contracts: contracts,
                    body: Err(reason),
                    has_division_or_mod: false,
                    has_guarded_branches: false,
                    span: fn_span,
                };
            }
        };

    let lowered_body = match &arrow.body {
        ArrowFunctionBody::FunctionBody(fb) => {
            lower_ts_stmt_list(&fb.statements, file_label, source, comments, &mut flags)
        }
        other_body => {
            if let Some(expr) = other_body.as_expression() {
                lower_ts_expr(expr, file_label, source, &mut flags).map(|e| {
                    vec![IrStmt::Return {
                        expr: Some(e),
                        span: byte_to_span(file_label, source, expr.span().start),
                    }]
                })
            } else {
                Err(UnsupportedFnReason {
                    code: "CODE_UNSUPPORTED_CONSTRUCT",
                    message: "Unrecognized arrow function body".to_string(),
                    span: fn_span.clone(),
                })
            }
        }
    };

    ParsedFunction {
        name: name.to_string(),
        lang: ContractLang::TypeScript,
        params,
        raw_contracts: contracts,
        body: lowered_body,
        has_division_or_mod: flags.has_div_or_mod,
        has_guarded_branches: flags.has_if_branch,
        span: fn_span,
    }
}

fn lower_formal_params(
    params: &FormalParameters<'_>,
    type_aliases: &BTreeMap<String, BTreeMap<String, ParamScalar>>,
    file_label: &str,
    source: &str,
    flags: &mut LowerFlags,
) -> Result<Vec<FnParam>, UnsupportedFnReason> {
    if params.rest.is_some() {
        return Err(UnsupportedFnReason {
            code: "CODE_UNSUPPORTED_CONSTRUCT",
            message: "Variadic rest parameters (...args) are outside v0.1 contract fragment"
                .to_string(),
            span: byte_to_span(file_label, source, params.span.start),
        });
    }
    let mut out = Vec::with_capacity(params.items.len());
    for item in &params.items {
        let (id, init_opt) = match &item.pattern {
            BindingPattern::BindingIdentifier(id) => (id, item.initializer.as_deref()),
            BindingPattern::AssignmentPattern(ap) => {
                let BindingPattern::BindingIdentifier(id) = &ap.left else {
                    return Err(UnsupportedFnReason {
                        code: "CODE_UNSUPPORTED_CONSTRUCT",
                        message: "Destructured parameter patterns are outside v0.1 contract fragment; use named parameters or flat records".to_string(),
                        span: byte_to_span(file_label, source, item.span.start),
                    });
                };
                (id, Some(&ap.right))
            }
            _ => {
                return Err(UnsupportedFnReason {
                    code: "CODE_UNSUPPORTED_CONSTRUCT",
                    message: "Destructured parameter patterns are outside v0.1 contract fragment; use named parameters or flat records".to_string(),
                    span: byte_to_span(file_label, source, item.span.start),
                });
            }
        };
        let default = match init_opt {
            Some(init_expr) => Some(lower_ts_expr(init_expr, file_label, source, flags)?),
            None => None,
        };
        let ty = match item.type_annotation.as_ref().map(|a| &a.type_annotation) {
            Some(TSType::TSBooleanKeyword(_)) => ParamType::Bool,
            Some(TSType::TSArrayType(_)) => ParamType::Array,
            Some(TSType::TSTypeLiteral(lit)) => {
                if let Some(fields) = extract_interface_fields(&lit.members) {
                    ParamType::Record(fields)
                } else {
                    ParamType::Int
                }
            }
            Some(TSType::TSTypeReference(tref)) => {
                let tname = tref.type_name.to_string();
                if tname == "Array" || tname == "ReadonlyArray" {
                    ParamType::Array
                } else if let Some(fields) = type_aliases.get(&tname) {
                    ParamType::Record(fields.clone())
                } else {
                    ParamType::Int
                }
            }
            Some(TSType::TSStringKeyword(_)) => {
                return Err(UnsupportedFnReason {
                    code: "CODE_UNSUPPORTED_CONSTRUCT",
                    message: format!(
                        "String parameter '{}' is outside pure integer/boolean contract fragment",
                        id.name
                    ),
                    span: byte_to_span(file_label, source, item.span.start),
                });
            }
            _ => ParamType::Int,
        };
        out.push(FnParam {
            name: id.name.to_string(),
            ty,
            default,
        });
    }
    Ok(out)
}

#[derive(Default)]
struct LowerFlags {
    has_div_or_mod: bool,
    has_if_branch: bool,
}

fn lower_ts_stmt_list(
    stmts: &[Statement<'_>],
    file_label: &str,
    source: &str,
    comments: &[Comment],
    flags: &mut LowerFlags,
) -> Result<Vec<IrStmt>, UnsupportedFnReason> {
    let mut out = Vec::new();
    for st in stmts {
        match st {
            Statement::EmptyStatement(_) => {}
            Statement::BlockStatement(blk) => {
                out.extend(lower_ts_stmt_list(
                    &blk.body, file_label, source, comments, flags,
                )?);
            }
            Statement::VariableDeclaration(vdecl) => {
                let _ = matches!(
                    vdecl.kind,
                    VariableDeclarationKind::Const | VariableDeclarationKind::Let
                );
                for d in &vdecl.declarations {
                    let BindingPattern::BindingIdentifier(id) = &d.id else {
                        return Err(UnsupportedFnReason {
                            code: "CODE_UNSUPPORTED_CONSTRUCT",
                            message:
                                "Destructuring local variable declaration is outside v0.1 fragment"
                                    .to_string(),
                            span: byte_to_span(file_label, source, d.span.start),
                        });
                    };
                    let expr = match &d.init {
                        Some(init) => lower_ts_expr(init, file_label, source, flags)?,
                        None => IrExpr::Int(0),
                    };
                    out.push(IrStmt::Assign {
                        name: id.name.to_string(),
                        expr,
                    });
                }
            }
            Statement::ExpressionStatement(es) => {
                if let Expression::AssignmentExpression(assign) = &es.expression {
                    let AssignmentTarget::AssignmentTargetIdentifier(id) = &assign.left else {
                        return Err(UnsupportedFnReason {
                            code: "CODE_UNSUPPORTED_CONSTRUCT",
                            message: "Object/array property mutation is outside pure-function SMT fragment".to_string(),
                            span: byte_to_span(file_label, source, assign.span.start),
                        });
                    };
                    let sp = byte_to_span(file_label, source, assign.span.start);
                    let rhs = lower_ts_expr(&assign.right, file_label, source, flags)?;
                    let vname = id.name.to_string();
                    let combined = match assign.operator {
                        AssignmentOperator::Assign => rhs,
                        AssignmentOperator::Addition => IrExpr::Add {
                            lhs: Box::new(IrExpr::Var(vname.clone())),
                            rhs: Box::new(rhs),
                            span: sp,
                        },
                        AssignmentOperator::Subtraction => IrExpr::Sub {
                            lhs: Box::new(IrExpr::Var(vname.clone())),
                            rhs: Box::new(rhs),
                            span: sp,
                        },
                        AssignmentOperator::Multiplication => IrExpr::Mul {
                            lhs: Box::new(IrExpr::Var(vname.clone())),
                            rhs: Box::new(rhs),
                            span: sp,
                        },
                        _ => {
                            return Err(UnsupportedFnReason {
                                code: "CODE_UNSUPPORTED_CONSTRUCT",
                                message: "Unsupported compound assignment operator".to_string(),
                                span: sp,
                            });
                        }
                    };
                    out.push(IrStmt::Assign {
                        name: vname,
                        expr: combined,
                    });
                } else {
                    return Err(UnsupportedFnReason {
                        code: "CODE_UNSUPPORTED_CONSTRUCT",
                        message: "Side-effecting expression statement is outside pure-function SMT fragment".to_string(),
                        span: byte_to_span(file_label, source, es.span.start),
                    });
                }
            }
            Statement::IfStatement(ifs) => {
                flags.has_if_branch = true;
                let cond = lower_ts_expr(&ifs.test, file_label, source, flags)?;
                let then_branch =
                    lower_single_or_block(&ifs.consequent, file_label, source, comments, flags)?;
                let else_branch = match &ifs.alternate {
                    Some(alt) => lower_single_or_block(alt, file_label, source, comments, flags)?,
                    None => Vec::new(),
                };
                out.push(IrStmt::If {
                    cond,
                    then_branch,
                    else_branch,
                    span: byte_to_span(file_label, source, ifs.span.start),
                });
            }
            Statement::ReturnStatement(ret) => {
                let expr = match &ret.argument {
                    Some(e) => Some(lower_ts_expr(e, file_label, source, flags)?),
                    None => None,
                };
                out.push(IrStmt::Return {
                    expr,
                    span: byte_to_span(file_label, source, ret.span.start),
                });
            }
            Statement::ThrowStatement(th) => {
                out.push(IrStmt::Raise {
                    span: byte_to_span(file_label, source, th.span.start),
                });
            }
            Statement::WhileStatement(_)
            | Statement::ForStatement(_)
            | Statement::ForOfStatement(_)
            | Statement::ForInStatement(_)
            | Statement::DoWhileStatement(_) => {
                let lspan = st.span();
                let sp = byte_to_span(file_label, source, lspan.start);
                if has_loop_invariant_comment(source, comments, lspan) {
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
            other => {
                return Err(UnsupportedFnReason {
                    code: "CODE_UNSUPPORTED_CONSTRUCT",
                    message: "Statement construct is outside pure-function SMT fragment"
                        .to_string(),
                    span: byte_to_span(file_label, source, other.span().start),
                });
            }
        }
    }
    Ok(out)
}

fn lower_single_or_block(
    st: &Statement<'_>,
    file_label: &str,
    source: &str,
    comments: &[Comment],
    flags: &mut LowerFlags,
) -> Result<Vec<IrStmt>, UnsupportedFnReason> {
    if let Statement::BlockStatement(blk) = st {
        lower_ts_stmt_list(&blk.body, file_label, source, comments, flags)
    } else {
        lower_ts_stmt_list(
            std::slice::from_ref(st),
            file_label,
            source,
            comments,
            flags,
        )
    }
}

fn lower_ts_expr(
    expr: &Expression<'_>,
    file_label: &str,
    source: &str,
    flags: &mut LowerFlags,
) -> Result<IrExpr, UnsupportedFnReason> {
    let sp = byte_to_span(file_label, source, expr.span().start);
    match expr {
        Expression::ParenthesizedExpression(p) => {
            lower_ts_expr(&p.expression, file_label, source, flags)
        }
        Expression::TSAsExpression(a) => lower_ts_expr(&a.expression, file_label, source, flags),
        Expression::TSSatisfiesExpression(s) => {
            lower_ts_expr(&s.expression, file_label, source, flags)
        }
        Expression::TSNonNullExpression(n) => {
            lower_ts_expr(&n.expression, file_label, source, flags)
        }
        Expression::BooleanLiteral(b) => Ok(IrExpr::Bool(b.value)),
        Expression::NumericLiteral(n) => {
            let v = n.value;
            if !v.is_finite() || v.fract() != 0.0 || v.abs() > (i64::MAX as f64) {
                return Err(UnsupportedFnReason {
                    code: "CODE_UNSUPPORTED_CONSTRUCT",
                    message: format!(
                        "Floating-point literal '{}' is outside exact integer SMT fragment",
                        n.raw.as_deref().unwrap_or("float")
                    ),
                    span: sp,
                });
            }
            Ok(IrExpr::Int(v as i128))
        }
        Expression::Identifier(id) => Ok(IrExpr::Var(id.name.to_string())),
        Expression::StaticMemberExpression(mem) => {
            if let Expression::Identifier(base_id) = &mem.object {
                let prop = mem.property.name.to_string();
                if prop == "length" {
                    return Ok(IrExpr::ArrayLen(base_id.name.to_string()));
                }
                return Ok(IrExpr::Field {
                    base: base_id.name.to_string(),
                    field: prop,
                });
            }
            Err(UnsupportedFnReason {
                code: "CODE_UNSUPPORTED_CONSTRUCT",
                message: "Nested member expression exceeds flat-record v0.1 fragment".to_string(),
                span: sp,
            })
        }
        Expression::UnaryExpression(u) => match u.operator {
            UnaryOperator::UnaryNegation => Ok(IrExpr::UnaryNeg {
                expr: Box::new(lower_ts_expr(&u.argument, file_label, source, flags)?),
                span: sp,
            }),
            UnaryOperator::UnaryPlus => lower_ts_expr(&u.argument, file_label, source, flags),
            UnaryOperator::LogicalNot => Ok(IrExpr::Not(Box::new(lower_ts_expr(
                &u.argument,
                file_label,
                source,
                flags,
            )?))),
            _ => Err(UnsupportedFnReason {
                code: "CODE_UNSUPPORTED_CONSTRUCT",
                message: "Unsupported unary operator in pure fragment".to_string(),
                span: sp,
            }),
        },
        Expression::LogicalExpression(log) => {
            let l = lower_ts_expr(&log.left, file_label, source, flags)?;
            let r = lower_ts_expr(&log.right, file_label, source, flags)?;
            match log.operator {
                LogicalOperator::And => Ok(IrExpr::And(Box::new(l), Box::new(r))),
                LogicalOperator::Or => Ok(IrExpr::Or(Box::new(l), Box::new(r))),
                LogicalOperator::Coalesce => Err(UnsupportedFnReason {
                    code: "CODE_UNSUPPORTED_CONSTRUCT",
                    message: "Nullish coalescing '??' requires nullable union theory outside integer fragment".to_string(),
                    span: sp,
                }),
            }
        }
        Expression::ConditionalExpression(cond) => Ok(IrExpr::Ite {
            cond: Box::new(lower_ts_expr(&cond.test, file_label, source, flags)?),
            then_e: Box::new(lower_ts_expr(&cond.consequent, file_label, source, flags)?),
            else_e: Box::new(lower_ts_expr(&cond.alternate, file_label, source, flags)?),
        }),
        Expression::BinaryExpression(bin) => {
            let lhs = Box::new(lower_ts_expr(&bin.left, file_label, source, flags)?);
            let rhs = Box::new(lower_ts_expr(&bin.right, file_label, source, flags)?);
            match bin.operator {
                BinaryOperator::Addition => Ok(IrExpr::Add { lhs, rhs, span: sp }),
                BinaryOperator::Subtraction => Ok(IrExpr::Sub { lhs, rhs, span: sp }),
                BinaryOperator::Multiplication => Ok(IrExpr::Mul { lhs, rhs, span: sp }),
                BinaryOperator::Remainder => {
                    flags.has_div_or_mod = true;
                    Ok(IrExpr::TruncMod { lhs, rhs, span: sp })
                }
                BinaryOperator::Division => Err(UnsupportedFnReason {
                    code: "CODE_FLOAT_DIVISION_FORBIDDEN",
                    message: "Unwrapped IEEE-754 '/' float division is unsound over integers; wrap as `Math.trunc(a / b)` or `Math.floor(a / b)`".to_string(),
                    span: sp,
                }),
                BinaryOperator::Equality | BinaryOperator::StrictEquality => Ok(IrExpr::Cmp {
                    op: CmpKind::Eq,
                    lhs,
                    rhs,
                }),
                BinaryOperator::Inequality | BinaryOperator::StrictInequality => Ok(IrExpr::Cmp {
                    op: CmpKind::Ne,
                    lhs,
                    rhs,
                }),
                BinaryOperator::LessThan => Ok(IrExpr::Cmp {
                    op: CmpKind::Lt,
                    lhs,
                    rhs,
                }),
                BinaryOperator::LessEqualThan => Ok(IrExpr::Cmp {
                    op: CmpKind::Le,
                    lhs,
                    rhs,
                }),
                BinaryOperator::GreaterThan => Ok(IrExpr::Cmp {
                    op: CmpKind::Gt,
                    lhs,
                    rhs,
                }),
                BinaryOperator::GreaterEqualThan => Ok(IrExpr::Cmp {
                    op: CmpKind::Ge,
                    lhs,
                    rhs,
                }),
                _ => Err(UnsupportedFnReason {
                    code: "CODE_UNSUPPORTED_CONSTRUCT",
                    message: "Bitwise/exponentiation operator is outside v0.1 integer SMT fragment".to_string(),
                    span: sp,
                }),
            }
        }
        Expression::CallExpression(call) => {
            // Recognize `Math.trunc(a / b)`, `Math.floor(a / b)`, `Math.abs(x)`, `Math.min(...)`, `Math.max(...)`
            if let Expression::StaticMemberExpression(mem) = &call.callee {
                if let Expression::Identifier(obj_id) = &mem.object {
                    if obj_id.name == "Math" {
                        let method = mem.property.name.as_str();
                        return lower_ts_math_call(
                            method,
                            &call.arguments,
                            file_label,
                            source,
                            sp,
                            flags,
                        );
                    }
                }
            }
            Err(UnsupportedFnReason {
                code: "CODE_UNSUPPORTED_CONSTRUCT",
                message:
                    "Opaque or external function call is outside self-contained pure SMT fragment"
                        .to_string(),
                span: sp,
            })
        }
        Expression::AwaitExpression(_) => Err(UnsupportedFnReason {
            code: "CODE_UNSUPPORTED_CONSTRUCT",
            message: "`await` expression is outside synchronous pure-function SMT fragment"
                .to_string(),
            span: sp,
        }),
        _ => Err(UnsupportedFnReason {
            code: "CODE_UNSUPPORTED_CONSTRUCT",
            message: "Expression construct is outside pure integer/boolean SMT fragment"
                .to_string(),
            span: sp,
        }),
    }
}

fn unwrap_arg_expr<'a>(
    a: &'a Argument<'a>,
    span: &SourceSpan,
) -> Result<&'a Expression<'a>, UnsupportedFnReason> {
    a.as_expression().ok_or_else(|| UnsupportedFnReason {
        code: "CODE_UNSUPPORTED_CONSTRUCT",
        message: "Spread argument in Math.* call".to_string(),
        span: span.clone(),
    })
}

fn lower_ts_math_call(
    method: &str,
    args: &[Argument<'_>],
    file_label: &str,
    source: &str,
    span: SourceSpan,
    flags: &mut LowerFlags,
) -> Result<IrExpr, UnsupportedFnReason> {
    match method {
        "trunc" | "floor" if args.len() == 1 => {
            let mut inner = unwrap_arg_expr(&args[0], &span)?;
            while let Expression::ParenthesizedExpression(p) = inner {
                inner = &p.expression;
            }
            if let Expression::BinaryExpression(bin) = inner {
                if bin.operator == BinaryOperator::Division {
                    flags.has_div_or_mod = true;
                    let lhs = Box::new(lower_ts_expr(&bin.left, file_label, source, flags)?);
                    let rhs = Box::new(lower_ts_expr(&bin.right, file_label, source, flags)?);
                    let div_sp = byte_to_span(file_label, source, bin.span.start);
                    return if method == "trunc" {
                        Ok(IrExpr::TruncDiv {
                            lhs,
                            rhs,
                            span: div_sp,
                        })
                    } else {
                        Ok(IrExpr::FloorDiv {
                            lhs,
                            rhs,
                            span: div_sp,
                        })
                    };
                }
            }
            // Math.trunc(intExpr) or Math.floor(intExpr) on an already-integer expression is identity
            lower_ts_expr(inner, file_label, source, flags)
        }
        "abs" if args.len() == 1 => {
            let e = lower_ts_expr(unwrap_arg_expr(&args[0], &span)?, file_label, source, flags)?;
            Ok(IrExpr::Abs {
                expr: Box::new(e),
                span,
            })
        }
        "min" | "max" if !args.is_empty() => {
            let mut items = Vec::with_capacity(args.len());
            for a in args {
                items.push(lower_ts_expr(
                    unwrap_arg_expr(a, &span)?,
                    file_label,
                    source,
                    flags,
                )?);
            }
            if method == "min" {
                Ok(IrExpr::Min(items))
            } else {
                Ok(IrExpr::Max(items))
            }
        }
        _ => Err(UnsupportedFnReason {
            code: "CODE_UNSUPPORTED_CONSTRUCT",
            message: format!("Math.{method}() is outside decidable integer SMT fragment"),
            span,
        }),
    }
}

fn byte_to_span(file_label: &str, source: &str, byte_offset: u32) -> SourceSpan {
    let idx = (byte_offset as usize).min(source.len());
    let prefix = &source[..idx];
    let line = prefix.bytes().filter(|&b| b == b'\n').count() + 1;
    let col = match prefix.rfind('\n') {
        Some(nl) => idx - nl,
        None => idx + 1,
    };
    SourceSpan::new(file_label, line, col)
}
