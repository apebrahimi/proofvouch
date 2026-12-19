/// Fixed-precedence contract specification parser for `@requires`, `@ensures`,
/// and `@invariant` annotations in TypeScript JSDoc/comments and Python docstrings/comments.
///
/// Precedence (lowest to highest):
///   1. `iff`   : `<==>`
///   2. `impl`  : `==>` (right-associative)
///   3. `cond`  : `c ? t : e`  |  `t if c else e`
///   4. `or`    : `||` | `or`
///   5. `and`   : `&&` | `and`
///   6. `not`   : `!`  | `not`
///   7. `cmp`   : chained `==` `===` `!=` `!==` `<` `<=` `>` `>=`
///   8. `add`   : `+` `-`
///   9. `mul`   : `*` `//` `%`  (bare `/` raises `CODE_FLOAT_DIVISION_FORBIDDEN`)
///  10. `unary` : `-` `+`
///  11. `atom`  : `true`/`True`, `false`/`False`, `result`, `INT`, dotted path,
///      `len`, `abs`, `min`, `max`, `trunc_div`, `floor_div`, `trunc_mod`, `floor_mod`, `(expr)`

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContractLang {
    TypeScript,
    Python,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CmpKind {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContractExpr {
    Bool(bool),
    Int(i128),
    Result,
    Path(Vec<String>), // e.g. ["x"] or ["order", "subtotal"] or ["items", "length"]
    UnaryNeg(Box<ContractExpr>),
    Not(Box<ContractExpr>),
    Add(Box<ContractExpr>, Box<ContractExpr>),
    Sub(Box<ContractExpr>, Box<ContractExpr>),
    Mul(Box<ContractExpr>, Box<ContractExpr>),
    FloorDiv(Box<ContractExpr>, Box<ContractExpr>),
    FloorMod(Box<ContractExpr>, Box<ContractExpr>),
    TruncDiv(Box<ContractExpr>, Box<ContractExpr>),
    TruncMod(Box<ContractExpr>, Box<ContractExpr>),
    Cmp(CmpKind, Box<ContractExpr>, Box<ContractExpr>),
    And(Box<ContractExpr>, Box<ContractExpr>),
    Or(Box<ContractExpr>, Box<ContractExpr>),
    Implies(Box<ContractExpr>, Box<ContractExpr>),
    Iff(Box<ContractExpr>, Box<ContractExpr>),
    Cond {
        cond: Box<ContractExpr>,
        then_br: Box<ContractExpr>,
        else_br: Box<ContractExpr>,
    },
    Builtin {
        name: String,
        args: Vec<ContractExpr>,
    },
}

#[derive(Debug, Clone)]
pub struct ContractParseError {
    pub code: &'static str,
    pub message: String,
}

#[derive(Debug, Clone, Default)]
pub struct ExtractedContracts {
    pub requires: Vec<String>,
    pub ensures: Vec<String>,
    pub invariants: Vec<String>,
}

impl ExtractedContracts {
    pub fn is_empty(&self) -> bool {
        self.requires.is_empty() && self.ensures.is_empty() && self.invariants.is_empty()
    }
}

/// Extracts `@requires`, `@ensures`, and `@invariant` lines from a raw comment or docstring block.
pub fn extract_contract_tags(comment_block: &str, out: &mut ExtractedContracts) {
    for raw_line in comment_block.lines() {
        let mut line = raw_line.trim();
        if let Some(rest) = line.strip_prefix("/**") {
            line = rest.trim();
        } else if let Some(rest) = line.strip_prefix("/*") {
            line = rest.trim();
        }
        if let Some(rest) = line.strip_suffix("*/") {
            line = rest.trim();
        }
        if let Some(rest) = line.strip_prefix('*') {
            line = rest.trim();
        }
        if let Some(rest) = line.strip_prefix("//") {
            line = rest.trim();
        }
        if let Some(rest) = line.strip_prefix('#') {
            line = rest.trim();
        }

        if let Some(expr) = strip_tag(line, "@requires") {
            if !expr.is_empty() {
                out.requires.push(expr.to_string());
            }
        } else if let Some(expr) = strip_tag(line, "@ensures") {
            if !expr.is_empty() {
                out.ensures.push(expr.to_string());
            }
        } else if let Some(expr) = strip_tag(line, "@invariant") {
            if !expr.is_empty() {
                out.invariants.push(expr.to_string());
            }
        }
    }
}

fn strip_tag<'a>(line: &'a str, tag: &str) -> Option<&'a str> {
    let rest = line.strip_prefix(tag)?;
    if rest.is_empty() {
        return Some("");
    }
    let first = rest.chars().next()?;
    if first.is_whitespace() || first == ':' {
        Some(
            rest.trim_start_matches(':')
                .trim()
                .trim_end_matches(';')
                .trim(),
        )
    } else {
        None
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    Int(i128),
    Ident(String),
    LParen,
    RParen,
    Comma,
    Dot,
    Question,
    Colon,
    Plus,
    Minus,
    Star,
    FloorDiv,  // //
    BareSlash, // /
    Percent,
    Eq, // == or ===
    Ne, // != or !==
    Lt,
    Le,
    Gt,
    Ge,
    And,  // && or `and`
    Or,   // || or `or`
    Not,  // ! or `not`
    Impl, // ==>
    Iff,  // <==>
    IfKw,
    ElseKw,
}

fn tokenize_contract(src: &str) -> Result<Vec<Tok>, ContractParseError> {
    let bytes = src.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    let mut out = Vec::new();

    while i < n {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if src[i..].starts_with("<==>") {
            out.push(Tok::Iff);
            i += 4;
            continue;
        }
        if src[i..].starts_with("==>") {
            out.push(Tok::Impl);
            i += 3;
            continue;
        }
        if src[i..].starts_with("===") {
            out.push(Tok::Eq);
            i += 3;
            continue;
        }
        if src[i..].starts_with("!==") {
            out.push(Tok::Ne);
            i += 3;
            continue;
        }
        if src[i..].starts_with("==") {
            out.push(Tok::Eq);
            i += 2;
            continue;
        }
        if src[i..].starts_with("=>") {
            out.push(Tok::Impl);
            i += 2;
            continue;
        }
        if src[i..].starts_with("!=") {
            out.push(Tok::Ne);
            i += 2;
            continue;
        }
        if src[i..].starts_with("<=") {
            out.push(Tok::Le);
            i += 2;
            continue;
        }
        if src[i..].starts_with(">=") {
            out.push(Tok::Ge);
            i += 2;
            continue;
        }
        if src[i..].starts_with("&&") {
            out.push(Tok::And);
            i += 2;
            continue;
        }
        if src[i..].starts_with("||") {
            out.push(Tok::Or);
            i += 2;
            continue;
        }
        if src[i..].starts_with("//") {
            out.push(Tok::FloorDiv);
            i += 2;
            continue;
        }

        match b {
            b'(' => {
                out.push(Tok::LParen);
                i += 1;
            }
            b')' => {
                out.push(Tok::RParen);
                i += 1;
            }
            b',' => {
                out.push(Tok::Comma);
                i += 1;
            }
            b'.' => {
                out.push(Tok::Dot);
                i += 1;
            }
            b'?' => {
                out.push(Tok::Question);
                i += 1;
            }
            b':' => {
                out.push(Tok::Colon);
                i += 1;
            }
            b'+' => {
                out.push(Tok::Plus);
                i += 1;
            }
            b'-' => {
                out.push(Tok::Minus);
                i += 1;
            }
            b'*' => {
                out.push(Tok::Star);
                i += 1;
            }
            b'/' => {
                out.push(Tok::BareSlash);
                i += 1;
            }
            b'%' => {
                out.push(Tok::Percent);
                i += 1;
            }
            b'<' => {
                out.push(Tok::Lt);
                i += 1;
            }
            b'>' => {
                out.push(Tok::Gt);
                i += 1;
            }
            b'!' => {
                out.push(Tok::Not);
                i += 1;
            }
            c if c.is_ascii_digit() => {
                let start = i;
                while i < n && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
                    i += 1;
                }
                if i < n && bytes[i] == b'.' {
                    return Err(ContractParseError {
                        code: "CODE_UNSUPPORTED_CONSTRUCT",
                        message: "Floating-point literals in contracts are outside decidable integer arithmetic fragment".to_string(),
                    });
                }
                let clean: String = src[start..i].chars().filter(|&ch| ch != '_').collect();
                let val = clean.parse::<i128>().map_err(|e| ContractParseError {
                    code: "CODE_CONTRACT_PARSE_ERROR",
                    message: format!("Invalid integer literal '{clean}' in contract: {e}"),
                })?;
                out.push(Tok::Int(val));
            }
            c if c.is_ascii_alphabetic() || c == b'_' => {
                let start = i;
                while i < n && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let word = &src[start..i];
                match word {
                    "and" => out.push(Tok::And),
                    "or" => out.push(Tok::Or),
                    "not" => out.push(Tok::Not),
                    "if" => out.push(Tok::IfKw),
                    "else" => out.push(Tok::ElseKw),
                    _ => out.push(Tok::Ident(word.to_string())),
                }
            }
            _ => {
                return Err(ContractParseError {
                    code: "CODE_CONTRACT_PARSE_ERROR",
                    message: format!(
                        "Unexpected character '{}' in contract '{src}'",
                        src[i..].chars().next().unwrap()
                    ),
                });
            }
        }
    }

    Ok(out)
}

struct Parser<'a> {
    tokens: &'a [Tok],
    pos: usize,
    lang: ContractLang,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<&'a Tok> {
        self.tokens.get(self.pos)
    }

    fn next(&mut self) -> Option<&'a Tok> {
        let t = self.tokens.get(self.pos)?;
        self.pos += 1;
        Some(t)
    }

    fn parse_iff(&mut self) -> Result<ContractExpr, ContractParseError> {
        let mut lhs = self.parse_impl()?;
        while self.peek() == Some(&Tok::Iff) {
            let _ = self.next();
            let rhs = self.parse_impl()?;
            lhs = ContractExpr::Iff(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_impl(&mut self) -> Result<ContractExpr, ContractParseError> {
        let lhs = self.parse_cond()?;
        if self.peek() == Some(&Tok::Impl) {
            let _ = self.next();
            // Right-associative `a ==> b ==> c` == `a ==> (b ==> c)`
            let rhs = self.parse_impl()?;
            Ok(ContractExpr::Implies(Box::new(lhs), Box::new(rhs)))
        } else {
            Ok(lhs)
        }
    }

    fn parse_cond(&mut self) -> Result<ContractExpr, ContractParseError> {
        let first = self.parse_or()?;
        if self.peek() == Some(&Tok::Question) {
            let _ = self.next();
            let then_br = self.parse_cond()?;
            if self.next() != Some(&Tok::Colon) {
                return Err(ContractParseError {
                    code: "CODE_CONTRACT_PARSE_ERROR",
                    message: "Expected ':' in conditional contract expression 'c ? t : e'"
                        .to_string(),
                });
            }
            let else_br = self.parse_cond()?;
            return Ok(ContractExpr::Cond {
                cond: Box::new(first),
                then_br: Box::new(then_br),
                else_br: Box::new(else_br),
            });
        }
        if self.peek() == Some(&Tok::IfKw) {
            let _ = self.next();
            let cond = self.parse_or()?;
            if self.next() != Some(&Tok::ElseKw) {
                return Err(ContractParseError {
                    code: "CODE_CONTRACT_PARSE_ERROR",
                    message: "Expected 'else' in Python-style conditional 't if c else e'"
                        .to_string(),
                });
            }
            let else_br = self.parse_cond()?;
            return Ok(ContractExpr::Cond {
                cond: Box::new(cond),
                then_br: Box::new(first),
                else_br: Box::new(else_br),
            });
        }
        Ok(first)
    }

    fn parse_or(&mut self) -> Result<ContractExpr, ContractParseError> {
        let mut lhs = self.parse_and()?;
        while self.peek() == Some(&Tok::Or) {
            let _ = self.next();
            let rhs = self.parse_and()?;
            lhs = ContractExpr::Or(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_and(&mut self) -> Result<ContractExpr, ContractParseError> {
        let mut lhs = self.parse_not()?;
        while self.peek() == Some(&Tok::And) {
            let _ = self.next();
            let rhs = self.parse_not()?;
            lhs = ContractExpr::And(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_not(&mut self) -> Result<ContractExpr, ContractParseError> {
        if self.peek() == Some(&Tok::Not) {
            let _ = self.next();
            let inner = self.parse_not()?;
            Ok(ContractExpr::Not(Box::new(inner)))
        } else {
            self.parse_cmp()
        }
    }

    fn parse_cmp(&mut self) -> Result<ContractExpr, ContractParseError> {
        let first = self.parse_add()?;
        let mut operands = vec![first];
        let mut ops = Vec::new();

        while let Some(op) = self.peek().and_then(tok_to_cmp) {
            let _ = self.next();
            ops.push(op);
            operands.push(self.parse_add()?);
        }

        if ops.is_empty() {
            return Ok(operands.pop().unwrap());
        }

        let mut chain_conj: Option<ContractExpr> = None;
        for (idx, op) in ops.into_iter().enumerate() {
            let step = ContractExpr::Cmp(
                op,
                Box::new(operands[idx].clone()),
                Box::new(operands[idx + 1].clone()),
            );
            chain_conj = Some(match chain_conj {
                None => step,
                Some(prev) => ContractExpr::And(Box::new(prev), Box::new(step)),
            });
        }
        Ok(chain_conj.unwrap())
    }

    fn parse_add(&mut self) -> Result<ContractExpr, ContractParseError> {
        let mut lhs = self.parse_mul()?;
        loop {
            match self.peek() {
                Some(Tok::Plus) => {
                    let _ = self.next();
                    let rhs = self.parse_mul()?;
                    lhs = ContractExpr::Add(Box::new(lhs), Box::new(rhs));
                }
                Some(Tok::Minus) => {
                    let _ = self.next();
                    let rhs = self.parse_mul()?;
                    lhs = ContractExpr::Sub(Box::new(lhs), Box::new(rhs));
                }
                _ => break,
            }
        }
        Ok(lhs)
    }

    fn parse_mul(&mut self) -> Result<ContractExpr, ContractParseError> {
        let mut lhs = self.parse_unary()?;
        loop {
            match self.peek() {
                Some(Tok::Star) => {
                    let _ = self.next();
                    let rhs = self.parse_unary()?;
                    lhs = ContractExpr::Mul(Box::new(lhs), Box::new(rhs));
                }
                Some(Tok::FloorDiv) => {
                    let _ = self.next();
                    let rhs = self.parse_unary()?;
                    lhs = ContractExpr::FloorDiv(Box::new(lhs), Box::new(rhs));
                }
                Some(Tok::BareSlash) => {
                    return Err(ContractParseError {
                        code: "CODE_FLOAT_DIVISION_FORBIDDEN",
                        message: "Bare '/' IEEE-754 float division is forbidden in contracts; use `trunc_div(a, b)` or `floor_div(a, b)` (or `//` for floored division)".to_string(),
                    });
                }
                Some(Tok::Percent) => {
                    let _ = self.next();
                    let rhs = self.parse_unary()?;
                    lhs = match self.lang {
                        ContractLang::Python => {
                            ContractExpr::FloorMod(Box::new(lhs), Box::new(rhs))
                        }
                        ContractLang::TypeScript => {
                            ContractExpr::TruncMod(Box::new(lhs), Box::new(rhs))
                        }
                    };
                }
                _ => break,
            }
        }
        Ok(lhs)
    }

    fn parse_unary(&mut self) -> Result<ContractExpr, ContractParseError> {
        match self.peek() {
            Some(Tok::Minus) => {
                let _ = self.next();
                let e = self.parse_unary()?;
                Ok(ContractExpr::UnaryNeg(Box::new(e)))
            }
            Some(Tok::Plus) => {
                let _ = self.next();
                self.parse_unary()
            }
            _ => self.parse_atom(),
        }
    }

    fn parse_atom(&mut self) -> Result<ContractExpr, ContractParseError> {
        match self.next() {
            Some(Tok::Int(v)) => Ok(ContractExpr::Int(*v)),
            Some(Tok::LParen) => {
                let inner = self.parse_iff()?;
                if self.next() != Some(&Tok::RParen) {
                    return Err(ContractParseError {
                        code: "CODE_CONTRACT_PARSE_ERROR",
                        message: "Missing closing ')' in contract expression".to_string(),
                    });
                }
                Ok(inner)
            }
            Some(Tok::Ident(id)) => {
                if id == "true" || id == "True" {
                    return Ok(ContractExpr::Bool(true));
                }
                if id == "false" || id == "False" {
                    return Ok(ContractExpr::Bool(false));
                }

                // Check dotted path vs builtin function call
                let mut segments = vec![id.clone()];
                while self.peek() == Some(&Tok::Dot) {
                    let _ = self.next();
                    match self.next() {
                        Some(Tok::Ident(seg)) => segments.push(seg.clone()),
                        _ => {
                            return Err(ContractParseError {
                                code: "CODE_CONTRACT_PARSE_ERROR",
                                message: "Expected identifier after '.' in contract".to_string(),
                            })
                        }
                    }
                }

                if self.peek() == Some(&Tok::LParen) {
                    let _ = self.next();
                    let fn_name = segments.join(".");
                    let mut args = Vec::new();
                    if self.peek() != Some(&Tok::RParen) {
                        loop {
                            args.push(self.parse_iff()?);
                            if self.peek() == Some(&Tok::Comma) {
                                let _ = self.next();
                            } else {
                                break;
                            }
                        }
                    }
                    if self.next() != Some(&Tok::RParen) {
                        return Err(ContractParseError {
                            code: "CODE_CONTRACT_PARSE_ERROR",
                            message: format!("Missing ')' after call to '{fn_name}'"),
                        });
                    }
                    let norm_fn = match fn_name.as_str() {
                        "Math.abs" | "abs" => "abs",
                        "Math.min" | "min" => "min",
                        "Math.max" | "max" => "max",
                        "Math.trunc" => {
                            return Err(ContractParseError {
                                code: "CODE_FLOAT_DIVISION_FORBIDDEN",
                                message: "Use `trunc_div(a, b)` instead of `Math.trunc(a / b)` inside contract annotations".to_string(),
                            });
                        }
                        "len" => "len",
                        "trunc_div" => "trunc_div",
                        "floor_div" => "floor_div",
                        "trunc_mod" => "trunc_mod",
                        "floor_mod" => "floor_mod",
                        other => {
                            return Err(ContractParseError {
                                code: "CODE_UNSUPPORTED_CONSTRUCT",
                                message: format!(
                                    "Unsupported function '{other}()' in contract; allowed builtins: len, abs, min, max, trunc_div, floor_div"
                                ),
                            });
                        }
                    };
                    return match norm_fn {
                        "trunc_div" if args.len() == 2 => Ok(ContractExpr::TruncDiv(
                            Box::new(args[0].clone()),
                            Box::new(args[1].clone()),
                        )),
                        "floor_div" if args.len() == 2 => Ok(ContractExpr::FloorDiv(
                            Box::new(args[0].clone()),
                            Box::new(args[1].clone()),
                        )),
                        "trunc_mod" if args.len() == 2 => Ok(ContractExpr::TruncMod(
                            Box::new(args[0].clone()),
                            Box::new(args[1].clone()),
                        )),
                        "floor_mod" if args.len() == 2 => Ok(ContractExpr::FloorMod(
                            Box::new(args[0].clone()),
                            Box::new(args[1].clone()),
                        )),
                        _ => Ok(ContractExpr::Builtin {
                            name: norm_fn.to_string(),
                            args,
                        }),
                    };
                }

                if segments.len() == 1 && segments[0] == "result" {
                    return Ok(ContractExpr::Result);
                }
                Ok(ContractExpr::Path(segments))
            }
            other => Err(ContractParseError {
                code: "CODE_CONTRACT_PARSE_ERROR",
                message: format!("Unexpected token {other:?} in contract expression"),
            }),
        }
    }
}

fn tok_to_cmp(t: &Tok) -> Option<CmpKind> {
    match t {
        Tok::Eq => Some(CmpKind::Eq),
        Tok::Ne => Some(CmpKind::Ne),
        Tok::Lt => Some(CmpKind::Lt),
        Tok::Le => Some(CmpKind::Le),
        Tok::Gt => Some(CmpKind::Gt),
        Tok::Ge => Some(CmpKind::Ge),
        _ => None,
    }
}

pub fn parse_contract_expr(
    raw: &str,
    lang: ContractLang,
) -> Result<ContractExpr, ContractParseError> {
    let tokens = tokenize_contract(raw)?;
    if tokens.is_empty() {
        return Err(ContractParseError {
            code: "CODE_CONTRACT_PARSE_ERROR",
            message: "Empty contract expression".to_string(),
        });
    }
    let mut parser = Parser {
        tokens: &tokens,
        pos: 0,
        lang,
    };
    let expr = parser.parse_iff()?;
    if parser.pos != tokens.len() {
        return Err(ContractParseError {
            code: "CODE_CONTRACT_PARSE_ERROR",
            message: format!("Unexpected trailing tokens in contract '{raw}'"),
        });
    }
    Ok(expr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_chained_cmp_right_assoc_implies_and_forbids_bare_slash() {
        let e = parse_contract_expr(
            "0 <= discount <= 100 ==> result == price - trunc_div(price * discount, 100)",
            ContractLang::TypeScript,
        )
        .unwrap();
        assert!(matches!(e, ContractExpr::Implies(_, _)));

        let bad = parse_contract_expr("result == a / b", ContractLang::TypeScript).unwrap_err();
        assert_eq!(bad.code, "CODE_FLOAT_DIVISION_FORBIDDEN");
    }
}
