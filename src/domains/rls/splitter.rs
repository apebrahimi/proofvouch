/// Deterministic PostgreSQL statement pre-splitter.
/// Tracks `--` line comments, nested `/* ... */` block comments, single-quoted
/// `'...'` and `E'...'` literals, double-quoted `"..."` identifiers, `$tag$...$tag$`
/// dollar-quoted strings, `psql` `\...` metacommands, `COPY ... FROM stdin`, and
/// `DO $$ ... $$` blocks with exact 1-indexed `(line, column)` spans.

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SplitItemKind {
    Sql,
    DoBlock,
    CommentOnPolicy,
    CopyFromStdin,
    PsqlMeta,
}

#[derive(Debug, Clone)]
pub struct SplitItem {
    pub kind: SplitItemKind,
    pub sql: String,
    pub line: usize,
    pub column: usize,
}

pub fn split_postgres_sql(source: &str) -> Result<Vec<SplitItem>, String> {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut line = 1usize;
    let mut col = 1usize;

    let mut items = Vec::new();
    let mut cur_start: Option<(usize, usize, usize)> = None; // (byte_idx, line, col)
    let mut in_copy_stdin = false;

    while i < len {
        // Handle COPY ... FROM stdin data lines until `\.`
        if in_copy_stdin {
            let line_start = i;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            let raw_line = &source[line_start..i].trim_end_matches('\r');
            if i < len && bytes[i] == b'\n' {
                i += 1;
                line += 1;
                col = 1;
            }
            if *raw_line == r"\." {
                in_copy_stdin = false;
            }
            continue;
        }

        let b = bytes[i];

        // Skip leading whitespace before a statement starts
        if cur_start.is_none() && b.is_ascii_whitespace() {
            if b == b'\n' {
                line += 1;
                col = 1;
            } else {
                col += 1;
            }
            i += 1;
            continue;
        }

        // Top-level psql metacommand at start of statement (e.g. \restrict, \set, \connect)
        if cur_start.is_none() && b == b'\\' {
            let start_line = line;
            let start_col = col;
            let start_idx = i;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            let text = source[start_idx..i].trim().to_string();
            items.push(SplitItem {
                kind: SplitItemKind::PsqlMeta,
                sql: text,
                line: start_line,
                column: start_col,
            });
            continue;
        }

        // Line comment `-- ...`
        if b == b'-' && i + 1 < len && bytes[i + 1] == b'-' {
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }

        // Nested block comment `/* ... */`
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            let err_line = line;
            let mut depth = 1usize;
            i += 2;
            col += 2;
            while i < len && depth > 0 {
                if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                    col += 2;
                } else if bytes[i] == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                    col += 2;
                } else {
                    if bytes[i] == b'\n' {
                        line += 1;
                        col = 1;
                    } else {
                        col += 1;
                    }
                    i += 1;
                }
            }
            if depth > 0 {
                return Err(format!(
                    "Unterminated block comment starting at line {err_line}"
                ));
            }
            continue;
        }

        if cur_start.is_none() {
            cur_start = Some((i, line, col));
        }

        //PostgreSQL escape string `E'...'` or `e'...'`
        if (b == b'E' || b == b'e')
            && i + 1 < len
            && bytes[i + 1] == b'\''
            && (i == 0 || !is_ident_char(bytes[i - 1]))
        {
            let err_line = line;
            i += 2;
            col += 2;
            let mut closed = false;
            while i < len {
                if bytes[i] == b'\\' {
                    i += 1;
                    col += 1;
                    if i < len {
                        if bytes[i] == b'\n' {
                            line += 1;
                            col = 1;
                        } else {
                            col += 1;
                        }
                        i += 1;
                    }
                } else if bytes[i] == b'\'' {
                    i += 1;
                    col += 1;
                    if i < len && bytes[i] == b'\'' {
                        i += 1;
                        col += 1;
                    } else {
                        closed = true;
                        break;
                    }
                } else {
                    if bytes[i] == b'\n' {
                        line += 1;
                        col = 1;
                    } else {
                        col += 1;
                    }
                    i += 1;
                }
            }
            if !closed {
                return Err(format!(
                    "Unterminated E'...' string starting at line {err_line}"
                ));
            }
            continue;
        }

        // Standard single-quoted string `'...'`
        if b == b'\'' {
            let err_line = line;
            i += 1;
            col += 1;
            let mut closed = false;
            while i < len {
                if bytes[i] == b'\'' {
                    i += 1;
                    col += 1;
                    if i < len && bytes[i] == b'\'' {
                        i += 1;
                        col += 1;
                    } else {
                        closed = true;
                        break;
                    }
                } else {
                    if bytes[i] == b'\n' {
                        line += 1;
                        col = 1;
                    } else {
                        col += 1;
                    }
                    i += 1;
                }
            }
            if !closed {
                return Err(format!(
                    "Unterminated '...' string starting at line {err_line}"
                ));
            }
            continue;
        }

        // Double-quoted identifier `"..."`
        if b == b'"' {
            let err_line = line;
            i += 1;
            col += 1;
            let mut closed = false;
            while i < len {
                if bytes[i] == b'"' {
                    i += 1;
                    col += 1;
                    if i < len && bytes[i] == b'"' {
                        i += 1;
                        col += 1;
                    } else {
                        closed = true;
                        break;
                    }
                } else {
                    if bytes[i] == b'\n' {
                        line += 1;
                        col = 1;
                    } else {
                        col += 1;
                    }
                    i += 1;
                }
            }
            if !closed {
                return Err(format!(
                    "Unterminated double-quoted identifier starting at line {err_line}"
                ));
            }
            continue;
        }

        // Dollar-quoted string `$tag$...$tag$` (not positional parameter `$1`)
        if b == b'$' {
            if let Some(tag_len) = match_dollar_tag(&bytes[i..]) {
                let err_line = line;
                let tag = &bytes[i..i + tag_len];
                i += tag_len;
                col += tag_len;
                let mut closed = false;
                while i + tag_len <= len {
                    if &bytes[i..i + tag_len] == tag {
                        i += tag_len;
                        col += tag_len;
                        closed = true;
                        break;
                    }
                    if bytes[i] == b'\n' {
                        line += 1;
                        col = 1;
                    } else {
                        col += 1;
                    }
                    i += 1;
                }
                if !closed {
                    return Err(format!(
                        "Unterminated dollar-quoted block {} starting at line {err_line}",
                        String::from_utf8_lossy(tag)
                    ));
                }
                continue;
            }
        }

        // Statement terminator `;`
        if b == b';' {
            if let Some((start_idx, s_line, s_col)) = cur_start.take() {
                let raw_stmt = source[start_idx..i].trim();
                if !raw_stmt.is_empty() {
                    let kind = classify_statement(raw_stmt);
                    if kind == SplitItemKind::CopyFromStdin {
                        in_copy_stdin = true;
                    }
                    items.push(SplitItem {
                        kind,
                        sql: raw_stmt.to_string(),
                        line: s_line,
                        column: s_col,
                    });
                }
            }
            i += 1;
            col += 1;
            if in_copy_stdin {
                // Advance to start of next line before COPY data lines begin
                while i < len && bytes[i] != b'\n' {
                    i += 1;
                }
                if i < len && bytes[i] == b'\n' {
                    i += 1;
                    line += 1;
                    col = 1;
                }
            }
            continue;
        }

        if b == b'\n' {
            line += 1;
            col = 1;
        } else {
            col += 1;
        }
        i += 1;
    }

    if let Some((start_idx, s_line, s_col)) = cur_start.take() {
        let raw_stmt = source[start_idx..len].trim();
        if !raw_stmt.is_empty() {
            let kind = classify_statement(raw_stmt);
            items.push(SplitItem {
                kind,
                sql: raw_stmt.to_string(),
                line: s_line,
                column: s_col,
            });
        }
    }

    Ok(items)
}

fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn match_dollar_tag(slice: &[u8]) -> Option<usize> {
    if slice.len() < 2 || slice[0] != b'$' {
        return None;
    }
    if slice[1] == b'$' {
        return Some(2);
    }
    let first = slice[1];
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return None;
    }
    let mut k = 2usize;
    while k < slice.len() {
        let c = slice[k];
        if c == b'$' {
            return Some(k + 1);
        }
        if !(c.is_ascii_alphanumeric() || c == b'_') {
            return None;
        }
        k += 1;
    }
    None
}

fn strip_leading_comments(s: &str) -> &str {
    let mut cur = s.trim_start();
    loop {
        if let Some(rest) = cur.strip_prefix("--") {
            if let Some(nl) = rest.find('\n') {
                cur = rest[nl + 1..].trim_start();
            } else {
                return "";
            }
        } else if cur.starts_with("/*") {
            let bytes = cur.as_bytes();
            let mut depth = 1usize;
            let mut idx = 2usize;
            while idx + 1 < bytes.len() && depth > 0 {
                if bytes[idx] == b'/' && bytes[idx + 1] == b'*' {
                    depth += 1;
                    idx += 2;
                } else if bytes[idx] == b'*' && bytes[idx + 1] == b'/' {
                    depth -= 1;
                    idx += 2;
                } else {
                    idx += 1;
                }
            }
            cur = cur[idx..].trim_start();
        } else {
            return cur;
        }
    }
}

fn classify_statement(raw: &str) -> SplitItemKind {
    let clean = strip_leading_comments(raw);
    let upper: String = clean
        .chars()
        .take(96)
        .collect::<String>()
        .to_ascii_uppercase();
    let tokens: Vec<&str> = upper.split_whitespace().collect();
    if tokens.first() == Some(&"DO") {
        return SplitItemKind::DoBlock;
    }
    if tokens.len() >= 3 && tokens[0] == "COMMENT" && tokens[1] == "ON" && tokens[2] == "POLICY" {
        return SplitItemKind::CommentOnPolicy;
    }
    if tokens.first() == Some(&"COPY") && clean.to_ascii_uppercase().contains("FROM STDIN") {
        return SplitItemKind::CopyFromStdin;
    }
    SplitItemKind::Sql
}

/// Checks if a `DO $$ ... $$` block touches security/RLS DDL keywords.
pub fn do_block_touches_security_ddl(raw_do_sql: &str) -> bool {
    let upper = raw_do_sql.to_ascii_uppercase();
    const KEYWORDS: &[&str] = &[
        "POLICY",
        "ROW LEVEL SECURITY",
        "BYPASSRLS",
        "SECURITY DEFINER",
        "GRANT ",
        "REVOKE ",
    ];
    KEYWORDS.iter().any(|kw| upper.contains(kw))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_dollar_quotes_nested_comments_copy_and_do_blocks() {
        let sql = r#"
\restrict dump123
/* outer /* nested ; comment */ still comment */
CREATE FUNCTION app.uid() RETURNS uuid LANGUAGE sql STABLE AS $fn$
  SELECT current_setting('request.jwt.claim.sub', true)::uuid;
$fn$;
COMMENT ON POLICY "p1;semi" ON public.docs IS 'semi;inside;quote';
COPY public.seed (id, body) FROM stdin;
1	hello;world
\.
DO $$
BEGIN
  EXECUTE 'CREATE POLICY dyn ON public.docs USING (true)';
END $$;
"#;
        let items = split_postgres_sql(sql).unwrap();
        assert_eq!(items.len(), 5);
        assert_eq!(items[0].kind, SplitItemKind::PsqlMeta);
        assert_eq!(items[1].kind, SplitItemKind::Sql);
        assert!(items[1].sql.contains("$fn$"));
        assert_eq!(items[2].kind, SplitItemKind::CommentOnPolicy);
        assert_eq!(items[3].kind, SplitItemKind::CopyFromStdin);
        assert_eq!(items[4].kind, SplitItemKind::DoBlock);
        assert!(do_block_touches_security_ddl(&items[4].sql));
    }
}
