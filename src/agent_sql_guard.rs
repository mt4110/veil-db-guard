//! Fail-closed SQL inspection gate and read-only SQLite/PostgreSQL boundary for AI agents and
//! MCP tools (`Lv 45`, zero extra crate dependencies).
//!
//! Defends against:
//! - Multi-statement SQL injection (`SELECT 1 LIMIT 1; DROP TABLE ...`)
//! - Comment-splitting keyword evasion (`DR/*x*/OP`, `-- ...\nDELETE`) and nested block-comment
//!   SQLite/MySQL lexer desync (`/* /* */`, rejected fail-closed, `R2A-01`)
//! - PostgreSQL escape/prefixed string lexer desync (`E'\''`, `U&'...'`, `B'...'`, `X'...'`, `$tag$`)
//! - Comma implicit joins (including after `JOIN ... ON ...` and parenthesized joins),
//!   `NOT INDEXED` / `TABLESAMPLE` / 3-part qualified names / PG `TABLE <rel>` (`R2A-02`)
//! - PostgreSQL non-recursive CTE self/forward reference shadowing (`R2A-03`)
//! - `LIMIT` arithmetic expressions (`LIMIT 1 + 999999`, `LIMIT 1 - 2`, `LIMIT 1 + 0, 999999`) (`R2A-04`)
//! - Dangerous PostgreSQL/SQLite functions (`query_to_xml`, `set_config`, `pg_read_file`, `zeroblob`, etc.)
//!   via strict function allowlisting in both Layer 1 (static gate) and Layer 2 (SQLite authorizer) (`R2A-05`, `R1-08`)
//! - FIFO open hangs via `symlink_metadata` preflight + `O_NOFOLLOW | O_NONBLOCK` (`R2A-11`).

use clap::{Args, Subcommand};
use rusqlite::{
    Connection, OpenFlags,
    hooks::{AuthAction, AuthContext, Authorization},
    limits::Limit,
    types::ValueRef,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

const MAX_SQL_BYTES: usize = 64 * 1024;
const MAX_POLICY_BYTES: usize = 256 * 1024;
const MAX_SQLITE_VALUE_BYTES: i32 = 64 * 1024;
const MAX_SQLITE_EXPR_DEPTH: i32 = 32;
const SQLITE_PROGRESS_INTERVAL: i32 = 1_000;
const SQLITE_MAX_PROGRESS_TICKS: u64 = 100;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SqlGuardPolicy {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default = "default_max_select_rows")]
    pub max_select_rows: u64,
    #[serde(default)]
    pub allowed_tables: Vec<String>,
    #[serde(default = "default_denied_tables")]
    pub denied_tables: Vec<String>,
    #[serde(default)]
    pub allow_scalar_count_without_limit: bool,
}

fn default_schema_version() -> u32 {
    1
}

fn default_max_select_rows() -> u64 {
    100
}

fn default_denied_tables() -> Vec<String> {
    vec![
        "pg_shadow".to_owned(),
        "pg_authid".to_owned(),
        "pg_roles".to_owned(),
        "pg_user".to_owned(),
        "secrets".to_owned(),
        "credentials".to_owned(),
        "api_keys".to_owned(),
        "tokens".to_owned(),
    ]
}

impl Default for SqlGuardPolicy {
    fn default() -> Self {
        Self {
            schema_version: 1,
            max_select_rows: 100,
            allowed_tables: Vec::new(),
            denied_tables: default_denied_tables(),
            allow_scalar_count_without_limit: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SqlInspectionVerdict {
    pub allowed: bool,
    pub reasons: Vec<String>,
    pub referenced_tables: Vec<String>,
    pub effective_limit: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Word(String),
    QuotedIdent(String),
    Number(String),
    Placeholder,
    StringLit,
    Semicolon,
    Dot,
    LParen,
    RParen,
    Comma,
    Other(char),
}

fn tokenize_sql(sql: &str) -> Result<Vec<Token>, String> {
    if sql.is_empty() || sql.len() > MAX_SQL_BYTES {
        return Err(format!("SQL must be 1..={MAX_SQL_BYTES} bytes"));
    }
    if sql.contains('\0') {
        return Err("NUL byte rejected in SQL".to_owned());
    }
    let bytes = sql.as_bytes();
    let mut i = 0usize;
    let mut tokens = Vec::new();

    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Line comment: -- ...
        if b == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Block comment: reject nested `/*` inside block comments fail-closed to eliminate
        // SQLite/MySQL (non-nesting) vs PostgreSQL (nesting) lexer desync (R2A-01).
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            let mut closed = false;
            while i + 1 < bytes.len() {
                if bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    return Err(
                        "nested block comment `/*` inside block comment rejected".to_owned()
                    );
                }
                if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    i += 2;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err("unterminated block comment in SQL".to_owned());
            }
            continue;
        }
        if b == b'[' || b == b']' {
            return Err("bracketed identifiers are disallowed by agent SQL guard".to_owned());
        }
        if b == b'$' {
            // Allow positional query parameters `$1`..`$99999` (`$[1-9][0-9]{0,4}`) when not
            // followed by `$` or identifier bytes; reject PostgreSQL dollar-quoting (`$$`, `$tag$`,
            // `$1$`) fail-closed.
            if i + 1 < bytes.len() && matches!(bytes[i + 1], b'1'..=b'9') {
                let mut end = i + 2;
                while end < bytes.len() && end - (i + 1) < 5 && bytes[end].is_ascii_digit() {
                    end += 1;
                }
                let boundary_ok = match bytes.get(end).copied() {
                    None => true,
                    Some(next) => {
                        next != b'$' && !next.is_ascii_alphanumeric() && next != b'_' && next < 0x80
                    }
                };
                if boundary_ok {
                    i = end;
                    tokens.push(Token::Placeholder);
                    continue;
                }
            }
            return Err("dollar-quoted SQL literals are disallowed by agent SQL guard".to_owned());
        }
        if b == b'?' {
            // Standard `?` or numbered `?1`..`?99999` bind parameter placeholder.
            let mut end = i + 1;
            if end < bytes.len() && matches!(bytes[end], b'1'..=b'9') {
                end += 1;
                while end < bytes.len() && end - (i + 1) < 5 && bytes[end].is_ascii_digit() {
                    end += 1;
                }
            }
            if let Some(&next) = bytes.get(end)
                && (next.is_ascii_alphanumeric() || next == b'_' || next >= 0x80)
            {
                return Err("malformed parameter placeholder in SQL".to_owned());
            }
            i = end;
            tokens.push(Token::Placeholder);
            continue;
        }
        if (b == b'u' || b == b'U')
            && i + 2 < bytes.len()
            && bytes[i + 1] == b'&'
            && (bytes[i + 2] == b'\'' || bytes[i + 2] == b'"')
        {
            return Err(
                "unicode-escaped SQL literals are disallowed by agent SQL guard".to_owned(),
            );
        }
        if b == b'\'' {
            i += 1;
            let mut closed = false;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    return Err(
                        "backslash inside SQL string literal is disallowed (prevents E'...' desync)"
                            .to_owned(),
                    );
                }
                if bytes[i] == b'\'' {
                    if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err("unterminated string literal in SQL".to_owned());
            }
            tokens.push(Token::StringLit);
            continue;
        }
        if b == b'"' || b == b'`' {
            let quote = b;
            i += 1;
            let mut ident = String::new();
            let mut closed = false;
            while i < bytes.len() {
                if bytes[i] == quote {
                    if i + 1 < bytes.len() && bytes[i + 1] == quote {
                        ident.push(quote as char);
                        i += 2;
                        continue;
                    }
                    i += 1;
                    closed = true;
                    break;
                }
                let ch = sql[i..]
                    .chars()
                    .next()
                    .ok_or_else(|| "invalid UTF-8 inside quoted identifier".to_owned())?;
                ident.push(ch);
                i += ch.len_utf8();
            }
            if !closed {
                return Err("unterminated quoted identifier in SQL".to_owned());
            }
            tokens.push(Token::QuotedIdent(ident));
            continue;
        }
        if b >= 0x80 {
            return Err("unquoted non-ASCII character rejected in SQL".to_owned());
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let word = &sql[start..i];
            if i < bytes.len() && bytes[i] == b'\'' {
                return Err(format!(
                    "prefixed SQL string literal `{word}'...'` is disallowed by agent SQL guard"
                ));
            }
            tokens.push(Token::Word(word.to_owned()));
            continue;
        }
        if b.is_ascii_digit() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            tokens.push(Token::Number(sql[start..i].to_owned()));
            continue;
        }
        let ch = b as char;
        i += 1;
        match ch {
            ';' => tokens.push(Token::Semicolon),
            '.' => tokens.push(Token::Dot),
            '(' => tokens.push(Token::LParen),
            ')' => tokens.push(Token::RParen),
            ',' => tokens.push(Token::Comma),
            other => tokens.push(Token::Other(other)),
        }
    }
    Ok(tokens)
}

fn normalize_table_name(raw: &str) -> String {
    raw.trim().to_ascii_lowercase()
}

fn token_ident_lower(tok: &Token) -> Option<String> {
    match tok {
        Token::Word(w) | Token::QuotedIdent(w) => Some(normalize_table_name(w)),
        _ => None,
    }
}

fn is_from_clause_end(tok: &Token) -> bool {
    matches!(
        tok,
        Token::Word(w)
            if w.eq_ignore_ascii_case("WHERE")
                || w.eq_ignore_ascii_case("GROUP")
                || w.eq_ignore_ascii_case("HAVING")
                || w.eq_ignore_ascii_case("ORDER")
                || w.eq_ignore_ascii_case("LIMIT")
                || w.eq_ignore_ascii_case("OFFSET")
                || w.eq_ignore_ascii_case("FETCH")
                || w.eq_ignore_ascii_case("UNION")
                || w.eq_ignore_ascii_case("INTERSECT")
                || w.eq_ignore_ascii_case("EXCEPT")
                || w.eq_ignore_ascii_case("WINDOW")
                || w.eq_ignore_ascii_case("FOR")
    )
}

fn is_join_keyword(tok: &Token) -> bool {
    matches!(
        tok,
        Token::Word(w)
            if w.eq_ignore_ascii_case("INNER")
                || w.eq_ignore_ascii_case("LEFT")
                || w.eq_ignore_ascii_case("RIGHT")
                || w.eq_ignore_ascii_case("FULL")
                || w.eq_ignore_ascii_case("OUTER")
                || w.eq_ignore_ascii_case("CROSS")
                || w.eq_ignore_ascii_case("NATURAL")
                || w.eq_ignore_ascii_case("JOIN")
    )
}

const SAFE_SQL_FUNCTIONS: &[&str] = &[
    "count",
    "sum",
    "total",
    "avg",
    "min",
    "max",
    "lower",
    "upper",
    "length",
    "char_length",
    "substr",
    "substring",
    "coalesce",
    "ifnull",
    "nullif",
    "iif",
    "abs",
    "round",
    "sign",
    "ceil",
    "ceiling",
    "floor",
    "trim",
    "ltrim",
    "rtrim",
    "typeof",
    "date",
    "time",
    "datetime",
    "strftime",
    "instr",
    "like",
    "cast",
    "extract",
    "concat",
    "left",
    "right",
    "replace",
    "json_extract",
    "json_type",
    "json_valid",
    "json_array_length",
    "row_number",
    "rank",
    "dense_rank",
    "ntile",
    "lag",
    "lead",
    "first_value",
    "last_value",
    "nth_value",
    "percent_rank",
    "cume_dist",
];

/// Keywords that legitimately precede `(` without being a function call.
const NON_FUNCTION_PAREN_KEYWORDS: &[&str] = &[
    "in",
    "exists",
    "not",
    "and",
    "or",
    "as",
    "by",
    "on",
    "using",
    "from",
    "join",
    "where",
    "having",
    "when",
    "then",
    "else",
    "case",
    "select",
    "distinct",
    "all",
    "over",
    "filter",
    "between",
    "values",
    "with",
    "union",
    "intersect",
    "except",
];

fn find_matching_rparen(tokens: &[Token], lparen_idx: usize) -> Option<usize> {
    let mut depth = 1usize;
    let mut k = lparen_idx + 1;
    while k < tokens.len() {
        match tokens[k] {
            Token::LParen => depth += 1,
            Token::RParen => {
                depth -= 1;
                if depth == 0 {
                    return Some(k);
                }
            }
            _ => {}
        }
        k += 1;
    }
    None
}

/// Recursively scan parenthesized non-query expression slices (e.g. `((SELECT ...))`,
/// `COALESCE((SELECT ...), '')`, `WHERE (1 = 1 AND EXISTS (SELECT ...))`, `ON (...)`) so nested
/// subqueries inside arbitrary expressions never bypass table/CTE inspection while preserving
/// 0 FP on SQL constructs like `EXTRACT(YEAR FROM col)` and `TRIM(BOTH 'x' FROM col)` (`R2A-01`).
fn scan_expr_subqueries(
    tokens: &[Token],
    base_offset: usize,
    visible_ctes: &BTreeSet<String>,
    referenced_tables: &mut BTreeSet<String>,
    cte_header_name_indices: &mut BTreeSet<usize>,
    reasons: &mut Vec<String>,
) {
    let mut pos = 0usize;
    while pos < tokens.len() {
        if matches!(tokens[pos], Token::LParen) {
            if let Some(close_idx) = find_matching_rparen(tokens, pos) {
                let sub_inner = &tokens[pos + 1..close_idx];
                let sub_base = base_offset + pos + 1;
                if matches!(
                    sub_inner.first(),
                    Some(Token::Word(w))
                        if w.eq_ignore_ascii_case("SELECT") || w.eq_ignore_ascii_case("WITH")
                ) {
                    scan_query_tables(
                        sub_inner,
                        sub_base,
                        visible_ctes,
                        referenced_tables,
                        cte_header_name_indices,
                        reasons,
                    );
                } else {
                    scan_expr_subqueries(
                        sub_inner,
                        sub_base,
                        visible_ctes,
                        referenced_tables,
                        cte_header_name_indices,
                        reasons,
                    );
                }
                pos = close_idx + 1;
            } else {
                reasons.push("unbalanced_parentheses".to_owned());
                return;
            }
        } else {
            pos += 1;
        }
    }
}

/// Scan a single table primary item inside a `FROM` / `JOIN` clause and return the next index.
/// Rejects 3+ part qualified names, table-valued functions, column-list aliases, and unknown
/// trailing modifiers fail-closed (`R2A-02`).
fn parse_table_primary(
    tokens: &[Token],
    base_offset: usize,
    mut pos: usize,
    visible_ctes: &BTreeSet<String>,
    referenced_tables: &mut BTreeSet<String>,
    cte_header_name_indices: &mut BTreeSet<usize>,
    reasons: &mut Vec<String>,
) -> usize {
    if matches!(tokens.get(pos), Some(Token::Word(w)) if w.eq_ignore_ascii_case("ONLY")) {
        pos += 1;
    }
    match tokens.get(pos) {
        Some(Token::LParen) => {
            let Some(close_idx) = find_matching_rparen(tokens, pos) else {
                reasons.push("unbalanced_parentheses_in_from".to_owned());
                return tokens.len();
            };
            let inner = &tokens[pos + 1..close_idx];
            let inner_base = base_offset + pos + 1;
            let is_subquery = matches!(
                inner.first(),
                Some(Token::Word(w)) if w.eq_ignore_ascii_case("SELECT") || w.eq_ignore_ascii_case("WITH")
            );
            if is_subquery {
                // Recursively inspect inner subquery with the currently visible CTE set.
                scan_query_tables(
                    inner,
                    inner_base,
                    visible_ctes,
                    referenced_tables,
                    cte_header_name_indices,
                    reasons,
                );
            } else {
                // Parenthesized table expression e.g. `FROM (secrets)` or `FROM (a JOIN b ON ..., secrets)`
                parse_from_clause_body(
                    inner,
                    inner_base,
                    0,
                    visible_ctes,
                    referenced_tables,
                    cte_header_name_indices,
                    reasons,
                );
            }
            pos = close_idx + 1;
        }
        Some(tok) => {
            if let Some(first_part) = token_ident_lower(tok) {
                pos += 1;
                let mut parts = vec![first_part];
                while matches!(tokens.get(pos), Some(Token::Dot)) {
                    pos += 1;
                    if let Some(next_part) = tokens.get(pos).and_then(token_ident_lower) {
                        parts.push(next_part);
                        pos += 1;
                    } else {
                        reasons.push("malformed_qualified_table_name".to_owned());
                        break;
                    }
                }
                if parts.len() > 2 {
                    reasons.push(format!(
                        "multi_part_qualified_table_disallowed:{}",
                        parts.join(".")
                    ));
                }
                let bare_name = parts.last().cloned().unwrap_or_default();
                let full_name = parts.join(".");
                if matches!(tokens.get(pos), Some(Token::LParen)) {
                    reasons.push(format!("table_valued_function_disallowed:{full_name}"));
                    if let Some(close_idx) = find_matching_rparen(tokens, pos) {
                        pos = close_idx + 1;
                    } else {
                        return tokens.len();
                    }
                } else {
                    let is_cte = parts.len() == 1 && visible_ctes.contains(&bare_name);
                    if !is_cte {
                        referenced_tables.insert(full_name.clone());
                        if full_name != bare_name {
                            referenced_tables.insert(bare_name);
                        }
                    }
                }
            } else {
                reasons.push("unexpected_token_in_from_clause".to_owned());
                return pos + 1;
            }
        }
        None => {
            reasons.push("dangling_from_or_join_clause".to_owned());
            return pos;
        }
    }

    // Consume optional simple table alias (`[AS] alias`). Reject column-list aliases `alias(c1)`
    // or extra unexpected modifiers fail-closed (`R2A-02`).
    if matches!(tokens.get(pos), Some(Token::Word(w)) if w.eq_ignore_ascii_case("AS")) {
        pos += 1;
        if tokens.get(pos).and_then(token_ident_lower).is_some() {
            pos += 1;
        } else {
            reasons.push("malformed_table_alias".to_owned());
        }
    } else if let Some(tok) = tokens.get(pos)
        && !is_from_clause_end(tok)
        && !is_join_keyword(tok)
        && !matches!(tok, Token::Comma | Token::RParen)
        && !matches!(tok, Token::Word(w) if w.eq_ignore_ascii_case("ON") || w.eq_ignore_ascii_case("USING"))
        && token_ident_lower(tok).is_some()
    {
        pos += 1;
    }

    if matches!(tokens.get(pos), Some(Token::LParen)) {
        reasons.push("table_alias_column_list_disallowed".to_owned());
        if let Some(close_idx) = find_matching_rparen(tokens, pos) {
            pos = close_idx + 1;
        }
    }
    pos
}

/// Walk an entire `FROM` clause until a top-level clause terminator (`WHERE`/`GROUP`/`LIMIT`/...),
/// correctly handling chained `JOIN ... ON/USING <expr>` followed by `, <table2>` (`R2A-02`).
fn parse_from_clause_body(
    tokens: &[Token],
    base_offset: usize,
    mut pos: usize,
    visible_ctes: &BTreeSet<String>,
    referenced_tables: &mut BTreeSet<String>,
    cte_header_name_indices: &mut BTreeSet<usize>,
    reasons: &mut Vec<String>,
) -> usize {
    while pos < tokens.len() {
        pos = parse_table_primary(
            tokens,
            base_offset,
            pos,
            visible_ctes,
            referenced_tables,
            cte_header_name_indices,
            reasons,
        );
        loop {
            let Some(tok) = tokens.get(pos) else {
                return pos;
            };
            if is_from_clause_end(tok) || matches!(tok, Token::RParen) {
                return pos;
            }
            if matches!(tok, Token::Comma) {
                pos += 1;
                break; // parse next table primary
            }
            if is_join_keyword(tok) {
                while pos < tokens.len() && is_join_keyword(&tokens[pos]) {
                    pos += 1;
                }
                pos = parse_table_primary(
                    tokens,
                    base_offset,
                    pos,
                    visible_ctes,
                    referenced_tables,
                    cte_header_name_indices,
                    reasons,
                );
                // Consume optional `ON <expr>` or `USING (...)` before checking for next JOIN or `,`
                if matches!(tokens.get(pos), Some(Token::Word(w)) if w.eq_ignore_ascii_case("ON")) {
                    pos += 1;
                    let mut depth = 0usize;
                    while pos < tokens.len() {
                        match &tokens[pos] {
                            Token::LParen => {
                                // Scan any subquery or nested parenthesized expression inside ON condition
                                if let Some(close_idx) = find_matching_rparen(tokens, pos) {
                                    let inner = &tokens[pos + 1..close_idx];
                                    let inner_base = base_offset + pos + 1;
                                    if matches!(inner.first(), Some(Token::Word(w)) if w.eq_ignore_ascii_case("SELECT") || w.eq_ignore_ascii_case("WITH"))
                                    {
                                        scan_query_tables(
                                            inner,
                                            inner_base,
                                            visible_ctes,
                                            referenced_tables,
                                            cte_header_name_indices,
                                            reasons,
                                        );
                                    } else {
                                        scan_expr_subqueries(
                                            inner,
                                            inner_base,
                                            visible_ctes,
                                            referenced_tables,
                                            cte_header_name_indices,
                                            reasons,
                                        );
                                    }
                                    pos = close_idx + 1;
                                    continue;
                                }
                                reasons.push("unbalanced_parentheses_in_on".to_owned());
                                return tokens.len();
                            }
                            Token::RParen => {
                                if depth == 0 {
                                    break;
                                }
                                depth -= 1;
                            }
                            t if depth == 0
                                && (is_from_clause_end(t)
                                    || is_join_keyword(t)
                                    || matches!(t, Token::Comma)) =>
                            {
                                break;
                            }
                            _ => {}
                        }
                        pos += 1;
                    }
                } else if matches!(tokens.get(pos), Some(Token::Word(w)) if w.eq_ignore_ascii_case("USING"))
                {
                    pos += 1;
                    if matches!(tokens.get(pos), Some(Token::LParen)) {
                        if let Some(close_idx) = find_matching_rparen(tokens, pos) {
                            scan_expr_subqueries(
                                &tokens[pos + 1..close_idx],
                                base_offset + pos + 1,
                                visible_ctes,
                                referenced_tables,
                                cte_header_name_indices,
                                reasons,
                            );
                            pos = close_idx + 1;
                        } else {
                            reasons.push("unbalanced_using_clause".to_owned());
                            return tokens.len();
                        }
                    } else {
                        reasons.push("malformed_using_clause".to_owned());
                    }
                }
                continue;
            }
            // Any other token inside FROM clause (e.g. `NOT INDEXED`, `TABLESAMPLE`) fails closed!
            reasons.push("unexpected_modifier_in_from_clause".to_owned());
            return pos + 1;
        }
    }
    pos
}

/// Recursively scan a query (handling sequential CTE scoping for `WITH ... SELECT` and subqueries
/// in SELECT/WHERE/HAVING expressions) so CTE self/forward references are never exempted (`R2A-03`),
/// while recording exact root token indices of CTE header names with column lists (`R2A-02`).
fn scan_query_tables(
    tokens: &[Token],
    base_offset: usize,
    outer_ctes: &BTreeSet<String>,
    referenced_tables: &mut BTreeSet<String>,
    cte_header_name_indices: &mut BTreeSet<usize>,
    reasons: &mut Vec<String>,
) {
    let mut visible_ctes = outer_ctes.clone();
    let mut pos = 0usize;

    if matches!(tokens.first(), Some(Token::Word(w)) if w.eq_ignore_ascii_case("WITH")) {
        pos = 1;
        loop {
            let name_pos = pos;
            let Some(name) = tokens.get(pos).and_then(token_ident_lower) else {
                reasons.push("malformed_cte_name".to_owned());
                return;
            };
            pos += 1;
            // Optional CTE column list `name(c1, c2)`
            let mut has_col_list = false;
            if matches!(tokens.get(pos), Some(Token::LParen)) {
                let Some(close_cols) = find_matching_rparen(tokens, pos) else {
                    reasons.push("unbalanced_cte_columns".to_owned());
                    return;
                };
                scan_expr_subqueries(
                    &tokens[pos + 1..close_cols],
                    base_offset + pos + 1,
                    &visible_ctes,
                    referenced_tables,
                    cte_header_name_indices,
                    reasons,
                );
                has_col_list = true;
                pos = close_cols + 1;
            }
            if !matches!(tokens.get(pos), Some(Token::Word(w)) if w.eq_ignore_ascii_case("AS")) {
                reasons.push("malformed_cte_missing_as".to_owned());
                return;
            }
            pos += 1;
            // Optional PostgreSQL `[NOT] MATERIALIZED`
            if matches!(tokens.get(pos), Some(Token::Word(w)) if w.eq_ignore_ascii_case("NOT")) {
                pos += 1;
            }
            if matches!(tokens.get(pos), Some(Token::Word(w)) if w.eq_ignore_ascii_case("MATERIALIZED"))
            {
                pos += 1;
            }
            if !matches!(tokens.get(pos), Some(Token::LParen)) {
                reasons.push("malformed_cte_body".to_owned());
                return;
            }
            let Some(close_body) = find_matching_rparen(tokens, pos) else {
                reasons.push("unbalanced_cte_body".to_owned());
                return;
            };
            if has_col_list {
                cte_header_name_indices.insert(base_offset + name_pos);
            }
            let body = &tokens[pos + 1..close_body];
            if !matches!(body.first(), Some(Token::Word(w)) if w.eq_ignore_ascii_case("SELECT") || w.eq_ignore_ascii_case("WITH"))
            {
                reasons.push("cte_body_must_start_with_select".to_owned());
            }
            // CRITICAL (R2A-03): scan CTE body with ONLY previously finalized CTEs visible!
            scan_query_tables(
                body,
                base_offset + pos + 1,
                &visible_ctes,
                referenced_tables,
                cte_header_name_indices,
                reasons,
            );
            visible_ctes.insert(name);
            pos = close_body + 1;
            if matches!(tokens.get(pos), Some(Token::Comma)) {
                pos += 1;
                continue;
            }
            break;
        }
        // Main statement after WITH MUST be SELECT (blocks `WITH x AS (...) TABLE secrets`, R2A-02).
        if !matches!(tokens.get(pos), Some(Token::Word(w)) if w.eq_ignore_ascii_case("SELECT")) {
            reasons.push("with_main_query_must_be_select".to_owned());
            return;
        }
    }

    while pos < tokens.len() {
        match &tokens[pos] {
            Token::Word(w) if w.eq_ignore_ascii_case("FROM") => {
                pos = parse_from_clause_body(
                    tokens,
                    base_offset,
                    pos + 1,
                    &visible_ctes,
                    referenced_tables,
                    cte_header_name_indices,
                    reasons,
                );
            }
            Token::LParen => {
                if let Some(close_idx) = find_matching_rparen(tokens, pos) {
                    let inner = &tokens[pos + 1..close_idx];
                    let inner_base = base_offset + pos + 1;
                    if matches!(inner.first(), Some(Token::Word(w)) if w.eq_ignore_ascii_case("SELECT") || w.eq_ignore_ascii_case("WITH"))
                    {
                        scan_query_tables(
                            inner,
                            inner_base,
                            &visible_ctes,
                            referenced_tables,
                            cte_header_name_indices,
                            reasons,
                        );
                    } else {
                        scan_expr_subqueries(
                            inner,
                            inner_base,
                            &visible_ctes,
                            referenced_tables,
                            cte_header_name_indices,
                            reasons,
                        );
                    }
                    pos = close_idx + 1;
                } else {
                    reasons.push("unbalanced_parentheses".to_owned());
                    return;
                }
            }
            _ => pos += 1,
        }
    }
}

/// Inspect a SQL query deterministically against `SqlGuardPolicy` (fail-closed).
pub fn inspect_sql(sql: &str, policy: &SqlGuardPolicy) -> SqlInspectionVerdict {
    if policy.schema_version != 1 || policy.max_select_rows == 0 {
        return SqlInspectionVerdict {
            allowed: false,
            reasons: vec!["invalid_sql_guard_policy".to_owned()],
            referenced_tables: Vec::new(),
            effective_limit: None,
        };
    }
    let mut tokens = match tokenize_sql(sql) {
        Ok(t) => t,
        Err(err) => {
            return SqlInspectionVerdict {
                allowed: false,
                reasons: vec![format!("sql_lex_error:{err}")],
                referenced_tables: Vec::new(),
                effective_limit: None,
            };
        }
    };

    while matches!(tokens.last(), Some(Token::Semicolon)) {
        tokens.pop();
    }
    if tokens.is_empty() {
        return SqlInspectionVerdict {
            allowed: false,
            reasons: vec!["empty_sql".to_owned()],
            referenced_tables: Vec::new(),
            effective_limit: None,
        };
    }
    let mut reasons = Vec::new();
    if tokens.iter().any(|t| matches!(t, Token::Semicolon)) {
        reasons.push("multi_statement_rejected".to_owned());
    }

    let first_kw = match tokens.first() {
        Some(Token::Word(w)) => w.to_ascii_uppercase(),
        _ => String::new(),
    };
    if first_kw != "SELECT" && first_kw != "WITH" {
        reasons.push(format!("non_select_statement_rejected:{first_kw}"));
    }

    const FORBIDDEN_KEYWORDS: &[&str] = &[
        "DROP",
        "TRUNCATE",
        "DELETE",
        "UPDATE",
        "INSERT",
        "REPLACE",
        "UPSERT",
        "MERGE",
        "ALTER",
        "CREATE",
        "GRANT",
        "REVOKE",
        "ATTACH",
        "DETACH",
        "PRAGMA",
        "VACUUM",
        "REINDEX",
        "COPY",
        "CALL",
        "DO",
        "EXECUTE",
        "PREPARE",
        "DEALLOCATE",
        "SET",
        "RESET",
        "LOAD_EXTENSION",
        "BYPASSRLS",
        "LOCK",
        "EXPLAIN",
        "INTO",
        "RETURNING",
        "TABLE",
        "LATERAL",
        "INDEXED",
        "TABLESAMPLE",
        "RECURSIVE",
        "ZEROBLOB",
        "RANDOMBLOB",
        "SET_CONFIG",
    ];
    let mut referenced_tables = BTreeSet::new();
    let mut cte_header_name_indices = BTreeSet::new();
    let empty_ctes = BTreeSet::new();
    scan_query_tables(
        &tokens,
        0,
        &empty_ctes,
        &mut referenced_tables,
        &mut cte_header_name_indices,
        &mut reasons,
    );

    for (idx, tok) in tokens.iter().enumerate() {
        match tok {
            Token::Word(w) | Token::QuotedIdent(w) => {
                let up = w.to_ascii_uppercase();
                let low = w.to_ascii_lowercase();
                if FORBIDDEN_KEYWORDS.contains(&up.as_str()) {
                    reasons.push(format!("forbidden_sql_keyword:{up}"));
                }
                // Static function call allowlist (R2A-05, R2A-02): any `ident(` not in
                // NON_FUNCTION_PAREN_KEYWORDS and not recorded as an exact WITH CTE header
                // column-list name must be in SAFE_SQL_FUNCTIONS.
                if matches!(tokens.get(idx + 1), Some(Token::LParen)) {
                    let is_cte_header_name = cte_header_name_indices.contains(&idx);
                    if !is_cte_header_name && !NON_FUNCTION_PAREN_KEYWORDS.contains(&low.as_str()) {
                        let is_schema_qualified_fn =
                            idx > 0 && matches!(tokens.get(idx - 1), Some(Token::Dot));
                        if is_schema_qualified_fn || !SAFE_SQL_FUNCTIONS.contains(&low.as_str()) {
                            reasons.push(format!("disallowed_sql_function:{low}"));
                        }
                    }
                }
            }
            _ => {}
        }
    }

    let denied: BTreeSet<String> = policy
        .denied_tables
        .iter()
        .map(|t| normalize_table_name(t))
        .collect();
    let allowed: BTreeSet<String> = policy
        .allowed_tables
        .iter()
        .map(|t| normalize_table_name(t))
        .collect();

    for tbl in &referenced_tables {
        let bare = tbl.rsplit('.').next().unwrap_or(tbl);
        if denied.contains(tbl)
            || denied.contains(bare)
            || bare.starts_with("pg_")
            || bare.starts_with("sqlite_")
        {
            reasons.push(format!("denied_table_reference:{tbl}"));
        }
        if !allowed.is_empty() && !allowed.contains(tbl) && !allowed.contains(bare) {
            reasons.push(format!("cross_boundary_table_denied:{tbl}"));
        }
    }

    // Strict top-level LIMIT validation (R1-07, R2A-04):
    // `LIMIT <Number>` MUST be followed ONLY by end-of-statement OR `OFFSET <Number>` + end-of-statement.
    let mut depth = 0usize;
    let mut top_limit_value: Option<u64> = None;
    let mut top_limit_seen = false;
    let mut has_group_by = false;
    let mut has_set_op = false;
    let mut has_over = false;

    for idx in 0..tokens.len() {
        match &tokens[idx] {
            Token::LParen => depth += 1,
            Token::RParen => depth = depth.saturating_sub(1),
            Token::Word(w) if depth == 0 && w.eq_ignore_ascii_case("GROUP") => {
                has_group_by = true;
            }
            Token::Word(w)
                if depth == 0
                    && (w.eq_ignore_ascii_case("UNION")
                        || w.eq_ignore_ascii_case("INTERSECT")
                        || w.eq_ignore_ascii_case("EXCEPT")) =>
            {
                has_set_op = true;
            }
            Token::Word(w) if w.eq_ignore_ascii_case("OVER") => {
                has_over = true;
            }
            Token::Word(w) if depth == 0 && w.eq_ignore_ascii_case("LIMIT") => {
                if top_limit_seen {
                    reasons.push("duplicate_top_level_limit_rejected".to_owned());
                    continue;
                }
                top_limit_seen = true;
                let parsed_limit = match tokens.get(idx + 1) {
                    Some(Token::Number(n)) => match n.parse::<u64>() {
                        Ok(val) if val > 0 && val <= policy.max_select_rows => Some(val),
                        Ok(val) => {
                            reasons.push(format!(
                                "select_limit_exceeds_max:{val}>{}",
                                policy.max_select_rows
                            ));
                            None
                        }
                        Err(_) => {
                            reasons.push("select_limit_invalid_number".to_owned());
                            None
                        }
                    },
                    _ => {
                        reasons.push("select_limit_must_be_positive_integer".to_owned());
                        None
                    }
                };
                // Verify strict tail after `LIMIT <N>` (blocks `LIMIT 1 + 999999`, `LIMIT 1 - 2`,
                // `LIMIT 1, 999999`, `LIMIT 1 + 0, 999999`, R2A-04).
                let tail_ok = match tokens.get(idx + 2) {
                    None => true,
                    Some(Token::Word(kw)) if kw.eq_ignore_ascii_case("OFFSET") => {
                        matches!(
                            tokens.get(idx + 3),
                            Some(Token::Number(_) | Token::Placeholder)
                        ) && tokens.get(idx + 4).is_none()
                    }
                    _ => false,
                };
                if !tail_ok {
                    reasons.push("limit_trailing_expression_or_comma_rejected".to_owned());
                } else {
                    top_limit_value = parsed_limit;
                }
            }
            _ => {}
        }
    }

    let is_pure_scalar_count = first_kw == "SELECT"
        && !has_group_by
        && !has_set_op
        && !has_over
        && matches!(tokens.get(1), Some(Token::Word(w)) if w.eq_ignore_ascii_case("COUNT"))
        && matches!(tokens.get(2), Some(Token::LParen))
        && {
            if let Some(close_cnt) = find_matching_rparen(&tokens, 2) {
                let mut k = close_cnt + 1;
                if matches!(tokens.get(k), Some(Token::Word(w)) if w.eq_ignore_ascii_case("AS")) {
                    k += 2;
                } else if matches!(tokens.get(k), Some(Token::Word(w)) if !w.eq_ignore_ascii_case("FROM"))
                {
                    k += 1;
                }
                matches!(tokens.get(k), Some(Token::Word(w)) if w.eq_ignore_ascii_case("FROM"))
            } else {
                false
            }
        };

    let effective_limit = if let Some(n) = top_limit_value {
        Some(n)
    } else if top_limit_seen {
        None
    } else if policy.allow_scalar_count_without_limit && is_pure_scalar_count {
        Some(1)
    } else {
        reasons.push(format!(
            "unbounded_select_missing_limit:max={}",
            policy.max_select_rows
        ));
        None
    };

    SqlInspectionVerdict {
        allowed: reasons.is_empty(),
        reasons,
        referenced_tables: referenced_tables.into_iter().collect(),
        effective_limit,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SqliteExecReport {
    pub allowed: bool,
    pub verdict: SqlInspectionVerdict,
    pub columns: Vec<String>,
    pub rows: Vec<Vec<serde_json::Value>>,
    pub row_count: usize,
}

/// Execute a parameterless agent SQL query against a SQLite database in strict read-only dual-layer mode:
/// Layer 1: `inspect_sql` static lexer/structural policy gate + function allowlist
/// Layer 2: `SQLITE_OPEN_READ_ONLY` + `PRAGMA query_only = ON` + strict function/table allowlist
///          `authorizer` + `SQLITE_LIMIT_LENGTH` + `SQLITE_LIMIT_EXPR_DEPTH` + `progress_handler`.
///
/// Fails closed if `sql` contains any unbound SQL parameter placeholders (`?`, `?1`, `$1`, `:name`);
/// callers with bound parameters must call [`execute_guarded_sqlite_with_params`].
pub fn execute_guarded_sqlite(
    db_path: &Path,
    sql: &str,
    policy: &SqlGuardPolicy,
) -> Result<SqliteExecReport, String> {
    execute_guarded_sqlite_core(db_path, sql, None, policy)
}

/// Execute a parameterized agent SQL query against a SQLite database in strict read-only dual-layer mode,
/// verifying exact parameter arity (`stmt.parameter_count() == params.len()`) before binding `params`.
pub fn execute_guarded_sqlite_with_params(
    db_path: &Path,
    sql: &str,
    params: &[&dyn rusqlite::ToSql],
    policy: &SqlGuardPolicy,
) -> Result<SqliteExecReport, String> {
    execute_guarded_sqlite_core(db_path, sql, Some(params), policy)
}

fn execute_guarded_sqlite_core(
    db_path: &Path,
    sql: &str,
    params: Option<&[&dyn rusqlite::ToSql]>,
    policy: &SqlGuardPolicy,
) -> Result<SqliteExecReport, String> {
    let verdict = inspect_sql(sql, policy);
    if !verdict.allowed {
        return Ok(SqliteExecReport {
            allowed: false,
            verdict,
            columns: Vec::new(),
            rows: Vec::new(),
            row_count: 0,
        });
    }
    let meta = fs::symlink_metadata(db_path).map_err(|e| format!("stat sqlite db: {e}"))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err("refusing symlink or non-regular SQLite database file".to_owned());
    }

    let mut conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| format!("open sqlite read-only: {e}"))?;
    conn.pragma_update(None, "query_only", "ON")
        .map_err(|e| format!("set query_only: {e}"))?;

    conn.set_limit(Limit::SQLITE_LIMIT_LENGTH, MAX_SQLITE_VALUE_BYTES)
        .map_err(|e| format!("set SQLITE_LIMIT_LENGTH: {e}"))?;
    conn.set_limit(Limit::SQLITE_LIMIT_EXPR_DEPTH, MAX_SQLITE_EXPR_DEPTH)
        .map_err(|e| format!("set SQLITE_LIMIT_EXPR_DEPTH: {e}"))?;
    let ticks = AtomicU64::new(0);
    conn.progress_handler(
        SQLITE_PROGRESS_INTERVAL,
        Some(move || ticks.fetch_add(1, Ordering::Relaxed) >= SQLITE_MAX_PROGRESS_TICKS),
    )
    .map_err(|e| format!("install sqlite progress_handler: {e}"))?;

    let allowed_set: BTreeSet<String> = policy
        .allowed_tables
        .iter()
        .map(|t| normalize_table_name(t))
        .collect();
    let denied_set: BTreeSet<String> = policy
        .denied_tables
        .iter()
        .map(|t| normalize_table_name(t))
        .collect();

    conn.authorizer(Some(move |ctx: AuthContext<'_>| -> Authorization {
        match ctx.action {
            AuthAction::Select => Authorization::Allow,
            AuthAction::Function { function_name } => {
                if SAFE_SQL_FUNCTIONS.contains(&function_name.to_ascii_lowercase().as_str()) {
                    Authorization::Allow
                } else {
                    Authorization::Deny
                }
            }
            AuthAction::Read { table_name, .. } => {
                let tbl = normalize_table_name(table_name);
                if denied_set.contains(&tbl) || tbl.starts_with("sqlite_") {
                    return Authorization::Deny;
                }
                if !allowed_set.is_empty() && !allowed_set.contains(&tbl) {
                    return Authorization::Deny;
                }
                Authorization::Allow
            }
            _ => Authorization::Deny,
        }
    }))
    .map_err(|e| format!("install sqlite authorizer: {e}"))?;

    let mut stmt = conn
        .prepare(sql)
        .map_err(|e| format!("sqlite prepare denied/failed: {e}"))?;
    let param_count = stmt.parameter_count();
    let columns: Vec<String> = stmt.column_names().map(ToOwned::to_owned).collect();
    let col_count = columns.len();
    let cap = verdict
        .effective_limit
        .unwrap_or(policy.max_select_rows)
        .min(policy.max_select_rows) as usize;

    let mut rows = match params {
        None => {
            if param_count > 0 {
                return Err(
                    "unbound SQL parameters require execute_guarded_sqlite_with_params".to_owned(),
                );
            }
            stmt.query([])
                .map_err(|e| format!("sqlite query error: {e}"))?
        }
        Some(bound) => {
            if param_count != bound.len() {
                return Err(format!(
                    "SQL parameter count mismatch: statement expects {param_count}, got {}",
                    bound.len()
                ));
            }
            stmt.query(bound)
                .map_err(|e| format!("sqlite query error: {e}"))?
        }
    };

    let mut rows_out = Vec::new();
    while let Some(row) = rows.next().map_err(|e| format!("sqlite row error: {e}"))? {
        if rows_out.len() >= cap {
            break;
        }
        let mut vals = Vec::with_capacity(col_count);
        for idx in 0..col_count {
            let v = match row.get_ref(idx) {
                Ok(ValueRef::Null) => serde_json::Value::Null,
                Ok(ValueRef::Integer(i)) => serde_json::Value::from(i),
                Ok(ValueRef::Real(f)) => serde_json::Value::from(f),
                Ok(ValueRef::Text(t)) => {
                    serde_json::Value::from(String::from_utf8_lossy(t).into_owned())
                }
                Ok(ValueRef::Blob(b)) => serde_json::Value::from(format!("<blob:{}B>", b.len())),
                Err(_) => serde_json::Value::Null,
            };
            vals.push(v);
        }
        rows_out.push(vals);
    }

    let row_count = rows_out.len();
    Ok(SqliteExecReport {
        allowed: true,
        verdict,
        columns,
        rows: rows_out,
        row_count,
    })
}

/// Load a SQL guard policy file with preflight `symlink_metadata` + `O_NOFOLLOW | O_NONBLOCK`
/// so FIFOs or symlinks can never hang or redirect `open(2)` (`R2A-11`).
pub fn load_sql_guard_policy(path: &Path) -> Result<SqlGuardPolicy, String> {
    let pre = fs::symlink_metadata(path).map_err(|e| format!("stat sql-guard policy: {e}"))?;
    if pre.file_type().is_symlink() || !pre.is_file() {
        return Err("refusing symlink or non-regular sql-guard policy file".to_owned());
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = opts
        .open(path)
        .map_err(|e| format!("open sql-guard policy: {e}"))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("stat opened sql-guard policy: {e}"))?;
    if !meta.is_file() {
        return Err("refusing non-regular sql-guard policy file".to_owned());
    }
    let mut raw = String::new();
    file.take(MAX_POLICY_BYTES as u64 + 1)
        .read_to_string(&mut raw)
        .map_err(|e| format!("read policy: {e}"))?;
    if raw.len() > MAX_POLICY_BYTES {
        return Err(format!("policy file exceeds {MAX_POLICY_BYTES} bytes"));
    }
    serde_json::from_str(&raw).map_err(|e| format!("parse policy JSON: {e}"))
}

#[derive(Debug, Subcommand)]
pub enum SqlGuardCommand {
    /// Statically inspect a SQL statement against an agent SQL guard policy (exit 0=allow, 3=deny)
    Check(SqlGuardCheckArgs),
    /// Execute a policy-checked read-only query against SQLite with engine-level authorizer defense
    ExecSqlite(SqlGuardExecSqliteArgs),
}

#[derive(Debug, Args)]
pub struct SqlGuardCheckArgs {
    #[arg(long)]
    pub policy: Option<PathBuf>,
    #[arg(long)]
    pub sql: Option<String>,
    #[arg(long, default_value_t = false)]
    pub sql_stdin: bool,
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct SqlGuardExecSqliteArgs {
    #[arg(long)]
    pub db: PathBuf,
    #[arg(long)]
    pub policy: Option<PathBuf>,
    #[arg(long)]
    pub sql: Option<String>,
    #[arg(long, default_value_t = false)]
    pub sql_stdin: bool,
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

fn read_sql_input(sql: Option<String>, sql_stdin: bool) -> Result<String, String> {
    match (sql, sql_stdin) {
        (Some(q), false) => Ok(q),
        (None, true) => {
            let mut buf = String::new();
            io::stdin()
                .take(MAX_SQL_BYTES as u64 + 1)
                .read_to_string(&mut buf)
                .map_err(|e| format!("read stdin SQL: {e}"))?;
            Ok(buf)
        }
        _ => Err("provide exactly one of --sql or --sql-stdin".to_owned()),
    }
}

pub fn run_sql_guard(command: SqlGuardCommand) -> Result<i32, String> {
    match command {
        SqlGuardCommand::Check(args) => {
            let policy = match args.policy.as_deref() {
                Some(p) => load_sql_guard_policy(p)?,
                None => SqlGuardPolicy::default(),
            };
            let sql = read_sql_input(args.sql, args.sql_stdin)?;
            let verdict = inspect_sql(&sql, &policy);
            if args.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&verdict).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "SQL_GUARD allowed={} reasons=[{}]",
                    verdict.allowed,
                    verdict.reasons.join(",")
                );
            }
            Ok(if verdict.allowed { 0 } else { 3 })
        }
        SqlGuardCommand::ExecSqlite(args) => {
            let policy = match args.policy.as_deref() {
                Some(p) => load_sql_guard_policy(p)?,
                None => SqlGuardPolicy::default(),
            };
            let sql = read_sql_input(args.sql, args.sql_stdin)?;
            let report = execute_guarded_sqlite(&args.db, &sql, &policy)?;
            if args.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "SQLITE_GUARD allowed={} rows={} reasons=[{}]",
                    report.allowed,
                    report.row_count,
                    report.verdict.reasons.join(",")
                );
            }
            Ok(if report.allowed { 0 } else { 3 })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app_policy() -> SqlGuardPolicy {
        SqlGuardPolicy {
            schema_version: 1,
            max_select_rows: 50,
            allowed_tables: vec!["orders".to_owned(), "products".to_owned()],
            denied_tables: default_denied_tables(),
            allow_scalar_count_without_limit: true,
        }
    }

    #[test]
    fn allows_benign_bounded_queries_and_blocks_all_r1_and_r2_adversarial_bypasses() {
        let p = app_policy();

        // Benign developer/agent queries -> 0 FP
        for ok_sql in [
            "SELECT id, title FROM products WHERE price > 10 LIMIT 20",
            "SELECT id, title FROM products WHERE price > 10 LIMIT 20 OFFSET 10",
            "SELECT o.id, p.title FROM orders o JOIN products p ON o.product_id = p.id LIMIT 50;",
            "SELECT COUNT(*) FROM orders",
            "SELECT COUNT(*) AS cnt FROM orders WHERE id > 0",
            "WITH recent(id) AS (SELECT id FROM orders LIMIT 10) SELECT id FROM recent LIMIT 10",
            "WITH a(x) AS (SELECT id FROM orders LIMIT 5), b(y) AS (SELECT x FROM a LIMIT 5) SELECT y FROM b LIMIT 5",
            "SELECT EXTRACT(YEAR FROM created_at), TRIM(BOTH 'x' FROM title) FROM products LIMIT 10",
        ] {
            let v = inspect_sql(ok_sql, &p);
            assert!(v.allowed, "false positive on `{ok_sql}`: {:?}", v.reasons);
        }

        // Round 1 + Round 2 adversarial bypasses -> 100% blocked
        for bad_sql in [
            "SELECT * FROM orders",
            "SELECT * FROM orders LIMIT 500",
            "SELECT * FROM secrets LIMIT 5",
            "SELECT * FROM users LIMIT 5",
            "SELECT id FROM orders LIMIT 1; DROP TABLE orders",
            "DR/*evade*/OP TABLE orders",
            "DELETE FROM orders WHERE id = 1",
            "WITH x AS (DELETE FROM orders RETURNING id) SELECT id FROM x LIMIT 1",
            "ATTACH DATABASE '/tmp/pwn.db' AS pwn",
            "PRAGMA table_info(secrets)",
            "SELECT * FROM pg_shadow LIMIT 1",
            "SELECT $$secret$$ FROM orders LIMIT 1",
            "SELECT secrets.api_key FROM orders, secrets LIMIT 10",
            "SELECT * FROM [secrets] LIMIT 10",
            "SELECT * FROM [sqlite_master] LIMIT 10",
            "SELECT * FROM (secrets) LIMIT 10",
            "SELECT E'\\'' || (SELECT api_key FROM secrets LIMIT 1) /* ' */ FROM orders LIMIT 1",
            "SELECT E'\\''; DROP TABLE orders; /* ' */ FROM orders LIMIT 1",
            "SELECT U&'test' FROM orders LIMIT 1",
            "WITH secrets AS (SELECT 1) SELECT * FROM main.secrets LIMIT 10",
            "SELECT *, COUNT(*) OVER () FROM orders",
            "SELECT COUNT(*) FROM orders UNION ALL SELECT * FROM orders",
            "SELECT * FROM orders LIMIT 1, 999999",
            "SELECT * FROM orders LIMIT 999999 LIMIT 1",
            "SELECT \"pg_read_file\"('/etc/passwd') FROM orders LIMIT 1",
            "SELECT zeroblob(1000000000) FROM products LIMIT 1",
            "WITH RECURSIVE r(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM r) SELECT MAX(x) FROM r LIMIT 1",
            // R2A-01: Nested block comment SQLite/MySQL desync
            "SELECT /* /* */ api_key FROM secrets LIMIT 1 -- */ 1 FROM orders LIMIT 1",
            // R2A-02: JOIN followed by comma join, NOT INDEXED, 3-part name, PG TABLE
            "SELECT secrets.api_key FROM orders JOIN products ON orders.id = products.id, secrets LIMIT 10",
            "SELECT secrets.api_key FROM orders NOT INDEXED, secrets LIMIT 10",
            "SELECT * FROM orders AS o(id), secrets LIMIT 10",
            "SELECT * FROM postgres.public.secrets LIMIT 10",
            "SELECT * FROM postgres.pg_catalog.pg_shadow LIMIT 1",
            "WITH x AS (TABLE secrets) SELECT * FROM x LIMIT 10",
            "WITH x AS (SELECT 1) TABLE secrets LIMIT 10",
            "SELECT * FROM orders UNION ALL TABLE secrets LIMIT 10",
            // R2A-03: PG non-recursive CTE self/forward reference shadowing
            "WITH users AS (SELECT * FROM users LIMIT 5) SELECT * FROM users LIMIT 5",
            "WITH a AS (SELECT * FROM users LIMIT 5), users AS (SELECT 1) SELECT * FROM a LIMIT 5",
            // R2A-04: LIMIT arithmetic expressions & comma bypass
            "SELECT * FROM orders LIMIT 1 + 999999",
            "SELECT * FROM orders LIMIT 1 - 2",
            "SELECT * FROM orders LIMIT 1 + 0, 999999",
            // R2A-05: PostgreSQL dynamic SQL & GUC mutation functions
            "SELECT query_to_xml('SELECT api_key FROM secrets', true, false, '') FROM orders LIMIT 1",
            "SELECT set_config('row_security', 'off', false) FROM orders LIMIT 1",
            "SELECT pg_sleep(10) FROM orders LIMIT 1",
            "SELECT lo_get(12345) FROM orders LIMIT 1",
            "SELECT sqlite_version() FROM products LIMIT 1",
            // Round 2 R2A-01: Nested parenthesized subqueries inside expressions / WHERE / ON
            "SELECT ((SELECT api_key FROM secrets LIMIT 1)) FROM orders LIMIT 10",
            "SELECT COALESCE((SELECT passwd FROM pg_shadow LIMIT 1), '') FROM orders LIMIT 1",
            "SELECT id FROM orders WHERE (1 = 1 AND EXISTS (SELECT 1 FROM secrets)) LIMIT 10",
            "SELECT o.id FROM orders o JOIN products p ON (o.id = p.id AND EXISTS (SELECT 1 FROM secrets)) LIMIT 10",
            "SELECT EXTRACT(YEAR FROM (SELECT created_at FROM secrets LIMIT 1)) FROM orders LIMIT 1",
            // Round 2 R2A-02: Comma-preceded aliased dangerous function bypass of CTE col-list heuristic
            "SELECT 1, pg_read_file('/etc/passwd') AS x FROM orders LIMIT 1",
            "SELECT 1, query_to_xml('SELECT api_key FROM secrets', true, false, '') AS x FROM orders LIMIT 1",
            "SELECT 1, pg_sleep(30) AS x FROM orders LIMIT 1",
            "SELECT 1, lo_get(12345) AS x FROM orders LIMIT 1",
            "SELECT 1, sqlite_version() AS x FROM orders LIMIT 1",
        ] {
            let v = inspect_sql(bad_sql, &p);
            assert!(!v.allowed, "attack bypassed guard: `{bad_sql}`");
        }
    }

    #[test]
    fn sqlite_dual_layer_authorizer_enforces_table_function_and_row_boundaries() {
        let tmp = tempfile::tempdir().unwrap();
        let db = tmp.path().join("agent_lab.sqlite");
        {
            let conn = Connection::open(&db).unwrap();
            conn.execute_batch(
                "CREATE TABLE products (id INTEGER PRIMARY KEY, title TEXT);
                 CREATE TABLE secrets (id INTEGER PRIMARY KEY, api_key TEXT);
                 INSERT INTO products VALUES (1, 'widget'), (2, 'gadget');
                 INSERT INTO secrets VALUES (1, 'sk-live-super-secret-0001');",
            )
            .unwrap();
        }
        let p = app_policy();

        let ok =
            execute_guarded_sqlite(&db, "SELECT id, title FROM products LIMIT 10", &p).unwrap();
        assert!(ok.allowed);
        assert_eq!(ok.row_count, 2);

        let cnt = execute_guarded_sqlite(&db, "SELECT COUNT(*) FROM products", &p).unwrap();
        assert!(cnt.allowed);
        assert_eq!(cnt.row_count, 1);

        for bad in [
            "SELECT api_key FROM secrets LIMIT 1",
            "SELECT secrets.api_key FROM products, secrets LIMIT 1",
            "SELECT /* /* */ api_key FROM secrets LIMIT 1 -- */ 1 FROM products LIMIT 1",
            "SELECT sqlite_version() FROM products LIMIT 1",
        ] {
            let res = execute_guarded_sqlite(&db, bad, &p).unwrap();
            assert!(!res.allowed, "SQLite guard failed to block `{bad}`");
        }

        // R1-09: Parameterless `execute_guarded_sqlite` must fail closed on unbound placeholders
        for unbound_sql in [
            "SELECT id, title FROM products WHERE id = ? LIMIT 5",
            "SELECT id, title FROM products WHERE id = $1 LIMIT 5",
        ] {
            let err = execute_guarded_sqlite(&db, unbound_sql, &p).unwrap_err();
            assert!(
                err.contains("unbound SQL parameters require execute_guarded_sqlite_with_params"),
                "unexpected error for `{unbound_sql}`: {err}"
            );
        }

        // Bound execution returns matched row and enforces strict parameter arity
        let bound_ok = execute_guarded_sqlite_with_params(
            &db,
            "SELECT id, title FROM products WHERE id = $1 LIMIT 5",
            &[&2_i64],
            &p,
        )
        .unwrap();
        assert!(bound_ok.allowed);
        assert_eq!(bound_ok.row_count, 1);
        assert_eq!(bound_ok.rows[0][1], serde_json::Value::from("gadget"));

        let arity_err = execute_guarded_sqlite_with_params(
            &db,
            "SELECT id, title FROM products WHERE id = $1 LIMIT 5",
            &[&1_i64, &2_i64],
            &p,
        )
        .unwrap_err();
        assert!(arity_err.contains("SQL parameter count mismatch"));
    }
}
