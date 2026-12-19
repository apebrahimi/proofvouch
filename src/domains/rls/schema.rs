use std::collections::{BTreeMap, BTreeSet};

use sqlparser::ast::{
    AlterColumnOperation, AlterPolicyOperation, AlterTableOperation, BinaryOperator, ColumnOption,
    CreatePolicyCommand, CreatePolicyType, CreateTableOptions, Expr, ObjectName, Owner, SelectItem,
    SetExpr, SqlOption, Statement, TableConstraint, TableFactor, Value,
};
use sqlparser::dialect::PostgreSqlDialect;
use sqlparser::parser::Parser;

use crate::domains::rls::splitter::{
    do_block_touches_security_ddl, split_postgres_sql, SplitItemKind,
};
use crate::output::{DomainKind, Finding, Severity, SourceSpan};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RlsCommand {
    Select,
    Insert,
    Update,
    Delete,
}

impl RlsCommand {
    pub const ALL: [Self; 4] = [Self::Select, Self::Insert, Self::Update, Self::Delete];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Select => "SELECT",
            Self::Insert => "INSERT",
            Self::Update => "UPDATE",
            Self::Delete => "DELETE",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColScalarKind {
    Int,
    Bool,
    Text,
    Uuid,
    Json,
    Timestamp,
    Other,
}

impl ColScalarKind {
    pub fn from_pg_type(raw: &str) -> Self {
        let low = raw.trim().to_ascii_lowercase();
        if low.contains("uuid") {
            Self::Uuid
        } else if low.starts_with("bool") {
            Self::Bool
        } else if low.contains("int") || low == "serial" || low == "bigserial" || low == "numeric" {
            Self::Int
        } else if low.contains("json") {
            Self::Json
        } else if low.contains("timestamp") || low == "date" || low.starts_with("time") {
            Self::Timestamp
        } else if low.contains("char") || low.contains("text") || low == "citext" || low == "name" {
            Self::Text
        } else {
            Self::Other
        }
    }
}

#[derive(Debug, Clone)]
pub struct ColumnMeta {
    pub name: String,
    pub kind: ColScalarKind,
    pub not_null: bool,
}

#[derive(Debug, Clone)]
pub struct PolicyDef {
    pub name: String,
    pub table: String,
    pub permissive: bool,
    pub command: Option<RlsCommand>, // None == FOR ALL
    pub roles: Vec<String>,          // lowercased; empty or ["public"] means PUBLIC
    pub using_expr: Option<Expr>,
    pub with_check_expr: Option<Expr>,
    pub span: SourceSpan,
}

impl PolicyDef {
    pub fn matches_command(&self, cmd: RlsCommand) -> bool {
        match self.command {
            None => true,
            Some(c) => c == cmd,
        }
    }

    pub fn effective_using(&self, cmd: RlsCommand) -> Option<&Expr> {
        match cmd {
            RlsCommand::Select | RlsCommand::Update | RlsCommand::Delete => {
                self.using_expr.as_ref()
            }
            RlsCommand::Insert => None,
        }
    }

    /// Per PostgreSQL `CREATE POLICY` rules: for `ALL` and `UPDATE`, if `USING` is
    /// defined and `WITH CHECK` is omitted, `USING` is inherited as `WITH CHECK`.
    pub fn effective_with_check(&self, cmd: RlsCommand) -> Option<&Expr> {
        match cmd {
            RlsCommand::Insert => {
                if self.command.is_none() {
                    self.with_check_expr.as_ref().or(self.using_expr.as_ref())
                } else {
                    self.with_check_expr.as_ref()
                }
            }
            RlsCommand::Update => self.with_check_expr.as_ref().or(self.using_expr.as_ref()),
            RlsCommand::Select | RlsCommand::Delete => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct TableMeta {
    pub qualified_name: String,
    pub schema: String,
    pub table: String,
    pub columns: BTreeMap<String, ColumnMeta>,
    pub rls_enabled: bool,
    pub rls_forced: bool,
    pub explicitly_defined: bool,
    pub revoked_anon: bool,
    pub revoked_public: bool,
    pub policies: BTreeMap<String, PolicyDef>,
    pub span: SourceSpan,
}

#[derive(Debug, Clone)]
pub struct ViewMeta {
    pub qualified_name: String,
    pub materialized: bool,
    pub security_invoker: bool,
    pub referenced_tables: Vec<String>,
    pub revoked_anon_or_public: bool,
    pub span: SourceSpan,
}

#[derive(Debug, Clone)]
pub struct SqlFunctionMeta {
    pub qualified_name: String,
    pub short_name: String,
    pub param_names: Vec<String>,
    pub language: String,
    pub security_definer: bool,
    pub has_search_path: bool,
    pub is_volatile: bool,
    pub public_execute: bool,
    pub sql_body_expr: Option<Expr>,
    pub referenced_tables: Vec<String>,
    pub span: SourceSpan,
}

#[derive(Debug, Clone, Default)]
pub struct RlsSchemaState {
    pub tables: BTreeMap<String, TableMeta>,
    pub views: BTreeMap<String, ViewMeta>,
    pub functions: BTreeMap<String, SqlFunctionMeta>,
    /// `role_grants[member]` = set of roles directly granted to `member` (`GRANT role_a TO member`)
    pub role_grants: BTreeMap<String, BTreeSet<String>>,
    pub default_public_func_execute: bool,
    pub replay_findings: Vec<Finding>,
    pub had_any_rls_relevant_ddl: bool,
}

impl RlsSchemaState {
    pub fn new() -> Self {
        Self {
            default_public_func_execute: true,
            ..Self::default()
        }
    }

    pub fn replay_sql_file(&mut self, file_label: &str, sql_source: &str) {
        let items = match split_postgres_sql(sql_source) {
            Ok(it) => it,
            Err(err) => {
                self.had_any_rls_relevant_ddl = true;
                self.replay_findings.push(Finding {
                    id: "RLS_SQL_PARSE_ERROR".to_string(),
                    domain: DomainKind::Rls,
                    severity: Severity::Critical,
                    title: format!("PostgreSQL lexer error: {err}"),
                    span: SourceSpan::new(file_label, 1, 1),
                    witness: None,
                    smt2_sha256: None,
                    remediation: "Fix malformed quotes or comments in SQL migration.".to_string(),
                });
                return;
            }
        };

        for item in items {
            let span = SourceSpan::new(file_label, item.line, item.column);
            match item.kind {
                SplitItemKind::PsqlMeta
                | SplitItemKind::CommentOnPolicy
                | SplitItemKind::CopyFromStdin => continue,
                SplitItemKind::DoBlock => {
                    if do_block_touches_security_ddl(&item.sql) {
                        self.had_any_rls_relevant_ddl = true;
                        self.replay_findings.push(Finding {
                            id: "RLS_DO_BLOCK_DYNAMIC_DDL".to_string(),
                            domain: DomainKind::Rls,
                            severity: Severity::High,
                            title: "Dynamic DO $$ ... $$ block mutates policies, RLS, roles, or SECURITY DEFINER functions outside static verification fragment".to_string(),
                            span,
                            witness: None,
                            smt2_sha256: None,
                            remediation: "Extract CREATE POLICY, ALTER TABLE ... ROW LEVEL SECURITY, and GRANT/REVOKE statements out of procedural DO blocks into declarative SQL migrations.".to_string(),
                        });
                    }
                    continue;
                }
                SplitItemKind::Sql => {}
            }

            if self.try_handle_pg_special_ddl(&item.sql, &span) {
                continue;
            }

            // Normalize PostgreSQL `ANY('{a,b}'::text[])` array literal string syntax before sqlparser if needed
            let normalized_sql = rewrite_pg_brace_array_literals(&item.sql);
            let dialect = PostgreSqlDialect {};
            match Parser::parse_sql(&dialect, &normalized_sql) {
                Ok(stmts) => {
                    for st in stmts {
                        self.apply_statement(st, &span);
                    }
                }
                Err(err) => {
                    // Only fail-closed on statements touching security/schema objects; skip benign PG extensions/SET
                    if looks_rls_or_schema_relevant(&item.sql) {
                        self.had_any_rls_relevant_ddl = true;
                        self.replay_findings.push(Finding {
                            id: "RLS_SQL_PARSE_ERROR".to_string(),
                            domain: DomainKind::Rls,
                            severity: Severity::Critical,
                            title: format!(
                                "Failed parsing PostgreSQL security/schema statement: {err}"
                            ),
                            span,
                            witness: None,
                            smt2_sha256: None,
                            remediation:
                                "Rewrite statement in standard declarative PostgreSQL DDL."
                                    .to_string(),
                        });
                    }
                }
            }
        }
    }

    pub fn policy_applies_to_role(&self, policy: &PolicyDef, role: &str) -> bool {
        if policy.roles.is_empty() || policy.roles.iter().any(|r| r == "public") {
            return true;
        }
        let reachable = self.transitive_roles_for(role);
        policy.roles.iter().any(|r| reachable.contains(r))
    }

    pub fn transitive_roles_for(&self, role: &str) -> BTreeSet<String> {
        let mut visited = BTreeSet::new();
        let mut stack = vec![role.to_ascii_lowercase()];
        while let Some(cur) = stack.pop() {
            if visited.insert(cur.clone()) {
                if let Some(parents) = self.role_grants.get(&cur) {
                    for p in parents {
                        if !visited.contains(p) {
                            stack.push(p.clone());
                        }
                    }
                }
            }
        }
        visited
    }

    pub fn lookup_function(&self, raw_name: &str) -> Option<&SqlFunctionMeta> {
        let norm = normalize_qualified_name_str(raw_name);
        if let Some(f) = self.functions.get(&norm) {
            return Some(f);
        }
        let short = norm.split('.').next_back().unwrap_or(&norm);
        self.functions.values().find(|f| f.short_name == short)
    }

    fn try_handle_pg_special_ddl(&mut self, raw: &str, span: &SourceSpan) -> bool {
        let trimmed = raw.trim();
        let upper = trimmed.to_ascii_uppercase();

        // 1. ALTER DEFAULT PRIVILEGES ... REVOKE/GRANT ... ON FUNCTIONS ... PUBLIC
        if upper.starts_with("ALTER DEFAULT PRIVILEGES") {
            if upper.contains("ON FUNCTIONS") && upper.contains("PUBLIC") {
                if upper.contains("REVOKE ") {
                    self.default_public_func_execute = false;
                } else if upper.contains("GRANT ") {
                    self.default_public_func_execute = true;
                }
            }
            return true;
        }

        // 2. REVOKE ... ON FUNCTION / ALL FUNCTIONS ... FROM ...
        if upper.starts_with("REVOKE ") && upper.contains(" FUNCTION") {
            self.had_any_rls_relevant_ddl = true;
            if upper.contains("FROM") && upper.contains("PUBLIC") {
                if upper.contains("ALL FUNCTIONS IN SCHEMA") {
                    for f in self.functions.values_mut() {
                        f.public_execute = false;
                    }
                } else if let Some(fn_part) = extract_between_ci(trimmed, "FUNCTION", "FROM") {
                    let fn_name_raw = fn_part.split('(').next().unwrap_or(fn_part).trim();
                    let norm = normalize_qualified_name_str(fn_name_raw);
                    let short = norm.split('.').next_back().unwrap_or(&norm).to_string();
                    for f in self.functions.values_mut() {
                        if f.qualified_name == norm || f.short_name == short {
                            f.public_execute = false;
                        }
                    }
                }
            }
            return true;
        }

        // 3. CREATE [OR REPLACE] FUNCTION ... (handled with dedicated PG function header/body parser)
        if upper.starts_with("CREATE FUNCTION ") || upper.starts_with("CREATE OR REPLACE FUNCTION ")
        {
            self.had_any_rls_relevant_ddl = true;
            let meta = parse_pg_create_function(trimmed, self.default_public_func_execute, span);
            self.functions.insert(meta.qualified_name.clone(), meta);
            return true;
        }

        false
    }

    fn apply_statement(&mut self, stmt: Statement, span: &SourceSpan) {
        match stmt {
            Statement::CreateTable(ct) => {
                let (schema, tbl, qname) = normalize_obj_name(&ct.name);
                if !is_system_schema(&schema) {
                    self.had_any_rls_relevant_ddl = true;
                }
                let mut table_pk_cols = BTreeSet::new();
                for c in &ct.constraints {
                    if let TableConstraint::PrimaryKey(pk) = c {
                        for ic in &pk.columns {
                            if let Expr::Identifier(id) = &ic.column.expr {
                                table_pk_cols.insert(id.value.to_ascii_lowercase());
                            }
                        }
                    }
                }
                let mut cols = BTreeMap::new();
                for col in &ct.columns {
                    let cname = col.name.value.to_ascii_lowercase();
                    let not_null = table_pk_cols.contains(&cname)
                        || col.options.iter().any(|opt| {
                            matches!(
                                opt.option,
                                ColumnOption::NotNull | ColumnOption::PrimaryKey(_)
                            )
                        });
                    let kind = ColScalarKind::from_pg_type(&col.data_type.to_string());
                    cols.insert(
                        cname.clone(),
                        ColumnMeta {
                            name: cname,
                            kind,
                            not_null,
                        },
                    );
                }
                let entry = self
                    .tables
                    .entry(qname.clone())
                    .or_insert_with(|| TableMeta {
                        qualified_name: qname,
                        schema,
                        table: tbl,
                        columns: BTreeMap::new(),
                        rls_enabled: false,
                        rls_forced: false,
                        explicitly_defined: true,
                        revoked_anon: false,
                        revoked_public: false,
                        policies: BTreeMap::new(),
                        span: span.clone(),
                    });
                if !entry.explicitly_defined {
                    entry.rls_enabled = false;
                    entry.explicitly_defined = true;
                }
                entry.columns = cols;
            }
            Statement::AlterTable(at) => {
                let (schema, tbl, qname) = normalize_obj_name(&at.name);
                if !is_system_schema(&schema) {
                    self.had_any_rls_relevant_ddl = true;
                }
                let entry = self
                    .tables
                    .entry(qname.clone())
                    .or_insert_with(|| TableMeta {
                        qualified_name: qname,
                        schema,
                        table: tbl,
                        columns: BTreeMap::new(),
                        rls_enabled: false,
                        rls_forced: false,
                        explicitly_defined: false,
                        revoked_anon: false,
                        revoked_public: false,
                        policies: BTreeMap::new(),
                        span: span.clone(),
                    });
                for op in at.operations {
                    match op {
                        AlterTableOperation::EnableRowLevelSecurity => {
                            entry.rls_enabled = true;
                        }
                        AlterTableOperation::DisableRowLevelSecurity => {
                            entry.rls_enabled = false;
                            entry.explicitly_defined = true;
                        }
                        AlterTableOperation::ForceRowLevelSecurity => {
                            entry.rls_forced = true;
                        }
                        AlterTableOperation::NoForceRowLevelSecurity => {
                            entry.rls_forced = false;
                        }
                        AlterTableOperation::AddConstraint {
                            constraint: TableConstraint::PrimaryKey(pk),
                            ..
                        } => {
                            for ic in &pk.columns {
                                if let Expr::Identifier(id) = &ic.column.expr {
                                    let cname = id.value.to_ascii_lowercase();
                                    let col =
                                        entry.columns.entry(cname.clone()).or_insert(ColumnMeta {
                                            name: cname,
                                            kind: ColScalarKind::Uuid,
                                            not_null: true,
                                        });
                                    col.not_null = true;
                                }
                            }
                        }
                        AlterTableOperation::AddColumn { column_def, .. } => {
                            let cname = column_def.name.value.to_ascii_lowercase();
                            let not_null = column_def.options.iter().any(|opt| {
                                matches!(
                                    opt.option,
                                    ColumnOption::NotNull | ColumnOption::PrimaryKey(_)
                                )
                            });
                            let kind =
                                ColScalarKind::from_pg_type(&column_def.data_type.to_string());
                            entry.columns.insert(
                                cname.clone(),
                                ColumnMeta {
                                    name: cname,
                                    kind,
                                    not_null,
                                },
                            );
                        }
                        AlterTableOperation::DropColumn { column_names, .. } => {
                            for cn in column_names {
                                entry.columns.remove(&cn.value.to_ascii_lowercase());
                            }
                        }
                        AlterTableOperation::AlterColumn { column_name, op } => {
                            let cname = column_name.value.to_ascii_lowercase();
                            let col = entry.columns.entry(cname.clone()).or_insert(ColumnMeta {
                                name: cname,
                                kind: ColScalarKind::Other,
                                not_null: false,
                            });
                            match op {
                                AlterColumnOperation::SetNotNull => col.not_null = true,
                                AlterColumnOperation::DropNotNull => col.not_null = false,
                                _ => {}
                            }
                        }
                        _ => {}
                    }
                }
            }
            Statement::CreatePolicy(cp) => {
                self.had_any_rls_relevant_ddl = true;
                let (schema, tbl, qname) = normalize_obj_name(&cp.table_name);
                let entry = self
                    .tables
                    .entry(qname.clone())
                    .or_insert_with(|| TableMeta {
                        qualified_name: qname.clone(),
                        schema,
                        table: tbl,
                        columns: BTreeMap::new(),
                        rls_enabled: true,
                        rls_forced: false,
                        explicitly_defined: false,
                        revoked_anon: false,
                        revoked_public: false,
                        policies: BTreeMap::new(),
                        span: span.clone(),
                    });
                if !entry.explicitly_defined {
                    entry.rls_enabled = true;
                    if let Some(u) = &cp.using {
                        infer_policy_columns_into_table(u, &entry.table, &mut entry.columns);
                    }
                    if let Some(wc) = &cp.with_check {
                        infer_policy_columns_into_table(wc, &entry.table, &mut entry.columns);
                    }
                }
                let permissive = !matches!(cp.policy_type, Some(CreatePolicyType::Restrictive));
                let command = match cp.command {
                    None | Some(CreatePolicyCommand::All) => None,
                    Some(CreatePolicyCommand::Select) => Some(RlsCommand::Select),
                    Some(CreatePolicyCommand::Insert) => Some(RlsCommand::Insert),
                    Some(CreatePolicyCommand::Update) => Some(RlsCommand::Update),
                    Some(CreatePolicyCommand::Delete) => Some(RlsCommand::Delete),
                };
                let roles = owners_to_roles(cp.to.as_deref());
                let pname = cp.name.value.clone();
                entry.policies.insert(
                    pname.to_ascii_lowercase(),
                    PolicyDef {
                        name: pname,
                        table: qname,
                        permissive,
                        command,
                        roles,
                        using_expr: cp.using,
                        with_check_expr: cp.with_check,
                        span: span.clone(),
                    },
                );
            }
            Statement::AlterPolicy(ap) => {
                self.had_any_rls_relevant_ddl = true;
                let (_schema, _tbl, qname) = normalize_obj_name(&ap.table_name);
                if let Some(table) = self.tables.get_mut(&qname) {
                    let old_key = ap.name.value.to_ascii_lowercase();
                    match ap.operation {
                        AlterPolicyOperation::Rename { new_name } => {
                            if let Some(mut pol) = table.policies.remove(&old_key) {
                                pol.name = new_name.value.clone();
                                pol.span = span.clone();
                                table
                                    .policies
                                    .insert(new_name.value.to_ascii_lowercase(), pol);
                            }
                        }
                        AlterPolicyOperation::Apply {
                            to,
                            using,
                            with_check,
                        } => {
                            if let Some(pol) = table.policies.get_mut(&old_key) {
                                if to.is_some() {
                                    pol.roles = owners_to_roles(to.as_deref());
                                }
                                if using.is_some() {
                                    pol.using_expr = using;
                                }
                                if with_check.is_some() {
                                    pol.with_check_expr = with_check;
                                }
                                pol.span = span.clone();
                            }
                        }
                    }
                }
            }
            Statement::DropPolicy(dp) => {
                self.had_any_rls_relevant_ddl = true;
                let (_schema, _tbl, qname) = normalize_obj_name(&dp.table_name);
                if let Some(table) = self.tables.get_mut(&qname) {
                    table.policies.remove(&dp.name.value.to_ascii_lowercase());
                }
            }
            Statement::CreateView(cv) => {
                let (schema, _v, qname) = normalize_obj_name(&cv.name);
                if !is_system_schema(&schema) {
                    self.had_any_rls_relevant_ddl = true;
                }
                let security_invoker = view_options_have_security_invoker(&cv.options);
                let mut refs = Vec::new();
                collect_query_tables(&cv.query, &mut refs);
                self.views.insert(
                    qname.clone(),
                    ViewMeta {
                        qualified_name: qname,
                        materialized: cv.materialized,
                        security_invoker,
                        referenced_tables: refs,
                        revoked_anon_or_public: false,
                        span: span.clone(),
                    },
                );
            }
            Statement::GrantRole(gr) => {
                let granted_roles: Vec<String> = gr
                    .roles
                    .iter()
                    .map(|r| r.value.to_ascii_lowercase())
                    .collect();
                for g in gr.grantees {
                    let member = g.to_string().trim_matches('"').to_ascii_lowercase();
                    for r in &granted_roles {
                        self.role_grants
                            .entry(member.clone())
                            .or_default()
                            .insert(r.clone());
                    }
                }
            }
            Statement::Grant(gr) => {
                if gr.objects.is_none() {
                    let priv_str = gr.privileges.to_string().to_ascii_lowercase();
                    let granted_roles: Vec<String> = priv_str
                        .split(',')
                        .map(|s| s.trim().trim_matches('"').to_string())
                        .filter(|s| !s.is_empty() && !s.contains(' '))
                        .collect();
                    for g in gr.grantees {
                        let member = g.to_string().trim_matches('"').to_ascii_lowercase();
                        for r in &granted_roles {
                            self.role_grants
                                .entry(member.clone())
                                .or_default()
                                .insert(r.clone());
                        }
                    }
                }
            }
            Statement::Revoke(rev) => {
                let grantee_names: Vec<String> = rev
                    .grantees
                    .iter()
                    .map(|g| g.to_string().trim_matches('"').to_ascii_lowercase())
                    .collect();
                let revokes_anon = grantee_names.iter().any(|g| g == "anon" || g == "public");
                let revokes_public = grantee_names.iter().any(|g| g == "public");
                if let Some(objs) = rev.objects {
                    let obj_txt = objs.to_string();
                    let cleaned = obj_txt
                        .strip_prefix("TABLE ")
                        .or_else(|| obj_txt.strip_prefix("table "))
                        .unwrap_or(&obj_txt);
                    for part in cleaned.split(',') {
                        let q = normalize_qualified_name_str(part.trim());
                        if let Some(t) = self.tables.get_mut(&q) {
                            if revokes_anon {
                                t.revoked_anon = true;
                            }
                            if revokes_public {
                                t.revoked_public = true;
                            }
                        }
                        if let Some(v) = self.views.get_mut(&q) {
                            if revokes_anon {
                                v.revoked_anon_or_public = true;
                            }
                        }
                    }
                }
            }
            Statement::Drop {
                object_type, names, ..
            } => {
                let otype = object_type.to_string().to_ascii_uppercase();
                for n in names {
                    let (_, _, qname) = normalize_obj_name(&n);
                    if otype.contains("TABLE") {
                        self.tables.remove(&qname);
                    } else if otype.contains("VIEW") {
                        self.views.remove(&qname);
                    } else if otype.contains("FUNCTION") {
                        self.functions.remove(&qname);
                    }
                }
            }
            _ => {}
        }
    }
}

pub fn normalize_obj_name(name: &ObjectName) -> (String, String, String) {
    let parts: Vec<String> = name
        .0
        .iter()
        .map(|p| p.to_string().trim_matches('"').to_ascii_lowercase())
        .collect();
    match parts.as_slice() {
        [tbl] => ("public".to_string(), tbl.clone(), format!("public.{tbl}")),
        [schema, tbl] => (schema.clone(), tbl.clone(), format!("{schema}.{tbl}")),
        many if many.len() >= 2 => {
            let schema = many[many.len() - 2].clone();
            let tbl = many[many.len() - 1].clone();
            (schema.clone(), tbl.clone(), format!("{schema}.{tbl}"))
        }
        _ => (
            "public".to_string(),
            "unknown".to_string(),
            "public.unknown".to_string(),
        ),
    }
}

pub fn normalize_qualified_name_str(raw: &str) -> String {
    let parts: Vec<String> = raw
        .split('.')
        .map(|p| p.trim().trim_matches('"').to_ascii_lowercase())
        .filter(|p| !p.is_empty())
        .collect();
    match parts.as_slice() {
        [single] => format!("public.{single}"),
        [schema, item] => format!("{schema}.{item}"),
        many if many.len() >= 2 => {
            format!("{}.{}", many[many.len() - 2], many[many.len() - 1])
        }
        _ => "public.unknown".to_string(),
    }
}

pub fn is_system_schema(schema: &str) -> bool {
    matches!(
        schema,
        "auth"
            | "storage"
            | "pg_catalog"
            | "information_schema"
            | "extensions"
            | "graphql"
            | "graphql_public"
            | "vault"
            | "pgsodium"
            | "supabase_migrations"
            | "supabase_functions"
            | "realtime"
            | "cron"
            | "net"
    )
}

fn owners_to_roles(to: Option<&[Owner]>) -> Vec<String> {
    let Some(owners) = to else {
        return vec!["public".to_string()];
    };
    if owners.is_empty() {
        return vec!["public".to_string()];
    }
    owners
        .iter()
        .map(|o| match o {
            Owner::Ident(id) => id.value.to_ascii_lowercase(),
            Owner::CurrentRole => "current_role".to_string(),
            Owner::CurrentUser => "current_user".to_string(),
            Owner::SessionUser => "session_user".to_string(),
        })
        .collect()
}

fn view_options_have_security_invoker(opts: &CreateTableOptions) -> bool {
    let list: &[SqlOption] = match opts {
        CreateTableOptions::With(v)
        | CreateTableOptions::Options(v)
        | CreateTableOptions::Plain(v)
        | CreateTableOptions::TableProperties(v) => v.as_slice(),
        CreateTableOptions::None => &[],
    };
    for opt in list {
        let s = opt.to_string().to_ascii_lowercase();
        if s.contains("security_invoker")
            && (s.contains("true") || s.contains("on") || s.contains("= 1") || s.contains("=1"))
        {
            return true;
        }
    }
    false
}

pub fn collect_query_tables(query: &sqlparser::ast::Query, out: &mut Vec<String>) {
    if let SetExpr::Select(sel) = query.body.as_ref() {
        for twj in &sel.from {
            collect_table_factor(&twj.relation, out);
            for j in &twj.joins {
                collect_table_factor(&j.relation, out);
            }
        }
    }
}

fn collect_table_factor(tf: &TableFactor, out: &mut Vec<String>) {
    match tf {
        TableFactor::Table { name, .. } => {
            let (_, _, qname) = normalize_obj_name(name);
            if !out.contains(&qname) {
                out.push(qname);
            }
        }
        TableFactor::Derived { subquery, .. } => collect_query_tables(subquery, out),
        _ => {}
    }
}

/// Infers referenced column metadata for standalone policy-only migration files
/// where `CREATE TABLE` appeared in an earlier migration file.
fn infer_policy_columns_into_table(
    expr: &Expr,
    table_short: &str,
    cols: &mut BTreeMap<String, ColumnMeta>,
) {
    let register =
        |col_raw: &str, hint: Option<ColScalarKind>, map: &mut BTreeMap<String, ColumnMeta>| {
            let cname = col_raw.to_ascii_lowercase();
            if matches!(
                cname.as_str(),
                "current_user"
                    | "current_role"
                    | "session_user"
                    | "current_timestamp"
                    | "current_date"
                    | "current_time"
                    | "localtime"
                    | "localtimestamp"
                    | "true"
                    | "false"
                    | "null"
            ) {
                return;
            }
            let default_kind = if matches!(
                cname.as_str(),
                "is_public" | "public" | "published" | "is_published"
            ) {
                ColScalarKind::Bool
            } else {
                hint.unwrap_or(ColScalarKind::Uuid)
            };
            map.entry(cname.clone()).or_insert(ColumnMeta {
                name: cname,
                kind: default_kind,
                not_null: true,
            });
        };

    match expr {
        Expr::Identifier(id) => register(&id.value, None, cols),
        Expr::CompoundIdentifier(parts) if parts.len() >= 2 => {
            let qual = parts[parts.len() - 2].value.to_ascii_lowercase();
            let col = &parts.last().unwrap().value;
            if qual == table_short {
                register(col, None, cols);
            }
        }
        Expr::BinaryOp { left, op, right } => {
            let hint_for_other = |side: &Expr| -> Option<ColScalarKind> {
                match side {
                    Expr::Value(v) => match &v.value {
                        Value::Boolean(_) => Some(ColScalarKind::Bool),
                        Value::Number(_, _) => Some(ColScalarKind::Int),
                        Value::SingleQuotedString(_) | Value::DollarQuotedString(_) => {
                            Some(ColScalarKind::Text)
                        }
                        _ => None,
                    },
                    _ => None,
                }
            };
            let arith_or_ord = matches!(
                op,
                BinaryOperator::Lt
                    | BinaryOperator::LtEq
                    | BinaryOperator::Gt
                    | BinaryOperator::GtEq
                    | BinaryOperator::Plus
                    | BinaryOperator::Minus
                    | BinaryOperator::Multiply
            );
            let lh = if arith_or_ord {
                Some(ColScalarKind::Int)
            } else {
                hint_for_other(right)
            };
            let rh = if arith_or_ord {
                Some(ColScalarKind::Int)
            } else {
                hint_for_other(left)
            };
            if let Expr::Identifier(id) = left.as_ref() {
                register(&id.value, lh, cols);
            } else {
                infer_policy_columns_into_table(left, table_short, cols);
            }
            if let Expr::Identifier(id) = right.as_ref() {
                register(&id.value, rh, cols);
            } else {
                infer_policy_columns_into_table(right, table_short, cols);
            }
        }
        Expr::Nested(e)
        | Expr::UnaryOp { expr: e, .. }
        | Expr::IsNull(e)
        | Expr::IsNotNull(e)
        | Expr::IsTrue(e)
        | Expr::IsNotTrue(e)
        | Expr::IsFalse(e)
        | Expr::IsNotFalse(e)
        | Expr::Cast { expr: e, .. } => {
            // Note: if `COALESCE(col, ...)` or `col IS NULL` appears on an implicit stub, mark column nullable!
            if matches!(expr, Expr::IsNull(_) | Expr::IsNotNull(_)) {
                if let Expr::Identifier(id) = e.as_ref() {
                    let cname = id.value.to_ascii_lowercase();
                    register(&cname, None, cols);
                    if let Some(cm) = cols.get_mut(&cname) {
                        cm.not_null = false;
                    }
                    return;
                }
            }
            infer_policy_columns_into_table(e, table_short, cols);
        }
        Expr::IsDistinctFrom(a, b) | Expr::IsNotDistinctFrom(a, b) => {
            infer_policy_columns_into_table(a, table_short, cols);
            infer_policy_columns_into_table(b, table_short, cols);
            for side in [a.as_ref(), b.as_ref()] {
                if let Expr::Identifier(id) = side {
                    if let Some(cm) = cols.get_mut(&id.value.to_ascii_lowercase()) {
                        cm.not_null = false;
                    }
                }
            }
        }
        Expr::Function(f) => {
            let fname = f.name.to_string().to_ascii_lowercase();
            if let sqlparser::ast::FunctionArguments::List(al) = &f.args {
                for (idx, a) in al.args.iter().enumerate() {
                    if let sqlparser::ast::FunctionArg::Unnamed(
                        sqlparser::ast::FunctionArgExpr::Expr(ae),
                    ) = a
                    {
                        infer_policy_columns_into_table(ae, table_short, cols);
                        if fname == "coalesce" && idx == 0 {
                            if let Expr::Identifier(id) = ae {
                                if let Some(cm) = cols.get_mut(&id.value.to_ascii_lowercase()) {
                                    cm.not_null = false;
                                }
                            }
                        }
                    }
                }
            }
        }
        Expr::Exists { subquery, .. } | Expr::Subquery(subquery) => {
            // Only extract outer-table qualified references `table_short.col` inside subqueries
            if let SetExpr::Select(sel) = subquery.body.as_ref() {
                if let Some(w) = &sel.selection {
                    infer_qualified_only(w, table_short, cols);
                }
            }
        }
        Expr::In {
            expr: e, target, ..
        } => {
            infer_policy_columns_into_table(e, table_short, cols);
            if let sqlparser::ast::InTarget::List(list) = target {
                for item in list {
                    infer_policy_columns_into_table(item, table_short, cols);
                }
            }
        }
        Expr::AnyOp { left, right, .. } => {
            infer_policy_columns_into_table(left, table_short, cols);
            infer_policy_columns_into_table(right, table_short, cols);
        }
        _ => {}
    }
}

fn infer_qualified_only(expr: &Expr, table_short: &str, cols: &mut BTreeMap<String, ColumnMeta>) {
    match expr {
        Expr::CompoundIdentifier(parts) if parts.len() >= 2 => {
            let qual = parts[parts.len() - 2].value.to_ascii_lowercase();
            let cname = parts.last().unwrap().value.to_ascii_lowercase();
            if qual == table_short {
                cols.entry(cname.clone()).or_insert(ColumnMeta {
                    name: cname,
                    kind: ColScalarKind::Uuid,
                    not_null: true,
                });
            }
        }
        Expr::BinaryOp { left, right, .. } => {
            infer_qualified_only(left, table_short, cols);
            infer_qualified_only(right, table_short, cols);
        }
        Expr::Nested(e) | Expr::UnaryOp { expr: e, .. } => {
            infer_qualified_only(e, table_short, cols)
        }
        _ => {}
    }
}

/// Rewrites PostgreSQL array literal casts `'{a,b}'::text[]` inside `ANY(...)` into
/// `ARRAY['a','b']` so `sqlparser` exposes the literal list cleanly as `Expr::Array`.
pub fn rewrite_pg_brace_array_literals(sql: &str) -> String {
    let mut out = String::with_capacity(sql.len());
    let mut rest = sql;
    while let Some(idx) = rest.find("'{") {
        out.push_str(&rest[..idx]);
        let after_open = &rest[idx + 2..];
        if let Some(close_brace) = after_open.find("}'") {
            let inner = &after_open[..close_brace];
            let tail = &after_open[close_brace + 2..];
            if let Some(after_cast) = tail.strip_prefix("::") {
                // Consume type name + `[]`
                let type_end = after_cast
                    .find(|c: char| {
                        !(c.is_ascii_alphanumeric() || c == '_' || c == '[' || c == ']')
                    })
                    .unwrap_or(after_cast.len());
                let cast_tok = &after_cast[..type_end];
                if cast_tok.ends_with("[]") {
                    let elems: Vec<String> = if inner.trim().is_empty() {
                        Vec::new()
                    } else {
                        inner
                            .split(',')
                            .map(|e| {
                                let clean = e.trim().trim_matches('"').replace('\'', "''");
                                format!("'{clean}'")
                            })
                            .collect()
                    };
                    out.push_str(&format!("ARRAY[{}]", elems.join(", ")));
                    rest = &after_cast[type_end..];
                    continue;
                }
            }
        }
        out.push_str("'{");
        rest = after_open;
    }
    out.push_str(rest);
    out
}

fn looks_rls_or_schema_relevant(sql: &str) -> bool {
    let upper = sql.to_ascii_uppercase();
    [
        "POLICY",
        "ROW LEVEL SECURITY",
        "CREATE TABLE",
        "ALTER TABLE",
        "CREATE VIEW",
        "CREATE OR REPLACE VIEW",
        "CREATE MATERIALIZED VIEW",
        "CREATE FUNCTION",
        "CREATE OR REPLACE FUNCTION",
    ]
    .iter()
    .any(|kw| upper.contains(kw))
}

fn extract_between_ci<'a>(text: &'a str, after_kw: &str, before_kw: &str) -> Option<&'a str> {
    let up = text.to_ascii_uppercase();
    let a = up.find(after_kw)? + after_kw.len();
    let b_rel = up[a..].find(before_kw)?;
    Some(&text[a..a + b_rel])
}

fn parse_pg_create_function(
    raw: &str,
    default_public_exec: bool,
    span: &SourceSpan,
) -> SqlFunctionMeta {
    let up = raw.to_ascii_uppercase();
    let after_fn_idx = up
        .find("FUNCTION ")
        .map(|i| i + "FUNCTION ".len())
        .unwrap_or(0);
    let after_fn = &raw[after_fn_idx..];
    let open_paren = after_fn.find('(').unwrap_or(after_fn.len());
    let raw_name = after_fn[..open_paren].trim();
    let qname = normalize_qualified_name_str(raw_name);
    let short_name = qname.split('.').next_back().unwrap_or(&qname).to_string();

    // Parse parameter names inside `(...)`
    let mut param_names = Vec::new();
    if open_paren < after_fn.len() {
        let mut depth = 0usize;
        let mut close_paren = None;
        for (idx, ch) in after_fn[open_paren..].char_indices() {
            if ch == '(' {
                depth += 1;
            } else if ch == ')' {
                depth -= 1;
                if depth == 0 {
                    close_paren = Some(open_paren + idx);
                    break;
                }
            }
        }
        if let Some(cp) = close_paren {
            let params_str = &after_fn[open_paren + 1..cp];
            if !params_str.trim().is_empty() {
                for (p_idx, part) in params_str.split(',').enumerate() {
                    let tokens: Vec<&str> = part.split_whitespace().collect();
                    // e.g. `p_org_id uuid` or `IN p_org_id uuid` or unnamed `uuid`
                    let pname = match tokens.as_slice() {
                        [] => format!("${}", p_idx + 1),
                        [_only_type] => format!("${}", p_idx + 1),
                        [mode, name, ..]
                            if mode.eq_ignore_ascii_case("IN")
                                || mode.eq_ignore_ascii_case("INOUT") =>
                        {
                            name.trim_matches('"').to_ascii_lowercase()
                        }
                        [name, ..] => name.trim_matches('"').to_ascii_lowercase(),
                    };
                    param_names.push(pname);
                }
            }
        }
    }

    // Header attributes outside body
    let language = extract_language(&up).unwrap_or_else(|| "sql".to_string());
    let security_definer = up.contains("SECURITY DEFINER");
    let has_search_path = up.contains("SET SEARCH_PATH");
    let is_volatile = up.contains("VOLATILE")
        || (!up.contains("IMMUTABLE") && !up.contains("STABLE") && language != "sql");

    let mut sql_body_expr = None;
    let mut referenced_tables = Vec::new();
    if language == "sql" {
        if let Some(body_txt) = extract_function_body(raw) {
            let trimmed_body = body_txt.trim().trim_end_matches(';').trim();
            let normalized_body = rewrite_pg_brace_array_literals(trimmed_body);
            let dialect = PostgreSqlDialect {};
            // Support `SELECT <expr>`, `SELECT ... FROM ...` (wrapped as scalar/EXISTS), or `RETURN <expr>`
            let candidate_sql = if let Some(ret_expr) = normalized_body
                .strip_prefix("RETURN ")
                .or_else(|| normalized_body.strip_prefix("return "))
            {
                format!("SELECT {ret_expr}")
            } else {
                normalized_body
            };
            if let Ok(mut stmts) = Parser::parse_sql(&dialect, &candidate_sql) {
                if stmts.len() == 1 {
                    if let Statement::Query(q) = stmts.remove(0) {
                        collect_query_tables(&q, &mut referenced_tables);
                        if let SetExpr::Select(sel) = q.body.as_ref() {
                            if sel.from.is_empty() && sel.projection.len() == 1 {
                                if let SelectItem::UnnamedExpr(e)
                                | SelectItem::ExprWithAlias { expr: e, .. } = &sel.projection[0]
                                {
                                    sql_body_expr = Some(e.clone());
                                }
                            } else {
                                // `SELECT EXISTS(...)` or `SELECT 1 FROM t WHERE ...` -> lowerable as EXISTS(q)
                                sql_body_expr = Some(Expr::Exists {
                                    subquery: q,
                                    negated: false,
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    SqlFunctionMeta {
        qualified_name: qname,
        short_name,
        param_names,
        language,
        security_definer,
        has_search_path,
        is_volatile,
        public_execute: default_public_exec,
        sql_body_expr,
        referenced_tables,
        span: span.clone(),
    }
}

fn extract_language(up: &str) -> Option<String> {
    let idx = up.find("LANGUAGE ")? + "LANGUAGE ".len();
    let tok = up[idx..]
        .split_whitespace()
        .next()?
        .trim_matches(|c: char| c == '\'' || c == '"' || c == ';');
    Some(tok.to_ascii_lowercase())
}

fn extract_function_body(raw: &str) -> Option<String> {
    // 1. Dollar-quoted body `$tag$ ... $tag$`
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'$' {
            // Check tag
            let rest = &raw[i..];
            if let Some(second_dollar) = rest[1..].find('$') {
                let tag_end = 1 + second_dollar + 1;
                let tag = &rest[..tag_end];
                if tag == "$$"
                    || tag[1..tag.len() - 1]
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_')
                {
                    let body_start = i + tag_end;
                    if let Some(close_rel) = raw[body_start..].find(tag) {
                        return Some(raw[body_start..body_start + close_rel].to_string());
                    }
                }
            }
        }
        i += 1;
    }

    // 2. Single-quoted `AS 'SELECT ...'`
    let up = raw.to_ascii_uppercase();
    if let Some(as_idx) = up.find(" AS '") {
        let start = as_idx + " AS '".len();
        if let Some(end_rel) = raw[start..].rfind('\'') {
            return Some(raw[start..start + end_rel].replace("''", "'"));
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replays_pg_dump_array_literals_default_privileges_and_revoke_function() {
        let sql = r#"
ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;

CREATE TABLE public.projects (
    id uuid PRIMARY KEY,
    org_id uuid NOT NULL,
    tier text
);
ALTER TABLE public.projects ENABLE ROW LEVEL SECURITY;

CREATE OR REPLACE FUNCTION public.is_org_member(p_org uuid)
RETURNS boolean
LANGUAGE sql
SECURITY DEFINER
SET search_path = ''
AS $$
  SELECT p_org IS NOT NULL;
$$;

REVOKE ALL ON FUNCTION public.is_org_member(uuid) FROM PUBLIC;

CREATE POLICY tier_filter ON public.projects
    FOR SELECT
    TO authenticated
    USING (tier = ANY ('{pro,enterprise}'::text[]) AND public.is_org_member(org_id));
"#;
        let mut state = RlsSchemaState::new();
        state.replay_sql_file("001.sql", sql);
        assert!(
            state.replay_findings.is_empty(),
            "{:?}",
            state.replay_findings
        );
        let tbl = state.tables.get("public.projects").unwrap();
        assert!(tbl.rls_enabled);
        assert!(tbl.columns.get("org_id").unwrap().not_null);
        assert_eq!(tbl.policies.len(), 1);
        let func = state.functions.get("public.is_org_member").unwrap();
        assert!(func.security_definer);
        assert!(func.has_search_path);
        assert!(!func.public_execute);
        assert!(func.sql_body_expr.is_some());
    }
}
