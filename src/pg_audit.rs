//! Read-only PostgreSQL privilege, column exposure, RLS, policy hygiene, and bypass-vector auditor.
//! Connects strictly with `default_transaction_read_only=on`, never modifies database state,
//! never reads customer row data, supports YAML/JSON exception policies and baseline regression
//! diffs, and emits reviewable hardening SQL drafts (`--emit-sql`).
use crate::config::{GuardError, read_bounded, sql_id};
use clap::{Args, ValueEnum};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};
use tokio_postgres::{Config, NoTls, error::SqlState};
use tokio_util::sync::CancellationToken;

const MAX_POLICY_BYTES: usize = 512 * 1024;
const MAX_BASELINE_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum AuditFormat {
    Markdown,
    Json,
}

#[derive(Debug, Args)]
pub struct AuditArgs {
    /// Environment variable containing the PostgreSQL DSN (recommended: avoids passwords on argv).
    #[arg(long, conflicts_with = "socket_dir")]
    pub dsn_env: Option<String>,
    /// Unix socket directory of the target PostgreSQL cluster.
    #[arg(long, conflicts_with = "dsn_env")]
    pub socket_dir: Option<PathBuf>,
    #[arg(long, default_value_t = 5432)]
    pub port: u16,
    #[arg(long, default_value = "postgres")]
    pub database: String,
    #[arg(long, default_value = "postgres")]
    pub user: String,
    /// Application DB role(s) to audit. When omitted, uses policy or all non-system login roles.
    #[arg(long = "app-role")]
    pub app_roles: Vec<String>,
    /// Target schema(s). When omitted, uses policy or all non-system user schemas.
    #[arg(long = "schema")]
    pub schemas: Vec<String>,
    /// Optional YAML/JSON audit policy defining roles, schemas, and documented exemptions.
    #[arg(long)]
    pub policy: Option<PathBuf>,
    /// Optional previous `audit.json` baseline; exit code fails only on NEW regressions.
    #[arg(long)]
    pub baseline: Option<PathBuf>,
    /// Optional output directory where `audit.json` and `audit.md` are written.
    #[arg(long)]
    pub out: Option<PathBuf>,
    /// Optional path to write a reviewable transactional hardening SQL draft (never auto-applied).
    #[arg(long)]
    pub emit_sql: Option<PathBuf>,
    #[arg(long, value_enum, default_value_t = AuditFormat::Markdown)]
    pub format: AuditFormat,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Exemption {
    #[serde(alias = "column", alias = "view", alias = "function")]
    pub table: String,
    pub reason: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditPolicy {
    pub schema_version: u32,
    #[serde(default)]
    pub app_roles: Vec<String>,
    #[serde(default)]
    pub schemas: Vec<String>,
    #[serde(default)]
    pub exempt_rls_tables: Vec<Exemption>,
    #[serde(default)]
    pub exempt_delete_tables: Vec<Exemption>,
    #[serde(default)]
    pub exempt_views: Vec<Exemption>,
    #[serde(default)]
    pub exempt_security_definer_functions: Vec<Exemption>,
    #[serde(default)]
    pub exempt_sensitive_columns: Vec<Exemption>,
    #[serde(default)]
    pub extra_sensitive_patterns: Vec<String>,
}

impl Default for AuditPolicy {
    fn default() -> Self {
        Self {
            schema_version: 1,
            app_roles: vec![],
            schemas: vec![],
            exempt_rls_tables: vec![],
            exempt_delete_tables: vec![],
            exempt_views: vec![],
            exempt_security_definer_functions: vec![],
            exempt_sensitive_columns: vec![],
            extra_sensitive_patterns: vec![],
        }
    }
}

pub fn load_policy(path: &Path) -> Result<AuditPolicy, GuardError> {
    let bytes = read_bounded(path, MAX_POLICY_BYTES)?;
    let policy: AuditPolicy = if path
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("json"))
    {
        serde_json::from_slice(&bytes).map_err(|_| GuardError::ConfigInvalid)?
    } else {
        let mut budget = serde_saphyr::Budget::default();
        budget.max_reader_input_bytes = Some(MAX_POLICY_BYTES);
        budget.max_depth = 16;
        budget.max_nodes = 10_000;
        budget.max_events = 20_000;
        budget.max_total_scalar_bytes = MAX_POLICY_BYTES;
        budget.max_aliases = 0;
        budget.max_anchors = 0;
        budget.max_documents = 1;
        budget.max_merge_keys = 0;
        let mut options = serde_saphyr::Options::default();
        options.budget = Some(budget);
        serde_saphyr::from_slice_with_options(&bytes, options)
            .map_err(|_| GuardError::ConfigInvalid)?
    };
    if policy.schema_version != 1 {
        return Err(GuardError::ConfigInvalid);
    }
    for list in [
        &policy.exempt_rls_tables,
        &policy.exempt_delete_tables,
        &policy.exempt_views,
        &policy.exempt_security_definer_functions,
        &policy.exempt_sensitive_columns,
    ] {
        if list
            .iter()
            .any(|e| e.table.trim().is_empty() || e.reason.trim().is_empty())
        {
            return Err(GuardError::ConfigInvalid);
        }
    }
    Ok(policy)
}

fn find_exemption<'a>(list: &'a [Exemption], target: &str) -> Option<&'a str> {
    list.iter()
        .find(|e| e.table == target)
        .map(|e| e.reason.as_str())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Pass,
    Fail,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    High,
    Medium,
    Low,
    Info,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub check_id: String,
    pub status: CheckStatus,
    pub severity: Severity,
    pub target: String,
    pub summary: String,
    pub evidence: String,
    pub remediation_sql: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditDiff {
    pub new_failures: Vec<String>,
    pub new_unknowns: Vec<String>,
    pub known_failures: Vec<String>,
    pub known_unknowns: Vec<String>,
    pub resolved_failures: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditReport {
    pub generated_at: u64,
    pub database: String,
    pub postgres_version: String,
    pub audited_roles: Vec<String>,
    pub audited_schemas: Vec<String>,
    pub verdict: CheckStatus,
    pub pass_count: usize,
    pub fail_count: usize,
    pub unknown_count: usize,
    pub findings: Vec<Finding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff: Option<AuditDiff>,
}

impl AuditReport {
    /// Exit code: 0 = pass (or no regressions when baseline is attached),
    /// 1 = fail (or new failure regression), 3 = unknown (or new unknown regression).
    pub fn exit_code(&self) -> i32 {
        if let Some(diff) = &self.diff {
            if !diff.new_failures.is_empty() {
                1
            } else if !diff.new_unknowns.is_empty() {
                3
            } else {
                0
            }
        } else {
            match self.verdict {
                CheckStatus::Pass => 0,
                CheckStatus::Fail => 1,
                CheckStatus::Unknown => 3,
            }
        }
    }
}

pub fn load_baseline(path: &Path) -> Result<AuditReport, GuardError> {
    let bytes = read_bounded(path, MAX_BASELINE_BYTES)?;
    serde_json::from_slice(&bytes).map_err(|_| GuardError::ConfigInvalid)
}

fn finding_key(f: &Finding) -> String {
    format!("{}::{}", f.check_id, f.target)
}

pub fn compute_diff(current: &[Finding], baseline: &AuditReport) -> AuditDiff {
    let mut base_fail = BTreeSet::new();
    let mut base_unknown = BTreeSet::new();
    for f in &baseline.findings {
        match f.status {
            CheckStatus::Fail => {
                base_fail.insert(finding_key(f));
            }
            CheckStatus::Unknown => {
                base_unknown.insert(finding_key(f));
            }
            CheckStatus::Pass => {}
        }
    }
    let mut cur_fail = BTreeSet::new();
    let mut cur_unknown = BTreeSet::new();
    for f in current {
        match f.status {
            CheckStatus::Fail => {
                cur_fail.insert(finding_key(f));
            }
            CheckStatus::Unknown => {
                cur_unknown.insert(finding_key(f));
            }
            CheckStatus::Pass => {}
        }
    }
    AuditDiff {
        new_failures: cur_fail.difference(&base_fail).cloned().collect(),
        new_unknowns: cur_unknown.difference(&base_unknown).cloned().collect(),
        known_failures: cur_fail.intersection(&base_fail).cloned().collect(),
        known_unknowns: cur_unknown.intersection(&base_unknown).cloned().collect(),
        resolved_failures: base_fail.difference(&cur_fail).cloned().collect(),
    }
}

fn sql_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

fn is_sensitive_column_name(col: &str, extra_patterns: &[String]) -> bool {
    let lower = col.to_ascii_lowercase();
    const DEFAULTS: [&str; 12] = [
        "password", "passwd", "secret", "token", "api_key", "ssn", "email", "phone", "card",
        "credit", "address", "birth",
    ];
    DEFAULTS.iter().any(|p| lower.contains(p))
        || extra_patterns
            .iter()
            .filter(|p| !p.trim().is_empty())
            .any(|p| lower.contains(&p.to_ascii_lowercase()))
}

pub fn aggregate_verdict(findings: &[Finding]) -> (CheckStatus, usize, usize, usize) {
    let pass = findings
        .iter()
        .filter(|f| f.status == CheckStatus::Pass)
        .count();
    let fail = findings
        .iter()
        .filter(|f| f.status == CheckStatus::Fail)
        .count();
    let unknown = findings
        .iter()
        .filter(|f| f.status == CheckStatus::Unknown)
        .count();
    let verdict = if fail > 0 {
        CheckStatus::Fail
    } else if unknown > 0 || findings.is_empty() {
        CheckStatus::Unknown
    } else {
        CheckStatus::Pass
    };
    (verdict, pass, fail, unknown)
}

fn record_query_err(findings: &mut Vec<Finding>, check_id: &str, err: &tokio_postgres::Error) {
    let code = err
        .as_db_error()
        .map(|e| e.code().code().to_owned())
        .unwrap_or_else(|| "query_error".to_owned());
    let detail = if err
        .as_db_error()
        .is_some_and(|e| e.code() == &SqlState::INSUFFICIENT_PRIVILEGE)
    {
        "insufficient privilege to inspect catalog"
    } else {
        "catalog query failed"
    };
    findings.push(Finding {
        check_id: check_id.to_owned(),
        status: CheckStatus::Unknown,
        severity: Severity::Medium,
        target: "catalog".to_owned(),
        summary: detail.to_owned(),
        evidence: format!("sqlstate={code}"),
        remediation_sql: None,
    });
}

pub fn emit_hardening_sql(report: &AuditReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "-- Veil DB Guard hardening SQL draft\n-- Database: {} (PostgreSQL {})\n-- Generated at unix epoch: {}\n-- REVIEW EVERY STATEMENT BEFORE APPLYING. Never applied automatically.\n\nBEGIN;\n\n",
        report.database, report.postgres_version, report.generated_at
    ));
    let mut seen = BTreeSet::new();
    let mut count = 0usize;
    for f in &report.findings {
        if f.status != CheckStatus::Fail {
            continue;
        }
        let Some(sql) = &f.remediation_sql else {
            continue;
        };
        if !seen.insert(sql.clone()) {
            continue;
        }
        count += 1;
        out.push_str(&format!(
            "-- [{:?}] {} | {}\n{}\n\n",
            f.severity, f.check_id, f.target, sql
        ));
    }
    if count == 0 {
        out.push_str("-- No failing findings with remediation drafts.\n\n");
    }
    out.push_str("-- Change COMMIT to ROLLBACK for dry-run verification.\nCOMMIT;\n");
    out
}

pub fn render_markdown(report: &AuditReport) -> String {
    let mut out = String::new();
    let badge = if let Some(diff) = &report.diff {
        if !diff.new_failures.is_empty() {
            "REGRESSION (FAIL)"
        } else if !diff.new_unknowns.is_empty() {
            "REGRESSION (UNKNOWN)"
        } else {
            "NO REGRESSION (PASS)"
        }
    } else {
        match report.verdict {
            CheckStatus::Pass => "PASS",
            CheckStatus::Fail => "FAIL",
            CheckStatus::Unknown => "UNKNOWN",
        }
    };
    out.push_str(&format!("# Veil DB Guard — PostgreSQL Audit ({badge})\n\n"));
    out.push_str(&format!(
        "- Database: `{}` (PostgreSQL `{}`)\n- Audited roles: {}\n- Audited schemas: {}\n- Summary: **{} pass / {} fail / {} unknown**\n- Mode: read-only (`default_transaction_read_only=on`, metadata only, no row data read)\n\n",
        report.database,
        report.postgres_version,
        if report.audited_roles.is_empty() {
            "(none)".to_owned()
        } else {
            report
                .audited_roles
                .iter()
                .map(|r| format!("`{r}`"))
                .collect::<Vec<_>>()
                .join(", ")
        },
        if report.audited_schemas.is_empty() {
            "(none)".to_owned()
        } else {
            report
                .audited_schemas
                .iter()
                .map(|s| format!("`{s}`"))
                .collect::<Vec<_>>()
                .join(", ")
        },
        report.pass_count,
        report.fail_count,
        report.unknown_count,
    ));
    if let Some(diff) = &report.diff {
        out.push_str("## Baseline Regression Diff\n\n");
        out.push_str(&format!(
            "- New failures: **{}**\n- New unknowns: **{}**\n- Known (baselined) failures: {}\n- Known unknowns: {}\n- Resolved failures: {}\n\n",
            diff.new_failures.len(),
            diff.new_unknowns.len(),
            diff.known_failures.len(),
            diff.known_unknowns.len(),
            diff.resolved_failures.len(),
        ));
        if !diff.new_failures.is_empty() {
            out.push_str("### New Failures\n");
            for k in &diff.new_failures {
                out.push_str(&format!("- `{k}`\n"));
            }
            out.push('\n');
        }
        if !diff.resolved_failures.is_empty() {
            out.push_str("### Resolved Failures\n");
            for k in &diff.resolved_failures {
                out.push_str(&format!("- `{k}`\n"));
            }
            out.push('\n');
        }
    }
    out.push_str("| Status | Severity | Check | Target | Summary |\n");
    out.push_str("| --- | --- | --- | --- | --- |\n");
    for f in &report.findings {
        let st = match f.status {
            CheckStatus::Pass => "PASS",
            CheckStatus::Fail => "FAIL",
            CheckStatus::Unknown => "UNKNOWN",
        };
        let sev = match f.severity {
            Severity::High => "HIGH",
            Severity::Medium => "MEDIUM",
            Severity::Low => "LOW",
            Severity::Info => "INFO",
        };
        out.push_str(&format!(
            "| {st} | {sev} | `{}` | `{}` | {} ({}) |\n",
            f.check_id, f.target, f.summary, f.evidence
        ));
    }
    let drafts: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|f| f.status == CheckStatus::Fail && f.remediation_sql.is_some())
        .collect();
    if !drafts.is_empty() {
        out.push_str("\n## Remediation SQL Drafts (review before applying)\n\n```sql\n");
        for f in drafts {
            out.push_str(&format!(
                "-- [{}] {} on {}\n{}\n\n",
                f.check_id,
                f.summary,
                f.target,
                f.remediation_sql.as_deref().unwrap_or("")
            ));
        }
        out.push_str("```\n");
    }
    out
}

pub struct AuditRequest<'a> {
    pub app_roles: &'a [String],
    pub schemas: &'a [String],
    pub policy: &'a AuditPolicy,
    pub baseline: Option<&'a AuditReport>,
}

/// Runs all read-only metadata checks on an already connected PostgreSQL client.
pub async fn run_audit(cfg: &Config, req: &AuditRequest<'_>) -> Result<AuditReport, String> {
    let mut ro_cfg = cfg.clone();
    ro_cfg.options("-c default_transaction_read_only=on");
    let (client, connection) = ro_cfg
        .connect(NoTls)
        .await
        .map_err(|e| format!("connect_failed:{e}"))?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let version: String = client
        .query_one("SHOW server_version", &[])
        .await
        .map_err(|e| format!("version_failed:{e}"))?
        .get(0);
    let db_name: String = client
        .query_one("SELECT current_database()::text", &[])
        .await
        .map_err(|e| format!("db_name_failed:{e}"))?
        .get(0);

    let roles: Vec<String> = if !req.app_roles.is_empty() {
        req.app_roles.to_vec()
    } else if !req.policy.app_roles.is_empty() {
        req.policy.app_roles.clone()
    } else {
        client
            .query(
                "SELECT rolname::text FROM pg_catalog.pg_roles
                 WHERE rolcanlogin AND rolname NOT LIKE 'pg_%' AND rolname <> 'postgres'
                 ORDER BY rolname LIMIT 64",
                &[],
            )
            .await
            .map_err(|e| format!("roles_query:{e}"))?
            .into_iter()
            .map(|r| r.get(0))
            .collect()
    };

    let schemas: Vec<String> = if !req.schemas.is_empty() {
        req.schemas.to_vec()
    } else if !req.policy.schemas.is_empty() {
        req.policy.schemas.clone()
    } else {
        client
            .query(
                "SELECT nspname::text FROM pg_catalog.pg_namespace
                 WHERE nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast')
                   AND nspname NOT LIKE 'pg_temp_%'
                   AND nspname NOT LIKE 'pg_toast_temp_%'
                 ORDER BY nspname LIMIT 64",
                &[],
            )
            .await
            .map_err(|e| format!("schemas_query:{e}"))?
            .into_iter()
            .map(|r| r.get(0))
            .collect()
    };

    let schema_refs: Vec<&str> = schemas.iter().map(String::as_str).collect();
    let mut findings = Vec::new();

    // 1. Role elevated attributes (direct and inherited)
    for role in &roles {
        match client
            .query_opt(
                "WITH RECURSIVE m(oid) AS (
                   SELECT oid FROM pg_catalog.pg_roles WHERE rolname = $1
                   UNION
                   SELECT am.roleid FROM pg_catalog.pg_auth_members am JOIN m ON am.member = m.oid
                 )
                 SELECT
                   bool_or(r.rolsuper),
                   bool_or(r.rolbypassrls),
                   bool_or(r.rolcreaterole),
                   bool_or(r.rolcreatedb),
                   bool_or(r.rolreplication)
                 FROM m JOIN pg_catalog.pg_roles r ON r.oid = m.oid",
                &[role],
            )
            .await
        {
            Ok(Some(row)) => {
                let flags = [
                    ("SUPERUSER", row.get::<_, bool>(0)),
                    ("BYPASSRLS", row.get::<_, bool>(1)),
                    ("CREATEROLE", row.get::<_, bool>(2)),
                    ("CREATEDB", row.get::<_, bool>(3)),
                    ("REPLICATION", row.get::<_, bool>(4)),
                ];
                let active: Vec<&str> = flags
                    .iter()
                    .filter_map(|(k, v)| if *v { Some(*k) } else { None })
                    .collect();
                if active.is_empty() {
                    findings.push(Finding {
                        check_id: "role_elevated_attrs".to_owned(),
                        status: CheckStatus::Pass,
                        severity: Severity::Info,
                        target: role.clone(),
                        summary: "no elevated direct or inherited role attributes".to_owned(),
                        evidence: "super/bypassrls/createrole/createdb/replication=false"
                            .to_owned(),
                        remediation_sql: None,
                    });
                } else {
                    findings.push(Finding {
                        check_id: "role_elevated_attrs".to_owned(),
                        status: CheckStatus::Fail,
                        severity: Severity::High,
                        target: role.clone(),
                        summary: "role has or inherits elevated privileges (bypasses RLS if SUPERUSER/BYPASSRLS)".to_owned(),
                        evidence: active.join(","),
                        remediation_sql: Some(format!(
                            "ALTER ROLE {} NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION;",
                            sql_ident(role)
                        )),
                    });
                }
            }
            Ok(None) => findings.push(Finding {
                check_id: "role_elevated_attrs".to_owned(),
                status: CheckStatus::Unknown,
                severity: Severity::Medium,
                target: role.clone(),
                summary: "role not found in pg_roles".to_owned(),
                evidence: "missing".to_owned(),
                remediation_sql: None,
            }),
            Err(e) => record_query_err(&mut findings, "role_elevated_attrs", &e),
        }
    }

    // 2. PUBLIC CREATE on audited schemas
    match client
        .query(
            "SELECT nspname::text
             FROM pg_catalog.pg_namespace
             WHERE nspname = ANY($1) AND pg_catalog.has_schema_privilege('public', oid, 'CREATE')
             ORDER BY nspname LIMIT 64",
            &[&schema_refs],
        )
        .await
    {
        Ok(rows) if rows.is_empty() => findings.push(Finding {
            check_id: "public_schema_create".to_owned(),
            status: CheckStatus::Pass,
            severity: Severity::Info,
            target: "schemas".to_owned(),
            summary: "PUBLIC does not hold CREATE on audited schemas".to_owned(),
            evidence: "matches=0".to_owned(),
            remediation_sql: None,
        }),
        Ok(rows) => {
            for row in rows {
                let s: String = row.get(0);
                findings.push(Finding {
                    check_id: "public_schema_create".to_owned(),
                    status: CheckStatus::Fail,
                    severity: Severity::High,
                    target: s.clone(),
                    summary: "PUBLIC holds CREATE privilege on schema".to_owned(),
                    evidence: format!("has_schema_privilege(public,{s},CREATE)=true"),
                    remediation_sql: Some(format!(
                        "REVOKE CREATE ON SCHEMA {} FROM PUBLIC;",
                        sql_ident(&s)
                    )),
                });
            }
        }
        Err(e) => record_query_err(&mut findings, "public_schema_create", &e),
    }

    // 3. User tables: ownership, RLS, FORCE RLS, policy presence
    match client
        .query(
            "SELECT n.nspname::text, c.relname::text, pg_get_userbyid(c.relowner)::text,
                    c.relrowsecurity, c.relforcerowsecurity,
                    (SELECT count(*) FROM pg_catalog.pg_policy p WHERE p.polrelid = c.oid)
             FROM pg_catalog.pg_class c
             JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
             WHERE c.relkind IN ('r', 'p') AND n.nspname = ANY($1)
             ORDER BY n.nspname, c.relname LIMIT 500",
            &[&schema_refs],
        )
        .await
    {
        Ok(rows) => {
            let mut rls_issues = 0usize;
            for row in &rows {
                let schema: String = row.get(0);
                let table: String = row.get(1);
                let owner: String = row.get(2);
                let rls: bool = row.get(3);
                let force: bool = row.get(4);
                let policies: i64 = row.get(5);
                let fqn = format!("{schema}.{table}");
                let qfqn = format!("{}.{}", sql_ident(&schema), sql_ident(&table));
                if roles.contains(&owner) {
                    rls_issues += 1;
                    findings.push(Finding {
                        check_id: "table_ownership".to_owned(),
                        status: CheckStatus::Fail,
                        severity: Severity::High,
                        target: fqn.clone(),
                        summary: format!(
                            "table is owned by app role `{owner}` (bypasses RLS unless FORCE)"
                        ),
                        evidence: format!("owner={owner}, force_rls={force}"),
                        remediation_sql: Some(format!(
                            "ALTER TABLE {qfqn} OWNER TO <migration_owner_role>;"
                        )),
                    });
                }
                if let Some(reason) = find_exemption(&req.policy.exempt_rls_tables, &fqn) {
                    findings.push(Finding {
                        check_id: "rls_coverage".to_owned(),
                        status: CheckStatus::Pass,
                        severity: Severity::Info,
                        target: fqn,
                        summary: format!("RLS exempted by policy: {reason}"),
                        evidence: format!("relrowsecurity={rls}, force={force}"),
                        remediation_sql: None,
                    });
                    continue;
                }
                if !rls {
                    rls_issues += 1;
                    findings.push(Finding {
                        check_id: "rls_disabled".to_owned(),
                        status: CheckStatus::Fail,
                        severity: Severity::Medium,
                        target: fqn,
                        summary: "row level security is disabled".to_owned(),
                        evidence: "relrowsecurity=false".to_owned(),
                        remediation_sql: Some(format!(
                            "ALTER TABLE {qfqn} ENABLE ROW LEVEL SECURITY;\nALTER TABLE {qfqn} FORCE ROW LEVEL SECURITY;"
                        )),
                    });
                } else if !force {
                    rls_issues += 1;
                    findings.push(Finding {
                        check_id: "rls_not_forced".to_owned(),
                        status: CheckStatus::Fail,
                        severity: Severity::Medium,
                        target: fqn,
                        summary: "RLS enabled without FORCE (table owner bypasses policies)"
                            .to_owned(),
                        evidence: "relrowsecurity=true, relforcerowsecurity=false".to_owned(),
                        remediation_sql: Some(format!(
                            "ALTER TABLE {qfqn} FORCE ROW LEVEL SECURITY;"
                        )),
                    });
                } else if policies == 0 {
                    rls_issues += 1;
                    findings.push(Finding {
                        check_id: "rls_no_policies".to_owned(),
                        status: CheckStatus::Fail,
                        severity: Severity::Low,
                        target: fqn,
                        summary:
                            "RLS enabled with 0 policies (implicit deny-all for non-bypass roles)"
                                .to_owned(),
                        evidence: "policies=0".to_owned(),
                        remediation_sql: Some(format!(
                            "-- Verify intent or add least-privilege policy on {qfqn}"
                        )),
                    });
                }
            }
            if rls_issues == 0 && !rows.is_empty() {
                findings.push(Finding {
                    check_id: "rls_coverage".to_owned(),
                    status: CheckStatus::Pass,
                    severity: Severity::Info,
                    target: format!("{} tables", rows.len()),
                    summary: "all non-exempt tables have ENABLE + FORCE RLS and policies"
                        .to_owned(),
                    evidence: format!("tables={}", rows.len()),
                    remediation_sql: None,
                });
            }
        }
        Err(e) => record_query_err(&mut findings, "rls_coverage", &e),
    }

    // 4. Policy checks: permissive USING(true)/WITH CHECK(true) AND current_setting GUC hygiene
    match client
        .query(
            "SELECT schemaname::text, tablename::text, policyname::text, permissive::text,
                    cmd::text, coalesce(qual, '')::text, coalesce(with_check, '')::text
             FROM pg_catalog.pg_policies
             WHERE schemaname = ANY($1)
             ORDER BY schemaname, tablename, policyname LIMIT 500",
            &[&schema_refs],
        )
        .await
    {
        Ok(rows) => {
            let mut perm_true = 0usize;
            let mut guc_risk = 0usize;
            for row in rows {
                let s: String = row.get(0);
                let t: String = row.get(1);
                let p: String = row.get(2);
                let permissive: String = row.get(3);
                let cmd: String = row.get(4);
                let qual: String = row.get(5);
                let wc: String = row.get(6);
                let target = format!("{s}.{t} ({p})");
                if permissive == "PERMISSIVE" && (qual.trim() == "true" || wc.trim() == "true") {
                    perm_true += 1;
                    findings.push(Finding {
                        check_id: "rls_permissive_true".to_owned(),
                        status: CheckStatus::Fail,
                        severity: Severity::High,
                        target: target.clone(),
                        summary: format!("permissive policy allows all rows for {cmd}"),
                        evidence: format!("qual='{qual}', with_check='{wc}'"),
                        remediation_sql: Some(format!(
                            "-- Tighten policy {} on {}.{} with tenant/owner predicate",
                            sql_ident(&p),
                            sql_ident(&s),
                            sql_ident(&t)
                        )),
                    });
                }
                let expr_lower = format!("{qual} {wc}").to_ascii_lowercase();
                if expr_lower.contains("current_setting(") {
                    let missing_nullif =
                        expr_lower.contains(", true)") && !expr_lower.contains("nullif(");
                    let throws_when_unset = expr_lower.contains(", false)");
                    if missing_nullif || throws_when_unset {
                        guc_risk += 1;
                        let reason = if throws_when_unset {
                            "current_setting(..., false) errors when GUC is unset instead of failing closed to 0 rows"
                        } else {
                            "current_setting(..., true) without NULLIF(..., '') risks empty-string tenant matching"
                        };
                        findings.push(Finding {
                            check_id: "rls_guc_hygiene".to_owned(),
                            status: CheckStatus::Fail,
                            severity: Severity::Low,
                            target,
                            summary: reason.to_owned(),
                            evidence: format!("qual='{qual}'"),
                            remediation_sql: Some(
                                "-- Prefer: tenant_id = NULLIF(current_setting('app.tenant_id', true), '')"
                                    .to_owned(),
                            ),
                        });
                    }
                }
            }
            if perm_true == 0 {
                findings.push(Finding {
                    check_id: "rls_permissive_true".to_owned(),
                    status: CheckStatus::Pass,
                    severity: Severity::Info,
                    target: "pg_policies".to_owned(),
                    summary: "no permissive USING(true)/WITH CHECK(true) policies found".to_owned(),
                    evidence: "matches=0".to_owned(),
                    remediation_sql: None,
                });
            }
            if guc_risk == 0 {
                findings.push(Finding {
                    check_id: "rls_guc_hygiene".to_owned(),
                    status: CheckStatus::Pass,
                    severity: Severity::Info,
                    target: "pg_policies".to_owned(),
                    summary: "no unsafe current_setting() patterns detected in RLS policies"
                        .to_owned(),
                    evidence: "matches=0".to_owned(),
                    remediation_sql: None,
                });
            }
        }
        Err(e) => record_query_err(&mut findings, "rls_permissive_true", &e),
    }

    // 5. Excessive table privileges for PUBLIC and app roles
    match client
        .query(
            "SELECT table_schema::text, table_name::text, grantee::text, privilege_type::text
             FROM information_schema.role_table_grants
             WHERE table_schema = ANY($1)
               AND (grantee = 'PUBLIC' OR grantee = ANY($2))
               AND (grantee = 'PUBLIC' OR privilege_type IN ('TRUNCATE', 'DELETE', 'TRIGGER'))
             ORDER BY table_schema, table_name, grantee, privilege_type LIMIT 500",
            &[&schema_refs, &roles],
        )
        .await
    {
        Ok(rows) => {
            let mut count = 0usize;
            for row in rows {
                let s: String = row.get(0);
                let t: String = row.get(1);
                let grantee: String = row.get(2);
                let priv_t: String = row.get(3);
                let fqn = format!("{s}.{t}");
                let qfqn = format!("{}.{}", sql_ident(&s), sql_ident(&t));
                if priv_t == "DELETE"
                    && grantee != "PUBLIC"
                    && let Some(reason) = find_exemption(&req.policy.exempt_delete_tables, &fqn)
                {
                    findings.push(Finding {
                        check_id: "excessive_table_privileges".to_owned(),
                        status: CheckStatus::Pass,
                        severity: Severity::Info,
                        target: fqn,
                        summary: format!("DELETE exempted for `{grantee}` by policy: {reason}"),
                        evidence: format!("grantee={grantee}, privilege=DELETE"),
                        remediation_sql: None,
                    });
                    continue;
                }
                count += 1;
                let rev = if grantee == "PUBLIC" {
                    format!("REVOKE {priv_t} ON {qfqn} FROM PUBLIC;")
                } else {
                    format!("REVOKE {priv_t} ON {qfqn} FROM {};", sql_ident(&grantee))
                };
                findings.push(Finding {
                    check_id: "excessive_table_privileges".to_owned(),
                    status: CheckStatus::Fail,
                    severity: if grantee == "PUBLIC" || priv_t == "TRUNCATE" {
                        Severity::High
                    } else {
                        Severity::Medium
                    },
                    target: fqn,
                    summary: format!("grantee `{grantee}` holds `{priv_t}`"),
                    evidence: format!("grantee={grantee}, privilege={priv_t}"),
                    remediation_sql: Some(rev),
                });
            }
            if count == 0 {
                findings.push(Finding {
                    check_id: "excessive_table_privileges".to_owned(),
                    status: CheckStatus::Pass,
                    severity: Severity::Info,
                    target: "role_table_grants".to_owned(),
                    summary: "no PUBLIC table grants or unexempted TRUNCATE/DELETE/TRIGGER"
                        .to_owned(),
                    evidence: "matches=0".to_owned(),
                    remediation_sql: None,
                });
            }
        }
        Err(e) => record_query_err(&mut findings, "excessive_table_privileges", &e),
    }

    // 6. Risky pg_default_acl entries (future tables auto-granting PUBLIC or TRUNCATE/DELETE)
    match client
        .query(
            "SELECT coalesce(n.nspname, '<all>')::text,
                    pg_get_userbyid(d.defaclrole)::text,
                    coalesce(gr.rolname, 'PUBLIC')::text,
                    a.privilege_type::text
             FROM pg_catalog.pg_default_acl d
             LEFT JOIN pg_catalog.pg_namespace n ON n.oid = d.defaclnamespace
             CROSS JOIN LATERAL pg_catalog.aclexplode(d.defaclacl) a
             LEFT JOIN pg_catalog.pg_roles gr ON gr.oid = a.grantee
             WHERE d.defaclobjtype = 'r'
               AND (n.nspname IS NULL OR n.nspname = ANY($1))
               AND (a.grantee = 0 OR (gr.rolname = ANY($2) AND a.privilege_type IN ('TRUNCATE', 'DELETE')))
             LIMIT 200",
            &[&schema_refs, &roles],
        )
        .await
    {
        Ok(rows) if rows.is_empty() => findings.push(Finding {
            check_id: "default_privileges_risky".to_owned(),
            status: CheckStatus::Pass,
            severity: Severity::Info,
            target: "pg_default_acl".to_owned(),
            summary: "no risky default table privileges for PUBLIC or audited roles".to_owned(),
            evidence: "matches=0".to_owned(),
            remediation_sql: None,
        }),
        Ok(rows) => {
            for row in rows {
                let s: String = row.get(0);
                let owner: String = row.get(1);
                let grantee: String = row.get(2);
                let priv_t: String = row.get(3);
                let scope = if s == "<all>" {
                    String::new()
                } else {
                    format!(" IN SCHEMA {}", sql_ident(&s))
                };
                findings.push(Finding {
                    check_id: "default_privileges_risky".to_owned(),
                    status: CheckStatus::Fail,
                    severity: if grantee == "PUBLIC" || priv_t == "TRUNCATE" {
                        Severity::High
                    } else {
                        Severity::Medium
                    },
                    target: format!("{s} (creator={owner})"),
                    summary: format!(
                        "default ACL auto-grants `{priv_t}` to `{grantee}` on future tables"
                    ),
                    evidence: format!("grantee={grantee}, privilege={priv_t}"),
                    remediation_sql: Some(format!(
                        "ALTER DEFAULT PRIVILEGES FOR ROLE {}{} REVOKE {priv_t} ON TABLES FROM {};",
                        sql_ident(&owner),
                        scope,
                        if grantee == "PUBLIC" {
                            "PUBLIC".to_owned()
                        } else {
                            sql_ident(&grantee)
                        }
                    )),
                });
            }
        }
        Err(e) => record_query_err(&mut findings, "default_privileges_risky", &e),
    }

    // 7. Views missing security_invoker=true
    match client
        .query(
            "SELECT n.nspname::text, c.relname::text,
                    coalesce(array_to_string(c.reloptions, ','), '')::text
             FROM pg_catalog.pg_class c
             JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
             WHERE c.relkind = 'v' AND n.nspname = ANY($1)
               AND NOT coalesce('security_invoker=true' = ANY(c.reloptions), false)
             ORDER BY n.nspname, c.relname LIMIT 200",
            &[&schema_refs],
        )
        .await
    {
        Ok(rows) => {
            let mut count = 0usize;
            for row in rows {
                let s: String = row.get(0);
                let v: String = row.get(1);
                let opts: String = row.get(2);
                let fqn = format!("{s}.{v}");
                if let Some(reason) = find_exemption(&req.policy.exempt_views, &fqn) {
                    findings.push(Finding {
                        check_id: "view_security_invoker".to_owned(),
                        status: CheckStatus::Pass,
                        severity: Severity::Info,
                        target: fqn,
                        summary: format!("view exempted by policy: {reason}"),
                        evidence: format!("reloptions=[{opts}]"),
                        remediation_sql: None,
                    });
                    continue;
                }
                count += 1;
                findings.push(Finding {
                    check_id: "view_security_invoker".to_owned(),
                    status: CheckStatus::Fail,
                    severity: Severity::Medium,
                    target: fqn,
                    summary: "view runs with owner rights (may bypass caller RLS)".to_owned(),
                    evidence: format!("reloptions=[{opts}]"),
                    remediation_sql: Some(format!(
                        "ALTER VIEW {}.{} SET (security_invoker = true);",
                        sql_ident(&s),
                        sql_ident(&v)
                    )),
                });
            }
            if count == 0 {
                findings.push(Finding {
                    check_id: "view_security_invoker".to_owned(),
                    status: CheckStatus::Pass,
                    severity: Severity::Info,
                    target: "views".to_owned(),
                    summary: "all non-exempt views use security_invoker=true".to_owned(),
                    evidence: "matches=0".to_owned(),
                    remediation_sql: None,
                });
            }
        }
        Err(e) => record_query_err(&mut findings, "view_security_invoker", &e),
    }

    // 8. SECURITY DEFINER functions: check pinned search_path and actual EXECUTE privileges
    match client
        .query(
            "SELECT n.nspname::text, p.proname::text,
                    pg_get_function_identity_arguments(p.oid)::text,
                    pg_get_userbyid(p.proowner)::text,
                    EXISTS (SELECT 1 FROM unnest(coalesce(p.proconfig, ARRAY[]::text[])) cfg WHERE cfg LIKE 'search_path=%'),
                    pg_catalog.has_function_privilege('public', p.oid, 'EXECUTE'),
                    p.oid
             FROM pg_catalog.pg_proc p
             JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
             WHERE p.prosecdef AND n.nspname = ANY($1)
             ORDER BY n.nspname, p.proname LIMIT 200",
            &[&schema_refs],
        )
        .await
    {
        Ok(rows) => {
            let mut flagged = 0usize;
            for row in rows {
                let s: String = row.get(0);
                let f: String = row.get(1);
                let args_sig: String = row.get(2);
                let owner: String = row.get(3);
                let has_search_path: bool = row.get(4);
                let public_exec: bool = row.get(5);
                let foid: u32 = row.get(6);
                let target = format!("{s}.{f}({args_sig})");
                if let Some(reason) =
                    find_exemption(&req.policy.exempt_security_definer_functions, &target)
                {
                    findings.push(Finding {
                        check_id: "security_definer_functions".to_owned(),
                        status: CheckStatus::Pass,
                        severity: Severity::Info,
                        target,
                        summary: format!("SECURITY DEFINER exempted by policy: {reason}"),
                        evidence: format!(
                            "owner={owner}, pinned_search_path={has_search_path}, public_exec={public_exec}"
                        ),
                        remediation_sql: None,
                    });
                    continue;
                }
                let mut role_exec = Vec::new();
                for role in &roles {
                    if let Ok(r) = client
                        .query_one(
                            "SELECT pg_catalog.has_function_privilege($1, $2, 'EXECUTE')",
                            &[role, &foid],
                        )
                        .await
                        && r.get::<_, bool>(0)
                    {
                        role_exec.push(role.as_str());
                    }
                }
                if !has_search_path || public_exec || !role_exec.is_empty() {
                    flagged += 1;
                    let mut stmts = Vec::new();
                    if public_exec {
                        stmts.push(format!(
                            "REVOKE EXECUTE ON FUNCTION {}.{}({args_sig}) FROM PUBLIC;",
                            sql_ident(&s),
                            sql_ident(&f)
                        ));
                    }
                    if !has_search_path {
                        stmts.push(format!(
                            "ALTER FUNCTION {}.{}({args_sig}) SET search_path = pg_catalog, {};",
                            sql_ident(&s),
                            sql_ident(&f),
                            sql_ident(&s)
                        ));
                    }
                    findings.push(Finding {
                        check_id: "security_definer_functions".to_owned(),
                        status: CheckStatus::Fail,
                        severity: if !has_search_path || public_exec {
                            Severity::High
                        } else {
                            Severity::Medium
                        },
                        target,
                        summary: format!(
                            "SECURITY DEFINER function (owner={owner}, pinned_search_path={has_search_path}, public_exec={public_exec})"
                        ),
                        evidence: if role_exec.is_empty() {
                            format!("public_exec={public_exec}")
                        } else {
                            format!(
                                "public_exec={public_exec}, app_roles={}",
                                role_exec.join(",")
                            )
                        },
                        remediation_sql: (!stmts.is_empty()).then(|| stmts.join("\n")),
                    });
                }
            }
            if flagged == 0 {
                findings.push(Finding {
                    check_id: "security_definer_functions".to_owned(),
                    status: CheckStatus::Pass,
                    severity: Severity::Info,
                    target: "pg_proc".to_owned(),
                    summary: "no risky SECURITY DEFINER functions in audited schemas".to_owned(),
                    evidence: "matches=0".to_owned(),
                    remediation_sql: None,
                });
            }
        }
        Err(e) => record_query_err(&mut findings, "security_definer_functions", &e),
    }

    // 9. Heuristic sensitive-column exposure check
    match client
        .query(
            "SELECT n.nspname::text, c.relname::text, a.attname::text
             FROM pg_catalog.pg_attribute a
             JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
             JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
             WHERE c.relkind IN ('r', 'p') AND n.nspname = ANY($1)
               AND a.attnum > 0 AND NOT a.attisdropped
             ORDER BY n.nspname, c.relname, a.attnum LIMIT 1000",
            &[&schema_refs],
        )
        .await
    {
        Ok(cols) => {
            let mut exposed = 0usize;
            for row in cols {
                let s: String = row.get(0);
                let t: String = row.get(1);
                let col: String = row.get(2);
                if !is_sensitive_column_name(&col, &req.policy.extra_sensitive_patterns) {
                    continue;
                }
                let fqn_col = format!("{s}.{t}.{col}");
                let qfqn = format!("{}.{}", sql_ident(&s), sql_ident(&t));
                if let Some(reason) = find_exemption(&req.policy.exempt_sensitive_columns, &fqn_col)
                {
                    findings.push(Finding {
                        check_id: "sensitive_column_exposure_heuristic".to_owned(),
                        status: CheckStatus::Pass,
                        severity: Severity::Info,
                        target: fqn_col,
                        summary: format!("column exposure exempted by policy: {reason}"),
                        evidence: "policy_exempted".to_owned(),
                        remediation_sql: None,
                    });
                    continue;
                }
                for role in &roles {
                    if let Ok(r) = client
                        .query_one(
                            "SELECT pg_catalog.has_column_privilege($1, $2, $3, 'SELECT')",
                            &[role, &qfqn, &col],
                        )
                        .await
                        && r.get::<_, bool>(0)
                    {
                        exposed += 1;
                        findings.push(Finding {
                            check_id: "sensitive_column_exposure_heuristic".to_owned(),
                            status: CheckStatus::Fail,
                            severity: Severity::Medium,
                            target: fqn_col.clone(),
                            summary: format!(
                                "heuristic: PII/secret-named column readable by `{role}`"
                            ),
                            evidence: format!("has_column_privilege=SELECT for {role}"),
                            remediation_sql: Some(format!(
                                "REVOKE SELECT ON {qfqn} FROM {}; -- then GRANT SELECT (allowed_cols...) ON {qfqn} TO {};",
                                sql_ident(role),
                                sql_ident(role)
                            )),
                        });
                    }
                }
            }
            if exposed == 0 {
                findings.push(Finding {
                    check_id: "sensitive_column_exposure_heuristic".to_owned(),
                    status: CheckStatus::Pass,
                    severity: Severity::Info,
                    target: "columns".to_owned(),
                    summary: "no unexempted sensitive-named columns exposed via SELECT (heuristic)"
                        .to_owned(),
                    evidence: "matches=0".to_owned(),
                    remediation_sql: None,
                });
            }
        }
        Err(e) => record_query_err(&mut findings, "sensitive_column_exposure_heuristic", &e),
    }

    // 10. Session / server safety settings
    match client
        .query(
            "SELECT name::text, setting::text FROM pg_catalog.pg_settings
             WHERE name IN ('row_security', 'statement_timeout', 'idle_in_transaction_session_timeout')",
            &[],
        )
        .await
    {
        Ok(rows) => {
            let map: BTreeMap<String, String> = rows
                .into_iter()
                .map(|r| (r.get::<_, String>(0), r.get::<_, String>(1)))
                .collect();
            if let Some(rs) = map.get("row_security") {
                let ok = rs == "on";
                findings.push(Finding {
                    check_id: "session_row_security".to_owned(),
                    status: if ok {
                        CheckStatus::Pass
                    } else {
                        CheckStatus::Fail
                    },
                    severity: if ok { Severity::Info } else { Severity::High },
                    target: "row_security".to_owned(),
                    summary: if ok {
                        "row_security setting is enabled".to_owned()
                    } else {
                        "row_security is disabled".to_owned()
                    },
                    evidence: format!("row_security={rs}"),
                    remediation_sql: (!ok).then(|| "ALTER SYSTEM SET row_security = on;".to_owned()),
                });
            }
        }
        Err(e) => record_query_err(&mut findings, "session_row_security", &e),
    }

    let (verdict, pass_count, fail_count, unknown_count) = aggregate_verdict(&findings);
    let diff = req.baseline.map(|b| compute_diff(&findings, b));
    Ok(AuditReport {
        generated_at: crate::domain::now(),
        database: db_name,
        postgres_version: version,
        audited_roles: roles,
        audited_schemas: schemas,
        verdict,
        pass_count,
        fail_count,
        unknown_count,
        findings,
        diff,
    })
}

pub async fn execute(args: AuditArgs, cancel: CancellationToken) -> Result<i32, GuardError> {
    let policy = match &args.policy {
        Some(p) => load_policy(p)?,
        None => AuditPolicy::default(),
    };
    let baseline = match &args.baseline {
        Some(p) => Some(load_baseline(p)?),
        None => None,
    };
    let cfg: Config = if let Some(env_name) = &args.dsn_env {
        let dsn = std::env::var(env_name).map_err(|_| GuardError::ConfigInvalid)?;
        dsn.parse::<Config>()
            .map_err(|_| GuardError::ConfigInvalid)?
    } else if let Some(socket_dir) = &args.socket_dir {
        if !socket_dir.is_absolute() || !sql_id(&args.database) || !sql_id(&args.user) {
            return Err(GuardError::ConfigInvalid);
        }
        let mut c = Config::new();
        c.host_path(socket_dir)
            .port(args.port)
            .user(&args.user)
            .dbname(&args.database);
        c
    } else {
        eprintln!("Specify --dsn-env or --socket-dir");
        return Err(GuardError::ConfigInvalid);
    };
    let req = AuditRequest {
        app_roles: &args.app_roles,
        schemas: &args.schemas,
        policy: &policy,
        baseline: baseline.as_ref(),
    };
    let report = tokio::select! {
        _ = cancel.cancelled() => return Err(GuardError::Cancelled),
        res = run_audit(&cfg, &req) => res.map_err(|e| {
            eprintln!("{e}");
            GuardError::OperationFailed
        })?,
    };
    let md = render_markdown(&report);
    let json = serde_json::to_string_pretty(&report).map_err(|_| GuardError::OperationFailed)?;
    if let Some(out) = &args.out {
        fs::create_dir_all(out).map_err(|_| GuardError::StorageFailed)?;
        fs::write(out.join("audit.json"), format!("{json}\n"))
            .map_err(|_| GuardError::StorageFailed)?;
        fs::write(out.join("audit.md"), &md).map_err(|_| GuardError::StorageFailed)?;
    }
    if let Some(sql_path) = &args.emit_sql {
        if let Some(parent) = sql_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|_| GuardError::StorageFailed)?;
        }
        fs::write(sql_path, emit_hardening_sql(&report)).map_err(|_| GuardError::StorageFailed)?;
    }
    match args.format {
        AuditFormat::Markdown => print!("{md}"),
        AuditFormat::Json => println!("{json}"),
    }
    Ok(report.exit_code())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sensitive_column_matcher_supports_extra_patterns() {
        let extra = vec!["my_number".to_owned()];
        assert!(is_sensitive_column_name("email", &extra));
        assert!(is_sensitive_column_name("api_secret", &extra));
        assert!(is_sensitive_column_name("user_my_number", &extra));
        assert!(!is_sensitive_column_name("display_name", &extra));
    }

    #[test]
    fn verdict_prioritizes_fail_over_unknown_over_pass() {
        let mk = |status| Finding {
            check_id: "c".to_owned(),
            status,
            severity: Severity::Info,
            target: "t".to_owned(),
            summary: "s".to_owned(),
            evidence: "e".to_owned(),
            remediation_sql: None,
        };
        assert_eq!(
            aggregate_verdict(&[mk(CheckStatus::Pass)]).0,
            CheckStatus::Pass
        );
        assert_eq!(
            aggregate_verdict(&[mk(CheckStatus::Pass), mk(CheckStatus::Unknown)]).0,
            CheckStatus::Unknown
        );
        assert_eq!(
            aggregate_verdict(&[mk(CheckStatus::Unknown), mk(CheckStatus::Fail)]).0,
            CheckStatus::Fail
        );
    }

    #[test]
    fn baseline_diff_blocks_only_new_regressions() {
        let mk = |check: &str, target: &str, status| Finding {
            check_id: check.to_owned(),
            status,
            severity: Severity::Medium,
            target: target.to_owned(),
            summary: "s".to_owned(),
            evidence: "e".to_owned(),
            remediation_sql: None,
        };
        let baseline = AuditReport {
            generated_at: 1,
            database: "db".to_owned(),
            postgres_version: "17.12".to_owned(),
            audited_roles: vec!["app".to_owned()],
            audited_schemas: vec!["public".to_owned()],
            verdict: CheckStatus::Fail,
            pass_count: 0,
            fail_count: 1,
            unknown_count: 0,
            findings: vec![mk("rls_disabled", "public.old_tbl", CheckStatus::Fail)],
            diff: None,
        };
        let current_no_regression = vec![mk("rls_disabled", "public.old_tbl", CheckStatus::Fail)];
        let d1 = compute_diff(&current_no_regression, &baseline);
        assert!(d1.new_failures.is_empty());
        assert_eq!(d1.known_failures.len(), 1);
        let rep1 = AuditReport {
            diff: Some(d1),
            ..baseline.clone()
        };
        assert_eq!(rep1.exit_code(), 0);

        let current_regression = vec![
            mk("rls_disabled", "public.old_tbl", CheckStatus::Fail),
            mk("rls_disabled", "public.new_tbl", CheckStatus::Fail),
        ];
        let d2 = compute_diff(&current_regression, &baseline);
        assert_eq!(d2.new_failures, vec!["rls_disabled::public.new_tbl"]);
        let rep2 = AuditReport {
            diff: Some(d2),
            ..baseline
        };
        assert_eq!(rep2.exit_code(), 1);
    }

    #[test]
    fn yaml_policy_loads_and_validates_exemptions() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("policy.yaml");
        fs::write(
            &p,
            "schema_version: 1\napp_roles: [app]\nexempt_rls_tables:\n  - table: public.migrations\n    reason: internal\n",
        )
        .unwrap();
        let pol = load_policy(&p).unwrap();
        assert_eq!(pol.app_roles, vec!["app"]);
        assert_eq!(
            find_exemption(&pol.exempt_rls_tables, "public.migrations"),
            Some("internal")
        );
    }

    #[test]
    fn hardening_sql_deduplicates_and_wraps_in_transaction() {
        let rep = AuditReport {
            generated_at: 1,
            database: "db".to_owned(),
            postgres_version: "17.12".to_owned(),
            audited_roles: vec![],
            audited_schemas: vec![],
            verdict: CheckStatus::Fail,
            pass_count: 0,
            fail_count: 2,
            unknown_count: 0,
            findings: vec![
                Finding {
                    check_id: "rls_disabled".to_owned(),
                    status: CheckStatus::Fail,
                    severity: Severity::Medium,
                    target: "public.t".to_owned(),
                    summary: "off".to_owned(),
                    evidence: "e".to_owned(),
                    remediation_sql: Some(
                        "ALTER TABLE \"public\".\"t\" ENABLE ROW LEVEL SECURITY;".to_owned(),
                    ),
                },
                Finding {
                    check_id: "rls_disabled".to_owned(),
                    status: CheckStatus::Fail,
                    severity: Severity::Medium,
                    target: "public.t".to_owned(),
                    summary: "off".to_owned(),
                    evidence: "e".to_owned(),
                    remediation_sql: Some(
                        "ALTER TABLE \"public\".\"t\" ENABLE ROW LEVEL SECURITY;".to_owned(),
                    ),
                },
            ],
            diff: None,
        };
        let sql = emit_hardening_sql(&rep);
        assert!(sql.starts_with("-- Veil DB Guard"));
        assert!(sql.contains("BEGIN;"));
        assert!(sql.contains("COMMIT;"));
        assert_eq!(sql.matches("ALTER TABLE").count(), 1);
    }
}
