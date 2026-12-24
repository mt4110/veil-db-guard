//! Read-only PostgreSQL privilege, column exposure, RLS, and bypass-vector auditor.
//! Connects strictly with `default_transaction_read_only=on`, never modifies database state,
//! never reads customer row data, and emits copy-pasteable remediation SQL drafts.
use crate::config::{GuardError, sql_id};
use clap::{Args, ValueEnum};
use serde::Serialize;
use std::path::PathBuf;
use tokio_postgres::{Config, NoTls, error::SqlState};
use tokio_util::sync::CancellationToken;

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
    /// Application DB role(s) to audit. When omitted, audits all non-system login roles.
    #[arg(long = "app-role")]
    pub app_roles: Vec<String>,
    /// Target schema(s). When omitted, audits all non-system user schemas.
    #[arg(long = "schema")]
    pub schemas: Vec<String>,
    #[arg(long, value_enum, default_value_t = AuditFormat::Markdown)]
    pub format: AuditFormat,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Pass,
    Fail,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    High,
    Medium,
    Low,
    Info,
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub check_id: String,
    pub status: CheckStatus,
    pub severity: Severity,
    pub target: String,
    pub summary: String,
    pub evidence: String,
    pub remediation_sql: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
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
}

fn sql_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

fn is_sensitive_column_name(col: &str) -> bool {
    let lower = col.to_ascii_lowercase();
    const PATTERNS: [&str; 12] = [
        "password", "passwd", "secret", "token", "api_key", "ssn", "email", "phone", "card",
        "credit", "address", "birth",
    ];
    PATTERNS.iter().any(|p| lower.contains(p))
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

pub fn render_markdown(report: &AuditReport) -> String {
    let mut out = String::new();
    let badge = match report.verdict {
        CheckStatus::Pass => "PASS",
        CheckStatus::Fail => "FAIL",
        CheckStatus::Unknown => "UNKNOWN",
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
        .filter(|f| f.remediation_sql.is_some())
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

pub async fn execute(args: AuditArgs, cancel: CancellationToken) -> Result<i32, GuardError> {
    let mut cfg: Config = if let Some(env_name) = &args.dsn_env {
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
    cfg.options("-c default_transaction_read_only=on");

    let work = async {
        let (client, connection) = cfg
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

        let roles: Vec<String> = if args.app_roles.is_empty() {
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
        } else {
            args.app_roles.clone()
        };

        let schemas: Vec<String> = if args.schemas.is_empty() {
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
        } else {
            args.schemas.clone()
        };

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
                            summary: "role has or inherits elevated privileges (bypasses RLS if SUPERUSER/BYPASSRLS)"
                                .to_owned(),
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

        // 2. User tables: ownership, RLS, FORCE RLS, policy presence
        let schema_refs: Vec<&str> = schemas.iter().map(String::as_str).collect();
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
                            summary: "RLS enabled with 0 policies (implicit deny-all for non-bypass roles)".to_owned(),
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
                        summary: "all audited tables have ENABLE + FORCE RLS and policies"
                            .to_owned(),
                        evidence: format!("tables={}", rows.len()),
                        remediation_sql: None,
                    });
                }
            }
            Err(e) => record_query_err(&mut findings, "rls_coverage", &e),
        }

        // 3. Permissive `USING (true)` / `WITH CHECK (true)` policies
        match client
            .query(
                "SELECT schemaname::text, tablename::text, policyname::text, cmd::text,
                        coalesce(qual, '')::text, coalesce(with_check, '')::text
                 FROM pg_catalog.pg_policies
                 WHERE schemaname = ANY($1) AND permissive = 'PERMISSIVE'
                   AND (btrim(coalesce(qual, '')) = 'true' OR btrim(coalesce(with_check, '')) = 'true')
                 LIMIT 200",
                &[&schema_refs],
            )
            .await
        {
            Ok(rows) if rows.is_empty() => findings.push(Finding {
                check_id: "rls_permissive_true".to_owned(),
                status: CheckStatus::Pass,
                severity: Severity::Info,
                target: "pg_policies".to_owned(),
                summary: "no permissive USING(true)/WITH CHECK(true) policies found".to_owned(),
                evidence: "matches=0".to_owned(),
                remediation_sql: None,
            }),
            Ok(rows) => {
                for row in rows {
                    let s: String = row.get(0);
                    let t: String = row.get(1);
                    let p: String = row.get(2);
                    let cmd: String = row.get(3);
                    let qual: String = row.get(4);
                    let wc: String = row.get(5);
                    findings.push(Finding {
                        check_id: "rls_permissive_true".to_owned(),
                        status: CheckStatus::Fail,
                        severity: Severity::High,
                        target: format!("{s}.{t} ({p})"),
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
            }
            Err(e) => record_query_err(&mut findings, "rls_permissive_true", &e),
        }

        // 4. Excessive table privileges for PUBLIC and app roles (DELETE/TRUNCATE)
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
            Ok(rows) if rows.is_empty() => findings.push(Finding {
                check_id: "excessive_table_privileges".to_owned(),
                status: CheckStatus::Pass,
                severity: Severity::Info,
                target: "role_table_grants".to_owned(),
                summary: "no PUBLIC table grants or TRUNCATE/DELETE/TRIGGER on audited roles"
                    .to_owned(),
                evidence: "matches=0".to_owned(),
                remediation_sql: None,
            }),
            Ok(rows) => {
                for row in rows {
                    let s: String = row.get(0);
                    let t: String = row.get(1);
                    let grantee: String = row.get(2);
                    let priv_t: String = row.get(3);
                    let qfqn = format!("{}.{}", sql_ident(&s), sql_ident(&t));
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
                        target: format!("{s}.{t}"),
                        summary: format!("grantee `{grantee}` holds `{priv_t}`"),
                        evidence: format!("grantee={grantee}, privilege={priv_t}"),
                        remediation_sql: Some(rev),
                    });
                }
            }
            Err(e) => record_query_err(&mut findings, "excessive_table_privileges", &e),
        }

        // 5. Views missing security_invoker=true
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
            Ok(rows) if rows.is_empty() => findings.push(Finding {
                check_id: "view_security_invoker".to_owned(),
                status: CheckStatus::Pass,
                severity: Severity::Info,
                target: "views".to_owned(),
                summary: "all audited views use security_invoker=true".to_owned(),
                evidence: "matches=0".to_owned(),
                remediation_sql: None,
            }),
            Ok(rows) => {
                for row in rows {
                    let s: String = row.get(0);
                    let v: String = row.get(1);
                    let opts: String = row.get(2);
                    findings.push(Finding {
                        check_id: "view_security_invoker".to_owned(),
                        status: CheckStatus::Fail,
                        severity: Severity::Medium,
                        target: format!("{s}.{v}"),
                        summary: "view runs with owner rights (may bypass caller RLS)".to_owned(),
                        evidence: format!("reloptions=[{opts}]"),
                        remediation_sql: Some(format!(
                            "ALTER VIEW {}.{} SET (security_invoker = true);",
                            sql_ident(&s),
                            sql_ident(&v)
                        )),
                    });
                }
            }
            Err(e) => record_query_err(&mut findings, "view_security_invoker", &e),
        }

        // 6. SECURITY DEFINER functions executable by PUBLIC or audited roles
        match client
            .query(
                "SELECT n.nspname::text, p.proname::text,
                        pg_get_function_identity_arguments(p.oid)::text,
                        pg_get_userbyid(p.proowner)::text
                 FROM pg_catalog.pg_proc p
                 JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
                 WHERE p.prosecdef AND n.nspname = ANY($1)
                 ORDER BY n.nspname, p.proname LIMIT 200",
                &[&schema_refs],
            )
            .await
        {
            Ok(rows) if rows.is_empty() => findings.push(Finding {
                check_id: "security_definer_functions".to_owned(),
                status: CheckStatus::Pass,
                severity: Severity::Info,
                target: "pg_proc".to_owned(),
                summary: "no SECURITY DEFINER functions in audited schemas".to_owned(),
                evidence: "matches=0".to_owned(),
                remediation_sql: None,
            }),
            Ok(rows) => {
                for row in rows {
                    let s: String = row.get(0);
                    let f: String = row.get(1);
                    let args_sig: String = row.get(2);
                    let owner: String = row.get(3);
                    findings.push(Finding {
                        check_id: "security_definer_functions".to_owned(),
                        status: CheckStatus::Fail,
                        severity: Severity::Medium,
                        target: format!("{s}.{f}({args_sig})"),
                        summary: format!("SECURITY DEFINER function owned by `{owner}` (review search_path and EXECUTE grants)"),
                        evidence: format!("owner={owner}, prosecdef=true"),
                        remediation_sql: Some(format!(
                            "REVOKE EXECUTE ON FUNCTION {}.{}({args_sig}) FROM PUBLIC;",
                            sql_ident(&s),
                            sql_ident(&f)
                        )),
                    });
                }
            }
            Err(e) => record_query_err(&mut findings, "security_definer_functions", &e),
        }

        // 7. Heuristic sensitive-column exposure check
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
                    if !is_sensitive_column_name(&col) {
                        continue;
                    }
                    let qfqn = format!("{}.{}", sql_ident(&s), sql_ident(&t));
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
                                target: format!("{s}.{t}.{col}"),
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
                        summary: "no sensitive-named columns exposed via SELECT to audited roles (heuristic)".to_owned(),
                        evidence: "matches=0".to_owned(),
                        remediation_sql: None,
                    });
                }
            }
            Err(e) => record_query_err(&mut findings, "sensitive_column_exposure_heuristic", &e),
        }

        let (verdict, pass_count, fail_count, unknown_count) = aggregate_verdict(&findings);
        Ok::<AuditReport, String>(AuditReport {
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
        })
    };

    let report = tokio::select! {
        _ = cancel.cancelled() => return Err(GuardError::Cancelled),
        res = work => res.map_err(|e| {
            eprintln!("{e}");
            GuardError::OperationFailed
        })?,
    };
    match args.format {
        AuditFormat::Markdown => print!("{}", render_markdown(&report)),
        AuditFormat::Json => {
            println!(
                "{}",
                serde_json::to_string_pretty(&report).map_err(|_| GuardError::OperationFailed)?
            );
        }
    }
    Ok(match report.verdict {
        CheckStatus::Pass => 0,
        CheckStatus::Fail => 1,
        CheckStatus::Unknown => 3,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sensitive_column_matcher_flags_pii_and_ignores_normal_columns() {
        assert!(is_sensitive_column_name("email"));
        assert!(is_sensitive_column_name("api_secret"));
        assert!(is_sensitive_column_name("user_password_hash"));
        assert!(!is_sensitive_column_name("display_name"));
        assert!(!is_sensitive_column_name("plan"));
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
    fn sql_ident_escapes_double_quotes() {
        assert_eq!(sql_ident(r#"a"b"#), r#""a""b""#);
    }
}
