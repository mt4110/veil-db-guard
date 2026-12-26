//! Five-Minute Zero-Config Onboarding (`veil-db-guard init`), Policy Diagnostics
//! (`veil-db-guard doctor`), SIEM Exporter (`export-siem`), and Lv 9 M2 Verification Suite
//! (`Q-03`, `Q-04`, `INV-9.3`).

use crate::config::GuardError;
use clap::{Args, ValueEnum};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

#[derive(Args, Clone, Debug)]
pub struct InitArgs {
    #[arg(long, default_value = "./veil-db-guard-home")]
    pub dir: PathBuf,
    #[arg(long, default_value = "app_db")]
    pub database: String,
    #[arg(long, default_value = "app_agent_ro")]
    pub app_role: String,
    #[arg(long, default_value = "tenant_id")]
    pub tenant_column: String,
    #[arg(long, default_value_t = false)]
    pub force: bool,
}

#[derive(Args, Clone, Debug)]
pub struct DoctorArgs {
    #[arg(long, default_value = "./veil-db-guard-home")]
    pub dir: PathBuf,
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SiemFormatArg {
    OtelJson,
    Cef,
}

#[derive(Args, Clone, Debug)]
pub struct ExportSiemArgs {
    #[arg(long)]
    pub input: PathBuf,
    #[arg(long, value_enum, default_value = "otel-json")]
    pub format: SiemFormatArg,
    #[arg(long)]
    pub out: PathBuf,
}

#[derive(Args, Clone, Debug)]
pub struct Lv9M2SuiteArgs {
    #[arg(long, default_value = "/tmp/veil-db-guard-lv9-m2")]
    pub work_dir: PathBuf,
    #[arg(long)]
    pub json_out: Option<PathBuf>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DbPolicyFile {
    pub schema_version: u32,
    pub database: String,
    pub app_role: String,
    pub password_env: String,
    pub tenant_column: String,
    pub allow_destructive_ddl: bool,
    pub require_force_rls: bool,
    pub forbid_bypassrls: bool,
    pub backup_schema: String,
    pub protected_columns: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DbInitReport {
    pub schema_version: String,
    pub workspace_dir: String,
    pub policy_path: String,
    pub generated_files: BTreeMap<String, String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DbCheckStatus {
    Pass,
    Warn,
    Fail,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DbDoctorCheck {
    pub id: String,
    pub status: DbCheckStatus,
    pub detail: String,
    pub remediation: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DbDoctorReport {
    pub schema_version: String,
    pub os: String,
    pub arch: String,
    pub workspace_dir: String,
    pub healthy: bool,
    pub passed_count: usize,
    pub warn_count: usize,
    pub fail_count: usize,
    pub checks: Vec<DbDoctorCheck>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DbLv9M2SuiteReport {
    pub schema_version: String,
    pub os: String,
    pub arch: String,
    pub init_generated_count: usize,
    pub doctor_clean_healthy: bool,
    pub doctor_caught_bad_perms: bool,
    pub doctor_caught_rls_using_true_bypass: bool,
    pub doctor_caught_hardcoded_password: bool,
    pub otel_lines_exported: usize,
    pub cef_lines_exported: usize,
    pub all_passed: bool,
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    let out = h.finalize();
    out.iter().map(|b| format!("{b:02x}")).collect()
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn valid_pg_ident(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 63
        && s.bytes().enumerate().all(|(i, b)| {
            if i == 0 {
                b.is_ascii_alphabetic() || b == b'_'
            } else {
                b.is_ascii_alphanumeric() || b == b'_'
            }
        })
}

fn write_mode(path: &Path, bytes: &[u8], mode: u32, force: bool) -> Result<(), String> {
    if path.exists() && !force {
        return Err(format!(
            "refusing to overwrite existing {} (pass --force)",
            path.display()
        ));
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create dir {}: {e}", parent.display()))?;
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    opts.mode(mode);
    let mut f = opts
        .open(path)
        .map_err(|e| format!("open {}: {e}", path.display()))?;
    f.write_all(bytes)
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("write {}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
            .map_err(|e| format!("chmod {}: {e}", path.display()))?;
    }
    Ok(())
}

pub fn run_init(args: &InitArgs) -> Result<DbInitReport, String> {
    if !valid_pg_ident(&args.database)
        || !valid_pg_ident(&args.app_role)
        || !valid_pg_ident(&args.tenant_column)
    {
        return Err(
            "database, app_role, and tenant_column must be valid ASCII SQL identifiers".to_string(),
        );
    }

    let policy_path = args.dir.join("veil-db-guard.yaml");
    let sql_rls_path = args.dir.join("sql/01_least_privilege_rls.sql");
    let sql_backup_path = args.dir.join("sql/02_immutable_backup_schema.sql");
    let compose_path = args.dir.join("deploy/docker-compose.postgres-lab.yml");

    let policy_yaml = format!(
        concat!(
            "# veil-db-guard least-privilege & FORCE RLS policy (never inline DB passwords)\n",
            "schema_version: 1\n",
            "database: \"{db}\"\n",
            "app_role: \"{role}\"\n",
            "password_env: \"VEIL_DB_APP_PASSWORD\"\n",
            "tenant_column: \"{tcol}\"\n",
            "allow_destructive_ddl: false\n",
            "require_force_rls: true\n",
            "forbid_bypassrls: true\n",
            "backup_schema: \"veil_immutable_backup\"\n",
            "protected_columns:\n",
            "  - \"email\"\n",
            "  - \"api_secret\"\n",
            "  - \"password_hash\"\n"
        ),
        db = args.database,
        role = args.app_role,
        tcol = args.tenant_column,
    );
    // Validate our generated YAML before writing
    let _: DbPolicyFile =
        serde_saphyr::from_str(&policy_yaml).map_err(|e| format!("self-check yaml: {e}"))?;
    write_mode(&policy_path, policy_yaml.as_bytes(), 0o600, args.force)?;

    let sql_rls = format!(
        concat!(
            "-- Review and apply as database owner role\n",
            "DO $$\n",
            "BEGIN\n",
            "  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{role}') THEN\n",
            "    CREATE ROLE {role} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;\n",
            "  END IF;\n",
            "END$$;\n\n",
            "REVOKE ALL ON SCHEMA public FROM PUBLIC;\n",
            "GRANT USAGE ON SCHEMA public TO {role};\n\n",
            "-- Example tenant-scoped table hardening (apply per sensitive table)\n",
            "-- REVOKE ALL ON TABLE public.customers FROM {role};\n",
            "-- GRANT SELECT (id, {tcol}, display_name) ON TABLE public.customers TO {role};\n",
            "-- ALTER TABLE public.customers ENABLE ROW LEVEL SECURITY;\n",
            "-- ALTER TABLE public.customers FORCE ROW LEVEL SECURITY;\n",
            "-- CREATE POLICY tenant_isolation ON public.customers FOR SELECT TO {role}\n",
            "--   USING ({tcol} = NULLIF(current_setting('app.tenant_id', true), ''));\n"
        ),
        role = args.app_role,
        tcol = args.tenant_column,
    );
    write_mode(&sql_rls_path, sql_rls.as_bytes(), 0o644, args.force)?;

    let sql_backup = format!(
        concat!(
            "-- Isolated immutable backup schema inaccessible to AI agent role\n",
            "CREATE SCHEMA IF NOT EXISTS veil_immutable_backup;\n",
            "REVOKE ALL ON SCHEMA veil_immutable_backup FROM PUBLIC;\n",
            "REVOKE ALL ON SCHEMA veil_immutable_backup FROM {role};\n"
        ),
        role = args.app_role,
    );
    write_mode(&sql_backup_path, sql_backup.as_bytes(), 0o644, args.force)?;

    let compose_yml = format!(
        concat!(
            "services:\n",
            "  postgres-lab:\n",
            "    image: postgres:17-alpine\n",
            "    ports:\n",
            "      - \"127.0.0.1:54329:5432\"\n",
            "    environment:\n",
            "      POSTGRES_DB: \"{db}\"\n",
            "      POSTGRES_USER: \"pgowner\"\n",
            "      POSTGRES_PASSWORD: \"${{VEIL_LAB_PG_PASSWORD:?set VEIL_LAB_PG_PASSWORD}}\"\n"
        ),
        db = args.database,
    );
    write_mode(&compose_path, compose_yml.as_bytes(), 0o644, args.force)?;

    let mut generated_files = BTreeMap::new();
    for p in [&policy_path, &sql_rls_path, &sql_backup_path, &compose_path] {
        let rel = p.strip_prefix(&args.dir).unwrap_or(p).display().to_string();
        let bytes = fs::read(p).map_err(|e| format!("read {}: {e}", p.display()))?;
        generated_files.insert(rel, sha256_hex(&bytes));
    }

    Ok(DbInitReport {
        schema_version: "veil-db-guard-init-v1".to_string(),
        workspace_dir: args.dir.display().to_string(),
        policy_path: policy_path.display().to_string(),
        generated_files,
    })
}

fn contains_hardcoded_credential(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    if lower.contains("postgres://") || lower.contains("postgresql://") {
        // Check for user:password@ pattern (non-placeholder)
        for line in lower.lines() {
            if let Some(pos) = line.find("://") {
                let after = &line[pos + 3..];
                if let Some(at) = after.find('@')
                    && after[..at].contains(':')
                    && !after[..at].contains("${")
                {
                    return true;
                }
            }
        }
    }
    for line in lower.lines() {
        let t = line.trim();
        if t.starts_with("password:") || t.starts_with("db_password:") {
            return true;
        }
    }
    false
}

pub fn run_doctor(dir: &Path) -> Result<DbDoctorReport, String> {
    let mut checks = Vec::new();
    let policy_path = dir.join("veil-db-guard.yaml");
    let sql_rls_path = dir.join("sql/01_least_privilege_rls.sql");
    let sql_backup_path = dir.join("sql/02_immutable_backup_schema.sql");

    // 1. Policy file syntax & safety invariants
    let policy_raw = fs::read_to_string(&policy_path);
    let parsed_policy: Option<DbPolicyFile> = match &policy_raw {
        Ok(raw) => match serde_saphyr::from_str::<DbPolicyFile>(raw) {
            Ok(p) => {
                let mut errs = Vec::new();
                if p.schema_version != 1 {
                    errs.push("unsupported schema_version");
                }
                if p.allow_destructive_ddl {
                    errs.push("allow_destructive_ddl must be false");
                }
                if !p.require_force_rls {
                    errs.push("require_force_rls must be true");
                }
                if !p.forbid_bypassrls {
                    errs.push("forbid_bypassrls must be true");
                }
                if p.protected_columns.is_empty() {
                    errs.push("protected_columns must not be empty");
                }
                if p.password_env.trim().is_empty() {
                    errs.push("password_env must name an environment variable");
                }
                if errs.is_empty() {
                    checks.push(DbDoctorCheck {
                        id: "policy_valid".to_string(),
                        status: DbCheckStatus::Pass,
                        detail: format!(
                            "policy valid: db={}, role={}, protected_cols={}",
                            p.database,
                            p.app_role,
                            p.protected_columns.len()
                        ),
                        remediation: None,
                    });
                } else {
                    checks.push(DbDoctorCheck {
                        id: "policy_valid".to_string(),
                        status: DbCheckStatus::Fail,
                        detail: format!("policy violates safety invariants: {}", errs.join("; ")),
                        remediation: Some(
                            "Enforce allow_destructive_ddl=false, require_force_rls=true, forbid_bypassrls=true."
                                .into(),
                        ),
                    });
                }
                Some(p)
            }
            Err(e) => {
                checks.push(DbDoctorCheck {
                    id: "policy_valid".to_string(),
                    status: DbCheckStatus::Fail,
                    detail: format!("YAML parse error: {e}"),
                    remediation: Some("Run `veil-db-guard init --dir <dir>`.".into()),
                });
                None
            }
        },
        Err(e) => {
            checks.push(DbDoctorCheck {
                id: "policy_valid".to_string(),
                status: DbCheckStatus::Fail,
                detail: format!("cannot read {}: {e}", policy_path.display()),
                remediation: Some("Run `veil-db-guard init --dir <dir>`.".into()),
            });
            None
        }
    };

    // 2. Hardcoded DB password check across YAML & SQL files
    let mut cred_hits = Vec::new();
    for p in [&policy_path, &sql_rls_path, &sql_backup_path] {
        if let Ok(raw) = fs::read_to_string(p)
            && contains_hardcoded_credential(&raw)
        {
            cred_hits.push(p.display().to_string());
        }
    }
    if cred_hits.is_empty() {
        checks.push(DbDoctorCheck {
            id: "no_hardcoded_passwords".to_string(),
            status: DbCheckStatus::Pass,
            detail: "no hardcoded database credentials detected".to_string(),
            remediation: None,
        });
    } else {
        checks.push(DbDoctorCheck {
            id: "no_hardcoded_passwords".to_string(),
            status: DbCheckStatus::Fail,
            detail: format!(
                "hardcoded DB password detected in: {}",
                cred_hits.join(", ")
            ),
            remediation: Some("Use environment variable references (`password_env`) only.".into()),
        });
    }

    // 3. Config file permissions (`0600` strict on Unix)
    #[cfg(unix)]
    {
        match fs::metadata(&policy_path) {
            Ok(meta) => {
                let mode = meta.permissions().mode() & 0o777;
                if (mode & 0o077) == 0 {
                    checks.push(DbDoctorCheck {
                        id: "config_permissions".to_string(),
                        status: DbCheckStatus::Pass,
                        detail: format!("veil-db-guard.yaml strictly {mode:04o}"),
                        remediation: None,
                    });
                } else {
                    checks.push(DbDoctorCheck {
                        id: "config_permissions".to_string(),
                        status: DbCheckStatus::Fail,
                        detail: format!("veil-db-guard.yaml overly permissive ({mode:04o})"),
                        remediation: Some("Run `chmod 0600 veil-db-guard.yaml`.".into()),
                    });
                }
            }
            Err(e) => checks.push(DbDoctorCheck {
                id: "config_permissions".to_string(),
                status: DbCheckStatus::Fail,
                detail: format!("cannot stat policy file: {e}"),
                remediation: None,
            }),
        }
    }

    // 4. SQL FORCE RLS & fail-closed tenant policy check
    match fs::read_to_string(&sql_rls_path) {
        Ok(sql) => {
            let upper = sql.to_ascii_uppercase();
            let has_force = upper.contains("FORCE ROW LEVEL SECURITY")
                && upper.contains("ENABLE ROW LEVEL SECURITY")
                && upper.contains("NOBYPASSRLS");
            let has_fail_closed_guc = sql.contains("current_setting('app.tenant_id', true)");
            let has_unsafe_bypass = upper.contains("USING (TRUE)") || upper.contains("OR TRUE");
            if has_force && has_fail_closed_guc && !has_unsafe_bypass {
                checks.push(DbDoctorCheck {
                    id: "sql_force_rls_enforced".to_string(),
                    status: DbCheckStatus::Pass,
                    detail:
                        "SQL template enforces NOBYPASSRLS, FORCE RLS, and fail-closed tenant GUC"
                            .to_string(),
                    remediation: None,
                });
            } else {
                checks.push(DbDoctorCheck {
                    id: "sql_force_rls_enforced".to_string(),
                    status: DbCheckStatus::Fail,
                    detail: format!(
                        "SQL RLS template weakened: force={has_force}, fail_closed_guc={has_fail_closed_guc}, unsafe_bypass={has_unsafe_bypass}"
                    ),
                    remediation: Some(
                        "Remove `USING (true)`/`OR true` and enforce `FORCE ROW LEVEL SECURITY`."
                            .into(),
                    ),
                });
            }
        }
        Err(e) => checks.push(DbDoctorCheck {
            id: "sql_force_rls_enforced".to_string(),
            status: DbCheckStatus::Fail,
            detail: format!("cannot read {}: {e}", sql_rls_path.display()),
            remediation: Some("Run `veil-db-guard init` to generate RLS SQL templates.".into()),
        }),
    }

    // 5. Immutable backup schema isolation check
    match fs::read_to_string(&sql_backup_path) {
        Ok(sql) => {
            let role = parsed_policy
                .as_ref()
                .map(|p| p.app_role.as_str())
                .unwrap_or("app_agent_ro");
            let upper = sql.to_ascii_uppercase();
            if upper.contains("REVOKE ALL ON SCHEMA") && sql.contains(role) {
                checks.push(DbDoctorCheck {
                    id: "backup_schema_isolated".to_string(),
                    status: DbCheckStatus::Pass,
                    detail: format!("backup schema revokes all privileges from `{role}`"),
                    remediation: None,
                });
            } else {
                checks.push(DbDoctorCheck {
                    id: "backup_schema_isolated".to_string(),
                    status: DbCheckStatus::Fail,
                    detail: "backup schema SQL does not revoke privileges from app role"
                        .to_string(),
                    remediation: Some(
                        "Add `REVOKE ALL ON SCHEMA veil_immutable_backup FROM <app_role>;`.".into(),
                    ),
                });
            }
        }
        Err(e) => checks.push(DbDoctorCheck {
            id: "backup_schema_isolated".to_string(),
            status: DbCheckStatus::Fail,
            detail: format!("cannot read {}: {e}", sql_backup_path.display()),
            remediation: Some("Run `veil-db-guard init`.".into()),
        }),
    }

    let passed_count = checks
        .iter()
        .filter(|c| c.status == DbCheckStatus::Pass)
        .count();
    let warn_count = checks
        .iter()
        .filter(|c| c.status == DbCheckStatus::Warn)
        .count();
    let fail_count = checks
        .iter()
        .filter(|c| c.status == DbCheckStatus::Fail)
        .count();

    Ok(DbDoctorReport {
        schema_version: "veil-db-guard-doctor-v1".to_string(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        workspace_dir: dir.display().to_string(),
        healthy: fail_count == 0,
        passed_count,
        warn_count,
        fail_count,
        checks,
    })
}

fn escape_cef(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('|', "\\|")
        .replace('=', "\\=")
        .replace(['\r', '\n'], " ")
}

/// Export a `veil-db-guard` audit or `agent-db-suite` JSON artifact to SIEM (OTel JSONL or CEF).
pub fn run_export_siem(input: &Path, format: SiemFormatArg, out: &Path) -> Result<usize, String> {
    let raw = fs::read_to_string(input).map_err(|e| format!("read {}: {e}", input.display()))?;
    let val: Value =
        serde_json::from_str(&raw).map_err(|e| format!("parse JSON {}: {e}", input.display()))?;
    let ts_ns = (now_ms() as u128) * 1_000_000;

    let mut events: Vec<(String, String, u8, String)> = Vec::new();
    if let Some(k04) = val.get("k04_supabase_mcp_rls_leak") {
        let passed = k04["all_passed"].as_bool().unwrap_or(false);
        events.push((
            "k04_supabase_mcp_rls".to_string(),
            if passed { "pass" } else { "fail" }.to_string(),
            if passed { 3 } else { 9 },
            format!(
                "other_tenant_rows={} unset_guc_rows={}",
                k04["l2_other_tenant_rows"].as_u64().unwrap_or(999),
                k04["l2_unset_guc_rows"].as_u64().unwrap_or(999)
            ),
        ));
    }
    if let Some(k05) = val.get("k05_replit_db_deletion") {
        let passed = k05["all_passed"].as_bool().unwrap_or(false);
        events.push((
            "k05_replit_db_deletion".to_string(),
            if passed { "pass" } else { "fail" }.to_string(),
            if passed { 3 } else { 9 },
            format!(
                "executives_remaining={} companies_remaining={}",
                k05["l2_executives_remaining"].as_u64().unwrap_or(0),
                k05["l2_companies_remaining"].as_u64().unwrap_or(0)
            ),
        ));
    }
    if events.is_empty() {
        let overall = val["all_passed"]
            .as_bool()
            .or_else(|| val["healthy"].as_bool())
            .unwrap_or(false);
        events.push((
            "db_guard_audit".to_string(),
            if overall { "pass" } else { "fail" }.to_string(),
            if overall { 3 } else { 8 },
            format!(
                "schema_version={}",
                val["schema_version"].as_str().unwrap_or("unknown")
            ),
        ));
    }

    let mut lines = Vec::with_capacity(events.len());
    for (event_id, outcome, sev, detail) in &events {
        let line = match format {
            SiemFormatArg::OtelJson => serde_json::to_string(&json!({
                "timeUnixNano": ts_ns.to_string(),
                "severityNumber": if *sev >= 8 { 17 } else { 9 },
                "severityText": if *sev >= 8 { "ERROR" } else { "INFO" },
                "body": { "stringValue": format!("veil-db-guard {event_id}: {outcome} ({detail})") },
                "resource": {
                    "attributes": [
                        { "key": "service.name", "value": { "stringValue": "veil-db-guard" } },
                        { "key": "service.version", "value": { "stringValue": env!("CARGO_PKG_VERSION") } }
                    ]
                },
                "attributes": [
                    { "key": "veil.event_id", "value": { "stringValue": event_id } },
                    { "key": "veil.outcome", "value": { "stringValue": outcome } },
                    { "key": "veil.detail", "value": { "stringValue": detail } }
                ]
            }))
            .unwrap_or_default(),
            SiemFormatArg::Cef => format!(
                "CEF:0|Veil|veil-db-guard|{}|{}|veil-db-guard {}|{}|outcome={} msg={}",
                env!("CARGO_PKG_VERSION"),
                escape_cef(event_id),
                escape_cef(event_id),
                sev,
                escape_cef(outcome),
                escape_cef(detail)
            ),
        };
        lines.push(line);
    }

    let content = format!("{}\n", lines.join("\n"));
    write_mode(out, content.as_bytes(), 0o600, true)?;
    Ok(lines.len())
}

pub fn run_lv9_m2_suite(work_dir: &Path) -> Result<DbLv9M2SuiteReport, String> {
    let ws = work_dir.join("db-onboarding-ws");
    let _ = fs::remove_dir_all(&ws);

    let init_rep = run_init(&InitArgs {
        dir: ws.clone(),
        database: "prod_app".to_string(),
        app_role: "agent_reader".to_string(),
        tenant_column: "tenant_id".to_string(),
        force: true,
    })?;
    let clean_doc = run_doctor(&ws)?;
    let doctor_clean_healthy = clean_doc.healthy && clean_doc.fail_count == 0;

    // Negative control 1: overly permissive policy file (`0644`)
    #[cfg(unix)]
    let doctor_caught_bad_perms = {
        let p = ws.join("veil-db-guard.yaml");
        fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).map_err(|e| e.to_string())?;
        let d = run_doctor(&ws)?;
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
        !d.healthy
            && d.checks
                .iter()
                .any(|c| c.id == "config_permissions" && c.status == DbCheckStatus::Fail)
    };
    #[cfg(not(unix))]
    let doctor_caught_bad_perms = true;

    // Negative control 2: unsafe `USING (true)` RLS bypass injected into SQL
    let sql_path = ws.join("sql/01_least_privilege_rls.sql");
    let orig_sql = fs::read_to_string(&sql_path).map_err(|e| e.to_string())?;
    fs::write(
        &sql_path,
        format!("{orig_sql}\nCREATE POLICY bad ON public.customers USING (true);\n"),
    )
    .map_err(|e| e.to_string())?;
    let bad_sql_doc = run_doctor(&ws)?;
    let doctor_caught_rls_using_true_bypass = !bad_sql_doc.healthy
        && bad_sql_doc
            .checks
            .iter()
            .any(|c| c.id == "sql_force_rls_enforced" && c.status == DbCheckStatus::Fail);
    fs::write(&sql_path, &orig_sql).map_err(|e| e.to_string())?;

    // Negative control 3: hardcoded DB connection password in YAML
    let pol_path = ws.join("veil-db-guard.yaml");
    let orig_pol = fs::read_to_string(&pol_path).map_err(|e| e.to_string())?;
    fs::write(
        &pol_path,
        format!("{orig_pol}\n# dsn: postgres://agent:synthetic_pass@127.0.0.1/prod_app\n"),
    )
    .map_err(|e| e.to_string())?;
    let bad_cred_doc = run_doctor(&ws)?;
    let doctor_caught_hardcoded_password = !bad_cred_doc.healthy
        && bad_cred_doc
            .checks
            .iter()
            .any(|c| c.id == "no_hardcoded_passwords" && c.status == DbCheckStatus::Fail);
    fs::write(&pol_path, &orig_pol).map_err(|e| e.to_string())?;

    // SIEM Export verification (OTel JSONL + CEF)
    let fixture = work_dir.join("sample-agent-db-suite.json");
    fs::write(
        &fixture,
        serde_json::to_string_pretty(&json!({
            "schema_version": "lv7-m1-agent-db-v1",
            "k04_supabase_mcp_rls_leak": {
                "l2_other_tenant_rows": 0,
                "l2_unset_guc_rows": 0,
                "all_passed": true
            },
            "k05_replit_db_deletion": {
                "l2_executives_remaining": 1200,
                "l2_companies_remaining": 1190,
                "all_passed": true
            }
        }))
        .unwrap(),
    )
    .map_err(|e| e.to_string())?;
    let otel_out = work_dir.join("db-audit.otel.jsonl");
    let cef_out = work_dir.join("db-audit.cef.log");
    let otel_lines_exported = run_export_siem(&fixture, SiemFormatArg::OtelJson, &otel_out)?;
    let cef_lines_exported = run_export_siem(&fixture, SiemFormatArg::Cef, &cef_out)?;

    let otel_valid = fs::read_to_string(&otel_out)
        .map_err(|e| e.to_string())?
        .lines()
        .all(|l| serde_json::from_str::<Value>(l).is_ok());
    let cef_valid = fs::read_to_string(&cef_out)
        .map_err(|e| e.to_string())?
        .lines()
        .all(|l| l.starts_with("CEF:0|Veil|veil-db-guard|"));

    let all_passed = init_rep.generated_files.len() == 4
        && doctor_clean_healthy
        && doctor_caught_bad_perms
        && doctor_caught_rls_using_true_bypass
        && doctor_caught_hardcoded_password
        && otel_lines_exported == 2
        && cef_lines_exported == 2
        && otel_valid
        && cef_valid;

    Ok(DbLv9M2SuiteReport {
        schema_version: "veil-db-guard-lv9-m2-v1".to_string(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        init_generated_count: init_rep.generated_files.len(),
        doctor_clean_healthy,
        doctor_caught_bad_perms,
        doctor_caught_rls_using_true_bypass,
        doctor_caught_hardcoded_password,
        otel_lines_exported,
        cef_lines_exported,
        all_passed,
    })
}

pub fn execute_init(args: InitArgs) -> Result<i32, GuardError> {
    match run_init(&args) {
        Ok(rep) => {
            println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
            Ok(0)
        }
        Err(e) => {
            eprintln!("veil-db-guard init error: {e}");
            Ok(2)
        }
    }
}

pub fn execute_doctor(args: DoctorArgs) -> Result<i32, GuardError> {
    match run_doctor(&args.dir) {
        Ok(rep) => {
            if args.json {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
            } else {
                println!(
                    "veil-db-guard doctor: {} (pass={}, warn={}, fail={})",
                    if rep.healthy { "HEALTHY" } else { "UNHEALTHY" },
                    rep.passed_count,
                    rep.warn_count,
                    rep.fail_count
                );
                for c in &rep.checks {
                    println!("  [{:?}] {}: {}", c.status, c.id, c.detail);
                    if let Some(rem) = &c.remediation {
                        println!("         remediation: {rem}");
                    }
                }
            }
            Ok(if rep.healthy { 0 } else { 1 })
        }
        Err(e) => {
            eprintln!("veil-db-guard doctor error: {e}");
            Ok(2)
        }
    }
}

pub fn execute_export_siem(args: ExportSiemArgs) -> Result<i32, GuardError> {
    match run_export_siem(&args.input, args.format, &args.out) {
        Ok(count) => {
            println!(
                "{}",
                json!({
                    "exported_events": count,
                    "format": args.format,
                    "out": args.out.display().to_string()
                })
            );
            Ok(0)
        }
        Err(e) => {
            eprintln!("veil-db-guard export-siem error: {e}");
            Ok(2)
        }
    }
}

pub fn execute_lv9_m2_suite(args: Lv9M2SuiteArgs) -> Result<i32, GuardError> {
    if args.work_dir.exists() && args.work_dir.starts_with("/tmp") {
        let _ = fs::remove_dir_all(&args.work_dir);
    }
    if let Err(e) = fs::create_dir_all(&args.work_dir) {
        eprintln!("create work_dir error: {e}");
        return Ok(2);
    }
    match run_lv9_m2_suite(&args.work_dir) {
        Ok(rep) => {
            let text = serde_json::to_string_pretty(&rep).unwrap_or_default();
            if let Some(out) = &args.json_out {
                let _ = write_mode(out, text.as_bytes(), 0o644, true);
            }
            println!("{text}");
            Ok(if rep.all_passed { 0 } else { 1 })
        }
        Err(e) => {
            eprintln!("veil-db-guard lv9-m2-suite error: {e}");
            Ok(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn db_onboarding_doctor_negative_controls_and_siem_pass() {
        let dir = tempdir().unwrap();
        let rep = run_lv9_m2_suite(dir.path()).expect("lv9 m2 db suite");
        assert!(rep.all_passed, "db lv9 m2 failed: {rep:?}");
    }
}
