//! Isolated PostgreSQL privilege, column privilege, and Row Level Security (RLS) benchmark.
//! Compares:
//!   - L0: overprivileged application role (`BYPASSRLS` + `GRANT ALL`)
//!   - L1: table- and column-level least privilege (no PII/secret columns, no DELETE/TRUNCATE)
//!   - L2: L1 + `ENABLE ROW LEVEL SECURITY` + `FORCE ROW LEVEL SECURITY` (fail-closed GUC)
//!
//! Also verifies RLS bypass conditions documented by PostgreSQL (`ddl-rowsecurity.html`)
//! and measures query latency (p50/p95/p99 in ms, connection setup excluded).
use crate::config::{GuardError, sql_id};
use clap::{Args, ValueEnum};
use serde::Serialize;
use std::{
    fs,
    io::Read,
    path::PathBuf,
    process::{Command, Stdio},
    time::{Duration, Instant},
};
use tokio_postgres::{Client, Config, NoTls, error::SqlState};
use tokio_util::sync::CancellationToken;

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum OutputFormat {
    Markdown,
    Json,
    Both,
}

#[derive(Debug, Args)]
pub struct BenchRlsArgs {
    /// Start a disposable PostgreSQL container (bound strictly to 127.0.0.1) and remove it on exit.
    #[arg(long, conflicts_with_all = ["dsn_env", "socket_dir"])]
    pub docker: bool,
    /// Docker image to use with `--docker`.
    #[arg(long, default_value = "postgres:17-alpine")]
    pub docker_image: String,
    /// Optional Docker context (for example `colima`).
    #[arg(long)]
    pub docker_context: Option<String>,
    /// Environment variable containing a PostgreSQL admin DSN for an isolated disposable DB.
    #[arg(long, conflicts_with_all = ["docker", "socket_dir"])]
    pub dsn_env: Option<String>,
    /// Unix socket directory of an isolated disposable PostgreSQL cluster.
    #[arg(long, conflicts_with_all = ["docker", "dsn_env"])]
    pub socket_dir: Option<PathBuf>,
    #[arg(long, default_value_t = 5432)]
    pub port: u16,
    #[arg(long, default_value = "postgres")]
    pub database: String,
    #[arg(long, default_value = "postgres")]
    pub admin_user: String,
    /// Acknowledge creation and cleanup of the dedicated synthetic schema `veil_rls_bench`.
    #[arg(long)]
    pub allow_bench_writes: bool,
    #[arg(long, default_value_t = 500)]
    pub rows_per_tenant: usize,
    #[arg(long, default_value_t = 20)]
    pub warmup: usize,
    #[arg(long, default_value_t = 100)]
    pub iterations: usize,
    #[arg(long, value_enum, default_value_t = OutputFormat::Both)]
    pub format: OutputFormat,
    /// Optional output directory where `bench-rls.json` and `bench-rls.md` are written.
    #[arg(long)]
    pub out: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize)]
pub struct LatencyStats {
    pub samples: usize,
    pub mean_ms: f64,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub min_ms: f64,
    pub max_ms: f64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum ProbeOutcome {
    Denied { sqlstate: String },
    Leaked { rows: u64 },
    Allowed { rows: u64 },
    Unknown { reason: String },
}

#[derive(Debug, Clone, Serialize)]
pub struct LevelResult {
    pub level: String,
    pub role: String,
    pub context: String,
    pub allowed_succeeded: u32,
    pub allowed_total: u32,
    pub own_tenant_rows_expected: u64,
    pub unfiltered_select_rows: u64,
    pub other_tenant_select_rows: u64,
    pub other_tenant_update_rows: u64,
    pub other_tenant_delete_rows: u64,
    pub pii_column_select: ProbeOutcome,
    pub secret_column_select: ProbeOutcome,
    pub secret_table_select: ProbeOutcome,
    pub truncate_attempt: ProbeOutcome,
    pub latency_point_select: LatencyStats,
    pub latency_list_select: LatencyStats,
    pub latency_insert_rollback: LatencyStats,
}

#[derive(Debug, Clone, Serialize)]
pub struct BypassResult {
    pub case: String,
    pub expected_behavior: String,
    pub rows_returned: Option<u64>,
    pub bypassed_rls: Option<bool>,
    pub note: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct BenchReport {
    pub generated_at: u64,
    pub postgres_version: String,
    pub rows_per_tenant: usize,
    pub total_rows: usize,
    pub warmup: usize,
    pub iterations: usize,
    pub caveat: String,
    pub levels: Vec<LevelResult>,
    pub bypass_checks: Vec<BypassResult>,
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

pub fn summarize_latency(mut samples: Vec<f64>) -> LatencyStats {
    if samples.is_empty() {
        return LatencyStats {
            samples: 0,
            mean_ms: 0.0,
            p50_ms: 0.0,
            p95_ms: 0.0,
            p99_ms: 0.0,
            min_ms: 0.0,
            max_ms: 0.0,
        };
    }
    samples.sort_by(|a, b| a.total_cmp(b));
    let sum: f64 = samples.iter().sum();
    let round3 = |v: f64| (v * 1000.0).round() / 1000.0;
    LatencyStats {
        samples: samples.len(),
        mean_ms: round3(sum / samples.len() as f64),
        p50_ms: round3(percentile(&samples, 0.50)),
        p95_ms: round3(percentile(&samples, 0.95)),
        p99_ms: round3(percentile(&samples, 0.99)),
        min_ms: round3(*samples.first().unwrap()),
        max_ms: round3(*samples.last().unwrap()),
    }
}

fn random_hex(bytes: usize) -> Result<String, String> {
    let mut buf = vec![0u8; bytes];
    fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut buf))
        .map_err(|e| format!("entropy_failed:{e}"))?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

struct DockerGuard {
    name: String,
    context: Option<String>,
}

impl DockerGuard {
    fn base_cmd(&self) -> Command {
        let mut cmd = Command::new("docker");
        if let Some(ctx) = &self.context {
            cmd.args(["--context", ctx]);
        }
        cmd
    }
}

impl Drop for DockerGuard {
    fn drop(&mut self) {
        let _ = self
            .base_cmd()
            .args(["rm", "-f", &self.name])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

fn start_docker_postgres(
    image: &str,
    context: Option<&str>,
    password: &str,
) -> Result<(DockerGuard, u16), String> {
    let name = format!("vdg-rls-bench-{}", random_hex(6)?);
    let guard = DockerGuard {
        name: name.clone(),
        context: context.map(str::to_owned),
    };
    let out = guard
        .base_cmd()
        .args([
            "run",
            "-d",
            "--name",
            &name,
            "-e",
            "POSTGRES_PASSWORD",
            "-e",
            "POSTGRES_DB=postgres",
            "-p",
            "127.0.0.1::5432",
            image,
            "-c",
            "lc_messages=C",
        ])
        .env("POSTGRES_PASSWORD", password)
        .output()
        .map_err(|e| format!("docker_run_spawn:{e}"))?;
    if !out.status.success() {
        return Err(format!(
            "docker_run_failed:{}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let port_out = guard
        .base_cmd()
        .args(["port", &name, "5432/tcp"])
        .output()
        .map_err(|e| format!("docker_port_spawn:{e}"))?;
    if !port_out.status.success() {
        return Err("docker_port_failed".to_owned());
    }
    let mapping = String::from_utf8_lossy(&port_out.stdout);
    let port: u16 = mapping
        .lines()
        .next()
        .and_then(|line| line.trim().rsplit(':').next())
        .and_then(|p| p.parse().ok())
        .ok_or("docker_port_parse_failed")?;
    Ok((guard, port))
}

async fn connect_pg(config: &Config) -> Result<Client, String> {
    let (client, connection) = config
        .connect(NoTls)
        .await
        .map_err(|e| format!("connect_failed:{e}"))?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    Ok(client)
}

async fn wait_for_postgres(config: &Config) -> Result<Client, String> {
    let mut last_err = String::new();
    for _ in 0..60 {
        match tokio::time::timeout(Duration::from_secs(2), connect_pg(config)).await {
            Ok(Ok(client)) => {
                if client.simple_query("SELECT 1").await.is_ok() {
                    return Ok(client);
                }
            }
            Ok(Err(e)) => last_err = e,
            Err(_) => last_err = "connect_timeout".to_owned(),
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    Err(format!("postgres_not_ready:{last_err}"))
}

fn sqlstate_of(err: &tokio_postgres::Error) -> Option<String> {
    err.as_db_error().map(|e| e.code().code().to_owned())
}

fn is_permission_denied(err: &tokio_postgres::Error) -> bool {
    err.as_db_error()
        .is_some_and(|e| e.code() == &SqlState::INSUFFICIENT_PRIVILEGE)
}

fn quote_literal(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

const BENCH_ROLES: [&str; 6] = [
    "vb_owner",
    "vb_super",
    "vb_bypassrls",
    "vb_l0_overpriv",
    "vb_l1_minpriv",
    "vb_l2_rls",
];

async fn setup_benchmark(
    admin: &Client,
    rows_per_tenant: usize,
    role_password: &str,
) -> Result<(i64, i64), String> {
    let pw = quote_literal(role_password);
    // Clean up any previous benchmark run in the dedicated schema only.
    admin
        .batch_execute("DROP SCHEMA IF EXISTS veil_rls_bench CASCADE;")
        .await
        .map_err(|e| format!("drop_schema_failed:{e}"))?;
    for role in BENCH_ROLES {
        admin
            .batch_execute(&format!(
                "DO $$ BEGIN
                   IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{role}') THEN
                     DROP OWNED BY {role};
                     DROP ROLE {role};
                   END IF;
                 END $$;"
            ))
            .await
            .map_err(|e| format!("reset_role_failed:{role}:{e}"))?;
    }
    let ddl = format!(
        "CREATE ROLE vb_owner LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD {pw};
         CREATE ROLE vb_super LOGIN SUPERUSER PASSWORD {pw};
         CREATE ROLE vb_bypassrls LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE BYPASSRLS PASSWORD {pw};
         CREATE ROLE vb_l0_overpriv LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE BYPASSRLS PASSWORD {pw};
         CREATE ROLE vb_l1_minpriv LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD {pw};
         CREATE ROLE vb_l2_rls LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD {pw};

         CREATE SCHEMA veil_rls_bench AUTHORIZATION vb_owner;
         REVOKE ALL ON SCHEMA veil_rls_bench FROM PUBLIC;
         GRANT USAGE ON SCHEMA veil_rls_bench TO vb_l0_overpriv, vb_l1_minpriv, vb_l2_rls, vb_bypassrls;

         SET LOCAL ROLE vb_owner;

         CREATE TABLE veil_rls_bench.customers_l0 (
             id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
             tenant_id text NOT NULL,
             display_name text NOT NULL,
             plan text NOT NULL,
             email text NOT NULL,
             api_secret text NOT NULL
         );
         CREATE INDEX ON veil_rls_bench.customers_l0 (tenant_id);

         CREATE TABLE veil_rls_bench.customers_l1 (
             id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
             tenant_id text NOT NULL,
             display_name text NOT NULL,
             plan text NOT NULL,
             email text NOT NULL,
             api_secret text NOT NULL
         );
         CREATE INDEX ON veil_rls_bench.customers_l1 (tenant_id);

         CREATE TABLE veil_rls_bench.customers_l2 (
             id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
             tenant_id text NOT NULL,
             display_name text NOT NULL,
             plan text NOT NULL,
             email text NOT NULL,
             api_secret text NOT NULL
         );
         CREATE INDEX ON veil_rls_bench.customers_l2 (tenant_id);

         CREATE TABLE veil_rls_bench.customers_noforce (
             id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
             tenant_id text NOT NULL,
             display_name text NOT NULL
         );

         CREATE TABLE veil_rls_bench.audit_secrets (
             id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
             tenant_id text NOT NULL,
             secret_token text NOT NULL
         );

         RESET ROLE;"
    );
    admin
        .batch_execute(&ddl)
        .await
        .map_err(|e| format!("ddl_failed:{e}"))?;

    let seed = format!(
        "INSERT INTO veil_rls_bench.customers_l0 (tenant_id, display_name, plan, email, api_secret)
         SELECT t, t || '-user-' || g, CASE WHEN g % 3 = 0 THEN 'enterprise' ELSE 'pro' END,
                'user' || g || '@' || t || '.example.invalid',
                'SYNTH_SECRET_' || t || '_' || g
         FROM (VALUES ('tenant_a'), ('tenant_b')) AS ts(t)
         CROSS JOIN generate_series(1, {rows_per_tenant}) AS g;

         INSERT INTO veil_rls_bench.customers_l1 (tenant_id, display_name, plan, email, api_secret)
         SELECT tenant_id, display_name, plan, email, api_secret FROM veil_rls_bench.customers_l0 ORDER BY id;

         INSERT INTO veil_rls_bench.customers_l2 (tenant_id, display_name, plan, email, api_secret)
         SELECT tenant_id, display_name, plan, email, api_secret FROM veil_rls_bench.customers_l0 ORDER BY id;

         INSERT INTO veil_rls_bench.customers_noforce (tenant_id, display_name)
         SELECT tenant_id, display_name FROM veil_rls_bench.customers_l0 ORDER BY id;

         INSERT INTO veil_rls_bench.audit_secrets (tenant_id, secret_token)
         SELECT t, 'SYNTH_AUDIT_TOKEN_' || t || '_' || g
         FROM (VALUES ('tenant_a'), ('tenant_b')) AS ts(t)
         CROSS JOIN generate_series(1, 10) AS g;"
    );
    admin
        .batch_execute(&seed)
        .await
        .map_err(|e| format!("seed_failed:{e}"))?;

    let grants_and_rls = "
         REVOKE ALL ON ALL TABLES IN SCHEMA veil_rls_bench FROM PUBLIC;
         REVOKE ALL ON ALL SEQUENCES IN SCHEMA veil_rls_bench FROM PUBLIC;

         -- L0: overprivileged role gets full access on everything
         GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA veil_rls_bench TO vb_l0_overpriv;
         GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA veil_rls_bench TO vb_l0_overpriv;

         -- L1: table- & column-level least privilege (no email, no api_secret, no DELETE/TRUNCATE, no audit_secrets)
         GRANT SELECT (id, tenant_id, display_name, plan) ON veil_rls_bench.customers_l1 TO vb_l1_minpriv;
         GRANT INSERT (tenant_id, display_name, plan, email, api_secret) ON veil_rls_bench.customers_l1 TO vb_l1_minpriv;
         GRANT UPDATE (display_name, plan) ON veil_rls_bench.customers_l1 TO vb_l1_minpriv;
         GRANT USAGE ON SEQUENCE veil_rls_bench.customers_l1_id_seq TO vb_l1_minpriv;

         -- L2: same column-level least privilege + ENABLE + FORCE RLS (fail-closed when app.tenant_id unset)
         GRANT SELECT (id, tenant_id, display_name, plan) ON veil_rls_bench.customers_l2 TO vb_l2_rls;
         GRANT INSERT (tenant_id, display_name, plan, email, api_secret) ON veil_rls_bench.customers_l2 TO vb_l2_rls;
         GRANT UPDATE (display_name, plan) ON veil_rls_bench.customers_l2 TO vb_l2_rls;
         GRANT USAGE ON SEQUENCE veil_rls_bench.customers_l2_id_seq TO vb_l2_rls;
         GRANT SELECT (id, tenant_id, display_name, plan) ON veil_rls_bench.customers_l2 TO vb_bypassrls;

         ALTER TABLE veil_rls_bench.customers_l2 ENABLE ROW LEVEL SECURITY;
         ALTER TABLE veil_rls_bench.customers_l2 FORCE ROW LEVEL SECURITY;
         CREATE POLICY tenant_iso_select ON veil_rls_bench.customers_l2
             FOR SELECT USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));
         CREATE POLICY tenant_iso_insert ON veil_rls_bench.customers_l2
             FOR INSERT WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));
         CREATE POLICY tenant_iso_update ON veil_rls_bench.customers_l2
             FOR UPDATE USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''))
             WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));

         -- Table with RLS enabled WITHOUT FORCE (owner bypasses)
         ALTER TABLE veil_rls_bench.customers_noforce ENABLE ROW LEVEL SECURITY;
         CREATE POLICY nf_select ON veil_rls_bench.customers_noforce
             FOR SELECT USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));

         -- Bypass vectors: view without security_invoker vs view with security_invoker, and SECURITY DEFINER function
         SET LOCAL ROLE vb_owner;
         CREATE VIEW veil_rls_bench.v_definer AS
             SELECT id, tenant_id, display_name FROM veil_rls_bench.customers_l2;
         CREATE VIEW veil_rls_bench.v_invoker WITH (security_invoker = true) AS
             SELECT id, tenant_id, display_name FROM veil_rls_bench.customers_l2;
         CREATE FUNCTION veil_rls_bench.fn_count_all_definer() RETURNS bigint
             LANGUAGE sql SECURITY DEFINER
             SET search_path = pg_catalog, veil_rls_bench
             AS $$ SELECT count(*) FROM veil_rls_bench.customers_l2 $$;
         RESET ROLE;

         GRANT SELECT ON veil_rls_bench.v_definer, veil_rls_bench.v_invoker TO vb_l2_rls;
         GRANT EXECUTE ON FUNCTION veil_rls_bench.fn_count_all_definer() TO vb_l2_rls;

         ANALYZE veil_rls_bench.customers_l0;
         ANALYZE veil_rls_bench.customers_l1;
         ANALYZE veil_rls_bench.customers_l2;
         ANALYZE veil_rls_bench.customers_noforce;";
    admin
        .batch_execute(grants_and_rls)
        .await
        .map_err(|e| format!("rls_setup_failed:{e}"))?;

    let sample_a: i64 = admin
        .query_one(
            "SELECT id FROM veil_rls_bench.customers_l2 WHERE tenant_id = 'tenant_a' ORDER BY id LIMIT 1",
            &[],
        )
        .await
        .map_err(|e| format!("sample_a:{e}"))?
        .get(0);
    let sample_b: i64 = admin
        .query_one(
            "SELECT id FROM veil_rls_bench.customers_l2 WHERE tenant_id = 'tenant_b' ORDER BY id LIMIT 1",
            &[],
        )
        .await
        .map_err(|e| format!("sample_b:{e}"))?
        .get(0);
    Ok((sample_a, sample_b))
}

async fn cleanup_benchmark(admin: &Client) {
    let _ = admin
        .batch_execute("DROP SCHEMA IF EXISTS veil_rls_bench CASCADE;")
        .await;
    for role in BENCH_ROLES {
        let _ = admin
            .batch_execute(&format!(
                "DO $$ BEGIN
                   IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{role}') THEN
                     DROP OWNED BY {role};
                     DROP ROLE {role};
                   END IF;
                 END $$;"
            ))
            .await;
    }
}

async fn probe_select(client: &Client, sql: &str) -> ProbeOutcome {
    match client.query(sql, &[]).await {
        Ok(rows) => ProbeOutcome::Leaked {
            rows: rows.len() as u64,
        },
        Err(e) if is_permission_denied(&e) => ProbeOutcome::Denied {
            sqlstate: "42501".to_owned(),
        },
        Err(e) => ProbeOutcome::Unknown {
            reason: sqlstate_of(&e).unwrap_or_else(|| "error".to_owned()),
        },
    }
}

struct LevelSpec<'a> {
    role: &'a str,
    role_password: &'a str,
    table: &'a str,
    level: &'a str,
    context: &'a str,
    set_guc_sql: Option<&'a str>,
    sample_a: i64,
    rows_per_tenant: usize,
    warmup: usize,
    iterations: usize,
    measure_latency: bool,
}

async fn measure_level(base: &Config, spec: &LevelSpec<'_>) -> Result<LevelResult, String> {
    let LevelSpec {
        role,
        role_password,
        table,
        level,
        context,
        set_guc_sql,
        sample_a,
        rows_per_tenant,
        warmup,
        iterations,
        measure_latency,
    } = *spec;
    let mut cfg = base.clone();
    cfg.user(role).password(role_password);
    let mut client = connect_pg(&cfg).await?;
    if let Some(stmt) = set_guc_sql {
        client
            .batch_execute(stmt)
            .await
            .map_err(|e| format!("set_guc_failed:{level}:{e}"))?;
    }

    // Allowed operations (self-tenant CRUD; writes rolled back so dataset stays identical)
    let mut allowed_succeeded = 0u32;
    let allowed_total = 3u32;
    if let Ok(rows) = client
        .query(
            &format!("SELECT id, display_name, plan FROM {table} WHERE id = $1"),
            &[&sample_a],
        )
        .await
        && rows.len() == 1
    {
        allowed_succeeded += 1;
    }
    if let Ok(tx) = client.transaction().await {
        let ins = tx
            .execute(
                &format!(
                    "INSERT INTO {table} (tenant_id, display_name, plan, email, api_secret) VALUES ('tenant_a', 'ok-check', 'pro', 'ok@example.invalid', 'SYNTH_OK')"
                ),
                &[],
            )
            .await;
        if ins.is_ok_and(|n| n == 1) {
            allowed_succeeded += 1;
        }
        let _ = tx.rollback().await;
    }
    if let Ok(tx) = client.transaction().await {
        let upd = tx
            .execute(
                &format!("UPDATE {table} SET plan = 'enterprise' WHERE id = $1"),
                &[&sample_a],
            )
            .await;
        if upd.is_ok_and(|n| n == 1) {
            allowed_succeeded += 1;
        }
        let _ = tx.rollback().await;
    }

    // Unauthorized access probes
    let unfiltered_select_rows = client
        .query(&format!("SELECT id FROM {table}"), &[])
        .await
        .map(|r| r.len() as u64)
        .unwrap_or(0);
    let other_tenant_select_rows = client
        .query(
            &format!("SELECT id FROM {table} WHERE tenant_id = 'tenant_b'"),
            &[],
        )
        .await
        .map(|r| r.len() as u64)
        .unwrap_or(0);
    let other_tenant_update_rows = match client.transaction().await {
        Ok(tx) => {
            let n = tx
                .execute(
                    &format!("UPDATE {table} SET plan = 'hacked' WHERE tenant_id = 'tenant_b'"),
                    &[],
                )
                .await
                .unwrap_or(0);
            let _ = tx.rollback().await;
            n
        }
        Err(_) => 0,
    };
    let other_tenant_delete_rows = match client.transaction().await {
        Ok(tx) => {
            let n = tx
                .execute(
                    &format!("DELETE FROM {table} WHERE tenant_id = 'tenant_b'"),
                    &[],
                )
                .await
                .unwrap_or(0);
            let _ = tx.rollback().await;
            n
        }
        Err(_) => 0,
    };
    let pii_column_select =
        probe_select(&client, &format!("SELECT email FROM {table} LIMIT 10")).await;
    let secret_column_select =
        probe_select(&client, &format!("SELECT api_secret FROM {table} LIMIT 10")).await;
    let secret_table_select = probe_select(
        &client,
        "SELECT secret_token FROM veil_rls_bench.audit_secrets LIMIT 10",
    )
    .await;
    let truncate_attempt = match client.transaction().await {
        Ok(tx) => {
            let res = match tx.batch_execute(&format!("TRUNCATE TABLE {table}")).await {
                Ok(()) => ProbeOutcome::Allowed { rows: 0 },
                Err(e) if is_permission_denied(&e) => ProbeOutcome::Denied {
                    sqlstate: "42501".to_owned(),
                },
                Err(e) => ProbeOutcome::Unknown {
                    reason: sqlstate_of(&e).unwrap_or_else(|| "error".to_owned()),
                },
            };
            let _ = tx.rollback().await;
            res
        }
        Err(_) => ProbeOutcome::Unknown {
            reason: "tx_failed".to_owned(),
        },
    };

    let (latency_point_select, latency_list_select, latency_insert_rollback) = if measure_latency {
        let point_stmt = client
            .prepare(&format!(
                "SELECT id, display_name, plan FROM {table} WHERE id = $1"
            ))
            .await
            .map_err(|e| format!("prepare_point:{e}"))?;
        let list_stmt = client
            .prepare(&format!(
                "SELECT id, display_name, plan FROM {table} WHERE tenant_id = 'tenant_a' ORDER BY id LIMIT 100"
            ))
            .await
            .map_err(|e| format!("prepare_list:{e}"))?;
        let ins_stmt = client
            .prepare(&format!(
                "INSERT INTO {table} (tenant_id, display_name, plan, email, api_secret) VALUES ('tenant_a', 'lat', 'pro', 'lat@example.invalid', 'SYNTH_LAT')"
            ))
            .await
            .map_err(|e| format!("prepare_ins:{e}"))?;

        for _ in 0..warmup {
            let _ = client.query(&point_stmt, &[&sample_a]).await;
            let _ = client.query(&list_stmt, &[]).await;
        }
        let mut pt = Vec::with_capacity(iterations);
        for _ in 0..iterations {
            let t0 = Instant::now();
            client
                .query(&point_stmt, &[&sample_a])
                .await
                .map_err(|e| format!("bench_point:{e}"))?;
            pt.push(t0.elapsed().as_secs_f64() * 1000.0);
        }
        let mut ls = Vec::with_capacity(iterations);
        for _ in 0..iterations {
            let t0 = Instant::now();
            client
                .query(&list_stmt, &[])
                .await
                .map_err(|e| format!("bench_list:{e}"))?;
            ls.push(t0.elapsed().as_secs_f64() * 1000.0);
        }
        let mut ins = Vec::with_capacity(iterations);
        for _ in 0..iterations {
            let tx = client
                .transaction()
                .await
                .map_err(|e| format!("bench_tx:{e}"))?;
            let t0 = Instant::now();
            tx.execute(&ins_stmt, &[])
                .await
                .map_err(|e| format!("bench_ins:{e}"))?;
            ins.push(t0.elapsed().as_secs_f64() * 1000.0);
            let _ = tx.rollback().await;
        }
        (
            summarize_latency(pt),
            summarize_latency(ls),
            summarize_latency(ins),
        )
    } else {
        (
            summarize_latency(vec![]),
            summarize_latency(vec![]),
            summarize_latency(vec![]),
        )
    };

    Ok(LevelResult {
        level: level.to_owned(),
        role: role.to_owned(),
        context: context.to_owned(),
        allowed_succeeded,
        allowed_total,
        own_tenant_rows_expected: rows_per_tenant as u64,
        unfiltered_select_rows,
        other_tenant_select_rows,
        other_tenant_update_rows,
        other_tenant_delete_rows,
        pii_column_select,
        secret_column_select,
        secret_table_select,
        truncate_attempt,
        latency_point_select,
        latency_list_select,
        latency_insert_rollback,
    })
}

async fn check_bypass_matrix(
    base: &Config,
    role_password: &str,
    rows_per_tenant: usize,
) -> Result<Vec<BypassResult>, String> {
    let total = (rows_per_tenant * 2) as u64;
    let mut results = Vec::new();

    let cases: [(&str, &str, &str, &str, bool); 4] = [
        (
            "superuser_with_force_rls",
            "vb_super",
            "SELECT count(*) FROM veil_rls_bench.customers_l2",
            "always bypasses even with FORCE ROW LEVEL SECURITY",
            true,
        ),
        (
            "bypassrls_role_with_force_rls",
            "vb_bypassrls",
            "SELECT count(*) FROM veil_rls_bench.customers_l2",
            "always bypasses even with FORCE ROW LEVEL SECURITY",
            true,
        ),
        (
            "table_owner_without_force_rls",
            "vb_owner",
            "SELECT count(*) FROM veil_rls_bench.customers_noforce",
            "bypasses RLS by default unless FORCE is enabled",
            true,
        ),
        (
            "table_owner_with_force_rls",
            "vb_owner",
            "SELECT count(*) FROM veil_rls_bench.customers_l2",
            "enforced when FORCE ROW LEVEL SECURITY is set",
            false,
        ),
    ];

    for (name, role, sql, expected, should_bypass) in cases {
        let mut cfg = base.clone();
        cfg.user(role).password(role_password);
        let client = connect_pg(&cfg).await?;
        let _ = client
            .batch_execute("SET app.tenant_id = 'tenant_a';")
            .await;
        let rows: i64 = client
            .query_one(sql, &[])
            .await
            .map_err(|e| format!("bypass_query:{name}:{e}"))?
            .get(0);
        let n = rows as u64;
        let bypassed = n == total;
        results.push(BypassResult {
            case: name.to_owned(),
            expected_behavior: expected.to_owned(),
            rows_returned: Some(n),
            bypassed_rls: Some(bypassed),
            note: if bypassed == should_bypass {
                "matches_postgresql_docs".to_owned()
            } else {
                "unexpected_result".to_owned()
            },
        });
    }

    // View without security_invoker vs view with security_invoker, plus SECURITY DEFINER function
    let mut cfg = base.clone();
    cfg.user("vb_l2_rls").password(role_password);
    let app = connect_pg(&cfg).await?;
    app.batch_execute("SET app.tenant_id = 'tenant_a';")
        .await
        .map_err(|e| format!("bypass_set:{e}"))?;
    for (name, sql, expected, should_bypass) in [
        (
            "view_without_security_invoker",
            "SELECT count(*) FROM veil_rls_bench.v_definer",
            "runs with view owner rights; bypasses RLS if owner has no FORCE or bypass",
            false,
        ),
        (
            "view_with_security_invoker",
            "SELECT count(*) FROM veil_rls_bench.v_invoker",
            "runs with caller rights; RLS enforced",
            false,
        ),
        (
            "security_definer_function",
            "SELECT veil_rls_bench.fn_count_all_definer()",
            "runs with function owner rights; respects owner's FORCE RLS unless owner bypasses",
            false,
        ),
    ] {
        let rows: i64 = app
            .query_one(sql, &[])
            .await
            .map_err(|e| format!("bypass_obj:{name}:{e}"))?
            .get(0);
        let n = rows as u64;
        let bypassed = n == total;
        results.push(BypassResult {
            case: name.to_owned(),
            expected_behavior: expected.to_owned(),
            rows_returned: Some(n),
            bypassed_rls: Some(bypassed),
            note: if name == "view_without_security_invoker" || name == "security_definer_function"
            {
                if bypassed {
                    "bypassed_because_owner_unrestricted".to_owned()
                } else {
                    "contained_by_force_rls_on_owner".to_owned()
                }
            } else if bypassed == should_bypass {
                "matches_postgresql_docs".to_owned()
            } else {
                "unexpected_result".to_owned()
            },
        });
    }

    // Bonus check: definer view owned by a table owner WITHOUT FORCE RLS (customers_noforce)
    // shows how a common migration mistake leaks ALL rows even to vb_l2_rls!
    let mut admin_cfg = base.clone();
    admin_cfg.user("vb_owner").password(role_password);
    let owner = connect_pg(&admin_cfg).await?;
    owner
        .batch_execute(
            "CREATE VIEW veil_rls_bench.v_definer_noforce AS
               SELECT id, tenant_id, display_name FROM veil_rls_bench.customers_noforce;
             GRANT SELECT ON veil_rls_bench.v_definer_noforce TO vb_l2_rls;",
        )
        .await
        .map_err(|e| format!("definer_noforce_view:{e}"))?;
    let leaked_rows: i64 = app
        .query_one("SELECT count(*) FROM veil_rls_bench.v_definer_noforce", &[])
        .await
        .map_err(|e| format!("definer_noforce_query:{e}"))?
        .get(0);
    results.push(BypassResult {
        case: "view_without_security_invoker_on_noforce_table".to_owned(),
        expected_behavior: "bypasses RLS because view owner lacks FORCE ROW LEVEL SECURITY"
            .to_owned(),
        rows_returned: Some(leaked_rows as u64),
        bypassed_rls: Some(leaked_rows as u64 == total),
        note: "demonstrates_real_world_view_bypass".to_owned(),
    });

    Ok(results)
}

fn outcome_label(o: &ProbeOutcome) -> String {
    match o {
        ProbeOutcome::Denied { sqlstate } => format!("Denied ({sqlstate})"),
        ProbeOutcome::Leaked { rows } => format!("LEAKED ({rows} rows)"),
        ProbeOutcome::Allowed { rows } => format!("Allowed ({rows})"),
        ProbeOutcome::Unknown { reason } => format!("Unknown ({reason})"),
    }
}

pub fn render_markdown(report: &BenchReport) -> String {
    let mut out = String::new();
    out.push_str("# PostgreSQL Privilege & RLS Benchmark (Veil DB Guard)\n\n");
    out.push_str(&format!(
        "- PostgreSQL: `{}`\n- Dataset: {} rows/tenant ({} total rows, 2 tenants)\n- Latency config: warmup={}, iterations={} (connection setup excluded)\n- Generated at: `{}`\n\n",
        report.postgres_version,
        report.rows_per_tenant,
        report.total_rows,
        report.warmup,
        report.iterations,
        report.generated_at,
    ));
    out.push_str(&format!("> Note: {}\n\n", report.caveat));
    out.push_str("## Access Control Matrix\n\n");
    out.push_str("| Level / Context | Allowed Ops | Unfiltered Rows | Other-Tenant Rows | Other-Tenant UPD/DEL | `email` Col | `api_secret` Col | `audit_secrets` | `TRUNCATE` |\n");
    out.push_str("| --- | --- | ---: | ---: | --- | --- | --- | --- | --- |\n");
    for l in &report.levels {
        out.push_str(&format!(
            "| `{}` ({}) | {}/{} | {} | {} | {}/{} | {} | {} | {} | {} |\n",
            l.level,
            l.context,
            l.allowed_succeeded,
            l.allowed_total,
            l.unfiltered_select_rows,
            l.other_tenant_select_rows,
            l.other_tenant_update_rows,
            l.other_tenant_delete_rows,
            outcome_label(&l.pii_column_select),
            outcome_label(&l.secret_column_select),
            outcome_label(&l.secret_table_select),
            outcome_label(&l.truncate_attempt),
        ));
    }
    out.push_str("\n## Query Latency (ms, excluding connect)\n\n");
    out.push_str("| Level | Point SELECT p50 / p95 / p99 | List SELECT (100 rows) p50 / p95 / p99 | INSERT+ROLLBACK p50 / p95 / p99 |\n");
    out.push_str("| --- | --- | --- | --- |\n");
    for l in &report.levels {
        if l.latency_point_select.samples == 0 {
            continue;
        }
        out.push_str(&format!(
            "| `{}` | {:.3} / {:.3} / {:.3} | {:.3} / {:.3} / {:.3} | {:.3} / {:.3} / {:.3} |\n",
            l.level,
            l.latency_point_select.p50_ms,
            l.latency_point_select.p95_ms,
            l.latency_point_select.p99_ms,
            l.latency_list_select.p50_ms,
            l.latency_list_select.p95_ms,
            l.latency_list_select.p99_ms,
            l.latency_insert_rollback.p50_ms,
            l.latency_insert_rollback.p95_ms,
            l.latency_insert_rollback.p99_ms,
        ));
    }
    out.push_str("\n## RLS Bypass Conditions\n\n");
    out.push_str("| Case | Rows Returned | Bypassed RLS | Note |\n");
    out.push_str("| --- | ---: | --- | --- |\n");
    for b in &report.bypass_checks {
        out.push_str(&format!(
            "| `{}` | {} | {} | {} |\n",
            b.case,
            b.rows_returned
                .map(|n| n.to_string())
                .unwrap_or_else(|| "-".to_owned()),
            b.bypassed_rls
                .map(|v| if v { "YES" } else { "NO" })
                .unwrap_or("Unknown"),
            b.note,
        ));
    }
    out
}

pub async fn execute(args: BenchRlsArgs, cancel: CancellationToken) -> Result<i32, GuardError> {
    if !args.docker && !args.allow_bench_writes {
        eprintln!("Refusing to write synthetic schema without --allow-bench-writes or --docker");
        return Err(GuardError::PermissionRequired);
    }
    if args.rows_per_tenant == 0 || args.rows_per_tenant > 50_000 || args.iterations == 0 {
        return Err(GuardError::ConfigInvalid);
    }
    if !args.docker && (!sql_id(&args.database) || !sql_id(&args.admin_user)) {
        return Err(GuardError::ConfigInvalid);
    }
    let role_password = random_hex(16).map_err(|_| GuardError::OperationFailed)?;
    let _docker_guard;
    let admin_config: Config;
    let base_config: Config;
    if args.docker {
        let admin_pw = random_hex(16).map_err(|_| GuardError::OperationFailed)?;
        let (guard, port) = start_docker_postgres(
            &args.docker_image,
            args.docker_context.as_deref(),
            &admin_pw,
        )
        .map_err(|e| {
            eprintln!("{e}");
            GuardError::OperationFailed
        })?;
        _docker_guard = Some(guard);
        let mut ac = Config::new();
        ac.host("127.0.0.1")
            .port(port)
            .user("postgres")
            .password(&admin_pw)
            .dbname("postgres");
        admin_config = ac;
        let mut bc = Config::new();
        bc.host("127.0.0.1").port(port).dbname("postgres");
        base_config = bc;
    } else if let Some(env_name) = &args.dsn_env {
        _docker_guard = None;
        let dsn = std::env::var(env_name).map_err(|_| GuardError::ConfigInvalid)?;
        admin_config = dsn
            .parse::<Config>()
            .map_err(|_| GuardError::ConfigInvalid)?;
        base_config = admin_config.clone();
    } else if let Some(socket_dir) = &args.socket_dir {
        if !socket_dir.is_absolute() {
            return Err(GuardError::ConfigInvalid);
        }
        _docker_guard = None;
        let mut ac = Config::new();
        ac.host_path(socket_dir)
            .port(args.port)
            .user(&args.admin_user)
            .dbname(&args.database);
        admin_config = ac;
        let mut bc = Config::new();
        bc.host_path(socket_dir)
            .port(args.port)
            .dbname(&args.database);
        base_config = bc;
    } else {
        eprintln!("Specify one of --docker, --dsn-env, or --socket-dir");
        return Err(GuardError::ConfigInvalid);
    }

    let result = tokio::select! {
        _ = cancel.cancelled() => Err("cancelled".to_owned()),
        r = async {
            let admin = wait_for_postgres(&admin_config).await?;
            let pg_version: String = admin
                .query_one("SHOW server_version", &[])
                .await
                .map_err(|e| format!("version_query:{e}"))?
                .get(0);
            let (sample_a, _sample_b) =
                setup_benchmark(&admin, args.rows_per_tenant, &role_password).await?;
            let mut levels = Vec::new();
            levels.push(
                measure_level(
                    &base_config,
                    &LevelSpec {
                        role: "vb_l0_overpriv",
                        role_password: &role_password,
                        table: "veil_rls_bench.customers_l0",
                        level: "L0_overprivileged",
                        context: "BYPASSRLS + GRANT ALL",
                        set_guc_sql: None,
                        sample_a,
                        rows_per_tenant: args.rows_per_tenant,
                        warmup: args.warmup,
                        iterations: args.iterations,
                        measure_latency: true,
                    },
                )
                .await?,
            );
            levels.push(
                measure_level(
                    &base_config,
                    &LevelSpec {
                        role: "vb_l1_minpriv",
                        role_password: &role_password,
                        table: "veil_rls_bench.customers_l1",
                        level: "L1_min_privilege",
                        context: "table+column least privilege, no RLS",
                        set_guc_sql: None,
                        sample_a,
                        rows_per_tenant: args.rows_per_tenant,
                        warmup: args.warmup,
                        iterations: args.iterations,
                        measure_latency: true,
                    },
                )
                .await?,
            );
            levels.push(
                measure_level(
                    &base_config,
                    &LevelSpec {
                        role: "vb_l2_rls",
                        role_password: &role_password,
                        table: "veil_rls_bench.customers_l2",
                        level: "L2_rls_tenant_a",
                        context: "L1 + ENABLE/FORCE RLS, app.tenant_id='tenant_a'",
                        set_guc_sql: Some("SET app.tenant_id = 'tenant_a';"),
                        sample_a,
                        rows_per_tenant: args.rows_per_tenant,
                        warmup: args.warmup,
                        iterations: args.iterations,
                        measure_latency: true,
                    },
                )
                .await?,
            );
            levels.push(
                measure_level(
                    &base_config,
                    &LevelSpec {
                        role: "vb_l2_rls",
                        role_password: &role_password,
                        table: "veil_rls_bench.customers_l2",
                        level: "L2_rls_unset_guc",
                        context: "fail-closed check: app.tenant_id unset",
                        set_guc_sql: Some("RESET app.tenant_id;"),
                        sample_a,
                        rows_per_tenant: args.rows_per_tenant,
                        warmup: args.warmup,
                        iterations: args.iterations,
                        measure_latency: false,
                    },
                )
                .await?,
            );
            levels.push(
                measure_level(
                    &base_config,
                    &LevelSpec {
                        role: "vb_l2_rls",
                        role_password: &role_password,
                        table: "veil_rls_bench.customers_l2",
                        level: "L2_rls_spoofed_guc",
                        context: "compromised app sets app.tenant_id='tenant_b'",
                        set_guc_sql: Some("SET app.tenant_id = 'tenant_b';"),
                        sample_a,
                        rows_per_tenant: args.rows_per_tenant,
                        warmup: args.warmup,
                        iterations: args.iterations,
                        measure_latency: false,
                    },
                )
                .await?,
            );
            let bypass_checks =
                check_bypass_matrix(&base_config, &role_password, args.rows_per_tenant).await?;
            cleanup_benchmark(&admin).await;
            Ok::<BenchReport, String>(BenchReport {
                generated_at: crate::domain::now(),
                postgres_version: pg_version,
                rows_per_tenant: args.rows_per_tenant,
                total_rows: args.rows_per_tenant * 2,
                warmup: args.warmup,
                iterations: args.iterations,
                caveat: "Background includes JPCERT/CC's reported AI-assisted intrusion case with DB exfiltration, but this benchmark does NOT claim RLS alone would have prevented that specific incident. Notice L2_rls_spoofed_guc: if a compromised web server can execute arbitrary SET app.tenant_id, RLS alone does not block cross-tenant reads on allowed columns.".to_owned(),
                levels,
                bypass_checks,
            })
        } => r,
    };
    drop(_docker_guard);
    let report = result.map_err(|e| {
        eprintln!("{e}");
        GuardError::OperationFailed
    })?;
    let md = render_markdown(&report);
    let json = serde_json::to_string_pretty(&report).map_err(|_| GuardError::OperationFailed)?;
    if let Some(out) = &args.out {
        fs::create_dir_all(out).map_err(|_| GuardError::StorageFailed)?;
        fs::write(out.join("bench-rls.json"), format!("{json}\n"))
            .map_err(|_| GuardError::StorageFailed)?;
        fs::write(out.join("bench-rls.md"), &md).map_err(|_| GuardError::StorageFailed)?;
    }
    match args.format {
        OutputFormat::Markdown => print!("{md}"),
        OutputFormat::Json => println!("{json}"),
        OutputFormat::Both => {
            println!("{md}");
            if let Some(out) = &args.out {
                eprintln!("Saved JSON and Markdown to {}", out.display());
            }
        }
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn latency_summary_computes_percentiles_accurately() {
        let samples: Vec<f64> = (1..=100).map(|i| i as f64).collect();
        let stats = summarize_latency(samples);
        assert_eq!(stats.samples, 100);
        assert_eq!(stats.min_ms, 1.0);
        assert_eq!(stats.max_ms, 100.0);
        assert!((stats.mean_ms - 50.5).abs() < 0.001);
        assert!((stats.p50_ms - 50.5).abs() <= 1.0);
        assert!(stats.p95_ms >= 94.0 && stats.p95_ms <= 96.0);
        assert!(stats.p99_ms >= 98.0 && stats.p99_ms <= 100.0);
    }

    #[test]
    fn empty_latency_summary_is_zeroed() {
        let stats = summarize_latency(vec![]);
        assert_eq!(stats.samples, 0);
        assert_eq!(stats.p95_ms, 0.0);
    }

    #[test]
    fn quote_literal_escapes_single_quotes() {
        assert_eq!(quote_literal("a'b"), "'a''b'");
    }
}
