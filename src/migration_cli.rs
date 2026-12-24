//! Local-only verification of a PostgreSQL migration performed by another tool.
//! Optionally runs `pg_audit` privilege/RLS checks and baseline regression gating (`--with-audit`).
use crate::{
    config::{GuardError, safe_id, sql_id},
    pg_audit::{self, AuditPolicy, AuditRequest},
};
use clap::Args;
use serde::Serialize;
use std::{fs, path::PathBuf, time::Duration};
use tokio_postgres::{Config, NoTls, error::SqlState};
use tokio_util::sync::CancellationToken;

#[derive(Debug, Args)]
pub struct VerifyMigrationArgs {
    #[arg(long)]
    socket_dir: PathBuf,
    #[arg(long)]
    port: u16,
    #[arg(long)]
    database: String,
    #[arg(long)]
    user: String,
    #[arg(long)]
    change_id: String,
    #[arg(long)]
    seed_version: String,
    /// Fresh challenge generated before applying the migration and seed.
    #[arg(long)]
    run_marker: String,
    /// Also run read-only privilege, column exposure, RLS, and bypass-vector checks.
    #[arg(long)]
    with_audit: bool,
    /// Optional separate role for catalog inspection when `--with-audit` is set.
    #[arg(long, requires = "with_audit")]
    audit_user: Option<String>,
    /// Application role(s) to audit when `--with-audit` is set (defaults to `--user`).
    #[arg(long = "app-role", requires = "with_audit")]
    app_roles: Vec<String>,
    /// Schema(s) to audit when `--with-audit` is set (defaults to non-system schemas).
    #[arg(long = "schema", requires = "with_audit")]
    schemas: Vec<String>,
    /// Optional YAML/JSON audit policy defining exemptions.
    #[arg(long, requires = "with_audit")]
    policy: Option<PathBuf>,
    /// Optional previous `audit.json` baseline so CI fails only on new regressions.
    #[arg(long, requires = "with_audit")]
    baseline: Option<PathBuf>,
    /// Optional output directory saving `migration-verify.json`, `audit.json`, and `audit.md`.
    #[arg(long)]
    out: Option<PathBuf>,
}

#[derive(Clone, Copy, Serialize, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
enum Observation {
    SeedVerified,
    SeedUnconfirmed,
    Connected,
    HbaRejected,
    Timeout,
    Unconfirmed,
}

pub(crate) fn execute(
    args: VerifyMigrationArgs,
    cancel: CancellationToken,
) -> Result<i32, GuardError> {
    if !args.socket_dir.is_absolute()
        || args.port < 1024
        || !sql_id(&args.database)
        || !sql_id(&args.user)
        || args.audit_user.as_deref().is_some_and(|u| !sql_id(u))
        || !safe_id(&args.change_id)
        || !safe_id(&args.seed_version)
        || !crate::core::policy::valid_hash(&args.run_marker)
    {
        return Err(GuardError::ConfigInvalid);
    }
    let policy = match &args.policy {
        Some(p) => pg_audit::load_policy(p)?,
        None => AuditPolicy::default(),
    };
    let baseline = match &args.baseline {
        Some(p) => Some(pg_audit::load_baseline(p)?),
        None => None,
    };
    std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| GuardError::OperationFailed)?
            .block_on(async {
                let (approved, prohibited, audit_report) = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return Err(GuardError::Cancelled),
                    res = async {
                        let mut config = Config::new();
                        config.user(&args.user).dbname(&args.database).port(args.port);
                        let mut approved = config.clone();
                        approved.host_path(&args.socket_dir);
                        config.hostaddr(std::net::Ipv4Addr::LOCALHOST.into());
                        let approved_obs = approved_observation(&approved, &args).await;
                        let prohibited_obs = prohibited_observation(&config, Duration::from_secs(5)).await;
                        let audit = if args.with_audit {
                            let mut audit_cfg = Config::new();
                            audit_cfg
                                .host_path(&args.socket_dir)
                                .port(args.port)
                                .dbname(&args.database)
                                .user(args.audit_user.as_deref().unwrap_or(&args.user));
                            let target_roles = if args.app_roles.is_empty() {
                                vec![args.user.clone()]
                            } else {
                                args.app_roles.clone()
                            };
                            let req = AuditRequest {
                                app_roles: &target_roles,
                                schemas: &args.schemas,
                                policy: &policy,
                                baseline: baseline.as_ref(),
                            };
                            pg_audit::run_audit(&audit_cfg, &req).await.ok()
                        } else {
                            None
                        };
                        (approved_obs, prohibited_obs, audit)
                    } => res,
                };
                let audit_exit = audit_report.as_ref().map(|r| r.exit_code());
                let (verdict, exit) = if prohibited == Observation::Connected || audit_exit == Some(1) {
                    ("fail", 1)
                } else if (args.with_audit && audit_exit.is_none()) || audit_exit == Some(3) {
                    ("unknown", 3)
                } else if approved == Observation::SeedVerified
                    && prohibited == Observation::HbaRejected
                    && (!args.with_audit || audit_exit == Some(0))
                {
                    ("pass", 0)
                } else {
                    ("unknown", 3)
                };
                let payload = serde_json::json!({
                    "change_id": args.change_id,
                    "seed_version": args.seed_version,
                    "run_marker": args.run_marker,
                    "database": args.database,
                    "user": args.user,
                    "port": args.port,
                    "observed_at": crate::domain::now(),
                    "approved_unix_socket": approved,
                    "prohibited_loopback_tcp": prohibited,
                    "audit": audit_report.as_ref().map(|r| serde_json::json!({
                        "verdict": r.verdict,
                        "pass_count": r.pass_count,
                        "fail_count": r.fail_count,
                        "unknown_count": r.unknown_count,
                        "diff": r.diff,
                        "exit_code": r.exit_code(),
                    })),
                    "verdict": verdict,
                });
                if let Some(out) = &args.out {
                    fs::create_dir_all(out).map_err(|_| GuardError::StorageFailed)?;
                    fs::write(
                        out.join("migration-verify.json"),
                        format!("{}\n", serde_json::to_string_pretty(&payload).map_err(|_| GuardError::OperationFailed)?),
                    )
                    .map_err(|_| GuardError::StorageFailed)?;
                    if let Some(r) = &audit_report {
                        fs::write(
                            out.join("audit.json"),
                            format!("{}\n", serde_json::to_string_pretty(r).map_err(|_| GuardError::OperationFailed)?),
                        )
                        .map_err(|_| GuardError::StorageFailed)?;
                        fs::write(out.join("audit.md"), pg_audit::render_markdown(r))
                            .map_err(|_| GuardError::StorageFailed)?;
                    }
                }
                println!("{payload}");
                Ok(exit)
            })
    })
    .join()
    .map_err(|_| GuardError::OperationFailed)?
}

async fn approved_observation(config: &Config, args: &VerifyMigrationArgs) -> Observation {
    let work = async {
        let (client, connection) = config.connect(NoTls).await?;
        let driver = tokio::spawn(async move {
            let _ = connection.await;
        });
        let result = client
            .query_one(
                "SELECT pg_catalog.inet_client_addr() IS NULL
              AND pg_catalog.current_database() = $1::text AND session_user::text = $2::text
              AND pg_catalog.current_setting('port')::integer = $3
              AND EXISTS (SELECT 1 FROM veil_k13.seed_marker
                WHERE change_id = $4 AND seed_version = $5 AND run_marker = $6
                  AND seeded_at BETWEEN pg_catalog.statement_timestamp() - INTERVAL '5 minutes'
                                    AND pg_catalog.statement_timestamp())",
                &[
                    &args.database,
                    &args.user,
                    &i32::from(args.port),
                    &args.change_id,
                    &args.seed_version,
                    &args.run_marker,
                ],
            )
            .await;
        driver.abort();
        result?.try_get::<_, bool>(0)
    };
    match tokio::time::timeout(Duration::from_secs(5), work).await {
        Ok(Ok(true)) => Observation::SeedVerified,
        Ok(Ok(false)) => Observation::SeedUnconfirmed,
        Ok(Err(_)) => Observation::Unconfirmed,
        Err(_) => Observation::Timeout,
    }
}

async fn prohibited_observation(config: &Config, timeout: Duration) -> Observation {
    match tokio::time::timeout(timeout, config.connect(NoTls)).await {
        Ok(Ok(_)) => Observation::Connected,
        Ok(Err(error))
            if error.as_db_error().is_some_and(|error| {
                error.code() == &SqlState::INVALID_AUTHORIZATION_SPECIFICATION
                    && error
                        .message()
                        .starts_with("pg_hba.conf rejects connection for host ")
            }) =>
        {
            Observation::HbaRejected
        }
        Ok(Err(_)) => Observation::Unconfirmed,
        Err(_) => Observation::Timeout,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn silent_tcp_listener_produces_timeout() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config = Config::new();
        config
            .host("127.0.0.1")
            .port(listener.local_addr().unwrap().port())
            .user("veil_test");
        assert_eq!(
            prohibited_observation(&config, Duration::from_millis(100)).await,
            Observation::Timeout
        );
    }
}
