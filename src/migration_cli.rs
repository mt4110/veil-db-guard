//! Local-only verification of a PostgreSQL migration performed by another tool.
use crate::config::{GuardError, safe_id, sql_id};
use clap::Args;
use serde::Serialize;
use std::{path::PathBuf, time::Duration};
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
        || !safe_id(&args.change_id)
        || !safe_id(&args.seed_version)
        || !crate::core::policy::valid_hash(&args.run_marker)
    {
        return Err(GuardError::ConfigInvalid);
    }
    std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| GuardError::OperationFailed)?
            .block_on(async {
                let observations = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return Err(GuardError::Cancelled),
                    observations = async {
                        let mut config = Config::new();
                        config.user(&args.user).dbname(&args.database).port(args.port);
                        let mut approved = config.clone();
                        approved.host_path(&args.socket_dir);
                        config.hostaddr(std::net::Ipv4Addr::LOCALHOST.into());
                        let approved = approved_observation(&approved, &args).await;
                        let prohibited = prohibited_observation(&config, Duration::from_secs(5)).await;
                        (approved, prohibited)
                    } => observations,
                };
                let (approved, prohibited) = observations;
                let (verdict, exit) = match (approved, prohibited) {
                    (_, Observation::Connected) => ("fail", 1),
                    (Observation::SeedVerified, Observation::HbaRejected) => ("pass", 0),
                    _ => ("unknown", 3),
                };
                println!("{}", serde_json::json!({
                    "change_id": args.change_id, "seed_version": args.seed_version,
                    "run_marker": args.run_marker, "database": args.database, "user": args.user,
                    "port": args.port, "observed_at": crate::domain::now(),
                    "approved_unix_socket": approved, "prohibited_loopback_tcp": prohibited,
                    "verdict": verdict,
                }));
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
