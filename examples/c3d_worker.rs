//! C3-D foreground worker roles for the dedicated Linux controller.
#[cfg(target_os = "linux")]
#[tokio::main(flavor = "current_thread")]
async fn main() {
    if let Err(error) = run().await {
        eprintln!("{error}");
        std::process::exit(3);
    }
}

#[cfg(target_os = "linux")]
async fn run() -> Result<(), veil_db_guard::binding::BindingError> {
    use serde::{Deserialize, de::DeserializeOwned};
    use std::{
        io::{Read, Write},
        path::PathBuf,
    };
    use tokio_util::sync::CancellationToken;
    use veil_db_guard::{
        adapters::deployment::gcp::c3_runtime::{WitnessJob, WitnessRelease},
        binding::{BindingError, c3_worker, c3_worker::WitnessFailure},
    };

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct RecoveryControlConfig {
        path: PathBuf,
        app_uid: u32,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct RecoveryControlJob {
        request_id: String,
        command: c3_worker::RecoveryCommand,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ReplacementJob {
        previous_request_id: String,
        job: WitnessJob,
    }

    fn input<T: DeserializeOwned>() -> Result<T, BindingError> {
        let mut data = Vec::new();
        std::io::stdin()
            .lock()
            .take(262_145)
            .read_to_end(&mut data)
            .map_err(|_| BindingError::Invalid)?;
        if data.len() > 262_144 {
            return Err(BindingError::Invalid);
        }
        serde_json::from_slice(&data).map_err(|_| BindingError::Invalid)
    }

    fn witness_failure(failure: WitnessFailure) -> Result<(), BindingError> {
        write!(
            std::io::stdout().lock(),
            "{{\"c3_witness_failure\":\"{}\"}}",
            failure.code()
        )
        .map_err(|_| BindingError::Pending)
    }

    let mut args = std::env::args_os().skip(1);
    let role = args.next().ok_or(BindingError::Invalid)?;
    let config = PathBuf::from(args.next().ok_or(BindingError::Invalid)?);
    if args.next().is_some() || !config.is_absolute() {
        return Err(BindingError::Invalid);
    }
    let read =
        || veil_db_guard::config::read_bounded(&config, 65_536).map_err(|_| BindingError::Invalid);
    let config = match read() {
        Ok(config) => config,
        Err(_) if role == "witness-a1" => return witness_failure(WitnessFailure::Config),
        Err(error) => return Err(error),
    };
    let cancel = CancellationToken::new();
    let shutdown = cancel.clone();
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            shutdown.cancel();
        }
    });
    match role.to_str() {
        Some("app") => {
            let config = serde_json::from_slice(&config).map_err(|_| BindingError::Invalid)?;
            c3_worker::run_app(config, &cancel).await
        }
        Some("app-recovery") => {
            let config = serde_json::from_slice(&config).map_err(|_| BindingError::Invalid)?;
            c3_worker::run_app_with_recovery(config, &cancel).await
        }
        Some("connector") => {
            let config = serde_json::from_slice(&config).map_err(|_| BindingError::Invalid)?;
            c3_worker::run_connector(config, &cancel).await
        }
        Some("witness") => {
            let config = serde_json::from_slice(&config).map_err(|_| BindingError::Invalid)?;
            let job = input::<WitnessJob>()?;
            let evidence = c3_worker::produce_witness(&config, job).await?;
            serde_json::to_writer(std::io::stdout().lock(), &evidence)
                .map_err(|_| BindingError::Pending)
        }
        Some("witness-a1") => {
            let Ok(config) = serde_json::from_slice(&config) else {
                return witness_failure(WitnessFailure::Config);
            };
            let Ok(job) = input::<WitnessJob>() else {
                return witness_failure(WitnessFailure::JobInput);
            };
            let evidence = match c3_worker::produce_witness_with_stage(&config, job).await {
                Ok(evidence) => evidence,
                Err((failure, _)) => return witness_failure(failure),
            };
            let Ok(bytes) = serde_json::to_vec(&evidence) else {
                return witness_failure(WitnessFailure::Output);
            };
            std::io::stdout()
                .lock()
                .write_all(&bytes)
                .map_err(|_| BindingError::Pending)
        }
        Some("release") => {
            let config = serde_json::from_slice(&config).map_err(|_| BindingError::Invalid)?;
            let release = input::<WitnessRelease>()?;
            c3_worker::release_witness(&config, release.request_id).await
        }
        Some("recovery-control") => {
            let config: RecoveryControlConfig =
                serde_json::from_slice(&config).map_err(|_| BindingError::Invalid)?;
            let job = input::<RecoveryControlJob>()?;
            let reply = c3_worker::control_recovery(
                &config.path,
                config.app_uid,
                job.request_id,
                job.command,
            )
            .await?;
            serde_json::to_writer(std::io::stdout().lock(), &reply)
                .map_err(|_| BindingError::Pending)
        }
        Some("recovery-observer") => {
            let config = serde_json::from_slice(&config).map_err(|_| BindingError::Invalid)?;
            let job = input::<c3_worker::RecoveryObserverJob>()?;
            let statement = c3_worker::observe_recovery(&config, &job, &cancel).await?;
            serde_json::to_writer(std::io::stdout().lock(), &statement)
                .map_err(|_| BindingError::Pending)
        }
        Some("replacement-prepare") => {
            let config = serde_json::from_slice(&config).map_err(|_| BindingError::Invalid)?;
            let input = input::<ReplacementJob>()?;
            c3_worker::prepare_replacement_witness(&config, input.previous_request_id, input.job)
                .await
        }
        Some("replacement-witness") => {
            let config = serde_json::from_slice(&config).map_err(|_| BindingError::Invalid)?;
            let request = input::<WitnessRelease>()?;
            let evidence =
                c3_worker::produce_replacement_witness(&config, request.request_id).await?;
            serde_json::to_writer(std::io::stdout().lock(), &evidence)
                .map_err(|_| BindingError::Pending)
        }
        _ => Err(BindingError::Invalid),
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("C3-D worker requires Linux");
    std::process::exit(3);
}
