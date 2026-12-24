//! Read-only C3-D management acquisition using the production provider.
//! Run `cargo run --locked --example c3d_readback_lab < request.json`.
//! The request keys are `gcloud`, `curl`, `reader_identity`,
//! `app_instance_name`, `app_registration`, `recovery_registration`,
//! `app_pinned_config` and `run_parent`. The tool paths are absolute.
//! Reader identity uses `gcp-service-account:<email>:<numeric-id>`.
//! Source snapshots and the pinned app collector config are JSON files
//! independently prepared by the trial operator.
//! The evidence ledger is retained in a new private directory under run_parent.

use serde::{Deserialize, Serialize};
use std::{
    fs::OpenOptions,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::ExitCode,
    time::Instant,
};
use tokio_util::sync::CancellationToken;
use veil_db_guard::{
    BUILD_ID,
    adapters::{
        deployment::gcp::{
            GcloudProvider,
            c3_comparison::{ReadbackAuth, ReadbackMetrics, ReadbackProfile, ReadbackRequest},
        },
        evidence::SystemEvidenceClock,
        source::gce_host::{CollectorConfig, validate_registration},
    },
    config::hash_bytes,
    core::{ports::EvidenceClock, source::SourceRegistrationSnapshot},
    evidence_store::EvidenceStore,
};

const MAX_INPUT_BYTES: u64 = 65_536;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    gcloud: PathBuf,
    curl: PathBuf,
    reader_identity: String,
    app_instance_name: String,
    app_registration: PathBuf,
    recovery_registration: PathBuf,
    app_pinned_config: PathBuf,
    run_parent: PathBuf,
    #[serde(default)]
    per_request_auth: bool,
}

#[derive(Serialize)]
struct Report {
    evidence_scope: &'static str,
    readback_build_id: &'static str,
    status: &'static str,
    source_runtime_verified: bool,
    product_acceptance_evaluated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    ledger_directory: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    capture_started_at_unix: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    elapsed_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    timing: Option<ReadbackMetrics>,
    #[serde(skip_serializing_if = "Option::is_none")]
    scope_digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
}

fn bounded_read(input: impl Read) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    input.take(MAX_INPUT_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_INPUT_BYTES {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(bytes)
}

fn read_file(path: &Path) -> io::Result<Vec<u8>> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    bounded_read(file)
}

fn registration(path: &Path) -> Result<SourceRegistrationSnapshot, &'static str> {
    let bytes = read_file(path).map_err(|_| "registration_file_unreadable")?;
    let snapshot: SourceRegistrationSnapshot =
        serde_json::from_slice(&bytes).map_err(|_| "invalid_registration_json")?;
    validate_registration(&snapshot.clone().into()).map_err(|_| "invalid_gce_host_registration")?;
    Ok(snapshot)
}

fn execute(report: &mut Report) -> Result<(), String> {
    let bytes = bounded_read(io::stdin().lock()).map_err(|_| "request_unreadable")?;
    let input: Input = serde_json::from_slice(&bytes).map_err(|_| "invalid_request_json")?;
    let app = registration(&input.app_registration)?;
    let recovery = registration(&input.recovery_registration)?;
    let config = read_file(&input.app_pinned_config).map_err(|_| "pinned_config_unreadable")?;
    let collector: CollectorConfig =
        serde_json::from_slice(&config).map_err(|_| "invalid_pinned_config_json")?;
    if app.registration_id != collector.registration_id
        || app.collector_config_digest != hash_bytes(&config)
        || collector.context.digest().ok().as_deref() != Some(&app.network_context_digest)
        || Some(collector.context.uid) != app.gce_host.as_ref().map(|host| host.execution_uid)
        || collector.c3_direct.is_none()
    {
        return Err("pinned_config_registration_mismatch".into());
    }
    let mut provider = GcloudProvider::new(
        input.gcloud,
        input.curl,
        &input.reader_identity,
        CancellationToken::new(),
    )
    .map_err(|error| format!("provider_setup_{error:?}"))?;
    let mut builder = tempfile::Builder::new();
    builder.prefix("c3d-readback-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(std::fs::Permissions::from_mode(0o700));
    }
    let directory = builder
        .tempdir_in(&input.run_parent)
        .map_err(|_| "private_run_directory_unavailable")?
        .keep();
    report.ledger_directory = directory
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .map(str::to_owned);
    let mut ledger = EvidenceStore::open(&directory.join("evidence.sqlite"))
        .map_err(|_| "ledger_setup_failed")?;
    ledger
        .register_source(&app, None)
        .map_err(|_| "app_registration_failed")?;
    ledger
        .register_source(&recovery, None)
        .map_err(|_| "recovery_registration_failed")?;

    let clock = SystemEvidenceClock;
    report.capture_started_at_unix = Some(clock.now());
    let started = Instant::now();
    let profile = ReadbackProfile::default();
    let readback = provider.collect_c3_readback_profiled(
        &mut ledger,
        ReadbackRequest {
            app_registration: &app.registration_id,
            app_instance_name: &input.app_instance_name,
            app_pinned_config: &config,
            recovery_registration: &recovery.registration_id,
        },
        &clock,
        if input.per_request_auth {
            ReadbackAuth::PerRequest
        } else {
            ReadbackAuth::Scoped
        },
        &profile,
    );
    report.timing = Some(profile.snapshot());
    report.elapsed_ms = Some(started.elapsed().as_millis().try_into().unwrap_or(u64::MAX));
    let readback = readback.map_err(|error| format!("collector_{error:?}"))?;
    let mut output = OpenOptions::new();
    output.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        output.mode(0o600);
    }
    let mut file = output
        .open(directory.join("management.json"))
        .map_err(|_| "readback_archive_unavailable")?;
    serde_json::to_writer(&mut file, &readback).map_err(|_| "readback_archive_failed")?;
    file.sync_all().map_err(|_| "readback_archive_failed")?;
    report.scope_digest = Some(readback.scope().into());
    Ok(())
}

fn main() -> ExitCode {
    let mut report = Report {
        evidence_scope: "c3d_management_readback",
        readback_build_id: BUILD_ID,
        status: "unknown",
        source_runtime_verified: false,
        product_acceptance_evaluated: false,
        ledger_directory: None,
        capture_started_at_unix: None,
        elapsed_ms: None,
        timing: None,
        scope_digest: None,
        reason: None,
    };
    let exit = match execute(&mut report) {
        Ok(()) => {
            report.status = "collected";
            ExitCode::SUCCESS
        }
        Err(reason) => {
            report.reason = Some(reason);
            ExitCode::from(3)
        }
    };
    let mut out = io::stdout().lock();
    if serde_json::to_writer(&mut out, &report).is_ok() && out.write_all(b"\n").is_ok() {
        exit
    } else {
        ExitCode::FAILURE
    }
}
