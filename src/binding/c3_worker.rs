//! Dedicated C3-D workload processes. Only the app and connector hold their
//! respective signing keys; the witness program relays their signed results.
use super::{BindingError, gcp_connector_witness::ConnectorSetupFailure};
use crate::{
    adapters::{
        deployment::gcp::c3_runtime::WitnessJob,
        source::{
            gce_host::{CollectorConfig, IdentityVerificationFailure, RuntimeUnixBinding},
            runtime_witness::{RuntimeWitnessInput, SignedStatement},
        },
    },
    core::{
        admission::{validate_issued, validate_request_scope},
        change::PreparedChange,
        policy::valid_id,
    },
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    collections::BTreeSet,
    fs::OpenOptions,
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
};
use tokio_util::sync::CancellationToken;

mod app;
mod connector;
mod recovery;
pub use app::{AppConfig, workload_digest};
use app::{AppWitness, AppWorker};
pub use connector::ConnectorConfig;
use connector::{ConnectorWorker, DataSocket};
pub use recovery::{
    AppRecoveryConfig, ClosureObservation, ObserverCheck, RecoveryCommand, RecoveryObserverConfig,
    RecoveryObserverJob, RecoveryPins, RecoveryPlanInput, RecoveryReply, RecoverySetup,
    observe_recovery,
};

const MAX_MESSAGE: usize = 1024 * 1024;
const MAX_KEY_BYTES: usize = 16 * 1024;
const MAX_JOBS: usize = 64;
const CONTROL_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlConfig {
    pub path: PathBuf,
    pub operator_uid: u32,
    pub operator_gid: u32,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppServerConfig {
    pub control: ControlConfig,
    pub worker: AppConfig,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectorServerConfig {
    pub control: ControlConfig,
    pub worker: ConnectorConfig,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WitnessConfig {
    pub app_control: PathBuf,
    pub connector_control: PathBuf,
    pub app_uid: u32,
    pub connector_uid: u32,
    pub collector_config: PathBuf,
    pub prepared_change: PathBuf,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerReady {
    pub pid: u32,
    pub fd: u32,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Prepare {
    job: WitnessJob,
    pinned_config: Vec<u8>,
    change: PreparedChange,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Command {
    Status,
    Prepare {
        previous_request_id: Option<String>,
        prepare: Box<Prepare>,
    },
    Observe {
        request_id: String,
        replacement: bool,
    },
    ConnectorSetupStatus {
        request_id: String,
    },
    Release {
        request_id: String,
    },
    Recovery {
        request_id: String,
        command: Box<RecoveryCommand>,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Reply {
    Ready(WorkerReady),
    Prepared,
    AppPrepareFailed(AppPrepareFailure),
    ConnectorIdentityFailed(ConnectorIdentityFailure),
    ConnectorSetupFailed(ConnectorSetupFailure),
    App(Box<AppWitness>),
    Connector(SignedStatement),
    Released,
    Recovery(Box<RecoveryReply>),
    Unknown,
}

enum PrepareFailure {
    App(AppPrepareFailure),
    Connector,
    ConnectorIdentity(ConnectorIdentityFailure),
}

enum Worker {
    App(Box<AppWorker>),
    Connector(Box<ConnectorWorker>),
}

impl Worker {
    fn ready(&self) -> WorkerReady {
        let fd = match self {
            Self::App(app) => app.reserved_fd(),
            Self::Connector(connector) => connector.reserved_fd(),
        };
        WorkerReady {
            pid: std::process::id(),
            fd,
        }
    }

    async fn prepare(
        &mut self,
        prepare: &Prepare,
        previous_request_id: Option<&str>,
        cancel: &CancellationToken,
    ) -> Result<(), PrepareFailure> {
        let config = pinned_config(prepare)
            .map_err(|_| PrepareFailure::App(AppPrepareFailure::PinnedConfig))?;
        let binding = runtime_binding(&config, &prepare.job)
            .map_err(|_| PrepareFailure::App(AppPrepareFailure::RuntimeBinding))?;
        let replacement = binding
            .witnesses
            .as_ref()
            .and_then(|policy| policy.replacement.as_ref())
            .is_some_and(|pin| pin.request_id == prepare.job.issued.request.request_id);
        if replacement != previous_request_id.is_some() {
            return Err(PrepareFailure::App(AppPrepareFailure::RuntimeBinding));
        }
        let expected = match self {
            Self::App(_) => &binding.selection.app,
            Self::Connector(_) => &binding.selection.connector,
        };
        let ready = self.ready();
        if expected.selector.pid != ready.pid
            || expected.fd != ready.fd
            || expected.expected_uid != unsafe { libc::geteuid() }
        {
            return Err(PrepareFailure::App(AppPrepareFailure::WorkerIdentity));
        }
        match self {
            Self::App(app) => {
                if let Some(id) = previous_request_id {
                    return app
                        .prepare_replacement(id, &prepare.job, &prepare.change, binding)
                        .map_err(|_| PrepareFailure::App(AppPrepareFailure::RuntimeBinding));
                }
                app.prepare(&prepare.job, &prepare.change, binding, cancel)
                    .await
                    .map_err(PrepareFailure::App)
            }
            Self::Connector(connector) => {
                if replacement {
                    connector.release().await;
                }
                let public = config
                    .postgres
                    .as_ref()
                    .and_then(|pg| pg.c3_public_connector.as_ref());
                connector
                    .prepare(&prepare.job, binding, public, cancel)
                    .await
            }
        }
    }

    async fn observe(
        &mut self,
        replacement: bool,
        cancel: &CancellationToken,
    ) -> Result<Reply, BindingError> {
        match self {
            Self::App(app) => {
                let proof = if replacement {
                    app.recovery
                        .as_ref()
                        .ok_or(BindingError::Pending)?
                        .observe_replacement(cancel)
                        .await?
                } else {
                    app.observe(cancel).await?
                };
                Ok(Reply::App(Box::new(proof)))
            }
            Self::Connector(connector) => connector.observe(cancel).await.map(Reply::Connector),
        }
    }

    fn replacement_ready(&self) -> bool {
        match self {
            Self::App(app) => app
                .recovery
                .as_ref()
                .is_some_and(recovery::RecoverySession::replacement_ready),
            Self::Connector(_) => true,
        }
    }

    async fn release(&mut self, replacement: bool) -> Result<(), BindingError> {
        match self {
            Self::App(app) if replacement => {
                app.recovery = None;
                Ok(())
            }
            Self::App(app) => app.release(),
            Self::Connector(connector) => {
                connector.release().await;
                Ok(())
            }
        }
    }
}

pub async fn run_app(
    config: AppServerConfig,
    cancel: &CancellationToken,
) -> Result<(), BindingError> {
    serve(
        config.control,
        Worker::App(Box::new(AppWorker::new(config.worker)?)),
        None,
        cancel,
    )
    .await
}

pub async fn run_app_with_recovery(
    config: AppRecoveryConfig,
    cancel: &CancellationToken,
) -> Result<(), BindingError> {
    config.recovery.validate()?;
    serve(
        config.app.control,
        Worker::App(Box::new(AppWorker::new(config.app.worker)?)),
        Some(config.recovery),
        cancel,
    )
    .await
}

pub async fn run_connector(
    config: ConnectorServerConfig,
    cancel: &CancellationToken,
) -> Result<(), BindingError> {
    serve(
        config.control,
        Worker::Connector(Box::new(ConnectorWorker::new(config.worker)?)),
        None,
        cancel,
    )
    .await
}

#[cfg(test)]
pub(crate) async fn run_connector_loopback(
    config: ConnectorServerConfig,
    old: Option<(PathBuf, String, String)>,
    fail_work: bool,
    cancel: &CancellationToken,
) -> Result<(), BindingError> {
    serve(
        config.control,
        Worker::Connector(Box::new(ConnectorWorker::new_loopback(
            config.worker,
            old,
            fail_work,
        )?)),
        None,
        cancel,
    )
    .await
}

#[cfg(test)]
pub(crate) async fn run_connector_loopback_postgres(
    config: ConnectorServerConfig,
    upstream: PathBuf,
    cancel: &CancellationToken,
) -> Result<(), BindingError> {
    serve(
        config.control,
        Worker::Connector(Box::new(ConnectorWorker::new_loopback_postgres(
            config.worker,
            upstream,
        )?)),
        None,
        cancel,
    )
    .await
}

struct Active {
    id: String,
    expires_at: u64,
    observed: bool,
    prepared: bool,
    replacement: bool,
}

async fn serve(
    control: ControlConfig,
    mut worker: Worker,
    recovery: Option<RecoveryPins>,
    cancel: &CancellationToken,
) -> Result<(), BindingError> {
    let uid = unsafe { libc::geteuid() };
    if uid == 0 || uid == control.operator_uid {
        return Err(BindingError::Invalid);
    }
    let control_socket = DataSocket::bind_control(&control.path, control.operator_gid)?;
    let mut active: Option<Active> = None;
    let mut seen = BTreeSet::new();
    loop {
        let expiry = active
            .as_ref()
            .map(|a| Duration::from_secs(a.expires_at.saturating_sub(crate::domain::now())));
        let mut stream = tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            () = async {
                if let Some(expiry) = expiry { tokio::time::sleep(expiry).await }
                else { std::future::pending::<()>().await }
            } => {
                let _ = worker.release(active.as_ref().is_some_and(|job| job.replacement)).await;
                active = None;
                continue;
            }
            result = control_socket.listener.accept() => result.map_err(|_| BindingError::Pending)?.0,
        };
        if !peer(&stream, control.operator_uid) {
            continue;
        }
        let Ok(Ok(command)) =
            tokio::time::timeout(Duration::from_secs(5), receive(&mut stream)).await
        else {
            continue;
        };
        let reply = match command {
            Command::Status => Reply::Ready(worker.ready()),
            Command::Prepare {
                previous_request_id,
                prepare,
            } => {
                let request = &prepare.job.issued.request;
                let replacement = previous_request_id.is_some();
                let app_prepare = !replacement && matches!(&worker, Worker::App(_));
                let available = match &previous_request_id {
                    Some(previous_id) => active.as_ref().is_some_and(|job| {
                        &job.id == previous_id && job.prepared && job.observed && !job.replacement
                    }),
                    None => active.is_none(),
                };
                if !available
                    || seen.len() >= MAX_JOBS
                    || !valid_id(&request.request_id)
                    || request.expires_at <= crate::domain::now()
                    || seen.contains(&request.request_id)
                {
                    if app_prepare {
                        Reply::AppPrepareFailed(AppPrepareFailure::RequestUnavailable)
                    } else {
                        Reply::Unknown
                    }
                } else {
                    let timeout = Duration::from_secs(
                        request.expires_at.saturating_sub(crate::domain::now()),
                    )
                    .min(CONTROL_TIMEOUT);
                    let preparation = tokio::time::timeout(
                        timeout,
                        worker.prepare(&prepare, previous_request_id.as_deref(), cancel),
                    )
                    .await
                    .unwrap_or(Err(PrepareFailure::App(AppPrepareFailure::Deadline)));
                    let prepared = preparation.is_ok();
                    // Rejected app replacement validation has no side effects.
                    // Keep its original recovery job available for cleanup.
                    if prepared || !replacement || matches!(&worker, Worker::Connector(_)) {
                        seen.insert(request.request_id.clone());
                        active = Some(Active {
                            id: request.request_id.clone(),
                            expires_at: request.expires_at,
                            observed: false,
                            prepared,
                            replacement,
                        });
                    }
                    match preparation {
                        Ok(()) => Reply::Prepared,
                        Err(PrepareFailure::App(failure)) if app_prepare => {
                            Reply::AppPrepareFailed(failure)
                        }
                        Err(PrepareFailure::ConnectorIdentity(failure)) if !replacement => {
                            Reply::ConnectorIdentityFailed(failure)
                        }
                        Err(_) => Reply::Unknown,
                    }
                }
            }
            Command::Observe {
                request_id,
                replacement,
            } => {
                if let Some(job) = active.as_mut().filter(|job| {
                    job.id == request_id
                        && job.prepared
                        && !job.observed
                        && job.replacement == replacement
                        && (!replacement || worker.replacement_ready())
                }) {
                    job.observed = true;
                    let timeout =
                        Duration::from_secs(job.expires_at.saturating_sub(crate::domain::now()))
                            .min(CONTROL_TIMEOUT);
                    match tokio::time::timeout(timeout, worker.observe(job.replacement, cancel))
                        .await
                    {
                        Ok(Ok(reply)) => reply,
                        _ => Reply::Unknown,
                    }
                } else {
                    Reply::Unknown
                }
            }
            Command::ConnectorSetupStatus { request_id } => {
                if let Worker::Connector(connector) = &worker
                    && active
                        .as_ref()
                        .is_some_and(|job| job.id == request_id && job.prepared && !job.replacement)
                    && let Some(failure) = connector.setup_failure()
                {
                    Reply::ConnectorSetupFailed(failure)
                } else {
                    Reply::Unknown
                }
            }
            Command::Release { request_id } => {
                let matches_job = active.as_ref().is_some_and(|job| job.id == request_id)
                    || (active.is_none()
                        && matches!(&worker, Worker::App(app) if app.recovery.as_ref().is_some_and(|session| session.id == request_id)));
                let replacement = active.as_ref().is_some_and(|job| job.replacement);
                if matches_job && worker.release(replacement).await.is_err() {
                    Reply::Unknown
                } else {
                    if matches_job {
                        active = None;
                    }
                    Reply::Released
                }
            }
            Command::Recovery {
                request_id,
                command,
            } => {
                if let (Some(pins), Worker::App(app)) = (&recovery, &mut worker)
                    && valid_id(&request_id)
                {
                    match tokio::time::timeout(
                        CONTROL_TIMEOUT,
                        app.recover(request_id, pins, *command, cancel),
                    )
                    .await
                    {
                        Ok(Ok(reply)) => Reply::Recovery(Box::new(reply)),
                        _ => Reply::Unknown,
                    }
                } else {
                    Reply::Unknown
                }
            }
        };
        // An absent reader can lose a response. The one-shot state above is
        // retained, including failed work. No request is replayed.
        let _ = tokio::time::timeout(Duration::from_secs(2), send(&mut stream, &reply)).await;
    }
    let _ = worker
        .release(active.as_ref().is_some_and(|job| job.replacement))
        .await;
    Ok(())
}

fn pinned_config(prepare: &Prepare) -> Result<CollectorConfig, BindingError> {
    let issued = &prepare.job.issued;
    validate_issued(issued).map_err(|_| BindingError::Invalid)?;
    let now = crate::domain::now();
    if now < issued.request.issued_at || now >= issued.request.expires_at {
        return Err(BindingError::Pending);
    }
    validate_request_scope(&issued.request, &prepare.change).map_err(|_| BindingError::Invalid)?;
    if prepare.pinned_config.len() > 65536
        || crate::config::hash_bytes(&prepare.pinned_config)
            != issued.snapshot.collector_config_digest()
    {
        return Err(BindingError::Invalid);
    }
    let config: CollectorConfig =
        serde_json::from_slice(&prepare.pinned_config).map_err(|_| BindingError::Invalid)?;
    config
        .validate_request(issued)
        .map_err(|_| BindingError::Invalid)?;
    Ok(config)
}

fn runtime_binding<'a>(
    config: &'a CollectorConfig,
    job: &WitnessJob,
) -> Result<&'a RuntimeUnixBinding, BindingError> {
    let [case] = job.issued.request.cases.as_slice() else {
        return Err(BindingError::Invalid);
    };
    let mut matches = config
        .runtime_unix
        .iter()
        .filter(|b| b.matches(&case.address));
    let binding = matches.next().ok_or(BindingError::Invalid)?;
    if matches.next().is_some() || binding.witnesses.is_none() {
        return Err(BindingError::Invalid);
    }
    Ok(binding)
}

/// Relay the same issued challenge to both independently keyed processes.
pub async fn produce_witness(
    config: &WitnessConfig,
    job: WitnessJob,
) -> Result<RuntimeWitnessInput, BindingError> {
    produce_witness_with_stage(config, job)
        .await
        .map_err(|(_, error)| error)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WitnessFailure {
    JobInput,
    Config,
    PrepareInput,
    ConnectorPrepare,
    ConnectorIdentity(ConnectorIdentityFailure),
    ConnectorSetupDetail(ConnectorSetupFailure),
    AppPrepare,
    AppPrepareDetail(AppPrepareFailure),
    AppObserve,
    ConnectorObserve,
    Output,
}

impl WitnessFailure {
    pub const fn code(self) -> &'static str {
        match self {
            Self::JobInput => "witness_job_input",
            Self::Config => "witness_config",
            Self::PrepareInput => "witness_prepare_input",
            Self::ConnectorPrepare => "witness_connector_prepare",
            Self::ConnectorIdentity(failure) => failure.code(),
            Self::ConnectorSetupDetail(failure) => failure.code(),
            Self::AppPrepare => "witness_app_prepare",
            Self::AppPrepareDetail(failure) => failure.code(),
            Self::AppObserve => "witness_app_observe",
            Self::ConnectorObserve => "witness_connector_observe",
            Self::Output => "witness_output",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectorIdentityFailure {
    Jwt,
    VmCreationTime,
}

impl From<IdentityVerificationFailure> for ConnectorIdentityFailure {
    fn from(failure: IdentityVerificationFailure) -> Self {
        match failure {
            IdentityVerificationFailure::VmCreationTime => Self::VmCreationTime,
            _ => Self::Jwt,
        }
    }
}

impl ConnectorIdentityFailure {
    const ALL: [Self; 2] = [Self::Jwt, Self::VmCreationTime];

    const fn code(self) -> &'static str {
        match self {
            Self::Jwt => "witness_connector_prepare_identity",
            Self::VmCreationTime => "witness_connector_prepare_vm_creation_time",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppPrepareFailure {
    ControlExchange,
    RequestUnavailable,
    Deadline,
    PinnedConfig,
    RuntimeBinding,
    WorkerIdentity,
    WorkPlan,
    WorkWindow,
    Bundle,
    BundleScope,
    PoolSigner,
    OldPool,
    SwitchTime,
    ActivePool,
    Checkout,
    CheckoutProof,
}

impl AppPrepareFailure {
    const ALL: [Self; 16] = [
        Self::ControlExchange,
        Self::RequestUnavailable,
        Self::Deadline,
        Self::PinnedConfig,
        Self::RuntimeBinding,
        Self::WorkerIdentity,
        Self::WorkPlan,
        Self::WorkWindow,
        Self::Bundle,
        Self::BundleScope,
        Self::PoolSigner,
        Self::OldPool,
        Self::SwitchTime,
        Self::ActivePool,
        Self::Checkout,
        Self::CheckoutProof,
    ];

    const fn code(self) -> &'static str {
        match self {
            Self::ControlExchange => "witness_app_prepare_control_exchange",
            Self::RequestUnavailable => "witness_app_prepare_request_unavailable",
            Self::Deadline => "witness_app_prepare_deadline",
            Self::PinnedConfig => "witness_app_prepare_pinned_config",
            Self::RuntimeBinding => "witness_app_prepare_runtime_binding",
            Self::WorkerIdentity => "witness_app_prepare_worker_identity",
            Self::WorkPlan => "witness_app_prepare_work_plan",
            Self::WorkWindow => "witness_app_prepare_work_window",
            Self::Bundle => "witness_app_prepare_bundle",
            Self::BundleScope => "witness_app_prepare_bundle_scope",
            Self::PoolSigner => "witness_app_prepare_pool_signer",
            Self::OldPool => "witness_app_prepare_old_pool",
            Self::SwitchTime => "witness_app_prepare_switch_time",
            Self::ActivePool => "witness_app_prepare_active_pool",
            Self::Checkout => "witness_app_prepare_checkout",
            Self::CheckoutProof => "witness_app_prepare_checkout_proof",
        }
    }
}

/// Accept only the dedicated worker's closed set of diagnostics. A diagnostic
/// carries no evidence and can never be forwarded to the source collector.
pub fn witness_failure_code(bytes: &[u8]) -> Option<&'static str> {
    let code = bytes
        .strip_prefix(b"{\"c3_witness_failure\":\"")?
        .strip_suffix(b"\"}")?;
    [
        WitnessFailure::JobInput,
        WitnessFailure::Config,
        WitnessFailure::PrepareInput,
        WitnessFailure::ConnectorPrepare,
        WitnessFailure::AppPrepare,
        WitnessFailure::AppObserve,
        WitnessFailure::ConnectorObserve,
        WitnessFailure::Output,
    ]
    .into_iter()
    .chain(AppPrepareFailure::ALL.map(WitnessFailure::AppPrepareDetail))
    .chain(ConnectorIdentityFailure::ALL.map(WitnessFailure::ConnectorIdentity))
    .chain(ConnectorSetupFailure::ALL.map(WitnessFailure::ConnectorSetupDetail))
    .map(WitnessFailure::code)
    .find(|allowed| allowed.as_bytes() == code)
}

pub async fn produce_witness_with_stage(
    config: &WitnessConfig,
    job: WitnessJob,
) -> Result<RuntimeWitnessInput, (WitnessFailure, BindingError)> {
    use WitnessFailure::*;
    validate_witness_config(config).map_err(|error| (Config, error))?;
    let id = job.issued.request.request_id.clone();
    let command = Command::Prepare {
        previous_request_id: None,
        prepare: witness_prepare(config, job).map_err(|error| (PrepareInput, error))?,
    };
    match exchange(&config.connector_control, config.connector_uid, &command)
        .await
        .map_err(|error| (ConnectorPrepare, error))?
    {
        Reply::Prepared => {}
        Reply::ConnectorIdentityFailed(failure) => {
            return Err((ConnectorIdentity(failure), BindingError::Pending));
        }
        _ => return Err((ConnectorPrepare, BindingError::Pending)),
    }
    match exchange(&config.app_control, config.app_uid, &command)
        .await
        .map_err(|error| (AppPrepareDetail(AppPrepareFailure::ControlExchange), error))?
    {
        Reply::Prepared => {}
        Reply::AppPrepareFailed(failure) => {
            if failure == AppPrepareFailure::ActivePool
                && let Ok(Ok(Reply::ConnectorSetupFailed(detail))) = tokio::time::timeout(
                    Duration::from_millis(250),
                    exchange(
                        &config.connector_control,
                        config.connector_uid,
                        &Command::ConnectorSetupStatus { request_id: id },
                    ),
                )
                .await
            {
                return Err((ConnectorSetupDetail(detail), BindingError::Pending));
            }
            return Err((AppPrepareDetail(failure), BindingError::Pending));
        }
        _ => return Err((AppPrepare, BindingError::Pending)),
    }
    collect_witness(config, id, false).await
}

fn validate_witness_config(config: &WitnessConfig) -> Result<(), BindingError> {
    let uid = unsafe { libc::geteuid() };
    if config.app_uid == config.connector_uid
        || [config.app_uid, config.connector_uid]
            .iter()
            .any(|worker| *worker == 0 || *worker == uid)
        || config.app_control == config.connector_control
    {
        return Err(BindingError::Invalid);
    }
    Ok(())
}

fn witness_prepare(config: &WitnessConfig, job: WitnessJob) -> Result<Box<Prepare>, BindingError> {
    let prepare = Box::new(Prepare {
        job,
        pinned_config: crate::config::read_bounded(&config.collector_config, 65536)
            .map_err(|_| BindingError::Invalid)?,
        change: crate::config::read_json(&config.prepared_change, MAX_MESSAGE)
            .map_err(|_| BindingError::Invalid)?,
    });
    pinned_config(&prepare)?;
    Ok(prepare)
}

async fn collect_witness(
    config: &WitnessConfig,
    request_id: String,
    replacement: bool,
) -> Result<RuntimeWitnessInput, (WitnessFailure, BindingError)> {
    let command = Command::Observe {
        request_id,
        replacement,
    };
    let Reply::App(app) = exchange(&config.app_control, config.app_uid, &command)
        .await
        .map_err(|error| (WitnessFailure::AppObserve, error))?
    else {
        return Err((WitnessFailure::AppObserve, BindingError::Pending));
    };
    let Reply::Connector(connector) =
        exchange(&config.connector_control, config.connector_uid, &command)
            .await
            .map_err(|error| (WitnessFailure::ConnectorObserve, error))?
    else {
        return Err((WitnessFailure::ConnectorObserve, BindingError::Pending));
    };
    Ok(RuntimeWitnessInput {
        candidate: app.candidate,
        pool: app.pool,
        work: app.work,
        connector,
    })
}

pub async fn release_witness(
    config: &WitnessConfig,
    request_id: String,
) -> Result<(), BindingError> {
    if !valid_id(&request_id) {
        return Err(BindingError::Invalid);
    }
    let command = Command::Release { request_id };
    let (app, connector) = tokio::join!(
        exchange(&config.app_control, config.app_uid, &command),
        exchange(&config.connector_control, config.connector_uid, &command),
    );
    if matches!(app?, Reply::Released) && matches!(connector?, Reply::Released) {
        Ok(())
    } else {
        Err(BindingError::Pending)
    }
}

/// One local operator call. A failed or lost mutation reply is resolved via
/// the journal's status or resolution-request query.
pub async fn control_recovery(
    path: &Path,
    app_uid: u32,
    request_id: String,
    command: RecoveryCommand,
) -> Result<RecoveryReply, BindingError> {
    if app_uid == 0 || !valid_id(&request_id) {
        return Err(BindingError::Invalid);
    }
    let command = Command::Recovery {
        request_id,
        command: Box::new(command),
    };
    match exchange(path, app_uid, &command).await? {
        Reply::Recovery(reply) => Ok(*reply),
        _ => Err(BindingError::Pending),
    }
}

/// Bind the replacement to the application's frozen recovery plan and arm the
/// connector for a new physical session before the separately approved resume.
pub async fn prepare_replacement_witness(
    config: &WitnessConfig,
    previous_request_id: String,
    job: WitnessJob,
) -> Result<(), BindingError> {
    validate_witness_config(config)?;
    if !valid_id(&previous_request_id) || previous_request_id == job.issued.request.request_id {
        return Err(BindingError::Invalid);
    }
    let command = Command::Prepare {
        previous_request_id: Some(previous_request_id),
        prepare: witness_prepare(config, job)?,
    };
    if !matches!(
        exchange(&config.app_control, config.app_uid, &command).await?,
        Reply::Prepared
    ) || !matches!(
        exchange(&config.connector_control, config.connector_uid, &command).await?,
        Reply::Prepared
    ) {
        return Err(BindingError::Pending);
    }
    Ok(())
}

/// Execute and sign the post-recovery work once, using the retained checkout
/// from the approved resume. The collector must capture before release.
pub async fn produce_replacement_witness(
    config: &WitnessConfig,
    request_id: String,
) -> Result<RuntimeWitnessInput, BindingError> {
    validate_witness_config(config)?;
    if !valid_id(&request_id) {
        return Err(BindingError::Invalid);
    }
    collect_witness(config, request_id, true)
        .await
        .map_err(|(_, error)| error)
}

pub async fn query_ready(path: &Path, expected_uid: u32) -> Result<WorkerReady, BindingError> {
    match exchange(path, expected_uid, &Command::Status).await? {
        Reply::Ready(ready) => Ok(ready),
        _ => Err(BindingError::Pending),
    }
}

fn peer(stream: &UnixStream, uid: u32) -> bool {
    stream.peer_cred().is_ok_and(|cred| cred.uid() == uid)
}

async fn exchange(path: &Path, uid: u32, command: &Command) -> Result<Reply, BindingError> {
    if !path.is_absolute() {
        return Err(BindingError::Invalid);
    }
    tokio::time::timeout(CONTROL_TIMEOUT, async {
        let mut stream = UnixStream::connect(path)
            .await
            .map_err(|_| BindingError::Pending)?;
        if !peer(&stream, uid) {
            return Err(BindingError::Invalid);
        }
        send(&mut stream, command).await?;
        receive(&mut stream).await
    })
    .await
    .map_err(|_| BindingError::Pending)?
}

async fn send(stream: &mut UnixStream, message: &impl Serialize) -> Result<(), BindingError> {
    let bytes = serde_json::to_vec(message).map_err(|_| BindingError::Invalid)?;
    if bytes.len() > MAX_MESSAGE {
        return Err(BindingError::Invalid);
    }
    stream
        .write_u32(bytes.len() as u32)
        .await
        .map_err(|_| BindingError::Pending)?;
    stream
        .write_all(&bytes)
        .await
        .map_err(|_| BindingError::Pending)
}

async fn receive<T: DeserializeOwned>(stream: &mut UnixStream) -> Result<T, BindingError> {
    let length = stream.read_u32().await.map_err(|_| BindingError::Pending)? as usize;
    if length == 0 || length > MAX_MESSAGE {
        return Err(BindingError::Invalid);
    }
    let mut bytes = vec![0; length];
    stream
        .read_exact(&mut bytes)
        .await
        .map_err(|_| BindingError::Pending)?;
    serde_json::from_slice(&bytes).map_err(|_| BindingError::Invalid)
}

fn read_secret(path: &Path) -> Result<Vec<u8>, BindingError> {
    if !path.is_absolute() {
        return Err(BindingError::Invalid);
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| BindingError::Pending)?;
    let metadata = file.metadata().map_err(|_| BindingError::Pending)?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
        || metadata.len() > MAX_KEY_BYTES as u64
    {
        return Err(BindingError::Invalid);
    }
    let mut bytes = Vec::new();
    file.take(MAX_KEY_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| BindingError::Pending)?;
    if bytes.is_empty() || bytes.len() > MAX_KEY_BYTES {
        return Err(BindingError::Invalid);
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::{
        AppPrepareFailure, ConnectorIdentityFailure, ConnectorSetupFailure,
        IdentityVerificationFailure, Reply, witness_failure_code,
    };

    #[test]
    fn witness_diagnostics_accept_only_canonical_closed_set_codes() {
        assert_eq!(
            witness_failure_code(br#"{"c3_witness_failure":"witness_connector_prepare"}"#),
            Some("witness_connector_prepare")
        );
        for code in AppPrepareFailure::ALL
            .map(AppPrepareFailure::code)
            .into_iter()
            .chain(ConnectorIdentityFailure::ALL.map(ConnectorIdentityFailure::code))
            .chain(ConnectorSetupFailure::ALL.map(ConnectorSetupFailure::code))
        {
            let diagnostic = format!(r#"{{"c3_witness_failure":"{code}"}}"#);
            assert_eq!(witness_failure_code(diagnostic.as_bytes()), Some(code));
        }
        for invalid in [
            &b""[..],
            br#"{"c3_witness_failure":"provider_error_token"}"#,
            br#"{"c3_witness_failure":"witness_connector_prepare","output":"untrusted"}"#,
            br#"{"c3_witness_failure":"witness_connector_prepare","c3_witness_failure":"witness_connector_prepare"}"#,
            br#"{"c3_witness_failure":"witness_connector_prepare"} "#,
        ] {
            assert_eq!(witness_failure_code(invalid), None);
        }
    }

    #[test]
    fn connector_identity_failure_reply_contains_only_the_fixed_check() {
        assert_eq!(
            ConnectorIdentityFailure::from(IdentityVerificationFailure::VmIdentity),
            ConnectorIdentityFailure::Jwt
        );
        let detail = ConnectorIdentityFailure::from(IdentityVerificationFailure::VmCreationTime);
        let reply = Reply::ConnectorIdentityFailed(detail);
        let wire = serde_json::to_vec(&reply).unwrap();
        assert_eq!(wire, br#"{"connector_identity_failed":"vm_creation_time"}"#);
        assert!(matches!(
            serde_json::from_slice::<Reply>(&wire).unwrap(),
            Reply::ConnectorIdentityFailed(ConnectorIdentityFailure::VmCreationTime)
        ));
        assert!(
            serde_json::from_slice::<Reply>(
                br#"{"connector_identity_failed":{"code":"vm_creation_time","claim":1}}"#
            )
            .is_err()
        );
    }
}
