//! Hold and measure the real checkout owned by the C3 application process.
use super::{AppPrepareFailure, read_secret, recovery::RecoverySession};
use crate::{
    adapters::{
        deployment::gcp::c3_runtime::WitnessJob,
        source::{
            gce_host::RuntimeUnixBinding,
            runtime_witness::{
                RuntimeWitnessReplacement, RuntimeWitnessRole, RuntimeWitnessSigner,
                SignedStatement,
            },
        },
    },
    binding::{
        BindingError,
        runtime::{
            ConnectionBundle, PoolCheckout, ReservedConnectorFd, SessionPool, UnixConnectorAccess,
        },
    },
    core::{
        admission::IssuedObservation,
        c3_work::WorkPlan,
        change::PreparedChange,
        evidence::DEFAULT_FRESHNESS_SECONDS,
        runtime_cutover::{RuntimeCutoverCandidate, RuntimeCutoverIntent},
    },
    domain::now,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    path::PathBuf,
    sync::Arc,
    time::{Duration, SystemTime},
};
use tokio_postgres::SimpleQueryMessage;
use tokio_util::sync::CancellationToken;

const APP_SQL: &str = "SELECT 1";
const EXPECTED_CELL: &str = "1";
pub(super) const CONNECTOR_SOCKET: &str = ".s.PGSQL.5432";

/// The fixed, read-only application action and its success check.
pub fn workload_digest() -> String {
    crate::core::hash_bytes(
        &serde_json::to_vec(&("veil-c3-app-single-cell-v1", APP_SQL, EXPECTED_CELL))
            .expect("fixed workload serializes"),
    )
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppConfig {
    pub old_directory: PathBuf,
    pub active_directory: PathBuf,
    pub pool_key: PathBuf,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AppWitness {
    pub(super) candidate: RuntimeCutoverCandidate,
    pub(super) pool: SignedStatement,
    pub(super) work: Vec<SignedStatement>,
}

pub(super) struct AppWorker {
    pub(super) config: AppConfig,
    pub(super) reserved_fd: Arc<ReservedConnectorFd>,
    pub(super) held: Option<HeldCheckout>,
    pub(super) recovery: Option<RecoverySession>,
}

pub(super) struct HeldCheckout {
    pub(super) checkout: PoolCheckout,
    pub(super) pool: SessionPool,
    pub(super) issued: IssuedObservation,
    pub(super) change: PreparedChange,
    intent: RuntimeCutoverIntent,
    signer: RuntimeWitnessSigner,
    pub(super) plan: WorkPlan,
    pub(super) normal_ok: bool,
    pub(super) replacement: Option<RuntimeWitnessReplacement>,
    observed: bool,
}

impl AppWorker {
    pub(super) fn new(config: AppConfig) -> Result<Self, BindingError> {
        if !config.old_directory.is_absolute()
            || !config.active_directory.is_absolute()
            || !config.pool_key.is_absolute()
            || config.old_directory == config.active_directory
        {
            return Err(BindingError::Invalid);
        }
        Ok(Self {
            config,
            reserved_fd: Arc::new(ReservedConnectorFd::new()?),
            held: None,
            recovery: None,
        })
    }

    pub(super) fn reserved_fd(&self) -> u32 {
        self.reserved_fd.fd()
    }

    pub(super) async fn prepare(
        &mut self,
        job: &WitnessJob,
        change: &PreparedChange,
        binding: &RuntimeUnixBinding,
        cancel: &CancellationToken,
    ) -> Result<(), AppPrepareFailure> {
        use AppPrepareFailure::*;
        if self.held.is_some() || self.recovery.is_some() {
            return Err(RequestUnavailable);
        }
        let request = &job.issued.request;
        let plan = &job.work_plan;
        let [case] = request.cases.as_slice() else {
            return Err(RuntimeBinding);
        };
        let policy = binding.witnesses.as_ref().ok_or(RuntimeBinding)?;
        let selection = &binding.selection;
        selection.validate().map_err(|_| RuntimeBinding)?;
        let address = &case.address;
        let uid = unsafe { libc::geteuid() };
        let current = now();
        let intent = validate_app_job(job, change, binding).map_err(|_| WorkPlan)?;
        if !binding.matches(address) {
            return Err(RuntimeBinding);
        }
        if uid == 0
            || uid != selection.app.expected_uid
            || selection.app.selector.pid != std::process::id()
            || selection.app.fd != self.reserved_fd()
        {
            return Err(WorkerIdentity);
        }
        if selection.connector.expected_uid == uid
            || selection.connector.expected_uid != selection.path_uid
            || self
                .config
                .active_directory
                .join(CONNECTOR_SOCKET)
                .as_os_str()
                != selection.socket_path.as_str()
        {
            return Err(RuntimeBinding);
        }
        let earliest_switch = policy.not_before.checked_add(1).ok_or(WorkWindow)?;
        if plan.finished_at < current
            || earliest_switch > plan.finished_at
            || plan
                .finished_at
                .saturating_sub(current.max(earliest_switch))
                >= DEFAULT_FRESHNESS_SECONDS
        {
            return Err(WorkWindow);
        }
        let bundle = |generation| {
            ConnectionBundle::prepare(
                change,
                &address.grant_id,
                &address.source.source_id,
                &address.route.id,
                generation,
            )
        };
        let old_bundle = bundle(policy.previous_generation).map_err(|_| Bundle)?;
        let active_bundle = bundle(policy.active_generation).map_err(|_| Bundle)?;
        if active_bundle.witness_scope_digest() != policy.bundle_digest {
            return Err(BundleScope);
        }
        let signer = RuntimeWitnessSigner::from_pkcs8(
            &read_secret(&self.config.pool_key).map_err(|_| PoolSigner)?,
            policy,
            RuntimeWitnessRole::Pool,
        )
        .map_err(|_| PoolSigner)?;
        let access = UnixConnectorAccess {
            peer_uid: selection.connector.expected_uid,
            socket_gid: selection.path_gid,
        };
        let work = async {
            let pool = SessionPool::open_with_connector_access(
                old_bundle,
                &self.config.old_directory,
                1,
                access,
                cancel,
            )
            .await
            .map_err(|_| OldPool)?;
            wait_for(earliest_switch, cancel)
                .await
                .map_err(|_| SwitchTime)?;
            pool.switch_with_reserved_connector_fd(
                policy.previous_generation,
                active_bundle,
                &self.config.active_directory,
                &self.reserved_fd,
                cancel,
            )
            .await
            .map_err(|_| ActivePool)?;
            let checkout = pool.checkout().map_err(|_| Checkout)?;
            // Confirm the selected process/peer and the generation before
            // handing the connector a request to sign its side.
            checkout
                .sign_pool_witness(&intent, &signer, cancel)
                .map_err(|_| CheckoutProof)?;
            Ok(HeldCheckout {
                checkout,
                pool,
                issued: job.issued.clone(),
                change: change.clone(),
                intent,
                signer,
                plan: plan.clone(),
                normal_ok: false,
                replacement: policy.replacement.clone(),
                observed: false,
            })
        };
        self.held = Some(
            tokio::time::timeout(until(request.expires_at), work)
                .await
                .map_err(|_| Deadline)??,
        );
        Ok(())
    }

    pub(super) async fn observe(
        &mut self,
        cancel: &CancellationToken,
    ) -> Result<AppWitness, BindingError> {
        let held = self.held.as_mut().ok_or(BindingError::Pending)?;
        if std::mem::replace(&mut held.observed, true) {
            return Err(BindingError::Pending);
        }
        let (witness, normal_ok) = observe_work(
            &held.checkout,
            &held.plan,
            &held.intent,
            &held.signer,
            cancel,
        )
        .await?;
        held.normal_ok = normal_ok;
        Ok(witness)
    }

    /// The controller calls this after the independent collector has sampled
    /// the checkout, or after an aborted job.
    pub(super) fn release(&mut self) -> Result<(), BindingError> {
        if let Some(recovery) = self.recovery.as_ref() {
            recovery.ensure_finished()?;
            self.recovery = None;
        }
        self.held = None;
        Ok(())
    }
}

pub(super) fn validate_app_job(
    job: &WitnessJob,
    change: &PreparedChange,
    binding: &RuntimeUnixBinding,
) -> Result<RuntimeCutoverIntent, BindingError> {
    let request = &job.issued.request;
    let plan = &job.work_plan;
    let [case] = request.cases.as_slice() else {
        return Err(BindingError::Invalid);
    };
    let address = &case.address;
    let slots: BTreeSet<_> = plan.slots.iter().map(|s| s.id.as_str()).collect();
    let assigned: BTreeSet<_> = job.work_ids.iter().map(String::as_str).collect();
    let current = now();
    if !plan.validate()
        || plan.runtime_requests.as_slice() != [request.request_id.as_str()]
        || assigned != slots
        || job.work_ids.len() != slots.len()
        || plan.operation_id != request.operation_id
        || plan.change_hash != request.change_hash
        || plan.change_hash != change.change_hash
        || plan.app_source != address.source.source_id
        || plan.target_native_id != address.target.native_ref.native_id
        || Some(&plan.target_generation)
            != address.target.native_ref.generation_fingerprint.as_ref()
        || plan.workload_digest != workload_digest()
        || request.issued_at > current
        || request.expires_at <= current
        || plan.finished_at >= request.expires_at
    {
        return Err(BindingError::Invalid);
    }
    binding
        .cutover_intent(&job.issued, case)
        .map_err(|_| BindingError::Invalid)
}

pub(super) async fn observe_work(
    checkout: &PoolCheckout,
    plan: &WorkPlan,
    intent: &RuntimeCutoverIntent,
    signer: &RuntimeWitnessSigner,
    cancel: &CancellationToken,
) -> Result<(AppWitness, bool), BindingError> {
    let mut work = Vec::with_capacity(plan.slots.len());
    let mut normal_ok = true;
    for slot in &plan.slots {
        wait_for(slot.not_before, cancel).await?;
        let mut succeeded = false;
        if let Ok(statement) = checkout
            .observe_c3_work(plan, &slot.id, intent, signer, cancel, async {
                let result = run_fixed_work(checkout).await;
                succeeded = result.is_ok();
                result
            })
            .await
        {
            // Keep earlier signed attempts if a later slot was missed.
            work.push(statement);
        }
        normal_ok &= succeeded && now() <= slot.deadline;
    }
    // Sample the live checkout at the end of the window, even when the
    // last operation completes early.
    wait_for(plan.finished_at, cancel).await?;
    let (candidate, pool) = checkout.sign_pool_witness(intent, signer, cancel)?;
    let complete = normal_ok && work.len() == plan.slots.len();
    Ok((
        AppWitness {
            candidate,
            pool,
            work,
        },
        complete,
    ))
}

pub(super) fn until(at: u64) -> Duration {
    SystemTime::UNIX_EPOCH
        .checked_add(Duration::from_secs(at))
        .and_then(|target| target.duration_since(SystemTime::now()).ok())
        .unwrap_or_default()
}

pub(super) async fn wait_for(at: u64, cancel: &CancellationToken) -> Result<(), BindingError> {
    tokio::select! {
        biased;
        _ = cancel.cancelled() => Err(BindingError::Pending),
        _ = tokio::time::sleep(until(at)) => {
            if now() < at { Err(BindingError::Pending) } else { Ok(()) }
        },
    }
}

pub(super) async fn run_fixed_work(checkout: &PoolCheckout) -> Result<(), BindingError> {
    let messages = checkout
        .client()
        .simple_query(APP_SQL)
        .await
        .map_err(|_| BindingError::Pending)?;
    match messages.as_slice() {
        [
            SimpleQueryMessage::RowDescription(columns),
            SimpleQueryMessage::Row(row),
            SimpleQueryMessage::CommandComplete(1),
        ] if columns.len() == 1 && row.try_get(0).ok().flatten() == Some(EXPECTED_CELL) => Ok(()),
        _ => Err(BindingError::Invalid),
    }
}
