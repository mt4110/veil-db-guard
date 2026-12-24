//! Local operator control for recovery of the application's retained checkout.
use super::{
    AppServerConfig,
    app::{AppWitness, AppWorker, CONNECTOR_SOCKET, observe_work, until, validate_app_job},
    read_secret,
};
use crate::{
    adapters::{
        deployment::gcp::c3_runtime::WitnessJob,
        source::{
            gce_host::RuntimeUnixBinding,
            runtime_witness::{
                RuntimeWitnessReplacement, RuntimeWitnessRole, RuntimeWitnessSigner,
            },
        },
    },
    binding::{
        BindingError,
        runtime::{
            ConnectionBundle, PoolCheckout, UnixConnectorAccess,
            gcp_recovery::{
                ApprovalPhase, CheckedClosure, FaultPlan, FaultScope, GcpRecoveryPool,
                RecoveryProbe, RecoveryRegistration, RecoveryState, RecoveryStatement,
                RecoveryStatus, ResolutionRequest, capture_recovery_check,
            },
        },
    },
    core::{
        admission::IssuedObservation,
        c3_work::{WorkPlan, WorkSlot},
        change::PreparedChange,
        policy::valid_hash,
        runtime_cutover::RuntimeCutoverIntent,
        source::SourceSnapshotRef,
    },
    domain::now,
    operation_store::connector_change::Snapshot,
};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use tokio_util::sync::CancellationToken;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppRecoveryConfig {
    pub app: AppServerConfig,
    pub recovery: RecoveryPins,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryPins {
    pub journal: PathBuf,
    pub target_marker: String,
    pub observer_public_key: [u8; 32],
    pub observer_source: SourceSnapshotRef,
}

impl RecoveryPins {
    pub(super) fn validate(&self) -> Result<(), BindingError> {
        if !self.journal.is_absolute()
            || !valid_hash(&self.target_marker)
            || self.observer_public_key == [0; 32]
        {
            return Err(BindingError::Invalid);
        }
        // A dedicated worker is one application instance. A restarted worker
        // must leave its historical journal to read-only receipt inspection.
        match std::fs::symlink_metadata(&self.journal) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            _ => Err(BindingError::Pending),
        }
    }
}

/// Provided only by the authenticated local operator after a successful close
/// and fresh provider readback. The worker independently checks consistency
/// and freshness against the journal's frozen REQUIRED snapshot.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClosureObservation {
    pub snapshot: Snapshot,
    pub observed_at: u64,
}

impl ClosureObservation {
    fn checked(&self) -> CheckedClosure<'_> {
        CheckedClosure {
            snapshot: &self.snapshot,
            observed_at: self.observed_at,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoverySetup {
    pub observer: IssuedObservation,
    pub observer_case_id: String,
    pub closed: ClosureObservation,
}

impl RecoverySetup {
    pub fn prepare_scope(
        &self,
        change: &PreparedChange,
        application: &IssuedObservation,
        generation: u64,
        expected_observer: &SourceSnapshotRef,
        target_marker: &str,
        key: [u8; 32],
    ) -> Result<FaultScope, BindingError> {
        let [case] = application.request.cases.as_slice() else {
            return Err(BindingError::Invalid);
        };
        if &self.observer.request.source.snapshot_ref() != expected_observer {
            return Err(BindingError::Invalid);
        }
        let bundle = ConnectionBundle::prepare(
            change,
            &case.address.grant_id,
            &case.address.source.source_id,
            &case.address.route.id,
            generation,
        )?;
        FaultScope::prepare(
            change,
            &bundle,
            RecoveryRegistration {
                application,
                recovery: &self.observer,
                recovery_case_id: &self.observer_case_id,
                target_marker,
                closed_snapshot: &self.closed.snapshot,
                observer_public_key: key,
            },
        )
    }
}

/// Each approval is a distinct operator command. A lost reply may be followed
/// by a status or resolution-request lookup, with no second dispatch.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum RecoveryCommand {
    Plan(Box<RecoveryPlanInput>),
    Approve {
        plan_digest: String,
        approval_id: String,
        approver: String,
        phase: ApprovalPhase,
        expires_at: u64,
    },
    Fault {
        approval_id: String,
        baseline: RecoveryStatement,
        closure: ClosureObservation,
    },
    ResolutionRequest,
    AdmitResolution(RecoveryStatement),
    Resume {
        approval_id: String,
        closure: ClosureObservation,
    },
    Status,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryPlanInput {
    pub setup: RecoverySetup,
    pub work: WorkSlot,
    pub normal_after: WorkPlan,
    pub replacement_generation: u64,
    pub expires_at: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum RecoveryReply {
    Plan(FaultPlan),
    Approved,
    ResolutionRequest(ResolutionRequest),
    Status(RecoveryStatus),
}

pub(super) struct RecoverySession {
    pub(super) id: String,
    previous: IssuedObservation,
    replacement_pin: RuntimeWitnessReplacement,
    pool: GcpRecoveryPool,
    fault_checkout: Option<PoolCheckout>,
    plan: FaultPlan,
    normal_after: WorkPlan,
    replacement: Option<Replacement>,
}

struct Replacement {
    intent: RuntimeCutoverIntent,
    signer: RuntimeWitnessSigner,
    checkout: Option<PoolCheckout>,
}

impl RecoverySession {
    pub(super) fn ensure_finished(&self) -> Result<(), BindingError> {
        if self.pool.status()?.state == RecoveryState::Resumed {
            Ok(())
        } else {
            Err(BindingError::Pending)
        }
    }

    pub(super) fn replacement_ready(&self) -> bool {
        self.replacement
            .as_ref()
            .is_some_and(|replacement| replacement.checkout.is_some())
    }

    pub(super) async fn observe_replacement(
        &self,
        cancel: &CancellationToken,
    ) -> Result<AppWitness, BindingError> {
        let replacement = self.replacement.as_ref().ok_or(BindingError::Pending)?;
        let checkout = replacement.checkout.as_ref().ok_or(BindingError::Pending)?;
        let (witness, _) = observe_work(
            checkout,
            &self.normal_after,
            &replacement.intent,
            &replacement.signer,
            cancel,
        )
        .await?;
        Ok(witness)
    }
}

impl AppWorker {
    pub(super) fn prepare_replacement(
        &mut self,
        previous_id: &str,
        job: &WitnessJob,
        change: &PreparedChange,
        binding: &RuntimeUnixBinding,
    ) -> Result<(), BindingError> {
        let session = self
            .recovery
            .as_mut()
            .filter(|session| session.id == previous_id && session.replacement.is_none())
            .ok_or(BindingError::Pending)?;
        let policy = binding.witnesses.as_ref().ok_or(BindingError::Invalid)?;
        let intent = validate_app_job(job, change, binding)?;
        let request = &job.issued.request;
        let previous = &session.previous.request;
        let [case] = request.cases.as_slice() else {
            return Err(BindingError::Invalid);
        };
        let [previous_case] = previous.cases.as_slice() else {
            return Err(BindingError::Invalid);
        };
        let bundle = ConnectionBundle::prepare(
            change,
            &case.address.grant_id,
            &case.address.source.source_id,
            &case.address.route.id,
            session.replacement_pin.active_generation,
        )?;
        if session.pool.status()?.state != RecoveryState::Resolved
            || job.work_plan != session.normal_after
            || job.issued.snapshot != session.previous.snapshot
            || request.nonce == previous.nonce
            || request.issued_at < previous.issued_at
            || request.issued_at > session.normal_after.started_at
            || now() >= session.normal_after.finished_at
            || case.address != previous_case.address
            || case.endpoint != previous_case.endpoint
            || case.port != previous_case.port
            || case.address_family != previous_case.address_family
            || policy.replacement.as_ref() != Some(&session.replacement_pin)
            || request.request_id != session.replacement_pin.request_id
            || intent.selection().bundle_digest != bundle.witness_scope_digest()
            || self
                .config
                .active_directory
                .join(CONNECTOR_SOCKET)
                .as_os_str()
                != binding.selection.socket_path.as_str()
        {
            return Err(BindingError::Invalid);
        }
        let signer = RuntimeWitnessSigner::from_pkcs8(
            &read_secret(&self.config.pool_key)?,
            policy,
            RuntimeWitnessRole::Pool,
        )
        .map_err(|_| BindingError::Invalid)?;
        session.replacement = Some(Replacement {
            intent,
            signer,
            checkout: None,
        });
        Ok(())
    }

    pub(super) async fn recover(
        &mut self,
        id: String,
        pins: &RecoveryPins,
        command: RecoveryCommand,
        cancel: &CancellationToken,
    ) -> Result<RecoveryReply, BindingError> {
        if let RecoveryCommand::Plan(input) = command {
            let held = self
                .held
                .as_ref()
                .filter(|held| held.normal_ok && held.issued.request.request_id == id)
                .ok_or(BindingError::Pending)?;
            let replacement_pin = held.replacement.clone().ok_or(BindingError::Invalid)?;
            if self.recovery.is_some()
                || input.normal_after.workload_digest != super::workload_digest()
                || input.normal_after.runtime_requests.as_slice()
                    != [replacement_pin.request_id.as_str()]
                || input.replacement_generation != replacement_pin.active_generation
            {
                return Err(BindingError::Invalid);
            }
            let scope = input.setup.prepare_scope(
                &held.change,
                &held.issued,
                held.checkout.generation(),
                &pins.observer_source,
                &pins.target_marker,
                pins.observer_public_key,
            )?;
            let held = self.held.take().ok_or(BindingError::Pending)?;
            let pool = GcpRecoveryPool::adopt(
                scope,
                held.pool,
                &held.checkout,
                &self.config.active_directory,
                &pins.journal,
            )?;
            let plan = pool.plan_fault(
                &held.checkout,
                input.work,
                [&held.plan, &input.normal_after],
                input.replacement_generation,
                input.expires_at,
            )?;
            self.recovery = Some(RecoverySession {
                id,
                previous: held.issued,
                replacement_pin,
                pool,
                fault_checkout: Some(held.checkout),
                plan: plan.clone(),
                normal_after: input.normal_after,
                replacement: None,
            });
            return Ok(RecoveryReply::Plan(plan));
        }
        let session = self
            .recovery
            .as_mut()
            .filter(|session| session.id == id)
            .ok_or(BindingError::Pending)?;
        match command {
            RecoveryCommand::Plan(_) => unreachable!(),
            RecoveryCommand::Approve {
                plan_digest,
                approval_id,
                approver,
                phase,
                expires_at,
            } => {
                session
                    .pool
                    .approve(&plan_digest, &approval_id, &approver, phase, expires_at)?;
                Ok(RecoveryReply::Approved)
            }
            RecoveryCommand::Fault {
                approval_id,
                baseline,
                closure,
            } => {
                let checkout = session.fault_checkout.take().ok_or(BindingError::Pending)?;
                let request = session
                    .pool
                    .dispatch_fault(
                        &session.plan,
                        &approval_id,
                        checkout,
                        &baseline,
                        closure.checked(),
                        cancel,
                    )
                    .await?;
                Ok(RecoveryReply::ResolutionRequest(request))
            }
            RecoveryCommand::ResolutionRequest => Ok(RecoveryReply::ResolutionRequest(
                session.pool.resolution_request()?,
            )),
            RecoveryCommand::AdmitResolution(statement) => Ok(RecoveryReply::Status(
                session.pool.admit_resolution(&statement)?,
            )),
            RecoveryCommand::Resume {
                approval_id,
                closure,
            } => {
                let replacement = session.replacement.as_mut().ok_or(BindingError::Pending)?;
                let now = now();
                if replacement.checkout.is_some()
                    || now >= session.normal_after.started_at
                    || now <= replacement.intent.not_before()
                {
                    return Err(BindingError::Pending);
                }
                let checkout = tokio::time::timeout(
                    until(session.normal_after.started_at),
                    session.pool.resume_with_reserved_fd(
                        &approval_id,
                        closure.checked(),
                        &self.reserved_fd,
                        cancel,
                    ),
                )
                .await
                .map_err(|_| BindingError::Pending)??;
                // Keep the checkout verified by resume; taking another lease
                // from this capacity-one pool would change its sequence.
                replacement.checkout = Some(checkout);
                Ok(RecoveryReply::Status(session.pool.status()?))
            }
            RecoveryCommand::Status => Ok(RecoveryReply::Status(session.pool.status()?)),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryObserverConfig {
    pub directory: PathBuf,
    pub connector_uid: u32,
    pub socket_gid: u32,
    pub signing_key: PathBuf,
    pub source: SourceSnapshotRef,
    pub target_marker: String,
    pub observer_public_key: [u8; 32],
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ObserverCheck {
    Baseline(FaultPlan),
    Resolve(ResolutionRequest),
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryObserverJob {
    pub application: IssuedObservation,
    pub change: PreparedChange,
    pub setup: RecoverySetup,
    pub generation: u64,
    pub check: ObserverCheck,
}

/// The independent recovery process reads its own private key and connects
/// using its configured Unix connector and registered IAM database role.
pub async fn observe_recovery(
    config: &RecoveryObserverConfig,
    job: &RecoveryObserverJob,
    cancel: &CancellationToken,
) -> Result<RecoveryStatement, BindingError> {
    let uid = unsafe { libc::geteuid() };
    if !config.directory.is_absolute()
        || uid == 0
        || config.connector_uid == 0
        || config.connector_uid == uid
    {
        return Err(BindingError::Invalid);
    }
    let scope = job.setup.prepare_scope(
        &job.change,
        &job.application,
        job.generation,
        &config.source,
        &config.target_marker,
        config.observer_public_key,
    )?;
    let probe = match &job.check {
        ObserverCheck::Baseline(plan) => RecoveryProbe::Baseline(plan),
        ObserverCheck::Resolve(request) => RecoveryProbe::Resolve(request),
    };
    capture_recovery_check(
        &scope,
        probe,
        &config.directory,
        UnixConnectorAccess {
            peer_uid: config.connector_uid,
            socket_gid: config.socket_gid,
        },
        &read_secret(&config.signing_key)?,
        cancel,
    )
    .await
}
