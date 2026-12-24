//! Process and observation lifecycle for a dedicated C3-D trial.
//! Launch before pinning runtime selectors. Only admitted observations enter
//! the acceptance controller; exit codes and witness stdout are not verdicts.
use super::{
    GcloudProvider,
    c3_comparison::{
        Readback,
        acceptance::{Capture, ClosePreflight, Controller, Round},
    },
};
use crate::{
    adapters::{
        evidence::{RunEvidenceArchive, SystemEvidenceClock},
        source::{
            c3_direct,
            gce_host::{
                self, CollectorConfig, GceCaptureStage, GceReplyFailure,
                IdentityVerificationFailure, SourceError, SshAccess,
            },
        },
    },
    binding::runtime::gcp_recovery::RecoveryReceipt,
    core::{
        admission::{
            AdmissionError, EvidenceAdmission, EvidenceArchiveRef, EvidencePayload,
            IssuedObservation, VerifiedCandidate,
        },
        c3_work::{WorkPlan, WorkVerdict},
        evidence::{
            FixedObservationCase, MAX_CLOCK_SKEW_SECONDS, MAX_REQUEST_TTL_SECONDS, RequestedCase,
        },
        operation::StoreError,
        policy::RouteKind,
        ports::{EvidenceArchive, EvidenceLedger, ObservationVerifier},
        source::SourcePurpose,
    },
    domain::now,
    evidence_store::{EvidenceStore, ObservationRequestSpec},
    operation_store::OperationStore,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, DirBuilder},
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};
use tokio::{task::JoinSet, time::Instant};
use tokio_util::sync::CancellationToken;

mod process;
use process::{AppProcess, ProcessError, run_job};

const MAX_WITNESS_BYTES: usize = 64 * 1024;
const MAX_TRIAL_SECONDS: u64 = 1800;
const MAX_DIAGNOSTIC_REQUESTS: usize = 64;
const MAX_DIAGNOSTIC_STAGES: usize = 24;

/// A trusted local foreground program. App and connector keep their own
/// private keys; pass configuration file paths rather than secrets in argv.
pub struct Program {
    pub executable: PathBuf,
    pub arguments: Vec<String>,
}

pub struct Programs {
    pub app: Program,
    pub connector: Program,
    /// Adapter to the instrumented app/connector. Reads a WitnessJob on stdin
    /// and emits the existing runtime-witness JSON with both signed statements.
    pub witness: Program,
    /// Optional cleanup command. It reads a WitnessRelease on stdin after
    /// the collector has finished with the retained checkout.
    pub witness_release: Option<Program>,
}

pub struct RuntimeFiles {
    pub ledger: PathBuf,
    pub archive: PathBuf,
    pub ssh: SshAccess,
    /// Exact collector bytes pinned in each source registration.
    pub pinned_configs: BTreeMap<String, Vec<u8>>,
}

/// One signed-runtime request and its disjoint assignment of work slots.
pub struct RuntimeBatch {
    pub request_id: String,
    pub case: RequestedCase,
    pub work_ids: Vec<String>,
}

pub struct ControlCases {
    pub app: RequestedCase,
    pub recovery: RequestedCase,
    pub direct: RequestedCase,
}

pub struct RoundObservations {
    pub runtime: BTreeMap<String, ObservationResult>,
    pub controls: BTreeMap<String, ObservationResult>,
    pub normal_work: WorkVerdict,
    /// Earliest start for the independent management after-read.
    pub management_after_not_before: u64,
}

struct ControlRequest {
    id: String,
    issued: Result<IssuedObservation, StoreError>,
    not_before: u64,
    trace: ObservationTrace,
}

/// Scope sent to the witness adapter. It must preserve the issued challenge
/// and sign only operations it actually executes through the pinned checkout.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WitnessJob {
    pub issued: IssuedObservation,
    pub work_plan: WorkPlan,
    pub work_ids: Vec<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WitnessRelease {
    pub request_id: String,
}

#[derive(Serialize)]
struct ReplacementPrepare<'a> {
    previous_request_id: &'a str,
    job: WitnessJob,
}

/// One-use ticket for the registered replacement witness. Its request ID is
/// reserved in SQLite before starting the preparation program.
pub struct PreparedRecoveredWork {
    issued: IssuedObservation,
    work_plan: WorkPlan,
    ledger: PathBuf,
    pids: (u32, u32),
}

#[derive(Clone, Copy)]
enum CaptureTransport {
    RegisteredGce,
    #[cfg(all(test, target_os = "linux"))]
    LocalFixture,
}

/// The job that couldn't produce admitted evidence contributes Unknown.
#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ObservationResult {
    Admitted { admission_id: String },
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum ObservationStage {
    WorkWindow,
    Reservation,
    WitnessProcess,
    CaptureWindow,
    LedgerOpen,
    ArchiveOpen,
    RequestCurrent,
    CaptureAccess,
    CollectorPreflight,
    CollectorVerifierKeys,
    CollectorSsh,
    CollectorDecode,
    CollectorVerify,
    WitnessCorroboration,
    RecoveryCorroboration,
    AdmissionVerify,
    ArchivePersist,
    AdmissionAfterArchive,
    LedgerCommit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum StageResult {
    InProgress,
    Completed,
    Failed,
    Interrupted,
}

/// Bounded process diagnostics. These records are not observation evidence.
/// Elapsed fields are monotonic offsets from the start of this request's trace.
#[derive(Debug, Clone, Serialize)]
pub struct ObservationDiagnostic {
    stage: ObservationStage,
    started_at_unix: u64,
    started_elapsed_ms: u128,
    finished_elapsed_ms: Option<u128>,
    result: StageResult,
    error_code: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    decode_failure: Option<GceReplyFailure>,
    #[serde(skip_serializing_if = "Option::is_none")]
    identity_failure: Option<IdentityVerificationFailure>,
}

type ObservationDiagnostics = BTreeMap<String, Vec<ObservationDiagnostic>>;
type DiagnosticState = Arc<Mutex<ObservationDiagnostics>>;

struct ObservationTrace {
    state: DiagnosticState,
    id: Option<String>,
    started: Instant,
}

impl ObservationTrace {
    fn new(state: &DiagnosticState, id: &str) -> Self {
        let id = if crate::core::policy::valid_id(id)
            && let Ok(mut diagnostics) = state.lock()
            && diagnostics.len() < MAX_DIAGNOSTIC_REQUESTS
            && !diagnostics.contains_key(id)
        {
            diagnostics.insert(id.to_owned(), Vec::new());
            Some(id.to_owned())
        } else {
            None
        };
        Self {
            state: state.clone(),
            id,
            started: Instant::now(),
        }
    }

    fn update(&self, f: impl FnOnce(&mut Vec<ObservationDiagnostic>, u128)) {
        if let Some(id) = &self.id
            && let Ok(mut diagnostics) = self.state.lock()
            && let Some(stages) = diagnostics.get_mut(id)
        {
            f(stages, self.started.elapsed().as_millis());
        }
    }

    fn stage(&self, stage: ObservationStage) {
        self.update(|stages, elapsed| {
            if stages.last().is_some_and(|last| {
                matches!(last.result, StageResult::Failed | StageResult::Interrupted)
            }) {
                return;
            }
            Self::finish_last(stages, elapsed, StageResult::Completed, None);
            if stages.len() < MAX_DIAGNOSTIC_STAGES {
                stages.push(ObservationDiagnostic {
                    stage,
                    started_at_unix: now(),
                    started_elapsed_ms: elapsed,
                    finished_elapsed_ms: None,
                    result: StageResult::InProgress,
                    error_code: None,
                    decode_failure: None,
                    identity_failure: None,
                });
            }
        });
    }

    fn decode_failure(&self, failure: GceReplyFailure) {
        self.update(|stages, _| {
            if let Some(last) = stages.last_mut()
                && last.stage == ObservationStage::CollectorDecode
                && last.result == StageResult::InProgress
            {
                last.decode_failure = Some(failure);
            }
        });
    }

    fn identity_failure(&self, failure: IdentityVerificationFailure) {
        self.update(|stages, _| {
            if let Some(last) = stages.last_mut()
                && last.stage == ObservationStage::CollectorVerify
                && last.result == StageResult::InProgress
            {
                last.identity_failure = Some(failure);
            }
        });
    }

    fn finish_last(
        stages: &mut [ObservationDiagnostic],
        elapsed: u128,
        result: StageResult,
        code: Option<&'static str>,
    ) {
        if let Some(stage) = stages.last_mut()
            && stage.result == StageResult::InProgress
        {
            stage.finished_elapsed_ms = Some(elapsed);
            stage.result = result;
            stage.error_code = code;
        }
    }

    fn finish(&self, result: StageResult, code: Option<&'static str>) {
        self.update(|stages, elapsed| Self::finish_last(stages, elapsed, result, code));
    }

    fn checked<T, E: Copy>(
        &self,
        result: Result<T, E>,
        error_code: fn(E) -> &'static str,
    ) -> Result<T, E> {
        if let Err(error) = result {
            self.finish(StageResult::Failed, Some(error_code(error)));
        }
        result
    }
}

impl Drop for ObservationTrace {
    fn drop(&mut self) {
        self.finish(StageResult::Interrupted, None);
    }
}

pub struct TrialRuntime {
    app: AppProcess,
    connector: AppProcess,
    witness: Program,
    witness_release: Option<Arc<Program>>,
    transport: CaptureTransport,
    deadline: Instant,
    cancel: CancellationToken,
    diagnostics: DiagnosticState,
}

impl TrialRuntime {
    /// Start the instrumented app and connector once. Launch provides PIDs
    /// for registration, never evidence that the selected checkout is ready.
    pub async fn launch(
        programs: Programs,
        lifetime: Duration,
        cancel: &CancellationToken,
    ) -> Result<Self, StoreError> {
        if lifetime.is_zero()
            || lifetime > Duration::from_secs(MAX_TRIAL_SECONDS)
            || !programs.witness.executable.is_absolute()
            || programs
                .witness_release
                .as_ref()
                .is_some_and(|p| !p.executable.is_absolute())
        {
            return Err(StoreError::Invalid);
        }
        let deadline = Instant::now() + lifetime;
        let cancel = cancel.child_token();
        let mut connector = AppProcess::launch(
            &programs.connector.executable,
            &programs.connector.arguments,
            deadline,
            &cancel,
        )
        .map_err(process_error)?;
        let app = match AppProcess::launch(
            &programs.app.executable,
            &programs.app.arguments,
            deadline,
            &cancel,
        ) {
            Ok(app) => app,
            Err(error) => {
                let _ = connector.stop().await;
                return Err(process_error(error));
            }
        };
        Ok(Self {
            app,
            connector,
            witness: programs.witness,
            witness_release: programs.witness_release.map(Arc::new),
            transport: CaptureTransport::RegisteredGce,
            deadline,
            cancel,
            diagnostics: DiagnosticState::default(),
        })
    }

    pub fn pids(&self) -> (u32, u32) {
        (self.app.pid(), self.connector.pid())
    }

    /// Snapshot remains available if the caller abandons an observation at its deadline.
    pub fn observation_diagnostics(&self) -> BTreeMap<String, Vec<ObservationDiagnostic>> {
        self.diagnostics
            .lock()
            .map(|diagnostics| diagnostics.clone())
            .unwrap_or_default()
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn use_local_capture(&mut self) {
        self.transport = CaptureTransport::LocalFixture;
    }

    pub async fn stop(mut self) -> Result<(), StoreError> {
        self.cancel.cancel();
        let (app, connector) = tokio::join!(self.app.stop(), self.connector.stop());
        app.and(connector).map_err(process_error)
    }

    /// Launch one witness job for each issued runtime request. Run concurrently
    /// with the approved change so the planned work spans its transition.
    pub async fn observe_work(
        &self,
        files: &RuntimeFiles,
        plan: &WorkPlan,
        batches: &[RuntimeBatch],
    ) -> Result<BTreeMap<String, ObservationResult>, StoreError> {
        self.observe_work_inner(files, plan, batches, false).await
    }

    /// Observe and retain the one checkout for the separately approved pool
    /// fault. Only the pre-fault work plan bound to the closed version can be
    /// used here. An unadmitted checkout is released as usual.
    pub async fn observe_pool_before(
        &self,
        controller: &Controller,
        basis: &Readback,
        files: &RuntimeFiles,
        batch: &RuntimeBatch,
    ) -> Result<(WorkPlan, ObservationResult), StoreError> {
        let plan = controller.bind_pool_before(basis)?;
        let mut results = self
            .observe_work_inner(files, &plan, std::slice::from_ref(batch), true)
            .await?;
        let result = results
            .remove(&batch.request_id)
            .ok_or(StoreError::Unresolved)?;
        Ok((plan, result))
    }

    /// Reserve and prepare the replacement before the separately approved
    /// Resume. A missing reply leaves the original request reserved.
    pub async fn prepare_recovered_work(
        &self,
        files: &RuntimeFiles,
        plan: &WorkPlan,
        batch: &RuntimeBatch,
        previous_request_id: &str,
        program: &Program,
    ) -> Result<Option<PreparedRecoveredWork>, StoreError> {
        validate_runtime_batches(plan, std::slice::from_ref(batch))?;
        files.validate_pins()?;
        self.ensure_running().await?;
        if !crate::core::policy::valid_id(previous_request_id)
            || previous_request_id == batch.request_id
        {
            return Err(StoreError::Invalid);
        }
        let ledger_path = files
            .ledger
            .canonicalize()
            .map_err(|_| StoreError::Unresolved)?;
        let mut ledger =
            EvidenceStore::open_existing(&ledger_path).map_err(|_| StoreError::Unresolved)?;
        let previous = ledger.issued(previous_request_id).ok();
        if !previous.is_some_and(|previous| {
            previous.request.operation_id == plan.operation_id
                && previous.request.change_hash == plan.change_hash
                && previous.request.source.source_id == plan.app_source
                && ledger.ensure_current(&previous, now()).is_ok()
                && ledger.admission(previous_request_id).is_ok()
        }) {
            return Ok(None);
        }
        let Ok(issued) = issue(
            files,
            plan,
            &batch.request_id,
            &plan.app_source,
            &batch.case,
            Some(self.pids()),
        ) else {
            return Ok(None);
        };
        let input = serde_json::to_vec(&ReplacementPrepare {
            previous_request_id,
            job: WitnessJob {
                issued: issued.clone(),
                work_plan: plan.clone(),
                work_ids: batch.work_ids.clone(),
            },
        })
        .map_err(|_| StoreError::Invalid)?;
        if run_job(
            &program.executable,
            &program.arguments,
            &input,
            1024,
            self.request_deadline(&issued),
            &self.cancel,
        )
        .await
        .is_err()
        {
            self.release_recovered_work(&issued.request.request_id)
                .await;
            return Ok(None);
        }
        Ok(Some(PreparedRecoveredWork {
            issued,
            work_plan: plan.clone(),
            ledger: ledger_path,
            pids: self.pids(),
        }))
    }

    /// Collect both independent signatures for the exact resumed checkout.
    /// A sealed recovery journal receipt is required before running work.
    pub async fn observe_recovered_work(
        &self,
        files: &RuntimeFiles,
        prepared: PreparedRecoveredWork,
        receipt: &RecoveryReceipt,
        program: &Program,
    ) -> Result<ObservationResult, StoreError> {
        if prepared.pids != self.pids()
            || files.ledger.canonicalize().ok().as_ref() != Some(&prepared.ledger)
        {
            return Err(StoreError::Conflict);
        }
        let input = serde_json::to_vec(&WitnessRelease {
            request_id: prepared.issued.request.request_id.clone(),
        })
        .map_err(|_| StoreError::Invalid)?;
        let deadline = self.request_deadline(&prepared.issued);
        let trace = ObservationTrace::new(&self.diagnostics, &prepared.issued.request.request_id);
        let result = async {
            self.ensure_running().await?;
            if !receipt.matches_replacement_plan(&prepared.work_plan) {
                return Err(StoreError::Unresolved);
            }
            let mut ledger = EvidenceStore::open_existing(&prepared.ledger)
                .map_err(|_| StoreError::Unresolved)?;
            ledger
                .ensure_current(&prepared.issued, now())
                .map_err(|_| StoreError::Unresolved)?;
            trace.stage(ObservationStage::WitnessProcess);
            let witnesses = trace
                .checked(
                    run_job(
                        &program.executable,
                        &program.arguments,
                        &input,
                        MAX_WITNESS_BYTES,
                        deadline,
                        &self.cancel,
                    )
                    .await,
                    process_error_code,
                )
                .map_err(process_error)?;
            trace.stage(ObservationStage::CaptureWindow);
            trace.checked(
                wait_for_window(prepared.work_plan.finished_at, deadline, &self.cancel).await,
                window_error_code,
            )?;
            observe(
                files,
                &prepared.issued,
                Some(&witnesses),
                CaptureContext {
                    deadline,
                    cancel: &self.cancel,
                    transport: self.transport,
                    trace: &trace,
                },
                Some(receipt),
            )
            .await
        }
        .await;
        self.release_recovered_work(&prepared.issued.request.request_id)
            .await;
        Ok(observation_result(result))
    }

    async fn release_recovered_work(&self, request_id: &str) {
        if let Some(release) = self.witness_release.as_ref()
            && let Ok(input) = serde_json::to_vec(&WitnessRelease {
                request_id: request_id.into(),
            })
        {
            let _ = run_job(
                &release.executable,
                &release.arguments,
                &input,
                1024,
                self.deadline.min(Instant::now() + Duration::from_secs(3)),
                &self.cancel,
            )
            .await;
        }
    }

    async fn observe_work_inner(
        &self,
        files: &RuntimeFiles,
        plan: &WorkPlan,
        batches: &[RuntimeBatch],
        retain_admitted_checkout: bool,
    ) -> Result<BTreeMap<String, ObservationResult>, StoreError> {
        validate_runtime_batches(plan, batches)?;
        files.validate_pins()?;
        self.ensure_running().await?;
        let files = Arc::new(files.clone_for_observer());
        let mut jobs = JoinSet::new();
        for batch in batches {
            let id = batch.request_id.clone();
            let trace = ObservationTrace::new(&self.diagnostics, &id);
            trace.stage(ObservationStage::Reservation);
            let issued = match trace.checked(
                issue(
                    &files,
                    plan,
                    &id,
                    &plan.app_source,
                    &batch.case,
                    Some(self.pids()),
                ),
                store_error_code,
            ) {
                Ok(issued) => issued,
                Err(_) => {
                    jobs.spawn(async move { (id, ObservationResult::Unknown) });
                    continue;
                }
            };
            trace.finish(StageResult::Completed, None);
            let program = self.witness.executable.clone();
            let args = self.witness.arguments.clone();
            let cancel = self.cancel.clone();
            let deadline = self.request_deadline(&issued);
            let release = self.witness_release.clone();
            let cleanup_deadline = self.deadline;
            let transport = self.transport;
            let finished_at = plan.finished_at;
            let job = WitnessJob {
                issued,
                work_plan: plan.clone(),
                work_ids: batch.work_ids.clone(),
            };
            let files = files.clone();
            jobs.spawn(async move {
                let result = async {
                    trace.stage(ObservationStage::WitnessProcess);
                    let input = trace.checked(
                        serde_json::to_vec(&job).map_err(|_| StoreError::Invalid),
                        store_error_code,
                    )?;
                    let witnesses = trace
                        .checked(
                            run_job(
                                &program,
                                &args,
                                &input,
                                MAX_WITNESS_BYTES,
                                deadline,
                                &cancel,
                            )
                            .await,
                            process_error_code,
                        )
                        .map_err(process_error)?;
                    #[cfg(target_os = "linux")]
                    if let Some(code) = crate::binding::c3_worker::witness_failure_code(&witnesses)
                    {
                        trace.finish(StageResult::Failed, Some(code));
                        return Err(StoreError::Unresolved);
                    }
                    trace.stage(ObservationStage::CaptureWindow);
                    trace.checked(
                        wait_for_window(finished_at, deadline, &cancel).await,
                        window_error_code,
                    )?;
                    observe(
                        &files,
                        &job.issued,
                        Some(&witnesses),
                        CaptureContext {
                            deadline,
                            cancel: &cancel,
                            transport,
                            trace: &trace,
                        },
                        None,
                    )
                    .await
                }
                .await;
                if let Some(program) = release
                    && (!retain_admitted_checkout || result.is_err())
                    && let Ok(input) = serde_json::to_vec(&WitnessRelease {
                        request_id: id.clone(),
                    })
                {
                    let _ = run_job(
                        &program.executable,
                        &program.arguments,
                        &input,
                        1024,
                        cleanup_deadline.min(Instant::now() + Duration::from_secs(3)),
                        &cancel,
                    )
                    .await;
                }
                (id, observation_result(result))
            });
        }
        collect_jobs(jobs).await
    }

    /// Evaluate the admitted pre-fault work and both fresh controls for the
    /// exact closed version before granting a worker-side fault approval.
    pub fn capture_pool_before(
        &self,
        controller: &mut Controller,
        files: &RuntimeFiles,
        plan: &WorkPlan,
        reader: &mut GcloudProvider,
    ) -> Result<WorkVerdict, StoreError> {
        let operations = OperationStore::open_existing(&files.ledger)?;
        let mut ledger =
            EvidenceStore::open_existing(&files.ledger).map_err(|_| StoreError::Unresolved)?;
        let archive =
            RunEvidenceArchive::open(&files.archive).map_err(|_| StoreError::Unresolved)?;
        controller.capture_pool_before(Capture {
            work_plan: plan,
            ledger: &mut ledger,
            archive: &archive,
            operations: &operations,
            api: reader,
            clock: &SystemEvidenceClock,
            pinned_configs: &files.pinned_configs,
        })?;
        Ok(controller.report(None, now()).pre_fault_normal)
    }

    /// Fresh app and recovery connections for the pre-fault normal interval.
    /// Its direct route comparison comes from B1.
    pub async fn observe_pool_controls(
        &self,
        files: &RuntimeFiles,
        plan: &WorkPlan,
        app: &RequestedCase,
        recovery: &RequestedCase,
    ) -> Result<BTreeMap<String, ObservationResult>, StoreError> {
        files.validate_pins()?;
        if !plan.validate()
            || app.kind != FixedObservationCase::NewConnection
            || app.purpose != SourcePurpose::Application
            || recovery.kind != FixedObservationCase::TargetHealth
            || recovery.purpose != SourcePurpose::Recovery
            || [app, recovery]
                .iter()
                .any(|case| case.address.route.kind != RouteKind::NativeConnector)
        {
            return Err(StoreError::Invalid);
        }
        wait_for_window(plan.finished_at, self.deadline, &self.cancel).await?;
        let request = |id: &str, source, case| {
            self.issue_control(
                files,
                plan,
                id,
                source,
                case,
                ObservationTrace::new(&self.diagnostics, id),
            )
        };
        let (app, recovery) = tokio::join!(
            self.observe_control(
                files,
                request(&plan.app_connection_request, &plan.app_source, app)
            ),
            self.observe_control(
                files,
                request(
                    &plan.recovery_connection_request,
                    &plan.recovery_source,
                    recovery
                )
            ),
        );
        Ok(BTreeMap::from([app, recovery]))
    }

    /// Use the three fixed cases after normal work. Call after the authenticated
    /// before-read for this round. Each source collector is started only once.
    pub async fn observe_controls(
        &self,
        controller: &Controller,
        round: Round,
        files: &RuntimeFiles,
        plan: &WorkPlan,
        cases: &ControlCases,
    ) -> Result<BTreeMap<String, ObservationResult>, StoreError> {
        let [app, recovery, direct] = self
            .reserve_controls(
                controller.direct_request_id(round),
                files,
                plan,
                cases,
                Some(plan.finished_at),
            )
            .await?;
        let (app, recovery, direct) = tokio::join!(
            self.observe_control(files, app),
            self.observe_control(files, recovery),
            self.observe_control(files, direct),
        );
        Ok(BTreeMap::from([app, recovery, direct]))
    }

    /// Start the work before its slots and evaluate the admitted normal work
    /// within 30 seconds of its finish, independently of the direct probe or
    /// the subsequent full management readback.
    pub async fn observe_and_stage_round(
        &self,
        controller: &mut Controller,
        round: Round,
        files: &RuntimeFiles,
        plan: &WorkPlan,
        batches: &[RuntimeBatch],
        cases: &ControlCases,
    ) -> Result<RoundObservations, StoreError> {
        validate_runtime_batches(plan, batches)?;
        files.validate_pins()?;
        let direct_id = controller.direct_request_id(round).to_owned();
        let work = self.observe_work(files, plan, batches);
        // A1 already has its authenticated before-read. Reserve immediately
        // so the direct challenge can age through the full normal window.
        let reserve_at = (!matches!(round, Round::Baseline)).then_some(plan.finished_at);
        let controls = self.reserve_controls(&direct_id, files, plan, cases, reserve_at);
        tokio::pin!(work, controls);
        let mut early_work = None;
        let [app, recovery, direct] = tokio::select! {
            biased;
            result = &mut work => {
                early_work = Some(result);
                controls.await?
            }
            result = &mut controls => result?,
        };
        let normal = async {
            let ((runtime, early_verdict), app, recovery) = tokio::join!(
                async {
                    let runtime = match early_work {
                        Some(result) => result,
                        None => work.await,
                    };
                    let early_verdict = RunEvidenceArchive::open(&files.archive)
                        .map_err(|_| StoreError::Unresolved)
                        .and_then(|archive| {
                            controller.stage_normal_failure(
                                round,
                                plan,
                                &files.ledger,
                                &archive,
                                &files.pinned_configs,
                            )
                        });
                    (runtime, early_verdict)
                },
                self.observe_control(files, app),
                self.observe_control(files, recovery),
            );
            let verdict = match early_verdict {
                Ok(WorkVerdict::Fail) => Ok(WorkVerdict::Fail),
                Ok(_) => self.stage_round_work(controller, round, files, plan),
                Err(error) => Err(error),
            };
            (runtime, app, recovery, verdict)
        };
        let ((runtime, app, recovery, verdict), direct) =
            tokio::join!(normal, self.observe_control(files, direct));
        // Prefer the authenticated verdict when transport failures occurred.
        let runtime = runtime.unwrap_or_else(|_| {
            plan.runtime_requests
                .iter()
                .map(|id| (id.clone(), ObservationResult::Unknown))
                .collect()
        });
        let normal_work = verdict?;
        let fallback = now().saturating_add(MAX_CLOCK_SKEW_SECONDS + 1);
        let management_after_not_before =
            if matches!(round, Round::Baseline) && normal_work == WorkVerdict::Pass {
                RunEvidenceArchive::open(&files.archive)
                    .ok()
                    .and_then(|archive| {
                        controller.baseline_after_not_before(plan, &files.ledger, &archive)
                    })
                    .unwrap_or(fallback)
            } else {
                fallback
            };
        Ok(RoundObservations {
            runtime,
            controls: BTreeMap::from([app, recovery, direct]),
            normal_work,
            management_after_not_before,
        })
    }

    /// Also usable by a caller with an existing fixed observation schedule.
    pub fn stage_round_work(
        &self,
        controller: &mut Controller,
        round: Round,
        files: &RuntimeFiles,
        plan: &WorkPlan,
    ) -> Result<WorkVerdict, StoreError> {
        let archive =
            RunEvidenceArchive::open(&files.archive).map_err(|_| StoreError::Unresolved)?;
        controller.stage_normal_work(round, plan, &files.ledger, &archive, &files.pinned_configs)
    }

    async fn reserve_controls(
        &self,
        direct_id: &str,
        files: &RuntimeFiles,
        plan: &WorkPlan,
        cases: &ControlCases,
        reserve_at: Option<u64>,
    ) -> Result<[ControlRequest; 3], StoreError> {
        files.validate_pins()?;
        if !plan.validate() {
            return Err(StoreError::Invalid);
        }
        let controls = [
            (
                plan.app_connection_request.as_str(),
                plan.app_source.as_str(),
                &cases.app,
                FixedObservationCase::NewConnection,
                SourcePurpose::Application,
                RouteKind::NativeConnector,
            ),
            (
                plan.recovery_connection_request.as_str(),
                plan.recovery_source.as_str(),
                &cases.recovery,
                FixedObservationCase::TargetHealth,
                SourcePurpose::Recovery,
                RouteKind::NativeConnector,
            ),
            (
                direct_id,
                plan.app_source.as_str(),
                &cases.direct,
                FixedObservationCase::DirectPath,
                SourcePurpose::Application,
                RouteKind::Direct,
            ),
        ];
        if cases.direct.id != c3_direct::CASE_ID
            || controls.iter().any(|(_, _, case, kind, purpose, route)| {
                case.kind != *kind || case.purpose != *purpose || case.address.route.kind != *route
            })
        {
            return Err(StoreError::Invalid);
        }
        // Reserve all IDs before staging normal work. This allows the direct
        // capture to finish independently without changing the request set.
        let reservations = controls.map(|control @ (id, ..)| {
            let trace = ObservationTrace::new(&self.diagnostics, id);
            trace.stage(ObservationStage::WorkWindow);
            (control, trace)
        });
        let waiting =
            wait_for_window(reserve_at.unwrap_or_else(now), self.deadline, &self.cancel).await;
        for (_, trace) in &reservations {
            let _ = trace.checked(waiting, window_error_code);
        }
        waiting?;
        let reserve = |((id, source, case, _, _, _), trace)| {
            self.issue_control(files, plan, id, source, case, trace)
        };
        let mut requests = if reserve_at.is_none() {
            let [app, recovery, direct] = reservations;
            let direct = reserve(direct);
            [reserve(app), reserve(recovery), direct]
        } else {
            reservations.map(reserve)
        };
        let direct_issued_at = requests[2]
            .issued
            .as_ref()
            .ok()
            .map(|issued| issued.request.issued_at);
        let not_before = control_capture_not_before(plan.finished_at, direct_issued_at);
        for request in &mut requests {
            request.not_before = not_before;
        }
        Ok(requests)
    }

    fn issue_control(
        &self,
        files: &RuntimeFiles,
        plan: &WorkPlan,
        id: &str,
        source: &str,
        case: &RequestedCase,
        trace: ObservationTrace,
    ) -> ControlRequest {
        trace.stage(ObservationStage::Reservation);
        let issued = trace.checked(issue(files, plan, id, source, case, None), store_error_code);
        if issued.is_ok() {
            trace.finish(StageResult::Completed, None);
        }
        ControlRequest {
            id: id.into(),
            issued,
            not_before: 0,
            trace,
        }
    }

    async fn observe_control(
        &self,
        files: &RuntimeFiles,
        control: ControlRequest,
    ) -> (String, ObservationResult) {
        let result = match control.issued {
            Ok(issued) => {
                let deadline = self.request_deadline(&issued);
                control.trace.stage(ObservationStage::CaptureWindow);
                match control.trace.checked(
                    wait_for_window(control.not_before, deadline, &self.cancel).await,
                    window_error_code,
                ) {
                    Ok(()) => {
                        observe(
                            files,
                            &issued,
                            None,
                            CaptureContext {
                                deadline,
                                cancel: &self.cancel,
                                transport: self.transport,
                                trace: &control.trace,
                            },
                            None,
                        )
                        .await
                    }
                    Err(error) => Err(error),
                }
            }
            Err(error) => Err(error),
        };
        (control.id, observation_result(result))
    }

    /// Finish A1 using the same archive verifier, without constructing a
    /// close baseline or issuing any cloud change authorization.
    pub async fn capture_readonly_baseline(
        &self,
        controller: &mut Controller,
        files: &RuntimeFiles,
        plan: &WorkPlan,
        readbacks: Option<(Readback, Readback)>,
        reader: &mut GcloudProvider,
    ) -> Result<WorkVerdict, StoreError> {
        let running = self.ensure_running().await.is_ok();
        let archive =
            RunEvidenceArchive::open(&files.archive).map_err(|_| StoreError::Unresolved)?;
        Self::capture_evidence(
            controller,
            Round::Baseline,
            files,
            plan,
            readbacks,
            reader,
            &archive,
        )?;
        let verdict = controller.baseline_verdict();
        Ok(
            if verdict == WorkVerdict::Pass && (!running || self.ensure_running().await.is_err()) {
                WorkVerdict::Unknown
            } else {
                verdict
            },
        )
    }

    /// Finish a round using the existing archive verifier. The process state
    /// cannot erase a verified normal failure when controls/readbacks are lost.
    pub async fn capture_round(
        &self,
        controller: &mut Controller,
        round: Round,
        files: &RuntimeFiles,
        plan: &WorkPlan,
        readbacks: Option<(Readback, Readback)>,
        reader: &mut GcloudProvider,
    ) -> Result<Option<ClosePreflight>, StoreError> {
        let archive =
            RunEvidenceArchive::open(&files.archive).map_err(|_| StoreError::Unresolved)?;
        let running = self.ensure_running().await.is_ok();
        let mut result = match round {
            Round::Baseline => controller
                .capture_close_baseline(
                    plan,
                    readbacks,
                    &files.ledger,
                    &archive,
                    &files.pinned_configs,
                    reader,
                )
                .map(Some),
            Round::Restore => controller
                .capture_reclose_baseline(
                    plan,
                    readbacks,
                    &files.ledger,
                    &archive,
                    &files.pinned_configs,
                    reader,
                )
                .map(Some),
            _ => {
                Self::capture_evidence(
                    controller, round, files, plan, readbacks, reader, &archive,
                )?;
                Ok(None)
            }
        }?;
        if let Some(ClosePreflight::Ready(baseline)) = result.as_mut() {
            if !running || self.cancel.is_cancelled() {
                return Ok(Some(ClosePreflight::Unknown));
            }
            baseline.bind_runtime(self.cancel.clone(), self.deadline);
        }
        Ok(result)
    }

    fn capture_evidence(
        controller: &mut Controller,
        round: Round,
        files: &RuntimeFiles,
        plan: &WorkPlan,
        readbacks: Option<(Readback, Readback)>,
        reader: &mut GcloudProvider,
        archive: &RunEvidenceArchive,
    ) -> Result<(), StoreError> {
        let operations = OperationStore::open_existing(&files.ledger)?;
        let mut ledger =
            EvidenceStore::open_existing(&files.ledger).map_err(|_| StoreError::Unresolved)?;
        controller.capture(
            round,
            readbacks,
            Capture {
                work_plan: plan,
                ledger: &mut ledger,
                archive,
                operations: &operations,
                api: reader,
                clock: &SystemEvidenceClock,
                pinned_configs: &files.pinned_configs,
            },
        )
    }

    async fn ensure_running(&self) -> Result<(), StoreError> {
        if self.cancel.is_cancelled() || Instant::now() >= self.deadline {
            return Err(StoreError::Unresolved);
        }
        let (app, connector) =
            tokio::join!(self.app.ensure_running(), self.connector.ensure_running());
        app.and(connector).map_err(process_error)
    }

    fn request_deadline(&self, issued: &IssuedObservation) -> Instant {
        self.deadline.min(
            Instant::now() + Duration::from_secs(issued.request.expires_at.saturating_sub(now())),
        )
    }
}

fn control_capture_not_before(finished_at: u64, direct_issued_at: Option<u64>) -> u64 {
    direct_issued_at.map_or(finished_at, |issued_at| {
        finished_at.max(issued_at.saturating_add(MAX_CLOCK_SKEW_SECONDS + 1))
    })
}

impl Drop for TrialRuntime {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl RuntimeFiles {
    fn validate_pins(&self) -> Result<(), StoreError> {
        if self.pinned_configs.len() != 2
            || self
                .pinned_configs
                .values()
                .any(|config| config.len() > MAX_WITNESS_BYTES)
        {
            return Err(StoreError::Invalid);
        }
        Ok(())
    }

    fn clone_for_observer(&self) -> Self {
        Self {
            ledger: self.ledger.clone(),
            archive: self.archive.clone(),
            ssh: SshAccess {
                identity_file: self.ssh.identity_file.clone(),
                work_directory: self.ssh.work_directory.clone(),
            },
            pinned_configs: self.pinned_configs.clone(),
        }
    }
}

fn process_error(error: ProcessError) -> StoreError {
    match error {
        ProcessError::InvalidSpec => StoreError::Invalid,
        ProcessError::Limit => StoreError::Limit,
        _ => StoreError::Unresolved,
    }
}

fn process_error_code(error: ProcessError) -> &'static str {
    match error {
        ProcessError::InvalidSpec => "invalid_process_spec",
        ProcessError::Unavailable => "process_unavailable",
        ProcessError::Limit => "process_limit",
        ProcessError::TimedOut => "process_timed_out",
        ProcessError::Cancelled => "process_cancelled",
    }
}

fn window_error_code(error: StoreError) -> &'static str {
    match error {
        StoreError::Stale => "window_exceeds_deadline",
        StoreError::Unresolved => "cancelled",
        _ => store_error_code(error),
    }
}

fn store_error_code(error: StoreError) -> &'static str {
    match error {
        StoreError::Storage => "ledger_storage",
        StoreError::Invalid => "ledger_invalid",
        StoreError::NotFound => "ledger_not_found",
        StoreError::Conflict => "ledger_conflict",
        StoreError::Stale => "ledger_stale",
        StoreError::Approval => "ledger_approval",
        StoreError::Lease => "ledger_lease",
        StoreError::Unresolved => "ledger_unresolved",
        StoreError::Limit => "ledger_limit",
        StoreError::Transition => "ledger_transition",
    }
}

fn admission_error_code(error: AdmissionError) -> &'static str {
    match error {
        AdmissionError::Invalid => "evidence_invalid",
        AdmissionError::ScopeMismatch => "evidence_scope_mismatch",
        AdmissionError::Conflict => "evidence_conflict",
        AdmissionError::NotFound => "evidence_not_found",
        AdmissionError::Expired => "evidence_expired",
        AdmissionError::TrustChanged => "evidence_trust_changed",
        AdmissionError::Integrity => "evidence_integrity",
        AdmissionError::Limit => "evidence_limit",
        AdmissionError::Storage => "evidence_storage",
        AdmissionError::VerifierUnavailable => "evidence_verifier_unavailable",
    }
}

fn source_error_code(error: SourceError) -> &'static str {
    match error {
        SourceError::PermissionRequired => "source_permission_required",
        SourceError::Invalid => "source_invalid",
        SourceError::Unavailable => "source_unavailable",
        SourceError::Unsupported => "source_unsupported",
        SourceError::ContextUnverified => "source_context_unverified",
        SourceError::IdentityUnverified => "source_identity_unverified",
        SourceError::Integrity => "source_integrity",
        SourceError::Limit => "source_limit",
        SourceError::TimedOut => "source_timed_out",
        SourceError::RequestExpired => "source_request_expired",
        SourceError::Cancelled => "source_cancelled",
        SourceError::AdmissionFailed(error) => admission_error_code(error),
    }
}

fn validate_runtime_batches(plan: &WorkPlan, batches: &[RuntimeBatch]) -> Result<(), StoreError> {
    let expected_requests: BTreeSet<_> = plan.runtime_requests.iter().collect();
    let expected_slots: BTreeSet<_> = plan.slots.iter().map(|s| &s.id).collect();
    let mut slots = BTreeSet::new();
    let mut requests = BTreeSet::new();
    if !plan.validate()
        || batches.len() != expected_requests.len()
        || !batches.iter().all(|b| {
            requests.insert(&b.request_id)
                && b.case.kind == FixedObservationCase::RuntimeBinding
                && b.case.purpose == SourcePurpose::Application
                && b.case.address.route.kind == RouteKind::NativeConnector
                && !b.work_ids.is_empty()
                && b.work_ids.len() <= expected_slots.len()
                && b.work_ids.iter().all(|id| slots.insert(id))
        })
        || slots != expected_slots
        || requests != expected_requests
    {
        return Err(StoreError::Invalid);
    }
    Ok(())
}

fn issue(
    files: &RuntimeFiles,
    plan: &WorkPlan,
    id: &str,
    source: &str,
    case: &RequestedCase,
    process_pids: Option<(u32, u32)>,
) -> Result<IssuedObservation, StoreError> {
    if case.address.target.native_ref.native_id != plan.target_native_id
        || case
            .address
            .target
            .native_ref
            .generation_fingerprint
            .as_ref()
            != Some(&plan.target_generation)
        || case.address.source.source_id != source
    {
        return Err(StoreError::Invalid);
    }
    let mut ledger =
        EvidenceStore::open_existing(&files.ledger).map_err(|_| StoreError::Unresolved)?;
    let change = ledger
        .context_change(&plan.operation_id)
        .map_err(|_| StoreError::Unresolved)?;
    if change.change_hash != plan.change_hash {
        return Err(StoreError::Conflict);
    }
    match ledger.issued(id) {
        Err(AdmissionError::NotFound) => {}
        _ => return Err(StoreError::Conflict),
    }
    // The ledger's unique request ID is the durable one-shot reservation.
    let issued = ledger
        .issue_request(
            &ObservationRequestSpec {
                request_id: id.into(),
                operation_id: plan.operation_id.clone(),
                source_id: source.into(),
                cases: vec![case.clone()],
                ttl_seconds: MAX_REQUEST_TTL_SECONDS,
            },
            now(),
        )
        .map_err(|_| StoreError::Unresolved)?;
    let pinned = files
        .pinned_configs
        .get(issued.snapshot.registration_id())
        .ok_or(StoreError::Unresolved)?;
    if issued.snapshot.gce().is_none()
        || pinned.len() > MAX_WITNESS_BYTES
        || crate::config::hash_bytes(pinned) != issued.snapshot.collector_config_digest()
    {
        return Err(StoreError::Conflict);
    }
    let config: CollectorConfig =
        serde_json::from_slice(pinned).map_err(|_| StoreError::Invalid)?;
    config
        .validate_request(&issued)
        .map_err(|_| StoreError::Conflict)?;
    if let Some((app, connector)) = process_pids {
        let bindings = config
            .runtime_unix
            .iter()
            .filter(|b| b.matches(&case.address));
        let mut bindings = bindings.peekable();
        let binding = bindings.next().ok_or(StoreError::Conflict)?;
        if bindings.peek().is_some()
            || binding.selection.app.selector.pid != app
            || binding.selection.connector.selector.pid != connector
            || binding.witnesses.is_none()
        {
            return Err(StoreError::Conflict);
        }
    }
    Ok(issued)
}

async fn wait_for_window(
    at: u64,
    deadline: Instant,
    cancel: &CancellationToken,
) -> Result<(), StoreError> {
    loop {
        let wait = Instant::now() + window_delay(at, SystemTime::now());
        if wait >= deadline {
            return Err(StoreError::Stale);
        }
        tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(StoreError::Unresolved),
            () = tokio::time::sleep_until(wait) => {}
        }
        if Instant::now() >= deadline {
            return Err(StoreError::Stale);
        }
        if window_delay(at, SystemTime::now()).is_zero() {
            return Ok(());
        }
    }
}

fn window_delay(at: u64, current: SystemTime) -> Duration {
    Duration::from_secs(at)
        .saturating_sub(
            current
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap_or_default(),
        )
        .min(Duration::from_secs(MAX_TRIAL_SECONDS + 1))
}

struct CaptureContext<'a> {
    deadline: Instant,
    cancel: &'a CancellationToken,
    transport: CaptureTransport,
    trace: &'a ObservationTrace,
}

async fn observe(
    files: &RuntimeFiles,
    issued: &IssuedObservation,
    witnesses: Option<&[u8]>,
    context: CaptureContext<'_>,
    recovery: Option<&RecoveryReceipt>,
) -> Result<EvidenceAdmission, StoreError> {
    let CaptureContext {
        deadline,
        cancel,
        transport,
        trace,
    } = context;
    trace.stage(ObservationStage::LedgerOpen);
    let mut ledger = trace
        .checked(
            EvidenceStore::open_existing(&files.ledger),
            admission_error_code,
        )
        .map_err(|_| StoreError::Unresolved)?;
    trace.stage(ObservationStage::ArchiveOpen);
    let mut archive = trace
        .checked(
            RunEvidenceArchive::open(&files.archive),
            admission_error_code,
        )
        .map_err(|_| StoreError::Unresolved)?;
    trace.stage(ObservationStage::RequestCurrent);
    trace
        .checked(ledger.ensure_current(issued, now()), admission_error_code)
        .map_err(|_| StoreError::Unresolved)?;
    trace.stage(ObservationStage::CaptureAccess);
    let access = trace.checked(
        isolated_access(&files.ssh, &issued.request.request_id),
        store_error_code,
    )?;
    let request_cancel = cancel.child_token();
    // Cancel the SSH capture at the trial/request deadline and let the
    // transport reap its child before returning.
    let capture = async {
        match transport {
            CaptureTransport::RegisteredGce => {
                gce_host::capture_gce_source_traced(
                    issued,
                    &access,
                    &request_cancel,
                    true,
                    |stage| {
                        let observation_stage = match stage {
                            GceCaptureStage::Preflight => ObservationStage::CollectorPreflight,
                            GceCaptureStage::VerifierKeys => {
                                ObservationStage::CollectorVerifierKeys
                            }
                            GceCaptureStage::Ssh => ObservationStage::CollectorSsh,
                            GceCaptureStage::Decode => ObservationStage::CollectorDecode,
                            GceCaptureStage::DecodeFailure(failure) => {
                                trace.decode_failure(failure);
                                return;
                            }
                            GceCaptureStage::Verify => ObservationStage::CollectorVerify,
                            GceCaptureStage::IdentityFailure(failure) => {
                                trace.identity_failure(failure);
                                return;
                            }
                        };
                        trace.stage(observation_stage);
                    },
                )
                .await
            }
            #[cfg(all(test, target_os = "linux"))]
            CaptureTransport::LocalFixture => {
                trace.stage(ObservationStage::CollectorVerify);
                let config = files
                    .pinned_configs
                    .get(issued.snapshot.registration_id())
                    .ok_or(SourceError::Invalid)?;
                gce_host::test_capture_gce_source(issued, config, &request_cancel).await
            }
        }
    };
    tokio::pin!(capture);
    let mut capture = tokio::select! {
        biased;
        _ = tokio::time::sleep_until(deadline) => {
            trace.finish(StageResult::Failed, Some("observation_deadline_elapsed"));
            request_cancel.cancel();
            let _ = capture.await;
            return Err(StoreError::Stale);
        }
        result = &mut capture => trace.checked(result, source_error_code).map_err(|_| StoreError::Unresolved)?,
    };
    if let Some(witnesses) = witnesses {
        trace.stage(ObservationStage::WitnessCorroboration);
        let corroborated = files
            .pinned_configs
            .get(issued.snapshot.registration_id())
            .ok_or(SourceError::Integrity)
            .and_then(|config| capture.corroborate_runtime(issued, config, witnesses, now()));
        capture = trace
            .checked(corroborated, source_error_code)
            .map_err(|_| StoreError::Unresolved)?;
    }
    if let Some(receipt) = recovery {
        trace.stage(ObservationStage::RecoveryCorroboration);
        let matches = if let [case] = issued.request.cases.as_slice() {
            capture
                .verifier
                .runtime_cutover(&case.id)
                .is_some_and(|corroborated| {
                    receipt.matches_replacement_checkout(corroborated.candidate())
                        && receipt.matches_replacement_socket(
                            corroborated.observations().kernel.application.socket_cookie,
                        )
                })
        } else {
            false
        };
        if !matches {
            trace.finish(StageResult::Failed, Some("recovery_scope_mismatch"));
            return Err(StoreError::Unresolved);
        }
    }
    trace.stage(ObservationStage::AdmissionVerify);
    if cancel.is_cancelled() {
        trace.finish(StageResult::Failed, Some("cancelled"));
        return Err(StoreError::Unresolved);
    }
    if Instant::now() >= deadline {
        trace.finish(StageResult::Failed, Some("observation_deadline_elapsed"));
        return Err(StoreError::Unresolved);
    }
    let result = gce_host::admit_gce_capture(
        &mut TracedLedger {
            ledger: &mut ledger,
            trace,
        },
        &mut TracedArchive {
            archive: &mut archive,
            trace,
        },
        &issued.request.request_id,
        capture,
    );
    let admission = trace
        .checked(result, source_error_code)
        .map_err(|_| StoreError::Unresolved)?;
    trace.finish(StageResult::Completed, None);
    Ok(admission)
}

struct TracedLedger<'a> {
    ledger: &'a mut EvidenceStore,
    trace: &'a ObservationTrace,
}

impl EvidenceLedger for TracedLedger<'_> {
    fn issued(&mut self, request_id: &str) -> Result<IssuedObservation, AdmissionError> {
        self.ledger.issued(request_id)
    }

    fn ensure_current(
        &mut self,
        issued: &IssuedObservation,
        now: u64,
    ) -> Result<(), AdmissionError> {
        self.ledger.ensure_current(issued, now)
    }

    fn admission(&mut self, request_id: &str) -> Result<EvidenceAdmission, AdmissionError> {
        self.ledger.admission(request_id)
    }

    fn admit(
        &mut self,
        candidate: &VerifiedCandidate,
        now: u64,
    ) -> Result<EvidenceAdmission, AdmissionError> {
        self.trace.stage(ObservationStage::LedgerCommit);
        self.ledger.admit(candidate, now)
    }
}

struct TracedArchive<'a> {
    archive: &'a mut RunEvidenceArchive,
    trace: &'a ObservationTrace,
}

impl EvidenceArchive for TracedArchive<'_> {
    fn persist(
        &mut self,
        issued: &IssuedObservation,
        bundle: &[u8],
        payloads: &[EvidencePayload],
    ) -> Result<EvidenceArchiveRef, AdmissionError> {
        self.trace.stage(ObservationStage::ArchivePersist);
        let saved = self.archive.persist(issued, bundle, payloads)?;
        self.trace.stage(ObservationStage::AdmissionAfterArchive);
        Ok(saved)
    }

    fn read(
        &self,
        issued: &IssuedObservation,
        archive: &EvidenceArchiveRef,
    ) -> Result<(Vec<u8>, Vec<EvidencePayload>), AdmissionError> {
        self.archive.read(issued, archive)
    }
}

fn isolated_access(access: &SshAccess, request_id: &str) -> Result<SshAccess, StoreError> {
    if !crate::core::policy::valid_id(request_id) {
        return Err(StoreError::Invalid);
    }
    let parent = fs::symlink_metadata(&access.work_directory).map_err(|_| StoreError::Storage)?;
    if !parent.is_dir() || parent.uid() != unsafe { libc::geteuid() } || parent.mode() & 0o077 != 0
    {
        return Err(StoreError::Invalid);
    }
    // Separate directories avoid races when app and direct collectors use the
    // same pinned host key concurrently.
    let work_directory = access.work_directory.join(format!("c3-{request_id}"));
    DirBuilder::new()
        .mode(0o700)
        .create(&work_directory)
        .map_err(|_| StoreError::Storage)?;
    Ok(SshAccess {
        identity_file: access.identity_file.clone(),
        work_directory,
    })
}

fn observation_result(result: Result<EvidenceAdmission, StoreError>) -> ObservationResult {
    match result {
        Ok(receipt) => ObservationResult::Admitted {
            admission_id: receipt.id,
        },
        Err(_) => ObservationResult::Unknown,
    }
}

async fn collect_jobs(
    mut jobs: JoinSet<(String, ObservationResult)>,
) -> Result<BTreeMap<String, ObservationResult>, StoreError> {
    let mut results = BTreeMap::new();
    while let Some(result) = jobs.join_next().await {
        let (id, outcome) = result.map_err(|_| StoreError::Unresolved)?;
        results.insert(id, outcome);
    }
    Ok(results)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn diagnostics_keep_the_active_stage_when_outer_deadline_drops_a_job() {
        let diagnostics = DiagnosticState::default();
        let trace = ObservationTrace::new(&diagnostics, "trace-request");
        let result = tokio::time::timeout(Duration::from_millis(1), async move {
            trace.stage(ObservationStage::Reservation);
            trace.stage(ObservationStage::CollectorSsh);
            std::future::pending::<()>().await;
        })
        .await;
        assert!(result.is_err());
        let diagnostics = diagnostics.lock().unwrap();
        let [reserved, interrupted] = diagnostics["trace-request"].as_slice() else {
            panic!("expected reservation and interrupted capture");
        };
        assert_eq!(reserved.result, StageResult::Completed);
        assert_eq!(interrupted.stage, ObservationStage::CollectorSsh);
        assert_eq!(interrupted.result, StageResult::Interrupted);
        assert!(interrupted.finished_elapsed_ms.unwrap() >= interrupted.started_elapsed_ms);
    }

    #[test]
    fn diagnostics_keep_the_first_failure_on_a_reserved_request() {
        let diagnostics = DiagnosticState::default();
        let trace = ObservationTrace::new(&diagnostics, "trace-request");
        trace.stage(ObservationStage::CollectorVerify);
        trace.identity_failure(IdentityVerificationFailure::VmCreationTime);
        assert_eq!(
            trace.checked(
                Err::<(), _>(SourceError::IdentityUnverified),
                source_error_code
            ),
            Err(SourceError::IdentityUnverified)
        );
        trace.stage(ObservationStage::ArchivePersist);
        drop(trace);
        let retry = ObservationTrace::new(&diagnostics, "trace-request");
        retry.stage(ObservationStage::Reservation);
        let diagnostics = diagnostics.lock().unwrap();
        let [failed] = diagnostics["trace-request"].as_slice() else {
            panic!("expected the original verification failure");
        };
        assert_eq!(failed.stage, ObservationStage::CollectorVerify);
        assert_eq!(failed.result, StageResult::Failed);
        assert_eq!(failed.error_code, Some("source_identity_unverified"));
        assert_eq!(
            serde_json::to_value(failed).unwrap()["identity_failure"],
            "vm_creation_time"
        );
    }

    #[test]
    fn decode_diagnostics_serialize_the_fixed_detail() {
        let diagnostics = DiagnosticState::default();
        let trace = ObservationTrace::new(&diagnostics, "decode-request");
        trace.stage(ObservationStage::CollectorSsh);
        trace.decode_failure(GceReplyFailure::ReplyJson);
        trace.stage(ObservationStage::CollectorDecode);
        trace.decode_failure(GceReplyFailure::CollectorDeclaredInvalid);
        let _ = trace.checked(Err::<(), _>(SourceError::Invalid), source_error_code);
        let diagnostics = diagnostics.lock().unwrap();
        let stages = serde_json::to_value(&diagnostics["decode-request"]).unwrap();
        assert!(stages[0].get("decode_failure").is_none());
        assert_eq!(stages[1]["error_code"], "source_invalid");
        assert_eq!(stages[1]["decode_failure"], "collector_declared_invalid");
    }

    #[test]
    fn controls_wait_for_work_finish_and_direct_clock_separation() {
        let separation = MAX_CLOCK_SKEW_SECONDS + 1;
        assert_eq!(control_capture_not_before(100, Some(90 - separation)), 100);
        assert_eq!(control_capture_not_before(100, Some(100)), 100 + separation);
        assert_eq!(control_capture_not_before(100, None), 100);
    }

    #[test]
    fn a_capture_window_waits_to_the_exact_unix_boundary() {
        let wall = |millis| SystemTime::UNIX_EPOCH + Duration::from_millis(millis);
        assert_eq!(window_delay(100, wall(99_850)), Duration::from_millis(150));
        assert_eq!(window_delay(100, wall(100_000)), Duration::ZERO);
        assert_eq!(window_delay(100, wall(100_050)), Duration::ZERO);
    }

    #[tokio::test]
    async fn trial_cancellation_stops_both_launched_processes() {
        let child = || Program {
            executable: "/bin/sleep".into(),
            arguments: vec!["60".into()],
        };
        let cancel = CancellationToken::new();
        let trial = TrialRuntime::launch(
            Programs {
                app: child(),
                connector: child(),
                witness: child(),
                witness_release: None,
            },
            Duration::from_secs(10),
            &cancel,
        )
        .await
        .unwrap();
        let (app, connector) = trial.pids();
        assert_ne!(app, connector);
        trial.ensure_running().await.unwrap();
        cancel.cancel();
        assert_eq!(trial.ensure_running().await, Err(StoreError::Unresolved));
        trial.stop().await.unwrap();
    }
}
