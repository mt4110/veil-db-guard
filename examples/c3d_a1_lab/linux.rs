use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::ExitCode,
    time::{Duration, SystemTime},
};
use tokio::time::{Instant, timeout_at};
use tokio_util::sync::CancellationToken;
use veil_db_guard::{
    BUILD_ID,
    adapters::{
        capabilities_for_policy,
        deployment::gcp::{
            GcloudProvider,
            c3_comparison::{
                Readback, ReadbackAuth, ReadbackMetrics, ReadbackProfile, ReadbackRequest,
                acceptance::{Controller, Round, TrialPlan, TrialReport, direct_request_ids},
            },
            c3_runtime::{
                ControlCases, ObservationDiagnostic, ObservationResult, Program, Programs,
                RuntimeBatch, RuntimeFiles, TrialRuntime,
            },
        },
        evidence::SystemEvidenceClock,
        source::{
            c3_direct::attempt_ids,
            gce_host::{COLLECTOR_CONFIG_PATH, CollectorConfig, SshAccess, validate_registration},
            runtime_unix::RuntimeUnixProcessSelection,
        },
    },
    binding::c3_worker::{
        AppServerConfig, ConnectorServerConfig, WitnessConfig, WorkerReady, query_ready,
        workload_digest,
    },
    config::{hash_bytes, read_bounded},
    core::{
        c3_work::{WorkPlan, WorkSlot, WorkVerdict},
        change::{PreparedChange, prepare_change},
        closure_comparison::{Plan, PlannedPhase},
        evidence::{FixedObservationCase, RequestedCase},
        operation::StoreError,
        plan::build_plan,
        policy::{RouteKind, valid_id},
        runtime_binding::RuntimeProcessSelector,
        source::{SourcePurpose, SourceRegistrationSnapshot},
    },
    domain::now,
    evidence_store::EvidenceStore,
};

const SMALL: usize = 65_536;
const LIMIT: usize = 1024 * 1024;
const EVIDENCE_BUDGET: Duration = Duration::from_secs(30);
type Result<T> = std::result::Result<T, &'static str>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    trial_id: String,
    run_parent: PathBuf,
    worker: PathBuf,
    setpriv: PathBuf,
    app_worker_config: PathBuf,
    connector_worker_config: PathBuf,
    app_registration: PathBuf,
    app_pinned_config: PathBuf,
    recovery_registration: PathBuf,
    recovery_pinned_config: PathBuf,
    prepared_change: PathBuf,
    ssh_identity_file: PathBuf,
    gcloud: PathBuf,
    curl: PathBuf,
    reader_identity: String,
    app_instance_name: String,
    runtime_case: RequestedCase,
    app_connection_case: RequestedCase,
    recovery_connection_case: RequestedCase,
    direct_case: RequestedCase,
}

#[derive(Serialize)]
struct Report {
    evidence_scope: &'static str,
    build_id: &'static str,
    verdict: WorkVerdict,
    normal_work: WorkVerdict,
    trial_id: Option<String>,
    ledger_directory: Option<PathBuf>,
    before_scope_digest: Option<String>,
    after_scope_digest: Option<String>,
    capture_started_at_unix: Option<u64>,
    capture_elapsed_ms: Option<u128>,
    before_read_elapsed_ms: Option<u128>,
    after_read_elapsed_ms: Option<u128>,
    after_read_not_before_unix: Option<u64>,
    after_read_wait_ms: Option<u128>,
    before_read_timing: Option<ReadbackMetrics>,
    after_read_timing: Option<ReadbackMetrics>,
    work_finish_to_capture_ms: Option<u128>,
    observations: Option<BTreeMap<String, ObservationResult>>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    observation_diagnostics: BTreeMap<String, Vec<ObservationDiagnostic>>,
    trial: Option<TrialReport>,
    reason: Option<&'static str>,
    workers_reaped: Option<bool>,
}

pub async fn run() -> ExitCode {
    let mut report = Report {
        evidence_scope: "c3d_a1",
        build_id: BUILD_ID,
        verdict: WorkVerdict::Unknown,
        normal_work: WorkVerdict::Unknown,
        trial_id: None,
        ledger_directory: None,
        before_scope_digest: None,
        after_scope_digest: None,
        capture_started_at_unix: None,
        capture_elapsed_ms: None,
        before_read_elapsed_ms: None,
        after_read_elapsed_ms: None,
        after_read_not_before_unix: None,
        after_read_wait_ms: None,
        before_read_timing: None,
        after_read_timing: None,
        work_finish_to_capture_ms: None,
        observations: None,
        observation_diagnostics: BTreeMap::new(),
        trial: None,
        reason: None,
        workers_reaped: None,
    };
    if let Err(reason) = execute(&mut report).await {
        report.reason = Some(reason);
    }
    if let Some(directory) = &report.ledger_directory
        && write_json(&directory.join("report.json"), &report).is_err()
    {
        report.reason = Some("report_persistence_failed");
        if report.verdict == WorkVerdict::Pass {
            report.verdict = WorkVerdict::Unknown;
        }
    }
    let mut out = io::stdout().lock();
    if serde_json::to_writer(&mut out, &report).is_err() || out.write_all(b"\n").is_err() {
        return ExitCode::FAILURE;
    }
    ExitCode::from(match report.verdict {
        WorkVerdict::Pass => 0,
        WorkVerdict::Fail => 2,
        WorkVerdict::Unknown => 3,
    })
}

async fn execute(report: &mut Report) -> Result<()> {
    if unsafe { libc::geteuid() } != 0 {
        return Err("root_collector_operator_required");
    }
    let mut bytes = Vec::new();
    io::stdin()
        .lock()
        .take((LIMIT + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "request_unreadable")?;
    if bytes.len() > LIMIT {
        return Err("request_too_large");
    }
    let mut input: Input = serde_json::from_slice(&bytes).map_err(|_| "invalid_request_json")?;
    validate_input(&input)?;
    report.trial_id = Some(input.trial_id.clone());

    let (mut app, mut app_config, _) =
        read_pins(&input.app_registration, &input.app_pinned_config)?;
    let (recovery, _, recovery_bytes) =
        read_pins(&input.recovery_registration, &input.recovery_pinned_config)?;
    let template: PreparedChange = read_json(&input.prepared_change, LIMIT)?;
    validate_template(&input, &template, &app, &recovery)?;
    let app_worker: AppServerConfig = read_json(&input.app_worker_config, SMALL)?;
    let connector_worker: ConnectorServerConfig = read_json(&input.connector_worker_config, SMALL)?;
    let [binding] = app_config.runtime_unix.as_slice() else {
        return Err("one_app_runtime_binding_required");
    };
    let selection = &binding.selection;
    let app_uid = selection.app.expected_uid;
    let connector_uid = selection.connector.expected_uid;
    let gid = selection.path_gid;
    let runtime_address = &input.runtime_case.address;
    if app_uid == 0
        || connector_uid == 0
        || app_uid == connector_uid
        || gid == 0
        || selection.path_uid != connector_uid
        || binding.target_id != runtime_address.target_id
        || binding.grant_id != runtime_address.grant_id
        || binding.subject_id != runtime_address.subject_id
        || binding.route_id != runtime_address.route.id
        || binding
            .witnesses
            .as_ref()
            .is_none_or(|policy| policy.replacement.is_some())
        || app_worker.control.operator_uid != 0
        || connector_worker.control.operator_uid != 0
        || app_worker.control.path == connector_worker.control.path
        || connector_worker.worker.socket_path != Path::new(&selection.socket_path)
        || app_worker.worker.active_directory.join(".s.PGSQL.5432")
            != connector_worker.worker.socket_path
    {
        return Err("app_runtime_binding_mismatch");
    }

    let directory = reserve_directory(&input)?;
    report.ledger_directory = Some(directory.clone());
    let archive = directory.join("archive");
    let requests = directory.join("requests");
    private_directory(&archive)?;
    private_directory(&requests)?;
    let app_config_path = directory.join("app-collector.json");
    let change_path = directory.join("prepared-change.json");
    let witness_path = directory.join("witness.json");
    write_json(
        &witness_path,
        &WitnessConfig {
            app_control: app_worker.control.path.clone(),
            connector_control: connector_worker.control.path.clone(),
            app_uid,
            connector_uid,
            collector_config: app_config_path.clone(),
            prepared_change: change_path.clone(),
        },
    )?;

    let cancel = CancellationToken::new();
    let shutdown = cancel.clone();
    let signal = tokio::spawn(async move {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                match &mut terminate {
                    Some(signal) => { signal.recv().await; }
                    None => std::future::pending::<()>().await,
                }
            } => {}
        }
        shutdown.cancel();
    });
    let workers = TrialRuntime::launch(
        Programs {
            app: worker_program(&input, app_uid, gid, "app", &input.app_worker_config),
            connector: worker_program(
                &input,
                connector_uid,
                gid,
                "connector",
                &input.connector_worker_config,
            ),
            witness: worker_program(&input, 0, 0, "witness-a1", &witness_path),
            witness_release: Some(worker_program(&input, 0, 0, "release", &witness_path)),
        },
        Duration::from_secs(90),
        &cancel,
    )
    .await
    .map_err(|_| "workers_launch_failed")?;

    let result = async {
        let (app_pid, connector_pid) = workers.pids();
        let (app_ready, connector_ready) = tokio::try_join!(
            ready(&app_worker.control.path, app_uid, app_pid, &cancel),
            ready(
                &connector_worker.control.path,
                connector_uid,
                connector_pid,
                &cancel
            ),
        )?;
        let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .map_err(|_| "worker_boot_id_unavailable")?;
        let selection = &mut app_config.runtime_unix[0].selection;
        selection.app = process_selection(app_ready, app_uid, boot.trim())?;
        selection.connector = process_selection(connector_ready, connector_uid, boot.trim())?;
        selection
            .validate()
            .map_err(|_| "invalid_worker_selection")?;

        let app_bytes =
            serde_json::to_vec(&app_config).map_err(|_| "collector_serialization_failed")?;
        if app_bytes.len() > SMALL {
            return Err("app_collector_config_too_large");
        }
        let old_revision = app
            .revision_digest()
            .map_err(|_| "invalid_app_registration")?;
        app.collector_config_digest = hash_bytes(&app_bytes);
        let revision = app
            .revision_digest()
            .map_err(|_| "invalid_app_registration")?;
        let change = rebind(
            &mut input,
            template,
            &app.registration_id,
            &old_revision,
            &revision,
        )?;
        write_new(&app_config_path, &app_bytes)?;
        write_json(&change_path, &change)?;
        write_json(&directory.join("app-registration.json"), &app)?;
        write_new(&directory.join("recovery-collector.json"), &recovery_bytes)?;
        write_json(&directory.join("recovery-registration.json"), &recovery)?;

        let files = RuntimeFiles {
            ledger: directory.join("evidence.sqlite"),
            archive,
            ssh: SshAccess {
                identity_file: input.ssh_identity_file.clone(),
                work_directory: requests,
            },
            pinned_configs: BTreeMap::from([
                (app.registration_id.clone(), app_bytes),
                (recovery.registration_id.clone(), recovery_bytes),
            ]),
        };
        let operation_id = phase_id(&input.trial_id, "observation-session");
        let mut ledger = EvidenceStore::open(&files.ledger).map_err(|_| "ledger_open_failed")?;
        ledger
            .register_source(&app, None)
            .map_err(|_| "app_registration_failed")?;
        ledger
            .register_source(&recovery, None)
            .map_err(|_| "recovery_registration_failed")?;
        ledger
            .start_session(&change, &operation_id, now())
            .map_err(|_| "evidence_session_failed")?;
        drop(ledger);

        // This is the dedicated collector's first installation. Existing config
        // belongs to its operator and must remain untouched.
        write_new(
            Path::new(COLLECTOR_CONFIG_PATH),
            &files.pinned_configs[&app.registration_id],
        )
        .map_err(|_| "app_fixed_collector_config_unavailable")?;

        capture(
            report,
            input,
            change,
            files,
            &app,
            &recovery,
            operation_id,
            &workers,
            &cancel,
        )
        .await
    }
    .await;
    report.observation_diagnostics = workers.observation_diagnostics();
    report.workers_reaped = Some(workers.stop().await.is_ok());
    signal.abort();
    result
}

fn validate_input(input: &Input) -> Result<()> {
    let ssh_path = |path: &Path| {
        path.to_str().is_some_and(|path| {
            !path.contains("..")
                && path
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"/_-.".contains(&byte))
        })
    };
    if !valid_id(&input.trial_id)
        || input.trial_id.contains(':')
        || !ssh_path(&input.run_parent)
        || !ssh_path(&input.ssh_identity_file)
        || ![
            &input.run_parent,
            &input.worker,
            &input.setpriv,
            &input.app_worker_config,
            &input.connector_worker_config,
            &input.app_registration,
            &input.app_pinned_config,
            &input.recovery_registration,
            &input.recovery_pinned_config,
            &input.prepared_change,
            &input.ssh_identity_file,
            &input.gcloud,
            &input.curl,
        ]
        .iter()
        .all(|path| path.is_absolute() && path.to_str().is_some())
    {
        return Err("invalid_request_paths_or_id");
    }
    Ok(())
}

fn validate_template(
    input: &Input,
    template: &PreparedChange,
    app: &SourceRegistrationSnapshot,
    recovery: &SourceRegistrationSnapshot,
) -> Result<()> {
    template.verify().map_err(|_| "invalid_prepared_change")?;
    if template.policy.schema_version != 2
        || template.lifecycle.is_some()
        || template.previous_policy.is_some()
        || !template.observations.is_empty()
        || !template.plan.observation_refs.is_empty()
        || app.registration_id == recovery.registration_id
    {
        return Err("observation_only_change_template_required");
    }
    let expected = &input.runtime_case.address.target.native_ref;
    for (case, snapshot, kind, purpose, route) in [
        (
            &input.runtime_case,
            app,
            FixedObservationCase::RuntimeBinding,
            SourcePurpose::Application,
            RouteKind::NativeConnector,
        ),
        (
            &input.app_connection_case,
            app,
            FixedObservationCase::NewConnection,
            SourcePurpose::Application,
            RouteKind::NativeConnector,
        ),
        (
            &input.recovery_connection_case,
            recovery,
            FixedObservationCase::TargetHealth,
            SourcePurpose::Recovery,
            RouteKind::NativeConnector,
        ),
        (
            &input.direct_case,
            app,
            FixedObservationCase::DirectPath,
            SourcePurpose::Application,
            RouteKind::Direct,
        ),
    ] {
        let source = &case.address.source;
        let policy_binding = template.policy.source_bindings.iter().find(|entry| {
            entry.source_id == source.source_id
                && entry.registration_id == source.registration_id
                && entry.revision_digest == source.revision_digest
                && entry.boundary == source.boundary
        });
        if case.kind != kind
            || case.purpose != purpose
            || case.address.route.kind != route
            || case.address.target.native_ref != *expected
            || policy_binding.is_none_or(|entry| !snapshot.matches_binding(entry).unwrap_or(false))
            || (snapshot == app && source != &input.runtime_case.address.source)
        {
            return Err("case_or_source_scope_mismatch");
        }
    }
    if input.direct_case.id != veil_db_guard::adapters::source::c3_direct::CASE_ID {
        return Err("fixed_direct_case_required");
    }
    Ok(())
}

fn rebind(
    input: &mut Input,
    template: PreparedChange,
    app_registration: &str,
    old_revision: &str,
    revision: &str,
) -> Result<PreparedChange> {
    let mut policy = template.policy;
    for binding in &mut policy.source_bindings {
        if binding.registration_id == app_registration && binding.revision_digest == old_revision {
            binding.revision_digest = revision.into();
        }
    }
    for case in [
        &mut input.runtime_case,
        &mut input.app_connection_case,
        &mut input.direct_case,
    ] {
        case.address.source.revision_digest = revision.into();
    }
    let capabilities = capabilities_for_policy(&policy).map_err(|_| "case_policy_invalid")?;
    let plan = build_plan(&policy, capabilities, vec![], now()).map_err(|_| "a1_plan_invalid")?;
    prepare_change(&policy, &plan, &[], None, template.limits).map_err(|_| "a1_change_invalid")
}

fn read_json<T: DeserializeOwned>(path: &Path, max: usize) -> Result<T> {
    let bytes = read_bounded(path, max).map_err(|_| "input_file_unreadable")?;
    serde_json::from_slice(&bytes).map_err(|_| "invalid_input_file_json")
}

fn read_pins(
    registration: &Path,
    config: &Path,
) -> Result<(SourceRegistrationSnapshot, CollectorConfig, Vec<u8>)> {
    let snapshot: SourceRegistrationSnapshot = read_json(registration, SMALL)?;
    validate_registration(&snapshot.clone().into()).map_err(|_| "invalid_registration")?;
    let bytes = read_bounded(config, SMALL).map_err(|_| "collector_config_unreadable")?;
    let config: CollectorConfig =
        serde_json::from_slice(&bytes).map_err(|_| "invalid_collector_config")?;
    if config.registration_id != snapshot.registration_id
        || hash_bytes(&bytes) != snapshot.collector_config_digest
        || config.context.digest().ok().as_deref() != Some(&snapshot.network_context_digest)
        || Some(config.context.uid) != snapshot.gce_host.as_ref().map(|host| host.execution_uid)
    {
        return Err("collector_config_registration_mismatch");
    }
    Ok((snapshot, config, bytes))
}

fn reserve_directory(input: &Input) -> Result<PathBuf> {
    let path = input
        .run_parent
        .canonicalize()
        .map_err(|_| "run_parent_unavailable")?;
    let parent = fs::symlink_metadata(&input.run_parent).map_err(|_| "run_parent_unavailable")?;
    if !parent.is_dir() || parent.uid() != 0 || parent.mode() & 0o077 != 0 {
        return Err("private_root_run_parent_required");
    }
    let directory = path.join(format!("a1-{}", input.trial_id));
    private_directory(&directory)
        .map_err(|_| "trial_already_reserved_or_run_directory_unavailable")?;
    File::open(path)
        .and_then(|parent| parent.sync_all())
        .map_err(|_| "trial_reservation_sync_failed")?;
    Ok(directory)
}

fn private_directory(path: &Path) -> Result<()> {
    DirBuilder::new()
        .mode(0o700)
        .create(path)
        .map_err(|_| "private_directory_unavailable")
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|_| "private_artifact_unavailable")?;
    file.write_all(bytes)
        .and_then(|_| file.sync_all())
        .map_err(|_| "private_artifact_write_failed")
}

fn write_json(path: &Path, value: &impl Serialize) -> Result<()> {
    let bytes = serde_json::to_vec(value).map_err(|_| "private_artifact_serialization_failed")?;
    write_new(path, &bytes)
}

fn worker_program(input: &Input, uid: u32, gid: u32, role: &str, config: &Path) -> Program {
    let arguments = vec![role.into(), config.to_string_lossy().into_owned()];
    if uid == 0 {
        return Program {
            executable: input.worker.clone(),
            arguments,
        };
    }
    Program {
        executable: input.setpriv.clone(),
        arguments: [
            format!("--reuid={uid}"),
            format!("--regid={gid}"),
            "--clear-groups".into(),
            "--no-new-privs".into(),
            "--".into(),
            input.worker.to_string_lossy().into_owned(),
        ]
        .into_iter()
        .chain(arguments)
        .collect(),
    }
}

async fn ready(path: &Path, uid: u32, pid: u32, cancel: &CancellationToken) -> Result<WorkerReady> {
    let check = async {
        loop {
            if let Ok(ready) = query_ready(path, uid).await {
                return (ready.pid == pid)
                    .then_some(ready)
                    .ok_or("worker_process_mismatch");
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    tokio::select! {
        _ = cancel.cancelled() => Err("cancelled"),
        value = tokio::time::timeout(Duration::from_secs(5), check) => value.unwrap_or(Err("worker_not_ready")),
    }
}

fn process_selection(
    ready: WorkerReady,
    uid: u32,
    boot: &str,
) -> Result<RuntimeUnixProcessSelection> {
    let directory = PathBuf::from(format!("/proc/{}", ready.pid));
    let stat = fs::read_to_string(directory.join("stat")).map_err(|_| "worker_stat_unavailable")?;
    let start = stat
        .rsplit_once(')')
        .and_then(|(_, fields)| fields.split_whitespace().nth(19))
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|start| *start > 0)
        .ok_or("worker_start_unavailable")?;
    let mut executable = File::open(directory.join("exe"))
        .map_err(|_| "worker_executable_unavailable")?
        .take(128 * 1024 * 1024 + 1);
    let mut hasher = Sha256::new();
    let count = io::copy(&mut executable, &mut hasher).map_err(|_| "worker_digest_unavailable")?;
    if count == 0 || count > 128 * 1024 * 1024 {
        return Err("worker_executable_size_invalid");
    }
    Ok(RuntimeUnixProcessSelection {
        selector: RuntimeProcessSelector {
            pid: ready.pid,
            expected_boot_id: boot.into(),
            expected_start_ticks: start,
            expected_executable_digest: format!("{:x}", hasher.finalize()),
        },
        fd: ready.fd,
        expected_uid: uid,
    })
}

struct ReadContext<'a> {
    files: &'a RuntimeFiles,
    app: &'a SourceRegistrationSnapshot,
    recovery: &'a SourceRegistrationSnapshot,
    instance: &'a str,
}

impl ReadContext<'_> {
    async fn capture(
        &self,
        reader: GcloudProvider,
        deadline: Instant,
        cancel: &CancellationToken,
        timing: &mut Option<ReadbackMetrics>,
    ) -> Result<(GcloudProvider, Result<Readback>)> {
        if Instant::now() >= deadline || cancel.is_cancelled() {
            return Ok((reader, Err("a1_evidence_deadline_or_cancelled")));
        }
        let ledger_path = self.files.ledger.clone();
        let app = self.app.registration_id.clone();
        let recovery = self.recovery.registration_id.clone();
        let config = self.files.pinned_configs[&app].clone();
        let instance = self.instance.to_owned();
        let mut task = tokio::task::spawn_blocking(move || {
            let mut reader = reader;
            let profile = ReadbackProfile::default();
            let readback = EvidenceStore::open_existing(&ledger_path)
                .map_err(|_| "ledger_reopen_failed")
                .and_then(|mut ledger| {
                    reader
                        .collect_c3_readback_profiled(
                            &mut ledger,
                            ReadbackRequest {
                                app_registration: &app,
                                app_instance_name: &instance,
                                app_pinned_config: &config,
                                recovery_registration: &recovery,
                            },
                            &SystemEvidenceClock,
                            ReadbackAuth::Scoped,
                            &profile,
                        )
                        .map_err(|error| match error {
                            StoreError::Conflict => "authenticated_readback_conflict",
                            StoreError::Invalid => "authenticated_readback_invalid",
                            StoreError::Stale => "authenticated_readback_stale",
                            _ => "authenticated_readback_unavailable",
                        })
                });
            (reader, readback, profile.snapshot())
        });
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {}
            result = timeout_at(deadline, &mut task) => {
                if let Ok(result) = result {
                    let (reader, readback, profile) = result.map_err(|_| "readback_task_failed")?;
                    *timing = Some(profile);
                    return Ok((reader, readback));
                }
                cancel.cancel();
            }
        }
        let (reader, _, profile) = task.await.map_err(|_| "readback_task_failed")?;
        *timing = Some(profile);
        Ok((reader, Err("a1_evidence_deadline_or_cancelled")))
    }
}

#[allow(clippy::too_many_arguments)]
async fn capture(
    report: &mut Report,
    input: Input,
    change: PreparedChange,
    files: RuntimeFiles,
    app: &SourceRegistrationSnapshot,
    recovery: &SourceRegistrationSnapshot,
    operation_id: String,
    workers: &TrialRuntime,
    cancel: &CancellationToken,
) -> Result<()> {
    let evidence_cancel = cancel.child_token();
    let reader = GcloudProvider::new(
        input.gcloud.clone(),
        input.curl.clone(),
        &input.reader_identity,
        evidence_cancel.clone(),
    )
    .map_err(|_| "management_reader_unavailable")?;
    let directory = files.ledger.parent().ok_or("run_directory_unavailable")?;
    let context = ReadContext {
        files: &files,
        app,
        recovery,
        instance: &input.app_instance_name,
    };
    let started_at = now();
    let started = Instant::now();
    report.capture_started_at_unix = Some(started_at);
    let deadline = started + EVIDENCE_BUDGET;
    let initial_read = context
        .capture(
            reader,
            deadline,
            &evidence_cancel,
            &mut report.before_read_timing,
        )
        .await;
    let elapsed = started.elapsed().as_millis();
    report.before_read_elapsed_ms = Some(elapsed);
    report.capture_elapsed_ms = Some(elapsed);
    let (reader, before) = initial_read?;
    let before = before?;
    write_json(&directory.join("management-before.json"), &before)?;
    report.before_scope_digest = Some(before.scope().into());

    let plan = trial_plan(&input, &change, before.scope(), operation_id, started_at)?;
    write_json(&directory.join("trial-plan.json"), &plan)?;
    let mut controller = Controller::new(plan).map_err(|_| "a1_trial_plan_invalid")?;
    let plan = controller
        .bind_work(Round::Baseline, &before)
        .map_err(|_| "baseline_management_scope_mismatch")?;
    write_json(&directory.join("work-plan.json"), &plan)?;
    let remaining = (SystemTime::UNIX_EPOCH + Duration::from_secs(plan.finished_at))
        .duration_since(SystemTime::now())
        .unwrap_or_default();
    let work_finished = Instant::now() + remaining;
    if work_finished >= deadline || evidence_cancel.is_cancelled() {
        report.capture_elapsed_ms = Some(started.elapsed().as_millis());
        return Err("a1_work_window_unavailable_within_budget");
    }
    let batches = [RuntimeBatch {
        request_id: plan.runtime_requests[0].clone(),
        case: input.runtime_case,
        work_ids: plan.slots.iter().map(|slot| slot.id.clone()).collect(),
    }];
    let controls = ControlCases {
        app: input.app_connection_case,
        recovery: input.recovery_connection_case,
        direct: input.direct_case,
    };
    let observations = tokio::select! {
        biased;
        _ = evidence_cancel.cancelled() => Err("cancelled"),
        result = timeout_at(deadline, workers.observe_and_stage_round(
            &mut controller, Round::Baseline, &files, &plan, &batches, &controls
        )) => match result {
            Ok(Ok(observations)) => Ok(observations),
            Ok(Err(_)) => Err("round_observations_unavailable"),
            Err(_) => Err("a1_evidence_deadline_elapsed"),
        },
    };

    let (mut reader, after) = match observations {
        Ok(observations) => {
            report.normal_work = observations.normal_work;
            report.observations = Some(
                observations
                    .runtime
                    .into_iter()
                    .chain(observations.controls)
                    .collect(),
            );
            if report.normal_work == WorkVerdict::Fail {
                report.verdict = WorkVerdict::Fail;
            }
            let earliest = SystemTime::UNIX_EPOCH
                + Duration::from_secs(observations.management_after_not_before);
            report.after_read_not_before_unix = Some(observations.management_after_not_before);
            let wait = earliest
                .duration_since(SystemTime::now())
                .unwrap_or_default();
            let wait_started = Instant::now();
            let aligned = tokio::select! {
                biased;
                _ = evidence_cancel.cancelled() => false,
                aligned = timeout_at(deadline, tokio::time::sleep(wait)) => aligned.is_ok(),
            };
            report.after_read_wait_ms = Some(wait_started.elapsed().as_millis());
            if aligned && now() >= observations.management_after_not_before {
                let after_started = Instant::now();
                let after = context
                    .capture(
                        reader,
                        deadline,
                        &evidence_cancel,
                        &mut report.after_read_timing,
                    )
                    .await;
                report.after_read_elapsed_ms = Some(after_started.elapsed().as_millis());
                report.capture_elapsed_ms = Some(started.elapsed().as_millis());
                after?
            } else {
                (reader, Err("a1_after_readback_window_elapsed"))
            }
        }
        Err(reason) => (reader, Err(reason)),
    };

    let readbacks = match after.and_then(|after| {
        write_json(&directory.join("management-after.json"), &after)?;
        report.after_scope_digest = Some(after.scope().into());
        Ok(after)
    }) {
        Ok(after) if Instant::now() < deadline && !evidence_cancel.is_cancelled() => {
            Some((before, after))
        }
        Ok(_) => {
            report.reason = Some("a1_evidence_deadline_or_cancelled");
            None
        }
        Err(reason) => {
            report.reason = Some(reason);
            None
        }
    };

    let verdict = workers
        .capture_readonly_baseline(&mut controller, &files, &plan, readbacks, &mut reader)
        .await;
    let elapsed = started.elapsed();
    report.capture_elapsed_ms = Some(elapsed.as_millis());
    report.work_finish_to_capture_ms = Instant::now()
        .checked_duration_since(work_finished)
        .map(|elapsed| elapsed.as_millis());
    let trial = controller.report(None, now());
    if trial.normal_rounds[0] == WorkVerdict::Fail {
        report.normal_work = WorkVerdict::Fail;
    }
    report.trial = Some(trial);
    report.verdict = match verdict {
        _ if report.normal_work == WorkVerdict::Fail => WorkVerdict::Fail,
        Ok(WorkVerdict::Pass) if elapsed <= EVIDENCE_BUDGET && !evidence_cancel.is_cancelled() => {
            WorkVerdict::Pass
        }
        Ok(WorkVerdict::Fail) => WorkVerdict::Fail,
        Ok(_) => {
            report.reason.get_or_insert(if elapsed > EVIDENCE_BUDGET {
                "a1_evidence_deadline_elapsed"
            } else {
                "a1_evidence_incomplete"
            });
            WorkVerdict::Unknown
        }
        Err(_) => {
            report.reason.get_or_insert("a1_verification_unavailable");
            WorkVerdict::Unknown
        }
    };
    Ok(())
}

fn phase_id(trial_id: &str, purpose: &str) -> String {
    hash_bytes(
        &serde_json::to_vec(&("veil-c3d-read-only-a1-v1", trial_id, purpose))
            .expect("trial identity serializes"),
    )
}

fn trial_plan(
    input: &Input,
    change: &PreparedChange,
    scope: &str,
    operation_id: String,
    approved_at: u64,
) -> Result<TrialPlan> {
    let target = &input.runtime_case.address.target.native_ref;
    let generation = target
        .generation_fingerprint
        .as_ref()
        .ok_or("target_generation_required")?;
    let app_source = &input.runtime_case.address.source.source_id;
    let recovery_source = &input.recovery_connection_case.address.source.source_id;
    let start = now() + 1;
    let direct_requests = direct_request_ids(&input.trial_id);
    let id = |purpose: &str| phase_id(&input.trial_id, purpose);
    let template = |index: usize, offset: u64| {
        let start = start + offset;
        let finish = start + 5;
        let parent = if matches!(index, 2 | 5) { 1 } else { index };
        WorkPlan {
            operation_id: if index == 0 {
                operation_id.clone()
            } else {
                id(&format!("unused-session-{parent}"))
            },
            change_hash: change.change_hash.clone(),
            target_native_id: target.native_id.clone(),
            target_generation: generation.clone(),
            settings_digest: "0".repeat(64),
            app_source: app_source.clone(),
            recovery_source: recovery_source.clone(),
            workload_digest: workload_digest(),
            started_at: start,
            finished_at: finish,
            max_gap_seconds: 5,
            slots: vec![
                WorkSlot {
                    id: id(&format!("work-{index}-first")),
                    not_before: start,
                    deadline: start + 3,
                },
                WorkSlot {
                    id: id(&format!("work-{index}-second")),
                    not_before: start + 3,
                    deadline: finish,
                },
            ],
            runtime_requests: vec![id(&format!("runtime-request-{index}"))],
            app_connection_request: id(&format!("app-connection-request-{index}")),
            recovery_connection_request: id(&format!("recovery-connection-request-{index}")),
        }
    };
    // The shared controller represents a five-round comparison. The later
    // round templates and their IDs only satisfy its static shape. This
    // executable calls neither an approval nor a write dispatch entry.
    Ok(TrialPlan {
        comparison: Plan {
            trial_id: input.trial_id.clone(),
            scope: scope.into(),
            app_source: app_source.clone(),
            recovery_source: recovery_source.clone(),
            approved_at,
            expires_at: start + 120,
            phases: std::array::from_fn(|index| PlannedPhase {
                approval: (index > 0).then(|| id(&format!("unused-approval-{index}"))),
                attempts: attempt_ids(&direct_requests[if index < 2 { index } else { index + 1 }]),
            }),
        },
        target_native_id: target.native_id.clone(),
        target_generation: generation.clone(),
        work: std::array::from_fn(|index| template(index, [0, 45, 65, 75, 85][index])),
        pool_before: template(5, 55),
        direct_requests,
        changes: std::array::from_fn(|index| id(&format!("unused-change-{index}"))),
    })
}
