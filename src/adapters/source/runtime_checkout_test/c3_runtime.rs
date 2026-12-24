//! Local process-to-admission exercise for the C3 runtime's registered workers.
use super::*;
use crate::{
    adapters::{
        deployment::gcp::{
            GcloudProvider,
            c3_comparison::acceptance::{Controller, Round, TrialPlan, direct_request_ids},
            c3_runtime::{
                ObservationResult, Program, Programs, RuntimeBatch, RuntimeFiles, TrialRuntime,
                WitnessJob, WitnessRelease,
            },
        },
        source::c3_direct::attempt_ids,
    },
    binding::c3_worker::{
        AppConfig, AppServerConfig, ConnectorConfig, ConnectorServerConfig, ControlConfig,
        WitnessConfig, WorkerReady, produce_witness, produce_witness_with_stage, query_ready,
        release_witness, run_app, run_connector_loopback, workload_digest,
    },
    core::{
        c3_work::{WorkPlan, WorkSlot, WorkVerdict},
        closure_comparison::{Plan, PlannedPhase, Verdict},
        ports::EvidenceLedger,
    },
    domain::now,
};
use serde::Serialize;
use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::Read,
    os::unix::fs::OpenOptionsExt,
    path::PathBuf,
    time::Duration,
};

const CHILD_TEST: &str = "adapters::source::runtime_checkout_test::c3_runtime::trial_worker_entry";
const WORK_REQUEST: &str = "trial-runtime-work";
const OPERATION: &str = "trial-runtime-operation";
const LOST_REPLY_TRACE: &str = "lost-reply-trace";

mod replacement;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Scenario {
    Success,
    SignedFailure,
    LostReply,
    MissingOldSocket,
}

#[tokio::test]
#[ignore = "explicit Linux C3 runtime acceptance: root, unix_diag, and cross-UID procfs"]
async fn same_checkout_c3_runtime_admits_worker_operations() {
    run_trial(Scenario::Success).await;
}

#[tokio::test]
#[ignore = "explicit Linux C3 runtime acceptance: root, unix_diag, and cross-UID procfs"]
async fn same_checkout_c3_runtime_preserves_signed_failure_without_controls() {
    run_trial(Scenario::SignedFailure).await;
}

#[tokio::test]
#[ignore = "explicit Linux C3 runtime acceptance: root, unix_diag, and cross-UID procfs"]
async fn same_checkout_c3_runtime_does_not_replay_lost_witness_reply() {
    run_trial(Scenario::LostReply).await;
}

#[tokio::test]
#[ignore = "explicit Linux C3 runtime acceptance: root, unix_diag, and cross-UID procfs"]
async fn same_checkout_c3_runtime_reports_app_prepare_failure_without_admission() {
    run_trial(Scenario::MissingOldSocket).await;
}

async fn run_trial(scenario: Scenario) {
    assert_eq!(unsafe { libc::geteuid() }, 0);
    let root = tempfile::tempdir_in("/tmp").unwrap();
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o711)).unwrap();
    let app_dir = directory(root.path(), "app", APP_UID, 0o700);
    let connector_dir = directory(root.path(), "connector", CONNECTOR_UID, 0o700);
    let sockets = directory(root.path(), "sockets", CONNECTOR_UID, 0o750);
    let old = directory(&sockets, "old", CONNECTOR_UID, 0o750);
    let active = directory(&sockets, "active", CONNECTOR_UID, 0o750);
    let operator_dir = directory(root.path(), "operator", 0, 0o700);
    let (connector_key, connector_pkcs8) = witness_key();
    let (pool_key, pool_pkcs8) = witness_key();
    let connector_key_path = write_file(
        &connector_dir,
        "witness.pk8",
        CONNECTOR_UID,
        &connector_pkcs8,
    );
    let pool_key_path = write_file(&app_dir, "witness.pk8", APP_UID, &pool_pkcs8);
    let app_control = app_dir.join("control.sock");
    let connector_control = connector_dir.join("control.sock");
    let socket = active.join(".s.PGSQL.5432");
    let control = |path: &Path| ControlConfig {
        path: path.to_path_buf(),
        operator_uid: 0,
        operator_gid: GID,
    };
    let app_config = write_json(
        &app_dir,
        "app.json",
        APP_UID,
        &AppServerConfig {
            control: control(&app_control),
            worker: AppConfig {
                old_directory: if scenario == Scenario::MissingOldSocket {
                    directory(&sockets, "empty-old", CONNECTOR_UID, 0o750)
                } else {
                    old.clone()
                },
                active_directory: active,
                pool_key: pool_key_path,
            },
        },
    );
    let connector_config = write_json(
        &connector_dir,
        "connector.json",
        CONNECTOR_UID,
        &ConnectorServerConfig {
            control: control(&connector_control),
            worker: ConnectorConfig {
                socket_path: socket.clone(),
                witness_key_path: connector_key_path,
                rsa_key_path: connector_dir.join("unused-cloud-rsa.pk8"),
            },
        },
    );
    let collector_path = operator_dir.join("collector.json");
    let change_path = operator_dir.join("change.json");
    let witness_config = write_json(
        &operator_dir,
        "witness.json",
        0,
        &WitnessConfig {
            app_control: app_control.clone(),
            connector_control: connector_control.clone(),
            app_uid: APP_UID,
            connector_uid: CONNECTOR_UID,
            collector_config: collector_path.clone(),
            prepared_change: change_path.clone(),
        },
    );
    let cancel = CancellationToken::new();
    let mut trial = TrialRuntime::launch(
        Programs {
            app: child_program("app", APP_UID, &app_config),
            connector: child_program(
                if scenario == Scenario::SignedFailure {
                    "connector-fail"
                } else {
                    "connector"
                },
                CONNECTOR_UID,
                &connector_config,
            ),
            witness: child_program(
                if scenario == Scenario::LostReply {
                    "witness-lost"
                } else {
                    "witness"
                },
                0,
                &witness_config,
            ),
            witness_release: Some(child_program("release", 0, &witness_config)),
        },
        Duration::from_secs(60),
        &cancel,
    )
    .await
    .unwrap();
    trial.use_local_capture();
    let (app_pid, connector_pid) = trial.pids();
    let (app, connector) = tokio::join!(
        ready(&app_control, APP_UID, app_pid),
        ready(&connector_control, CONNECTOR_UID, connector_pid),
    );
    let selection = RuntimeUnixSelection {
        app: process_selection(app.pid, app.fd, APP_UID),
        connector: process_selection(connector.pid, connector.fd, CONNECTOR_UID),
        socket_path: socket.to_str().unwrap().into(),
        path_uid: CONNECTOR_UID,
        path_gid: GID,
        path_mode: 0o660,
    };
    let (recovery, recovery_config) = recovery_registration();
    let CheckoutRegistration {
        snapshot,
        config_bytes,
        change,
        case,
        ..
    } = checkout_registration(
        selection.clone(),
        connector_key,
        pool_key,
        Some(&recovery),
        now(),
    );
    assert_eq!(
        write_file(&operator_dir, "collector.json", 0, &config_bytes),
        collector_path
    );
    assert_eq!(
        write_json(&operator_dir, "change.json", 0, &change),
        change_path
    );
    let files = RuntimeFiles {
        ledger: operator_dir.join("ledger.sqlite"),
        archive: directory(&operator_dir, "archive", 0, 0o700),
        ssh: SshAccess {
            identity_file: operator_dir.join("unused-ssh-key"),
            work_directory: directory(&operator_dir, "requests", 0, 0o700),
        },
        pinned_configs: BTreeMap::from([
            (snapshot.registration_id.clone(), config_bytes),
            (recovery.registration_id.clone(), recovery_config),
        ]),
    };
    let mut ledger = EvidenceStore::open(&files.ledger).unwrap();
    ledger.register_source(&snapshot, None).unwrap();
    ledger.register_source(&recovery, None).unwrap();
    ledger.start_session(&change, OPERATION, now()).unwrap();
    drop(ledger);

    let plan = work_plan(&change, &case, now() + 2);
    let batch = [RuntimeBatch {
        request_id: WORK_REQUEST.into(),
        case,
        work_ids: plan.slots.iter().map(|slot| slot.id.clone()).collect(),
    }];
    let results = trial.observe_work(&files, &plan, &batch).await.unwrap();
    let archive = RunEvidenceArchive::open(&files.archive).unwrap();
    let mut ledger = EvidenceStore::open_existing(&files.ledger).unwrap();
    let issued = ledger.issued(WORK_REQUEST).unwrap();
    if matches!(scenario, Scenario::LostReply | Scenario::MissingOldSocket) {
        assert_eq!(results[WORK_REQUEST], ObservationResult::Unknown);
        let replay = trial.observe_work(&files, &plan, &batch).await.unwrap();
        assert_eq!(replay[WORK_REQUEST], ObservationResult::Unknown);
        assert_eq!(ledger.issued(WORK_REQUEST).unwrap(), issued);
        assert_eq!(ledger.context_requests(OPERATION).unwrap(), [WORK_REQUEST]);
        assert!(matches!(
            load_admitted(&mut ledger, &archive, WORK_REQUEST, now()),
            Err(AdmissionError::NotFound)
        ));
        if scenario == Scenario::LostReply {
            // The helper reached both real workers and obtained signed replies once.
            assert_eq!(
                fs::read(operator_dir.join(LOST_REPLY_TRACE)).unwrap(),
                b"started\nproduced\n"
            );
        } else {
            let trace = &trial.observation_diagnostics()[WORK_REQUEST];
            let trace = serde_json::to_value(trace).unwrap();
            assert!(trace.as_array().unwrap().iter().any(|entry| {
                entry["stage"] == "witness_process"
                    && entry["result"] == "failed"
                    && entry["error_code"] == "witness_app_prepare_old_pool"
            }));
        }
        assert!(collect(&selection, &cancel).is_err());
        trial.stop().await.unwrap();
        return;
    }
    let ObservationResult::Admitted { admission_id } = &results[WORK_REQUEST] else {
        panic!("runtime observation was {results:?}");
    };
    assert_eq!(trial.pids(), (app_pid, connector_pid));
    let evaluated_at = now();
    let facts = load_admitted(&mut ledger, &archive, WORK_REQUEST, evaluated_at).unwrap();
    assert_eq!(facts.admission_id(), admission_id);
    assert_eq!(facts.claims().len(), 1);
    assert_eq!(facts.claims()[0].observed, StateValue::Present);
    let (_, payloads) = archive.read(&issued, &facts.admission().archive).unwrap();
    assert_eq!(payloads.len(), 5);
    let report = super::super::c3_work::test_runtime_work(
        &mut ledger,
        &archive,
        &change,
        &plan,
        &files.pinned_configs,
        evaluated_at,
    );
    let expected = if scenario == Scenario::SignedFailure {
        WorkVerdict::Fail
    } else {
        WorkVerdict::Pass
    };
    assert_eq!(report.verdict, expected);
    assert_eq!(&report.admission_ids, std::slice::from_ref(admission_id));
    // Admission was collected before the release helper ran. The same process
    // selectors no longer identify a connected checkout after it returns.
    assert!(collect(&selection, &cancel).is_err());

    let replay = trial.observe_work(&files, &plan, &batch).await.unwrap();
    assert_eq!(replay[WORK_REQUEST], ObservationResult::Unknown);
    let after_replay = load_admitted(&mut ledger, &archive, WORK_REQUEST, now()).unwrap();
    assert_eq!(after_replay.admission_id(), admission_id);

    let mut controller = Controller::new(trial_plan(&plan)).unwrap();
    let staged = trial
        .stage_round_work(&mut controller, Round::Baseline, &files, &plan)
        .unwrap();
    assert_eq!(
        staged,
        if scenario == Scenario::SignedFailure {
            WorkVerdict::Fail
        } else {
            WorkVerdict::Unknown
        }
    );
    let mut offline_provider = GcloudProvider::new(
        "/usr/bin/false".into(),
        "/usr/bin/false".into(),
        "gcp-service-account:offline@vdg-example-000000.iam.gserviceaccount.com:1234567890",
        cancel.clone(),
    )
    .unwrap();
    let baseline = trial
        .capture_readonly_baseline(&mut controller, &files, &plan, None, &mut offline_provider)
        .await
        .unwrap();
    let controller_report = controller.report(None, now());
    if scenario == Scenario::SignedFailure {
        assert_eq!(baseline, WorkVerdict::Fail);
        assert_eq!(controller_report.verdict, Verdict::Fail);
        assert_eq!(controller_report.normal_rounds[0], WorkVerdict::Fail);
        assert!(controller_report.admission_ids.contains(admission_id));
    } else {
        assert_eq!(baseline, WorkVerdict::Unknown);
        assert_eq!(controller_report.verdict, Verdict::Unknown);
    }
    trial.stop().await.unwrap();
}

fn work_plan(change: &PreparedChange, case: &RequestedCase, started_at: u64) -> WorkPlan {
    let target = &case.address.target.native_ref;
    WorkPlan {
        operation_id: OPERATION.into(),
        change_hash: change.change_hash.clone(),
        target_native_id: target.native_id.clone(),
        target_generation: target.generation_fingerprint.clone().unwrap(),
        settings_digest: "f".repeat(64),
        app_source: case.address.source.source_id.clone(),
        recovery_source: "recovery-runtime".into(),
        workload_digest: workload_digest(),
        started_at,
        finished_at: started_at + 10,
        max_gap_seconds: 8,
        slots: vec![
            WorkSlot {
                id: "runtime-first".into(),
                not_before: started_at,
                deadline: started_at + 4,
            },
            WorkSlot {
                id: "runtime-second".into(),
                not_before: started_at + 5,
                deadline: started_at + 10,
            },
        ],
        runtime_requests: vec![WORK_REQUEST.into()],
        app_connection_request: "runtime-app-new".into(),
        recovery_connection_request: "runtime-recovery-new".into(),
    }
}

fn trial_plan(baseline: &WorkPlan) -> TrialPlan {
    let trial_id = "local-c3-runtime";
    let direct_requests = direct_request_ids(trial_id);
    let template = |index: usize, offset: u64| {
        let mut plan = baseline.clone();
        plan.settings_digest = "0".repeat(64);
        if index == 0 {
            return plan;
        }
        let parent = if matches!(index, 2 | 5) { 1 } else { index };
        plan.operation_id = format!("runtime-operation-{parent}");
        plan.started_at += offset;
        plan.finished_at += offset;
        for slot in &mut plan.slots {
            slot.id = format!("{}-{index}", slot.id);
            slot.not_before += offset;
            slot.deadline += offset;
        }
        plan.runtime_requests = vec![format!("runtime-work-{index}")];
        plan.app_connection_request = format!("runtime-app-new-{index}");
        plan.recovery_connection_request = format!("runtime-recovery-new-{index}");
        plan
    };
    TrialPlan {
        comparison: Plan {
            trial_id: trial_id.into(),
            scope: "a".repeat(64),
            app_source: baseline.app_source.clone(),
            recovery_source: baseline.recovery_source.clone(),
            approved_at: baseline.started_at - 2,
            expires_at: baseline.started_at + 120,
            phases: std::array::from_fn(|index| PlannedPhase {
                approval: (index > 0).then(|| format!("runtime-approval-{index}")),
                attempts: attempt_ids(&direct_requests[if index < 2 { index } else { index + 1 }]),
            }),
        },
        target_native_id: baseline.target_native_id.clone(),
        target_generation: baseline.target_generation.clone(),
        work: std::array::from_fn(|index| template(index, [0, 15, 45, 60, 75][index])),
        pool_before: template(5, 30),
        direct_requests,
        changes: std::array::from_fn(|index| format!("runtime-change-{index}")),
    }
}

fn recovery_registration() -> (SourceRegistrationSnapshot, Vec<u8>) {
    recovery_registration_with_controls(false)
}

fn recovery_registration_with_controls(controls: bool) -> (SourceRegistrationSnapshot, Vec<u8>) {
    let (fixture, mut config) = super::super::testsupport::fixture();
    let mut snapshot = fixture.snapshot.gce().unwrap().clone();
    snapshot.registration_id = "recovery-source-registration".into();
    snapshot.native_identity.instance_id = "9876543211".into();
    snapshot.native_identity.service_account =
        "recovery@vdg-example-000000.iam.gserviceaccount.com".into();
    snapshot.native_identity.service_account_id = "123456789012345678902".into();
    snapshot.credential_reference = "recovery-native-identity".into();
    config.registration_id.clone_from(&snapshot.registration_id);
    if controls {
        let (_, postgres_case, _) = super::super::postgres::tests::sample();
        config.endpoints[0].generation_digest = postgres_case
            .address
            .target
            .native_ref
            .generation_fingerprint
            .unwrap();
        use_postgres_control_fixture(&mut config);
    }
    let bytes = serde_json::to_vec(&config).unwrap();
    snapshot.collector_config_digest = crate::config::hash_bytes(&bytes);
    (snapshot, bytes)
}

async fn ready(path: &Path, uid: u32, pid: u32) -> WorkerReady {
    let worker = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Ok(worker) = query_ready(path, uid).await {
                return worker;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        let root = path.parent().and_then(Path::parent).unwrap();
        let app = fs::read_to_string(root.join("app/app.json.stderr")).unwrap_or_default();
        let connector =
            fs::read_to_string(root.join("connector/connector.json.stderr")).unwrap_or_default();
        panic!(
            "worker {pid} (UID {uid}) never reported readiness\napp: {app}\nconnector: {connector}"
        )
    });
    assert_eq!(worker.pid, pid);
    worker
}

fn directory(parent: &Path, name: &str, uid: u32, mode: u32) -> PathBuf {
    let path = parent.join(name);
    fs::create_dir(&path).unwrap();
    chown(&path, Some(uid), Some(GID)).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
    path
}

fn write_file(dir: &Path, name: &str, uid: u32, bytes: &[u8]) -> PathBuf {
    let path = dir.join(name);
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&path)
        .unwrap();
    file.write_all(bytes).unwrap();
    chown(&path, Some(uid), Some(GID)).unwrap();
    path
}

fn write_json(dir: &Path, name: &str, uid: u32, value: &impl Serialize) -> PathBuf {
    write_file(dir, name, uid, &serde_json::to_vec(value).unwrap())
}

fn child_program(role: &str, uid: u32, config: &Path) -> Program {
    Program {
        executable: "/bin/sh".into(),
        arguments: vec![
            "-c".into(),
            // fd 3 retains the helper's original stdout. libtest writes its
            // own progress to fd 1, which must not appear in the wire reply.
            r#"case "$3" in app|app-recovery|connector|connector-fail|connector-postgres) exec 2>"$4.stderr";; esac
exec 3>&1
exec /usr/bin/setpriv --reuid="$1" --regid="$2" --clear-groups /usr/bin/env VDG_C3_TEST_ROLE="$3" VDG_C3_TEST_CONFIG="$4" "$5" "$6" --exact --nocapture --test-threads=1 >/dev/null"#.into(),
            "c3-test-worker".into(),
            uid.to_string(),
            GID.to_string(),
            role.into(),
            config.to_str().unwrap().into(),
            std::env::current_exe().unwrap().to_str().unwrap().into(),
            CHILD_TEST.into(),
        ],
    }
}

#[tokio::test]
async fn trial_worker_entry() {
    let Ok(role) = std::env::var("VDG_C3_TEST_ROLE") else {
        return;
    };
    let path = PathBuf::from(std::env::var_os("VDG_C3_TEST_CONFIG").unwrap());
    let bytes = fs::read(&path).unwrap();
    let cancel = CancellationToken::new();
    match role.as_str() {
        "app" => run_app(serde_json::from_slice(&bytes).unwrap(), &cancel)
            .await
            .unwrap(),
        "connector" | "connector-fail" => {
            let config: ConnectorServerConfig = serde_json::from_slice(&bytes).unwrap();
            let (fixture, _) = super::super::testsupport::fixture();
            let case = &fixture.request.cases[0];
            let old = config
                .worker
                .socket_path
                .parent()
                .unwrap()
                .parent()
                .unwrap()
                .join("old/.s.PGSQL.5432");
            run_connector_loopback(
                config,
                Some((
                    old,
                    case.address.target.engine_binding.database.clone(),
                    case.address.db_identity.clone(),
                )),
                role == "connector-fail",
                &cancel,
            )
            .await
            .unwrap();
        }
        "witness" | "witness-lost" => {
            let config: WitnessConfig = serde_json::from_slice(&bytes).unwrap();
            let mut input = vec![];
            std::io::stdin().read_to_end(&mut input).unwrap();
            let job: WitnessJob = serde_json::from_slice(&input).unwrap();
            if role == "witness-lost" {
                let trace = path.parent().unwrap().join(LOST_REPLY_TRACE);
                let mut trace = OpenOptions::new()
                    .create(true)
                    .append(true)
                    .mode(0o600)
                    .open(trace)
                    .unwrap();
                trace.write_all(b"started\n").unwrap();
                let _signed = produce_witness(&config, job).await.unwrap();
                trace.write_all(b"produced\n").unwrap();
                return;
            }
            let stdout = OpenOptions::new()
                .write(true)
                .open("/proc/self/fd/3")
                .unwrap();
            match produce_witness_with_stage(&config, job).await {
                Ok(witness) => serde_json::to_writer(stdout, &witness).unwrap(),
                Err((failure, _)) => serde_json::to_writer(
                    stdout,
                    &serde_json::json!({"c3_witness_failure": failure.code()}),
                )
                .unwrap(),
            }
        }
        "release" => {
            let config: WitnessConfig = serde_json::from_slice(&bytes).unwrap();
            let mut input = vec![];
            std::io::stdin().read_to_end(&mut input).unwrap();
            let release: WitnessRelease = serde_json::from_slice(&input).unwrap();
            release_witness(&config, release.request_id).await.unwrap();
        }
        _ => replacement::worker_entry(&role, &bytes, &cancel).await,
    }
}
