//! A local, socket-only PostgreSQL fixture for the recovered C3 witness path.
use super::*;
use crate::{
    adapters::source::runtime_witness::{SignedStatement, Statement, WORK_DOMAIN},
    binding::{
        c3_worker::{
            AppRecoveryConfig, ClosureObservation, ObserverCheck, RecoveryCommand,
            RecoveryObserverConfig, RecoveryObserverJob, RecoveryPins, RecoveryPlanInput,
            RecoveryReply, RecoverySetup, control_recovery, observe_recovery,
            prepare_replacement_witness, produce_replacement_witness, run_app_with_recovery,
            run_connector_loopback_postgres,
        },
        runtime::gcp_recovery::{ApprovalPhase, RecoveryReceipt, RecoveryState, RecoveryStatement},
    },
    core::{
        c3_work::WorkObservation,
        source::{SourceBoundaryKind, SourceSnapshotRef},
    },
    operation_store::connector_change::Snapshot,
};
use serde::{Deserialize, de::DeserializeOwned};

const RECOVERY_UID: u32 = 61003;
const POST_REQUEST: &str = "runtime-work-2";
const PRE_REQUEST: &str = "runtime-work-5";
const CLOSE_OPERATION: &str = "runtime-operation-1";
const TARGET_MARKER: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

#[tokio::test]
#[ignore = "requires Linux root, unix_diag, cross-UID procfs and VDG_C3_TEST_PG_BIN"]
async fn same_checkout_c3_recovery_admits_replacement_work() {
    assert_eq!(unsafe { libc::geteuid() }, 0);
    let root = tempfile::tempdir_in("/tmp").unwrap();
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o711)).unwrap();
    let app_dir = directory(root.path(), "app", APP_UID, 0o700);
    let connector_dir = directory(root.path(), "connector", CONNECTOR_UID, 0o700);
    let observer_dir = directory(root.path(), "observer", RECOVERY_UID, 0o700);
    let operator_dir = directory(root.path(), "operator", 0, 0o700);
    let sockets = directory(root.path(), "sockets", CONNECTOR_UID, 0o750);
    let old = directory(&sockets, "old", CONNECTOR_UID, 0o750);
    let active = directory(&sockets, "active", CONNECTOR_UID, 0o750);
    let pg = Postgres::start(root.path(), &old);

    let (recovery, recovery_config) = recovery_registration_with_controls(true);
    let recovery_ref = SourceSnapshotRef {
        source_id: "recovery-runtime".into(),
        registration_id: recovery.registration_id.clone(),
        revision_digest: recovery.revision_digest().unwrap(),
        boundary: SourceBoundaryKind::GceHostNetwork,
    };
    let (observer_key, observer_pkcs8) = witness_key();
    let observer_public_key = STANDARD.decode(observer_key).unwrap().try_into().unwrap();
    let (pool_key, pool_pkcs8) = witness_key();
    let (connector_key, connector_pkcs8) = witness_key();
    let app_control = app_dir.join("control.sock");
    let connector_control = connector_dir.join("control.sock");
    let connector_socket = active.join(".s.PGSQL.5432");
    let journal = app_dir.join("recovery.sqlite");
    let control = |path: &Path| ControlConfig {
        path: path.to_owned(),
        operator_uid: 0,
        operator_gid: GID,
    };
    let app_config = write_json(
        &app_dir,
        "app.json",
        APP_UID,
        &AppRecoveryConfig {
            app: AppServerConfig {
                control: control(&app_control),
                worker: AppConfig {
                    old_directory: old.clone(),
                    active_directory: active,
                    pool_key: write_file(&app_dir, "witness.pk8", APP_UID, &pool_pkcs8),
                },
            },
            recovery: RecoveryPins {
                journal: journal.clone(),
                target_marker: TARGET_MARKER.into(),
                observer_public_key,
                observer_source: recovery_ref.clone(),
            },
        },
    );
    let connector_config = write_json(
        &connector_dir,
        "connector.json",
        CONNECTOR_UID,
        &FixtureConnector {
            upstream: old.join(".s.PGSQL.5432"),
            config: ConnectorServerConfig {
                control: control(&connector_control),
                worker: ConnectorConfig {
                    socket_path: connector_socket.clone(),
                    witness_key_path: write_file(
                        &connector_dir,
                        "witness.pk8",
                        CONNECTOR_UID,
                        &connector_pkcs8,
                    ),
                    rsa_key_path: connector_dir.join("unused-cloud-rsa.pk8"),
                },
            },
        },
    );
    let observer_config = write_json(
        &observer_dir,
        "observer.json",
        RECOVERY_UID,
        &RecoveryObserverConfig {
            directory: old,
            connector_uid: CONNECTOR_UID,
            socket_gid: GID,
            signing_key: write_file(&observer_dir, "witness.pk8", RECOVERY_UID, &observer_pkcs8),
            source: recovery_ref.clone(),
            target_marker: TARGET_MARKER.into(),
            observer_public_key,
        },
    );
    let witness = WitnessConfig {
        app_control: app_control.clone(),
        connector_control: connector_control.clone(),
        app_uid: APP_UID,
        connector_uid: CONNECTOR_UID,
        collector_config: operator_dir.join("collector.json"),
        prepared_change: operator_dir.join("change.json"),
    };
    let witness_config = write_json(&operator_dir, "witness.json", 0, &witness);
    let cancel = CancellationToken::new();
    let mut trial = TrialRuntime::launch(
        Programs {
            app: child_program("app-recovery", APP_UID, &app_config),
            connector: child_program("connector-postgres", CONNECTOR_UID, &connector_config),
            witness: child_program("witness", 0, &witness_config),
            // Keep the original checkout for the dedicated recovery commands.
            witness_release: None,
        },
        Duration::from_secs(70),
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
        socket_path: connector_socket.to_str().unwrap().into(),
        path_uid: CONNECTOR_UID,
        path_gid: GID,
        path_mode: 0o660,
    };
    let CheckoutRegistration {
        snapshot,
        config_bytes,
        change,
        case,
        witnesses,
    } = checkout_registration_with_replacement(
        selection.clone(),
        connector_key,
        pool_key,
        Some(&recovery),
        Some(POST_REQUEST),
        now(),
    );
    write_file(&operator_dir, "collector.json", 0, &config_bytes);
    write_json(&operator_dir, "change.json", 0, &change);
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
    ledger
        .start_session(&change, CLOSE_OPERATION, now())
        .unwrap();
    let mut archive = RunEvidenceArchive::open(&files.archive).unwrap();
    let snapshot = Snapshot {
        generation: case
            .address
            .target
            .native_ref
            .generation_fingerprint
            .clone()
            .unwrap(),
        invariant_digest: "b".repeat(64),
        version: 2,
        required: Some(true),
    };
    let closure = || ClosureObservation {
        snapshot: snapshot.clone(),
        observed_at: now(),
    };
    let mut baseline_plan = work_plan(&change, &case, now() - 25);
    baseline_plan.finished_at = baseline_plan.started_at + 4;
    baseline_plan.slots[0].deadline = baseline_plan.started_at + 2;
    baseline_plan.slots[1].not_before = baseline_plan.started_at + 2;
    baseline_plan.slots[1].deadline = baseline_plan.finished_at;
    let mut template = trial_plan(&baseline_plan);
    // The debug build hashes both worker executables during the pre-fault
    // kernel capture. Leave time for capture, fault, and independent readback.
    for plan in &mut template.work[2..] {
        plan.started_at += 14;
        plan.finished_at += 14;
        for slot in &mut plan.slots {
            slot.not_before += 14;
            slot.deadline += 14;
        }
    }
    let before = bind_settings(&template.pool_before, &snapshot);
    let after = bind_settings(&template.work[2], &snapshot);
    let mut controller = Controller::new(template).unwrap();
    let batch = |plan: &WorkPlan| RuntimeBatch {
        request_id: plan.runtime_requests[0].clone(),
        case: case.clone(),
        work_ids: plan.slots.iter().map(|slot| slot.id.clone()).collect(),
    };
    let pre = trial
        .observe_work(&files, &before, &[batch(&before)])
        .await
        .unwrap();
    assert!(
        matches!(pre[PRE_REQUEST], ObservationResult::Admitted { .. }),
        "{pre:?}"
    );
    let previous = ledger.issued(PRE_REQUEST).unwrap();
    assert_eq!(
        super::super::super::c3_work::test_runtime_work(
            &mut ledger,
            &archive,
            &change,
            &before,
            &files.pinned_configs,
            now(),
        )
        .verdict,
        WorkVerdict::Pass,
    );
    let facts = load_admitted(&mut ledger, &archive, PRE_REQUEST, now()).unwrap();
    let (_, payloads) = archive.read(&previous, &facts.admission().archive).unwrap();
    let previous_checkout = archived_work(&payloads, &witnesses).candidate;
    let previous_pid = pg.app_backend();
    assert_eq!(previous_checkout.app.session.backend_pid, previous_pid);

    let mut recovery_case = connection_case(&change, &case, SourcePurpose::Recovery);
    recovery_case.id = "fault-observer".into();
    let observer = issue_connection(
        &mut ledger,
        &after,
        "fault-observer-request",
        &recovery_case,
    );
    let setup = RecoverySetup {
        observer,
        observer_case_id: recovery_case.id,
        closed: closure(),
    };
    let scope = setup
        .prepare_scope(
            &change,
            &previous,
            2,
            &recovery_ref,
            TARGET_MARKER,
            observer_public_key,
        )
        .unwrap();
    let fault = WorkSlot {
        id: "runtime-fault".into(),
        not_before: now().max(before.finished_at),
        deadline: after.started_at - 3,
    };
    let command = |command| control_recovery(&app_control, APP_UID, PRE_REQUEST.into(), command);
    let RecoveryReply::Plan(plan) = command(RecoveryCommand::Plan(Box::new(RecoveryPlanInput {
        setup: setup.clone(),
        work: fault,
        normal_after: after.clone(),
        replacement_generation: 3,
        expires_at: after.finished_at + 5,
    })))
    .await
    .unwrap_or_else(|error| {
        panic!("fault plan {error:?}; now={} before_end={} after_start={} journal_exists={} worker={} ",
            now(), before.finished_at, after.started_at, journal.exists(),
            fs::read_to_string(app_dir.join("app.json.stderr")).unwrap_or_default(),
        )
    }) else {
        panic!("expected the app's fault plan")
    };
    let observe = |check| {
        observe_on_worker(
            &observer_config,
            RecoveryObserverJob {
                application: previous.clone(),
                change: change.clone(),
                setup: setup.clone(),
                generation: 2,
                check,
            },
        )
    };
    let approve = |id: &str, phase| RecoveryCommand::Approve {
        plan_digest: plan.digest(),
        approval_id: id.into(),
        approver: "fixture-operator".into(),
        phase,
        expires_at: after.started_at,
    };
    let baseline = observe(ObserverCheck::Baseline(plan.clone()));
    assert!(matches!(
        command(approve("approve-fault", ApprovalPhase::Fault))
            .await
            .unwrap(),
        RecoveryReply::Approved
    ));
    let RecoveryReply::ResolutionRequest(resolution) = command(RecoveryCommand::Fault {
        approval_id: "approve-fault".into(),
        baseline,
        closure: closure(),
    })
    .await
    .unwrap() else {
        panic!("expected the app's resolution request")
    };
    assert!(
        command(RecoveryCommand::Fault {
            approval_id: "approve-fault".into(),
            baseline: observe(ObserverCheck::Baseline(plan.clone())),
            closure: closure(),
        })
        .await
        .is_err()
    );
    tokio::time::timeout(Duration::from_secs(3), async {
        while pg.app_backend() != 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the faulted backend remained connected");
    let RecoveryReply::Status(status) = command(RecoveryCommand::AdmitResolution(observe(
        ObserverCheck::Resolve(resolution),
    )))
    .await
    .unwrap() else {
        panic!("expected independently confirmed resolution")
    };
    assert_eq!(status.state, RecoveryState::Resolved);
    assert_eq!(status.original_outcome, Some(WorkVerdict::Unknown));
    assert_eq!(
        pg.sql("SELECT count(*) FROM public.veil_pool_events WHERE work_id='runtime-fault'"),
        "1"
    );

    let prepare = child_program("replacement-prepare", 0, &witness_config);
    let prepared = trial
        .prepare_recovered_work(&files, &after, &batch(&after), PRE_REQUEST, &prepare)
        .await
        .unwrap()
        .expect("replacement worker did not prepare");
    assert!(matches!(
        command(approve("approve-resume", ApprovalPhase::Resume))
            .await
            .unwrap(),
        RecoveryReply::Approved
    ));
    let RecoveryReply::Status(status) = command(RecoveryCommand::Resume {
        approval_id: "approve-resume".into(),
        closure: closure(),
    })
    .await
    .unwrap() else {
        panic!("expected resumed checkout")
    };
    assert_eq!(status.state, RecoveryState::Resumed);
    let replacement_pid = pg.app_backend();
    assert_ne!(previous_pid, replacement_pid);
    assert_ne!(replacement_pid, 0);
    let receipt = RecoveryReceipt::read_for_app(&scope, &journal, APP_UID).unwrap();
    assert_eq!(receipt.normal_after_digest(), after.digest());
    assert_eq!(receipt.original_outcome(), WorkVerdict::Unknown);
    let result = trial
        .observe_recovered_work(
            &files,
            prepared,
            &receipt,
            &child_program("replacement-witness", 0, &witness_config),
        )
        .await
        .unwrap();
    let ObservationResult::Admitted { admission_id } = result else {
        panic!("replacement observation was {result:?}")
    };
    assert_eq!(trial.pids(), (app_pid, connector_pid));
    assert_eq!(pg.app_backend(), replacement_pid);
    let issued = ledger.issued(POST_REQUEST).unwrap();
    assert!(
        trial
            .prepare_recovered_work(&files, &after, &batch(&after), PRE_REQUEST, &prepare)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(ledger.issued(POST_REQUEST).unwrap(), issued);
    assert!(
        produce_replacement_witness(&witness, POST_REQUEST.into())
            .await
            .is_err()
    );

    let facts = load_admitted(&mut ledger, &archive, POST_REQUEST, now()).unwrap();
    assert_eq!(facts.admission_id(), admission_id);
    let (_, payloads) = archive.read(&issued, &facts.admission().archive).unwrap();
    assert_eq!(payloads.len(), 5);
    let replacement_checkout = archived_work(&payloads, &witnesses).candidate;
    assert_eq!(
        replacement_checkout.app.session.backend_pid,
        replacement_pid
    );
    assert_eq!(replacement_checkout.switch.previous_generation, 2);
    assert_eq!(replacement_checkout.switch.active_generation, 3);
    assert_ne!(
        previous_checkout.app.socket_inode,
        replacement_checkout.app.socket_inode
    );
    let report = super::super::super::c3_work::test_runtime_work(
        &mut ledger,
        &archive,
        &change,
        &after,
        &files.pinned_configs,
        now(),
    );
    assert_eq!(report.verdict, WorkVerdict::Pass);
    assert_eq!(report.admission_ids, std::slice::from_ref(&admission_id));

    // Isolate the controller's work verdict from live management/direct
    // evidence. The two GCE envelopes here are explicitly fixture controls.
    for (id, purpose) in [
        (&after.app_connection_request, SourcePurpose::Application),
        (&after.recovery_connection_request, SourcePurpose::Recovery),
    ] {
        let control = connection_case(&change, &case, purpose);
        let issued = issue_connection(&mut ledger, &after, id, &control);
        let config =
            serde_json::from_slice(&files.pinned_configs[issued.snapshot.registration_id()])
                .unwrap();
        let at = now();
        let capture = test_capture_postgres_at(&issued, &config, at, at);
        test_admit_capture(&mut ledger, &mut archive, &issued, capture, at);
    }
    assert_eq!(
        trial
            .stage_round_work(&mut controller, Round::PoolRecovered, &files, &after)
            .unwrap(),
        WorkVerdict::Pass,
    );
    let mut offline = GcloudProvider::new(
        "/usr/bin/false".into(),
        "/usr/bin/false".into(),
        "gcp-service-account:offline@vdg-example-000000.iam.gserviceaccount.com:1234567890",
        cancel.clone(),
    )
    .unwrap();
    trial
        .capture_round(
            &mut controller,
            Round::PoolRecovered,
            &files,
            &after,
            None,
            &mut offline,
        )
        .await
        .unwrap();
    let controller_report = controller.report(Some(&receipt), now());
    assert_eq!(controller_report.normal_rounds[2], WorkVerdict::Pass);
    assert!(controller_report.admission_ids.contains(&admission_id));
    assert_eq!(controller_report.verdict, Verdict::Unknown);
    assert!(!controller_report.pool_recovery_confirmed);

    release_witness(&witness, POST_REQUEST.into())
        .await
        .unwrap();
    assert!(collect(&selection, &cancel).is_err());
    trial.stop().await.unwrap();
}

fn archived_work(payloads: &[EvidencePayload], policy: &RuntimeWitnessPolicy) -> WorkObservation {
    let bytes = &payloads.iter().find(|p| p.id == "c3-work-0").unwrap().bytes;
    let signed: SignedStatement = serde_json::from_slice(bytes).unwrap();
    let statement: Statement<WorkObservation> =
        signed.verify(&policy.pool_key, WORK_DOMAIN).unwrap();
    statement.observation
}

fn bind_settings(plan: &WorkPlan, snapshot: &Snapshot) -> WorkPlan {
    let mut plan = plan.clone();
    plan.settings_digest = super::super::super::c3_work::settings_digest(snapshot);
    plan
}

fn connection_case(
    change: &PreparedChange,
    runtime: &RequestedCase,
    purpose: SourcePurpose,
) -> RequestedCase {
    let (source, route, kind) = match purpose {
        SourcePurpose::Application => (
            "billing-runtime",
            "app-connector",
            FixedObservationCase::NewConnection,
        ),
        SourcePurpose::Recovery => (
            "recovery-runtime",
            "recovery-connector",
            FixedObservationCase::TargetHealth,
        ),
        _ => unreachable!(),
    };
    let address = desired_for_change_v2(&change.policy, None, &[], now())
        .unwrap()
        .into_iter()
        .find(|row| {
            row.address.source.source_id == source
                && row.address.route.id == route
                && row.address.effect == EffectKindV2::NewConnections
        })
        .unwrap()
        .address;
    RequestedCase {
        id: format!("{source}-connection"),
        address,
        kind,
        purpose,
        ..runtime.clone()
    }
}

fn issue_connection(
    ledger: &mut EvidenceStore,
    plan: &WorkPlan,
    id: &str,
    case: &RequestedCase,
) -> IssuedObservation {
    ledger
        .issue_request(
            &ObservationRequestSpec {
                request_id: id.into(),
                operation_id: plan.operation_id.clone(),
                source_id: case.address.source.source_id.clone(),
                cases: vec![case.clone()],
                ttl_seconds: 120,
            },
            now(),
        )
        .unwrap()
}

fn observe_on_worker(config: &Path, job: RecoveryObserverJob) -> RecoveryStatement {
    let program = child_program("recovery-observer", RECOVERY_UID, config);
    let mut child = Command::new(program.executable)
        .args(program.arguments)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    serde_json::to_writer(child.stdin.take().unwrap(), &job).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

#[derive(Serialize, Deserialize)]
struct FixtureConnector {
    upstream: PathBuf,
    config: ConnectorServerConfig,
}

#[derive(Deserialize)]
struct ReplacementJob {
    previous_request_id: String,
    job: WitnessJob,
}

pub(super) async fn worker_entry(role: &str, bytes: &[u8], cancel: &CancellationToken) {
    fn input<T: DeserializeOwned>() -> T {
        serde_json::from_reader(std::io::stdin().lock()).unwrap()
    }
    fn reply(value: &impl Serialize) {
        use std::os::fd::FromRawFd;
        // The fixture launcher passes its stdout as descriptor 3 across setpriv.
        let output = unsafe { fs::File::from_raw_fd(3) };
        serde_json::to_writer(output, value).unwrap();
    }

    match role {
        "app-recovery" => run_app_with_recovery(serde_json::from_slice(bytes).unwrap(), cancel)
            .await
            .unwrap(),
        "connector-postgres" => {
            let fixture: FixtureConnector = serde_json::from_slice(bytes).unwrap();
            run_connector_loopback_postgres(fixture.config, fixture.upstream, cancel)
                .await
                .unwrap();
        }
        "recovery-observer" => reply(
            &observe_recovery(&serde_json::from_slice(bytes).unwrap(), &input(), cancel)
                .await
                .unwrap(),
        ),
        "replacement-prepare" => {
            let input: ReplacementJob = input();
            prepare_replacement_witness(
                &serde_json::from_slice(bytes).unwrap(),
                input.previous_request_id,
                input.job,
            )
            .await
            .unwrap();
        }
        "replacement-witness" => {
            let input: WitnessRelease = input();
            reply(
                &produce_replacement_witness(
                    &serde_json::from_slice(bytes).unwrap(),
                    input.request_id,
                )
                .await
                .unwrap(),
            );
        }
        _ => panic!("invalid test worker role"),
    }
}

struct Postgres {
    bin: PathBuf,
    data: PathBuf,
    socket: PathBuf,
}

impl Postgres {
    fn start(root: &Path, socket: &Path) -> Self {
        let bin = PathBuf::from(std::env::var_os("VDG_C3_TEST_PG_BIN").unwrap());
        assert!(bin.is_absolute());
        let data = directory(root, "pg", CONNECTOR_UID, 0o700);
        let fixture = Self {
            bin,
            data,
            socket: socket.to_owned(),
        };
        fixture
            .command("initdb")
            .arg("-D")
            .arg(&fixture.data)
            .args(["-U", "postgres", "-A", "trust", "-E", "UTF8", "--no-locale"])
            .pipe();
        fixture
            .command("pg_ctl")
            .arg("-D")
            .arg(&fixture.data)
            .arg("-l")
            .arg(fixture.data.join("server.log"))
            .arg("-o")
            .arg(format!(
                "-c listen_addresses= -c unix_socket_permissions=0660 -k {}",
                fixture.socket.display()
            ))
            .args(["-w", "-t", "10", "start"])
            .pipe();
        fixture.sql_in("postgres", "CREATE DATABASE billing");
        fixture.sql(&format!(r#"
            CREATE ROLE "billing-app@vdg-example-000000.iam" LOGIN;
            CREATE ROLE "recovery@vdg-example-000000.iam" LOGIN;
            GRANT pg_read_all_stats TO "recovery@vdg-example-000000.iam";
            CREATE TABLE public.veil_pool_events (
                id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
                work_id text NOT NULL UNIQUE,
                request_nonce text NOT NULL UNIQUE,
                payload text NOT NULL CHECK (payload = 'synthetic')
            );
            GRANT SELECT, INSERT ON public.veil_pool_events TO "billing-app@vdg-example-000000.iam";
            GRANT USAGE ON SEQUENCE public.veil_pool_events_id_seq TO "billing-app@vdg-example-000000.iam";
            GRANT SELECT ON public.veil_pool_events TO "recovery@vdg-example-000000.iam";
            INSERT INTO public.veil_pool_events(work_id,payload,request_nonce)
            VALUES('veil-target-marker','synthetic','{TARGET_MARKER}');
        "#));
        fixture
    }

    fn command(&self, name: &str) -> Command {
        let mut command = Command::new(self.bin.join(name));
        command.env_clear().uid(CONNECTOR_UID).gid(GID);
        command
    }

    fn sql(&self, sql: &str) -> String {
        self.sql_in("billing", sql)
    }

    fn sql_in(&self, database: &str, sql: &str) -> String {
        let mut child = self
            .command("psql")
            .args(["-XqAt", "-v", "ON_ERROR_STOP=1", "-U", "postgres", "-h"])
            .arg(&self.socket)
            .args(["-d", database])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(sql.as_bytes())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap().trim().into()
    }

    fn app_backend(&self) -> u32 {
        self.sql("SELECT coalesce((SELECT pid FROM pg_stat_activity WHERE             usename='billing-app@vdg-example-000000.iam' AND application_name LIKE 'vdg-%'),0)")
            .parse().unwrap()
    }
}

impl Drop for Postgres {
    fn drop(&mut self) {
        let _ = self
            .command("pg_ctl")
            .arg("-D")
            .arg(&self.data)
            .args(["-w", "-t", "10", "-m", "immediate", "stop"])
            .output();
    }
}

trait AssertSuccess {
    fn pipe(&mut self);
}

impl AssertSuccess for Command {
    fn pipe(&mut self) {
        let output = self.output().unwrap();
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
