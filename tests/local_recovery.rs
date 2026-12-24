#![cfg(unix)]
use std::{path::PathBuf, time::Duration};
use tokio_util::sync::CancellationToken;
use veil_db_guard::{
    binding::{
        local_app::{LocalPoolApp, recovery::RecoveryRequest},
        runtime::LocalConnectionBundle,
    },
    core::{
        c3_work::{WorkOutcome, WorkVerdict},
        local_recovery::*,
    },
};
#[test]
fn control_json_cannot_import_a_capture_or_claim_a_verdict() {
    let forged = serde_json::json!({"command":"resolve","plan_id":"p","work_id":"w","approval_id":"a","capture_id":"c","committed":true});
    assert!(serde_json::from_value::<RecoveryRequest>(forged).is_err());
}
async fn wait_until(time: u64) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs_f64();
    tokio::time::sleep(Duration::from_secs_f64((time as f64 - now + 0.02).max(0.0))).await;
}
async fn connect(
    user: &str,
) -> (
    tokio_postgres::Client,
    tokio::task::JoinHandle<Result<(), tokio_postgres::Error>>,
) {
    let socket = PathBuf::from(std::env::var_os("VEIL_LOCAL_POOL_SOCKET").unwrap());
    let port: u16 = std::env::var("VEIL_LOCAL_POOL_PORT")
        .unwrap()
        .parse()
        .unwrap();
    let (c, task) = tokio_postgres::Config::new()
        .host_path(socket)
        .port(port)
        .dbname("postgres")
        .user(user)
        .connect(tokio_postgres::NoTls)
        .await
        .unwrap();
    (c, tokio::spawn(task))
}
async fn run_scenario(name: &str, normal_failure: bool, foreign_row: bool, close: Option<String>) {
    let hp = close.is_some();
    let socket = PathBuf::from(std::env::var_os("VEIL_LOCAL_POOL_SOCKET").unwrap());
    let journals = PathBuf::from(std::env::var_os("VEIL_LOCAL_POOL_JOURNAL_DIR").unwrap());
    let generation = std::env::var("VEIL_LOCAL_POOL_GENERATION").unwrap();
    let port: u16 = std::env::var("VEIL_LOCAL_POOL_PORT")
        .unwrap()
        .parse()
        .unwrap();
    let bundle =
        LocalConnectionBundle::new("postgres".into(), "veil_app".into(), generation.clone(), 1)
            .unwrap()
            .with_port(port)
            .unwrap();
    let cancel = CancellationToken::new();
    let journal = journals.join(format!("{name}.sqlite"));
    let app = LocalPoolApp::open(bundle, &socket, 1, &journal, &cancel)
        .await
        .unwrap();
    let target = app
        .inspect_recovery_target("veil_recovery", &cancel)
        .await
        .unwrap();
    let backend = app.pool().checkout().unwrap().backend_ref().unwrap();
    let now = veil_db_guard::domain::now();
    let start = now + 1;
    let before = format!("{name}-before");
    let fault = format!("{name}-fault");
    let after = format!("{name}-after");
    let p = RecoveryPlan {
        contract: CONTRACT.into(),
        id: name.into(),
        journal_id: app.recovery_journal_id().into(),
        app_instance_id: app.recovery_runtime_id().into(),
        scope_digest: app.pool().bundle().unwrap().scope_digest(),
        source_id: "local-recovery-test".into(),
        target_generation: generation,
        system_identifier: target.system_identifier,
        database: "postgres".into(),
        app_identity: "veil_app".into(),
        recovery_identity: "veil_recovery".into(),
        port,
        close_operation_id: close.unwrap_or_else(|| "test-closed-hba-state".into()),
        hba_digest: target.hba_digest,
        backend: backend.clone(),
        pool_generation: 1,
        replacement_generation: 2,
        created_at: now,
        expires_at: start + 25,
        recovery_seconds: 15,
        windows: vec![
            Window {
                stage: Stage::NormalBefore,
                started_at: start,
                finished_at: start + 2,
                work_ids: vec![before.clone()],
            },
            Window {
                stage: Stage::Fault,
                started_at: start + 2,
                finished_at: start + 7,
                work_ids: vec![fault.clone()],
            },
            Window {
                stage: Stage::NormalAfter,
                started_at: start + 7,
                finished_at: start + 9,
                work_ids: vec![after.clone()],
            },
        ],
    };
    app.register_recovery(&p).unwrap();
    app.capture_recovery_baseline(name, "baseline", &cancel)
        .await
        .unwrap();
    let grant = app
        .approve_recovery(
            name,
            "fault-approval",
            Purpose::FaultRecord,
            "operator",
            p.expires_at,
        )
        .unwrap();
    let again = app
        .approve_recovery(
            name,
            "fault-approval",
            Purpose::FaultRecord,
            "operator",
            p.expires_at + 60,
        )
        .unwrap();
    assert_eq!(grant.expires_at, again.expires_at);
    assert!(
        app.approve_recovery(
            name,
            "fault-approval",
            Purpose::Resume,
            "operator",
            p.expires_at
        )
        .is_err()
    );
    wait_until(start).await;
    assert_eq!(
        app.run(&before, Duration::from_secs(2), &cancel)
            .await
            .unwrap()
            .attempt
            .outcome,
        WorkOutcome::Succeeded
    );
    if normal_failure {
        assert_eq!(
            app.run("preexisting", Duration::from_secs(2), &cancel)
                .await
                .unwrap()
                .attempt
                .outcome,
            WorkOutcome::Failed
        );
    }
    wait_until(start + 2).await;
    app.arm_recovery_fault(name, "fault-approval").unwrap();
    assert!(app.arm_recovery_fault(name, "fault-approval").is_err());
    let (admin, admin_task) = connect("postgres").await;
    if foreign_row {
        admin.execute("INSERT INTO public.veil_pool_events(work_id,payload,request_nonce) VALUES($1,'synthetic',repeat('c',64))",&[&fault]).await.unwrap();
    }
    admin
        .batch_execute("SELECT pg_advisory_lock(4242)")
        .await
        .unwrap();
    let raw = app
        .run(&fault, Duration::from_millis(50), &cancel)
        .await
        .unwrap();
    assert_eq!(raw.attempt.outcome, WorkOutcome::TimedOut);
    app.approve_recovery(
        name,
        "resolve-absent",
        Purpose::Resolve,
        "operator",
        p.expires_at,
    )
    .unwrap();
    assert_eq!(
        app.resolve_recovery_work(name, &fault, "resolve-absent", "absent", &cancel)
            .await
            .unwrap(),
        "Unknown"
    );
    admin
        .batch_execute("SELECT pg_advisory_unlock(4242)")
        .await
        .unwrap();
    // Query only: wait for the original INSERT to finish, never resend it.
    for _ in 0..50 {
        let n: i64 = admin
            .query_one(
                "SELECT count(*) FROM public.veil_pool_events WHERE work_id=$1",
                &[&fault],
            )
            .await
            .unwrap()
            .get(0);
        if n == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let committed: i64 = admin
        .query_one(
            "SELECT count(*) FROM public.veil_pool_events WHERE work_id=$1",
            &[&fault],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(
        committed, 1,
        "fixture must reach a real commit, not just a completed Parse"
    );
    if !hp {
        admin
            .batch_execute("REVOKE pg_read_all_stats FROM veil_recovery")
            .await
            .unwrap();
        app.approve_recovery(
            name,
            "resolve-incomplete-catalog",
            Purpose::Resolve,
            "operator",
            p.expires_at,
        )
        .unwrap();
        assert!(
            app.resolve_recovery_work(
                name,
                &fault,
                "resolve-incomplete-catalog",
                "incomplete-catalog",
                &cancel
            )
            .await
            .is_err()
        );
        assert!(
            app.run("catalog-incomplete-next", Duration::from_secs(1), &cancel)
                .await
                .is_err()
        );
        admin
            .batch_execute("GRANT pg_read_all_stats TO veil_recovery")
            .await
            .unwrap();
    }
    app.approve_recovery(
        name,
        "resolve-alive",
        Purpose::Resolve,
        "operator",
        p.expires_at,
    )
    .unwrap();
    assert_eq!(
        app.resolve_recovery_work(name, &fault, "resolve-alive", "alive", &cancel)
            .await
            .unwrap(),
        "Unknown"
    );
    assert!(
        app.run("unapproved-next", Duration::from_secs(1), &cancel)
            .await
            .is_err()
    );
    assert!(
        app.resume_recovery_pool(name, "fault-approval", "invalid-resume", &cancel)
            .await
            .is_err()
    );
    if hp {
        let current = app
            .inspect_recovery_target("veil_recovery", &cancel)
            .await
            .unwrap();
        assert_eq!(current.hba_digest, p.hba_digest);
        assert_eq!(current.system_identifier, p.system_identifier);
        assert_eq!(current.port, p.port);
        let direct = tokio::time::timeout(
            Duration::from_secs(2),
            tokio_postgres::Config::new()
                .host("127.0.0.1")
                .port(p.port)
                .dbname(&p.database)
                .user(&p.app_identity)
                .connect(tokio_postgres::NoTls),
        )
        .await;
        let Ok(Err(error)) = direct else {
            panic!("direct route unconfirmed; fault left unexecuted");
        };
        let denial = error.as_db_error().expect("database denial required");
        assert_eq!(denial.code().code(), "28000");
        assert_eq!(
            denial.message(),
            "pg_hba.conf rejects connection for host \"127.0.0.1\", user \"veil_app\", database \"postgres\", no encryption"
        );
        assert!(veil_db_guard::domain::now() < p.windows[1].finished_at);
        println!(
            "{}",
            serde_json::json!({"fault_dispatch":"attempting_once","plan":p,"direct_sqlstate":denial.code().code(),"direct_message":denial.message()})
        );
    }
    // Dispatch exactly once to the backend opened by this app. A lost result
    // leaves the armed journal in place without a second termination attempt.
    let pid = i32::try_from(backend.pid).unwrap();
    let killed = tokio::time::timeout(
        Duration::from_secs(2),
        admin.query_opt(
            "SELECT pg_terminate_backend(pid, 1000) FROM pg_stat_activity
         WHERE pid=$1 AND ((extract(epoch FROM backend_start)*1000000)::bigint)=$2
           AND application_name=$3 AND usename::text=$4 AND datname::text=$5
           AND backend_type='client backend' AND client_addr IS NULL
           AND current_database()::text=$5 AND NOT pg_is_in_recovery()
           AND (SELECT system_identifier::text FROM pg_control_system())=$6",
            &[
                &pid,
                &backend.started_at_micros,
                &backend.marker,
                &p.app_identity,
                &p.database,
                &p.system_identifier,
            ],
        ),
    )
    .await
    .expect("termination outcome unknown")
    .expect("termination outcome unknown")
    .is_some_and(|row| row.get::<_, bool>(0));
    assert!(killed);
    if hp {
        println!(
            "{}",
            serde_json::json!({"fault_dispatch":"backend_exit_confirmed","pid":pid})
        );
    }
    app.approve_recovery(
        name,
        "resolve-committed",
        Purpose::Resolve,
        "operator",
        p.expires_at,
    )
    .unwrap();
    let resolution = app
        .resolve_recovery_work(name, &fault, "resolve-committed", "committed", &cancel)
        .await
        .unwrap();
    if foreign_row {
        assert_eq!(resolution, "Unknown");
        assert!(
            app.approve_recovery(
                name,
                "bad-resume",
                Purpose::Resume,
                "operator",
                p.expires_at
            )
            .is_err()
        );
        assert!(
            app.run(&fault, Duration::from_secs(1), &cancel)
                .await
                .is_err()
        );
        assert!(
            app.run("foreign-after", Duration::from_secs(1), &cancel)
                .await
                .is_err()
        );
        let report = app.recovery_status(name).unwrap();
        assert_eq!(report.verdict, WorkVerdict::Unknown);
        println!(
            "{}",
            serde_json::json!({"scenario":name,"report":report,"resolution":resolution,"foreign_nonce_not_accepted":true,"hp_ubuntu":false})
        );
        drop(app);
        drop(admin);
        admin_task.abort();
        return;
    }
    assert_eq!(resolution, "CommittedConfirmed");
    assert!(
        app.resolve_recovery_work(name, &fault, "resolve-committed", "replayed", &cancel)
            .await
            .is_err()
    );
    assert!(
        app.run(&after, Duration::from_secs(1), &cancel)
            .await
            .is_err()
    );
    app.approve_recovery(
        name,
        "resume-approved",
        Purpose::Resume,
        "operator",
        p.expires_at,
    )
    .unwrap();
    app.resume_recovery_pool(name, "resume-approved", "resumed", &cancel)
        .await
        .unwrap();
    assert_eq!(app.pool().bundle().unwrap().generation(), 2);
    assert!(
        app.resume_recovery_pool(name, "resume-approved", "resend", &cancel)
            .await
            .is_err()
    );
    wait_until(start + 7).await;
    assert_eq!(
        app.run(&after, Duration::from_secs(2), &cancel)
            .await
            .unwrap()
            .attempt
            .outcome,
        WorkOutcome::Succeeded
    );
    app.approve_recovery(
        name,
        "admit-approved",
        Purpose::Admit,
        "operator",
        p.expires_at,
    )
    .unwrap();
    wait_until(start + 9).await;
    let changed_hba = if normal_failure {
        let path: String = admin.query_one("SHOW hba_file", &[]).await.unwrap().get(0);
        let old = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, format!("{old}host all all 127.0.0.2/32 reject\n")).unwrap();
        Some((path, old))
    } else {
        None
    };
    let report = app
        .admit_recovery_training(name, "admit-approved", "post", &cancel)
        .await
        .unwrap();
    assert_eq!(
        report.verdict,
        if normal_failure {
            WorkVerdict::Fail
        } else {
            WorkVerdict::Pass
        },
        "{}",
        format_args!(
            "normal={:?} reasons={:?}",
            report.normal_verdict, report.reasons
        )
    );
    if let Some((path, old)) = changed_hba {
        std::fs::write(path, old).unwrap();
        assert!(report.reasons.contains(&"protection_not_confirmed".into()));
    }
    assert!(report.admission_recorded);
    assert_eq!(report.fault_original_outcomes[0].1, WorkOutcome::TimedOut);
    if normal_failure {
        assert!(report.normal_failed.iter().any(|id| id == "preexisting"));
    }
    assert!(
        app.admit_recovery_training(name, "admit-approved", "repeat", &cancel)
            .await
            .is_err()
    );
    let db = rusqlite::Connection::open(&journal).unwrap();
    let original: String = db
        .query_row("SELECT outcome FROM attempts WHERE id=?", [&fault], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(original, "Unknown");
    let count: i64 = admin
        .query_one(
            "SELECT count(*) FROM public.veil_pool_events WHERE work_id=$1",
            &[&fault],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(count, 1);
    println!(
        "{}",
        serde_json::json!({"scenario":name,"report":report,"original_outcome":original,"original_insert_count":count,"hp_ubuntu":hp})
    );
    let status = app.recovery_status(name).unwrap();
    assert_eq!(status.verdict, report.verdict);
    assert!(status.admission_recorded);
    drop(app);
    // A new app instance may read historical admission, but cannot resend the
    // old pool recovery or claim that its freshly opened pool is that action.
    let bundle = LocalConnectionBundle::new(
        "postgres".into(),
        "veil_app".into(),
        p.target_generation.clone(),
        2,
    )
    .unwrap()
    .with_port(port)
    .unwrap();
    let reopened = LocalPoolApp::open(bundle, &socket, 1, &journal, &cancel)
        .await
        .unwrap();
    assert_eq!(
        reopened.recovery_status(name).unwrap().verdict,
        report.verdict
    );
    assert!(
        reopened
            .resume_recovery_pool(name, "resume-approved", "new-process", &cancel)
            .await
            .is_err()
    );
    drop(reopened);
    drop(admin);
    admin_task.abort();
}
#[tokio::test]
#[ignore = "explicit private PostgreSQL with loopback TCP HBA reject; not hp-ubuntu"]
async fn real_recovery_training_committed_unknown_and_normal_failure_preservation() {
    run_scenario("training-pass", false, false, None).await;
    run_scenario("training-fail", true, false, None).await;
    run_scenario("training-foreign", false, true, None).await;
}

#[tokio::test]
#[ignore = "run only through the dedicated hp-ubuntu placement gate"]
async fn hp_ubuntu_closed_pool_recovery() {
    let close = std::env::var("VEIL_LOCAL_POOL_CLOSE_OPERATION").unwrap();
    let run = std::env::var("VEIL_LOCAL_POOL_TRAINING_ID").unwrap();
    assert!(!close.is_empty());
    assert!(run.starts_with("c3d4-"));
    run_scenario(&run, false, false, Some(close)).await;
}
