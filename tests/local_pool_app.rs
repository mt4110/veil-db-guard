#![cfg(unix)]
use std::{path::PathBuf, time::Duration};
use tokio_util::sync::CancellationToken;
use veil_db_guard::{
    binding::{
        local_app::LocalPoolApp,
        runtime::{LocalConnectionBundle, LocalSessionPool, inspect_session_from_recovery},
    },
    core::c3_work::WorkOutcome,
};

#[test]
fn local_bundle_rejects_invalid_scope_and_has_a_distinct_domain() {
    assert!(
        LocalConnectionBundle::new("postgres".into(), "veil_app".into(), "unknown".into(), 1)
            .is_err()
    );
    assert!(
        LocalConnectionBundle::new("postgres".into(), "veil_app".into(), "a".repeat(64), 0)
            .is_err()
    );
    let a = LocalConnectionBundle::new("postgres".into(), "veil_app".into(), "a".repeat(64), 1)
        .unwrap();
    let b = LocalConnectionBundle::new("postgres".into(), "veil_app".into(), "a".repeat(64), 2)
        .unwrap();
    assert_ne!(a.digest(), b.digest());
    assert_eq!(a.scope_digest(), b.scope_digest());
}

#[tokio::test]
async fn unrelated_sqlite_is_rejected_without_schema_changes_or_connecting() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let journal = dir.path().join("unrelated.sqlite");
    let db = rusqlite::Connection::open(&journal).unwrap();
    db.execute_batch("CREATE TABLE unrelated(value TEXT);")
        .unwrap();
    std::fs::set_permissions(&journal, std::fs::Permissions::from_mode(0o600)).unwrap();
    let bundle =
        LocalConnectionBundle::new("postgres".into(), "veil_app".into(), "a".repeat(64), 1)
            .unwrap();
    assert!(matches!(
        LocalPoolApp::open(
            bundle,
            &dir.path().join("no-socket"),
            1,
            &journal,
            &CancellationToken::new()
        )
        .await,
        Err(veil_db_guard::binding::BindingError::Invalid)
    ));
    let names: String = db
        .query_row(
            "SELECT group_concat(name) FROM sqlite_master WHERE type='table'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(names, "unrelated");
}

#[tokio::test]
#[ignore = "explicit dedicated Unix PostgreSQL lab only; requires VEIL_LOCAL_POOL_SOCKET and VEIL_LOCAL_POOL_JOURNAL_DIR"]
async fn real_postgres_pool_work_outcomes_no_replay_and_independent_session_inspection() {
    let socket = PathBuf::from(std::env::var_os("VEIL_LOCAL_POOL_SOCKET").unwrap());
    let journals = PathBuf::from(std::env::var_os("VEIL_LOCAL_POOL_JOURNAL_DIR").unwrap());
    let generation = std::env::var("VEIL_LOCAL_POOL_GENERATION").unwrap();
    let bundle = |n| {
        LocalConnectionBundle::new("postgres".into(), "veil_app".into(), generation.clone(), n)
            .unwrap()
    };
    let cancel = CancellationToken::new();
    let (recovery, connection) = tokio_postgres::Config::new()
        .host_path(&socket)
        .user("veil_recovery")
        .dbname("postgres")
        .connect(tokio_postgres::NoTls)
        .await
        .unwrap();
    let recovery_task = tokio::spawn(connection);
    let pool = LocalSessionPool::open(bundle(1), &socket, 2, &cancel)
        .await
        .unwrap();
    let lease = pool.checkout().unwrap();
    let other = pool.checkout().unwrap();
    assert!(pool.checkout().is_err());
    let pid: i32 = lease
        .client()
        .query_one("SELECT pg_backend_pid()", &[])
        .await
        .unwrap()
        .get(0);
    let other_pid: i32 = other
        .client()
        .query_one("SELECT pg_backend_pid()", &[])
        .await
        .unwrap()
        .get(0);
    assert_ne!(pid, other_pid);
    let independent = inspect_session_from_recovery(&recovery, "veil_recovery", &lease, &cancel)
        .await
        .unwrap();
    assert_eq!(
        serde_json::to_value(independent).unwrap()["backend_pid"],
        pid
    );
    pool.switch(1, bundle(2), &socket, &cancel).await.unwrap();
    assert!(pool.switch(1, bundle(3), &socket, &cancel).await.is_err());
    let wrong = LocalConnectionBundle::new("postgres".into(), "veil_app".into(), "f".repeat(64), 3)
        .unwrap();
    assert!(pool.switch(2, wrong, &socket, &cancel).await.is_err());
    let next = pool.checkout().unwrap();
    assert_eq!(next.generation(), 2);
    assert_eq!(lease.generation(), 1);
    assert_eq!(
        lease
            .client()
            .query_one("SELECT 1::int", &[])
            .await
            .unwrap()
            .get::<_, i32>(0),
        1
    );
    drop((lease, other, next, pool));
    let journal = journals.join("work.sqlite");
    let app = LocalPoolApp::open(bundle(1), &socket, 2, &journal, &cancel)
        .await
        .unwrap();
    let good = app
        .run("normal-1", Duration::from_secs(2), &cancel)
        .await
        .unwrap();
    assert_eq!(good.attempt.outcome, WorkOutcome::Succeeded);
    assert!(good.checkout.is_some());
    assert_eq!(good.capture_record()["pid"], good.backend_pid.unwrap());
    assert!(
        app.run("normal-1", Duration::from_secs(2), &cancel)
            .await
            .is_err()
    );
    let duplicate = app
        .run("preexisting", Duration::from_secs(2), &cancel)
        .await
        .unwrap();
    assert_eq!(duplicate.attempt.outcome, WorkOutcome::Failed);
    assert_eq!(duplicate.sqlstate.as_deref(), Some("23505"));
    assert_eq!(duplicate.capture_record()["kind"], "sql_error");
    // Only this dedicated test database is affected. Response loss may leave an
    // INSERT committed; its ID must NEVER be automatically re-executed.
    let (admin, connection) = tokio_postgres::Config::new()
        .host_path(&socket)
        .user("postgres")
        .dbname("postgres")
        .connect(tokio_postgres::NoTls)
        .await
        .unwrap();
    let admin_task = tokio::spawn(connection);
    admin
        .batch_execute("BEGIN; LOCK public.veil_pool_events IN ACCESS EXCLUSIVE MODE")
        .await
        .unwrap();
    let unknown = app
        .run("uncertain-1", Duration::from_millis(50), &cancel)
        .await
        .unwrap();
    assert_eq!(unknown.attempt.outcome, WorkOutcome::TimedOut);
    assert_eq!(unknown.kind, "timeout");
    assert!(
        app.run("different-id", Duration::from_secs(2), &cancel)
            .await
            .is_err()
    );
    admin.batch_execute("COMMIT").await.unwrap();
    drop(app);
    let restarted = LocalPoolApp::open(bundle(2), &socket, 2, &journal, &cancel)
        .await
        .unwrap();
    assert!(
        restarted
            .run("uncertain-1", Duration::from_secs(2), &cancel)
            .await
            .is_err()
    );
    assert!(
        restarted
            .run("after-restart", Duration::from_secs(2), &cancel)
            .await
            .is_err()
    );
    let rows: i64 = admin
        .query_one(
            "SELECT count(*) FROM public.veil_pool_events WHERE work_id='normal-1'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(rows, 1);
    let no_new:i64=admin.query_one("SELECT count(*) FROM public.veil_pool_events WHERE work_id IN ('different-id','after-restart')",&[]).await.unwrap().get(0);
    assert_eq!(no_new, 0);
    let cancelled = LocalPoolApp::open(
        bundle(1),
        &socket,
        1,
        &journals.join("cancelled.sqlite"),
        &cancel,
    )
    .await
    .unwrap();
    let token = CancellationToken::new();
    token.cancel();
    assert_eq!(
        cancelled
            .run("cancelled-1", Duration::from_secs(1), &token)
            .await
            .unwrap()
            .attempt
            .outcome,
        WorkOutcome::Cancelled
    );
    let no_cancel: i64 = admin
        .query_one(
            "SELECT count(*) FROM public.veil_pool_events WHERE work_id='cancelled-1'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(no_cancel, 0);
    println!(
        "{}",
        serde_json::json!({"scope":"dedicated local PostgreSQL Unix pool integration; not HBA recovery acceptance","pool_capacity":2,"same_checkout_independently_observed":true,"pool_generation_cas":true,"sql_failure":"23505","timeout":"Unknown","uncertain_work_replay":false,"restart_replay":false,"success":good})
    );
    drop((restarted, cancelled, recovery, admin));
    recovery_task.abort();
    admin_task.abort();
}
