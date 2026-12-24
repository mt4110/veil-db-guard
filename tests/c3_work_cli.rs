//! Offline reporting cannot obtain authority from a declared verdict.
use serde_json::json;
use veil_db_guard::{
    adapters::source::gce_host::{CollectorConfig, LinuxHostContext},
    core::c3_work::{WorkPlan, WorkSlot},
};
#[test]
fn missing_admissions_report_unknown_without_creating_ledger_or_using_native_tools() {
    let dir = tempfile::tempdir().unwrap();
    let ledger = dir.path().join("missing.sqlite");
    let plan_path = dir.path().join("plan.json");
    let config_path = dir.path().join("collector.json");
    let now = veil_db_guard::domain::now();
    let plan = WorkPlan {
        operation_id: "operation".into(),
        change_hash: "a".repeat(64),
        target_native_id: "projects/test/instances/pg".into(),
        target_generation: "b".repeat(64),
        settings_digest: "c".repeat(64),
        app_source: "app".into(),
        recovery_source: "recovery".into(),
        workload_digest: "d".repeat(64),
        started_at: now,
        finished_at: now,
        max_gap_seconds: 5,
        slots: vec![WorkSlot {
            id: "work".into(),
            not_before: now,
            deadline: now,
        }],
        runtime_requests: vec!["runtime".into()],
        app_connection_request: "app-new".into(),
        recovery_connection_request: "recovery-new".into(),
    };
    let config = CollectorConfig {
        schema_version: 1,
        registration_id: "app-registration".into(),
        context: LinuxHostContext {
            uid: 0,
            effective_uid: 0,
            network_namespace: "net:[1]".into(),
            mount_namespace: "mnt:[2]".into(),
            user_namespace: "user:[3]".into(),
            boot_id_digest: "e".repeat(64),
            cgroup_class: "test".into(),
            route_v4_digest: "e".repeat(64),
            route_v6_digest: "e".repeat(64),
            interfaces_digest: "e".repeat(64),
            rules_v4_digest: "e".repeat(64),
            rules_v6_digest: "e".repeat(64),
        },
        endpoints: vec![],
        postgres: None,
        route_denial: None,
        kernel_origin: None,
        runtime: None,
        runtime_unix: vec![],
        c3_direct: None,
    };
    std::fs::write(&plan_path, serde_json::to_vec(&plan).unwrap()).unwrap();
    std::fs::write(&config_path, serde_json::to_vec(&config).unwrap()).unwrap();
    let run = || {
        std::process::Command::new(env!("CARGO_BIN_EXE_veil-db-guard"))
            .args([
                "guard",
                "c3-work-report",
                "--ledger",
                ledger.to_str().unwrap(),
                "--archive",
                dir.path().to_str().unwrap(),
                "--plan",
                plan_path.to_str().unwrap(),
                "--collector-config",
                config_path.to_str().unwrap(),
            ])
            .env("PATH", dir.path())
            .output()
            .unwrap()
    };
    let output = run();
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["verdict"], "Unknown");
    assert_eq!(report["native_dispatch_available"], false);
    assert!(!ledger.exists());
    let mut declared = serde_json::to_value(&plan).unwrap();
    declared["verdict"] = json!("Pass");
    std::fs::write(&plan_path, serde_json::to_vec(&declared).unwrap()).unwrap();
    let forged = run();
    assert_eq!(forged.status.code(), Some(2));
    assert!(!ledger.exists());
}
