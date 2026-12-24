//! The ordinary product command must fail closed without local archive trust.
use std::process::Command;
#[test]
fn local_hba_missing_archive_is_unknown_and_never_creates_a_ledger() {
    let dir = tempfile::tempdir().unwrap();
    let ledger = dir.path().join("operations.sqlite");
    let output = Command::new(env!("CARGO_BIN_EXE_veil-db-guard"))
        .args(["guard", "c3-work-report", "--product", "--local-hba-trust"])
        .arg(dir.path().join("missing.json"))
        .arg("--archive")
        .arg(dir.path())
        .arg("--ledger")
        .arg(&ledger)
        .env("PATH", dir.path())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3));
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["verdict"], "Unknown");
    assert_eq!(value["reason"], "LOCAL_HBA_TRUST_MISSING");
    assert_eq!(value["native_dispatch_available"], false);
    assert!(!ledger.exists());
}
#[test]
fn local_hba_cannot_be_mixed_with_a_gce_collector_or_used_without_product() {
    for extra in [vec!["--product", "--collector-config", "gce.json"], vec![]] {
        let output = Command::new(env!("CARGO_BIN_EXE_veil-db-guard"))
            .args([
                "guard",
                "c3-work-report",
                "--local-hba-trust",
                "trust.json",
                "--archive",
                "archive",
                "--ledger",
                "ledger",
            ])
            .args(extra)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
    }
}
