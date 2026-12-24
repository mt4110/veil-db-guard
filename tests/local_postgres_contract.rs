#[cfg(unix)]
#[test]
fn local_adapter_cli_help_never_contacts_docker() {
    let result = std::process::Command::new(env!("CARGO_BIN_EXE_veil-db-guard"))
        .args(["guard", "local-postgres", "--", "apply", "--help"])
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(String::from_utf8_lossy(&result.stdout).contains("--approval"));
}

#[cfg(unix)]
#[test]
fn local_adapter_rejects_invalid_ssh_host_before_spawning() {
    let result = std::process::Command::new(env!("CARGO_BIN_EXE_veil-db-guard"))
        .args([
            "guard",
            "local-postgres",
            "--ssh=-oProxyCommand=bad",
            "--",
            "status",
            "--root",
            "/tmp/nope",
            "--container",
            "vdg-c3d-test",
            "--operation",
            "op1",
        ])
        .output()
        .unwrap();
    assert!(!result.status.success());
}

#[cfg(unix)]
#[test]
fn local_adapter_probe_silent_listener_reports_unknown() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let result = std::process::Command::new(env!("CARGO_BIN_EXE_veil-db-guard"))
        .args([
            "guard",
            "local-postgres",
            "--",
            "probe",
            "--port",
            &port.to_string(),
            "--timeout-ms",
            "150",
        ])
        .output()
        .unwrap();
    assert!(result.status.success());
    let body: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(body["state"], "Unknown");
}
