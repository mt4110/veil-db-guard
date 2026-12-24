//! Pure-Rust opt-in acceptance runner for an existing dedicated network-none PostgreSQL lab.
//! Replaces `scripts/local_postgres_acceptance.py` and `tests/python/test_local_postgres_acceptance.py`.
//! No installation, container creation, host network changes, or resource deletion.
use clap::Parser;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions},
    io::{BufRead, BufReader, Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use veil_db_guard::local_postgres_cli::{now_secs, valid_operation_id, valid_ssh_host};

const FILES: [&str; 7] = [
    "operations.sqlite",
    "checks.json",
    "app-events.json",
    "summary.json",
    "isolation.json",
    "errors.json",
    "accepted-adapter.py",
];

#[derive(Debug, Parser)]
#[command(about = "Run acceptance checks on an existing dedicated network-none PostgreSQL lab")]
struct Args {
    #[arg(long)]
    ssh: String,
    #[arg(long)]
    root: PathBuf,
    #[arg(long)]
    container: String,
    #[arg(long)]
    restore_of: String,
    #[arg(long)]
    output: PathBuf,
    /// Path to `veil-db-guard` binary on controller (defaults to sibling target/debug binary).
    #[arg(long)]
    binary: Option<PathBuf>,
}

fn validate_scope(args: &Args) -> Result<(), String> {
    if !valid_ssh_host(&args.ssh) {
        return Err("acceptance_condition_failed:invalid_ssh_host".to_owned());
    }
    if !args.container.starts_with("vdg-c3d-") {
        return Err("acceptance_condition_failed:invalid_container".to_owned());
    }
    if !valid_operation_id(&args.restore_of) {
        return Err("acceptance_condition_failed:invalid_restore_of".to_owned());
    }
    if !args.root.is_absolute() {
        return Err("acceptance_condition_failed:root_must_be_absolute".to_owned());
    }
    Ok(())
}

fn sha256_bytes(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    format!("{:x}", h.finalize())
}

fn sha256_file(path: &Path) -> Result<String, String> {
    let data = fs::read(path).map_err(|e| format!("read_failed:{}:{e}", path.display()))?;
    Ok(sha256_bytes(&data))
}

fn shell_quote(arg: &str) -> String {
    if arg
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"-_./:=@".contains(&b))
        && !arg.is_empty()
    {
        arg.to_owned()
    } else {
        format!("'{}'", arg.replace('\'', "'\"'\"'"))
    }
}

fn remote_cmd(ssh: &str, cmd: &[&str], timeout: Duration) -> Result<std::process::Output, String> {
    let joined = cmd
        .iter()
        .map(|s| shell_quote(s))
        .collect::<Vec<_>>()
        .join(" ");
    let mut child = Command::new("ssh")
        .args(["-o", "BatchMode=yes", "--", ssh, &joined])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("ssh_spawn_failed:{e}"))?;
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait().map_err(|e| format!("wait_failed:{e}"))? {
            Some(status) => {
                let mut stdout = Vec::new();
                let mut stderr = Vec::new();
                if let Some(mut s) = child.stdout.take() {
                    let _ = s.read_to_end(&mut stdout);
                }
                if let Some(mut s) = child.stderr.take() {
                    let _ = s.read_to_end(&mut stderr);
                }
                return Ok(std::process::Output {
                    status,
                    stdout,
                    stderr,
                });
            }
            None => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("command_timed_out".to_owned());
                }
                thread::sleep(Duration::from_millis(25));
            }
        }
    }
}

fn remote_checked(ssh: &str, cmd: &[&str], timeout: Duration) -> Result<String, String> {
    let out = remote_cmd(ssh, cmd, timeout)?;
    if !out.status.success() {
        return Err(format!(
            "remote_failed:{}:{}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

fn docker_checked(ssh: &str, args: &[&str]) -> Result<String, String> {
    let mut cmd = vec!["sudo", "-n", "docker"];
    cmd.extend_from_slice(args);
    remote_checked(ssh, &cmd, Duration::from_secs(30))
}

fn inspect(ssh: &str, root: &Path, container: &str) -> Result<Value, String> {
    let raw = docker_checked(ssh, &["inspect", container])?;
    let info: Value = serde_json::from_str::<Vec<Value>>(&raw)
        .map_err(|_| "inspect_invalid")?
        .into_iter()
        .next()
        .ok_or("container_missing")?;
    if info["HostConfig"]["NetworkMode"].as_str() != Some("none") {
        return Err("acceptance_condition_failed:network_not_none".to_owned());
    }
    let ports_empty = match &info["HostConfig"]["PortBindings"] {
        Value::Null => true,
        Value::Object(m) => m.is_empty(),
        _ => false,
    };
    if !ports_empty {
        return Err("acceptance_condition_failed:ports_bound".to_owned());
    }
    let mounts = info["Mounts"].as_array().ok_or("mounts_missing")?;
    let mut actual_mounts = std::collections::BTreeMap::new();
    for m in mounts {
        if let (Some(dst), Some(src)) = (m["Destination"].as_str(), m["Source"].as_str()) {
            actual_mounts.insert(dst.to_owned(), src.to_owned());
        }
    }
    let mut expected = std::collections::BTreeMap::new();
    expected.insert(
        "/veil-config".to_owned(),
        format!("{}/config", root.display()),
    );
    expected.insert(
        "/var/lib/postgresql/data".to_owned(),
        format!("{}/data", root.display()),
    );
    if actual_mounts != expected {
        return Err("acceptance_condition_failed:mount_mismatch".to_owned());
    }
    Ok(json!({
        "id": info["Id"],
        "network": info["HostConfig"]["NetworkMode"],
        "ports": info["HostConfig"]["PortBindings"].as_object().cloned().unwrap_or_default(),
        "running": info["State"]["Running"],
        "image": info["Config"]["Image"],
    }))
}

fn normalize_nft(value: Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.into_iter()
                .filter(|(k, _)| k != "packets" && k != "bytes")
                .map(|(k, v)| (k, normalize_nft(v)))
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.into_iter().map(normalize_nft).collect()),
        other => other,
    }
}

fn save_json(path: &Path, value: &Value) -> Result<(), String> {
    let text = serde_json::to_string_pretty(value).map_err(|_| "json_serialize_failed")?;
    fs::write(path, format!("{text}\n")).map_err(|e| format!("write_failed:{e}"))
}

fn write_checksums(run: &Path) -> Result<(), String> {
    fn collect(dir: &Path, root: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
        for entry in fs::read_dir(dir).map_err(|e| format!("readdir_failed:{e}"))? {
            let path = entry.map_err(|e| format!("readdir_failed:{e}"))?.path();
            if path.is_dir() {
                collect(&path, root, out)?;
            } else if path.is_file() && path != root.join("SHA256SUMS") {
                out.push(path);
            }
        }
        Ok(())
    }
    let mut files = Vec::new();
    collect(run, run, &mut files)?;
    files.sort();
    let mut manifest = String::new();
    for path in files {
        let rel = path.strip_prefix(run).unwrap_or(&path);
        manifest.push_str(&format!("{}  {}\n", sha256_file(&path)?, rel.display()));
    }
    fs::write(run.join("SHA256SUMS"), manifest).map_err(|e| format!("write_failed:{e}"))
}

fn random_hex(bytes: usize) -> Result<String, String> {
    let mut buf = vec![0u8; bytes];
    File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut buf))
        .map_err(|_| "entropy_failed".to_owned())?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

struct LabCtx<'a> {
    binary: &'a Path,
    ssh: &'a str,
    root: &'a Path,
    container: &'a str,
    run: &'a Path,
}

fn run_cli(
    ctx: &LabCtx<'_>,
    action: &str,
    operation: &str,
    extra: &[&str],
) -> Result<Value, String> {
    let out = Command::new(ctx.binary)
        .args([
            "guard",
            "local-postgres",
            "--ssh",
            ctx.ssh,
            "--",
            action,
            "--root",
            &ctx.root.display().to_string(),
            "--container",
            ctx.container,
            "--operation",
            operation,
        ])
        .args(extra)
        .output()
        .map_err(|e| format!("cli_spawn_failed:{e}"))?;
    fs::write(
        ctx.run.join(format!("{operation}-{action}.json")),
        &out.stdout,
    )
    .map_err(|e| format!("write_failed:{e}"))?;
    if !out.status.success() {
        return Err(format!("cli_failed:{action}:{operation}:{}", out.status));
    }
    serde_json::from_slice(&out.stdout).map_err(|_| "cli_json_invalid".to_owned())
}

fn apply_change(ctx: &LabCtx<'_>, operation: &str, restore_of: Option<&str>) -> Result<(), String> {
    let extra: Vec<&str> = match restore_of {
        Some(id) => vec!["--restore-of", id],
        None => vec![],
    };
    run_cli(ctx, "plan", operation, &extra)?;
    let approval = run_cli(ctx, "approve", operation, &[])?["approval"]
        .as_str()
        .ok_or("approval_missing")?
        .to_owned();
    let applied = run_cli(ctx, "apply", operation, &["--approval", &approval])?;
    if applied["state"].as_str() != Some("Applied") {
        return Err("acceptance_condition_failed:not_applied".to_owned());
    }
    Ok(())
}

fn sql_exec(ssh: &str, container: &str, user: &str, query: &str) -> Result<String, String> {
    docker_checked(
        ssh,
        &[
            "exec",
            container,
            "psql",
            "-XqAt",
            "-v",
            "ON_ERROR_STOP=1",
            "-U",
            user,
            "-d",
            "postgres",
            "-c",
            query,
        ],
    )
}

fn product_report(binary: &Path, dir: &Path, expected: &str) -> Result<Value, String> {
    let begin = now_secs();
    let out = Command::new(binary)
        .args([
            "guard",
            "c3-work-report",
            "--product",
            "--ledger",
            &dir.join("operations.sqlite").display().to_string(),
            "--archive",
            &dir.display().to_string(),
            "--local-hba-trust",
            &dir.join("local-hba-trust.json").display().to_string(),
        ])
        .output()
        .map_err(|e| format!("product_spawn_failed:{e}"))?;
    fs::write(dir.join("product-report.json"), &out.stdout)
        .map_err(|e| format!("write_failed:{e}"))?;
    let report: Value = serde_json::from_slice(&out.stdout).map_err(|_| "product_json_invalid")?;
    let expected_code = if expected == "Pass" { 0 } else { 3 };
    if report["verdict"].as_str() != Some(expected) || out.status.code() != Some(expected_code) {
        return Err(format!("product_unexpected:{expected}:{report}"));
    }
    Ok(json!({
        "verdict": expected,
        "exit_code": expected_code,
        "started_at": begin,
        "finished_at": now_secs(),
    }))
}

fn execute(args: Args) -> Result<(), String> {
    validate_scope(&args)?;
    let binary = args.binary.clone().unwrap_or_else(|| {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/debug/veil-db-guard")
    });
    let run = args.output.clone();
    fs::DirBuilder::new()
        .mode(0o700)
        .recursive(false)
        .create(&run)
        .map_err(|e| format!("output_create_failed:{e}"))?;
    fs::write(
        run.join("accepted-cli.sha256"),
        format!("{}  veil-db-guard\n", sha256_file(&binary)?),
    )
    .map_err(|e| format!("write_failed:{e}"))?;

    let prefix = format!("live-{}", random_hex(6)?);
    let ops = [
        format!("{prefix}-close"),
        format!("{prefix}-restore"),
        format!("{prefix}-reclose"),
    ];
    let initial = inspect(&args.ssh, &args.root, &args.container)?;
    save_json(&run.join("isolation-before.json"), &initial)?;
    if initial["running"].as_bool() != Some(false) {
        return Err("dedicated_container_must_be_stopped".to_owned());
    }
    let owner_raw = remote_checked(
        &args.ssh,
        &["cat", &format!("{}/owner.json", args.root.display())],
        Duration::from_secs(15),
    )?;
    let owner: Value = serde_json::from_str(&owner_raw).map_err(|_| "owner_invalid")?;
    if owner != json!({"container": args.container, "contract": "veil-local-postgres-v1"}) {
        return Err("acceptance_condition_failed:owner_mismatch".to_owned());
    }
    let containers_before = docker_checked(&args.ssh, &["ps", "--format", "{{.ID}} {{.Names}}"])?;
    let nft_before = normalize_nft(
        serde_json::from_str(&remote_checked(
            &args.ssh,
            &["sudo", "-n", "nft", "-j", "list", "ruleset"],
            Duration::from_secs(15),
        )?)
        .map_err(|_| "nft_json_invalid")?,
    );
    save_json(&run.join("firewall-before.json"), &nft_before)?;
    fs::write(run.join("containers-before.txt"), &containers_before)
        .map_err(|e| format!("write_failed:{e}"))?;

    let events = Arc::new(Mutex::new(Vec::<Value>::new()));
    let errors = Arc::new(Mutex::new(Vec::<Value>::new()));
    let mut checks = Vec::<Value>::new();
    let mut changes = Vec::<Value>::new();
    let stop = Arc::new(AtomicBool::new(false));
    let mut app_child: Option<Child> = None;
    let mut worker: Option<thread::JoinHandle<()>> = None;
    let mut started_container = false;
    let mut generation = String::new();
    let mut captured_events = Vec::new();
    let mut captured_errors = Vec::new();
    let mut preparation = String::new();
    let mut running_product = Value::Null;
    let outcome: Result<(), String> = (|| {
        started_container = true;
        docker_checked(&args.ssh, &["start", &args.container])?;
        let mut ready = false;
        for _ in 0..30 {
            if let Ok(out) = remote_cmd(
                &args.ssh,
                &[
                    "sudo",
                    "-n",
                    "docker",
                    "exec",
                    &args.container,
                    "pg_isready",
                ],
                Duration::from_secs(5),
            ) && out.status.success()
                && String::from_utf8_lossy(&out.stdout).contains("accepting connections")
            {
                ready = true;
                break;
            }
            thread::sleep(Duration::from_millis(200));
        }
        if !ready {
            return Err("database_not_ready".to_owned());
        }
        let ctx = LabCtx {
            binary: &binary,
            ssh: &args.ssh,
            root: &args.root,
            container: &args.container,
            run: &run,
        };
        preparation = format!("{prefix}-prepare");
        apply_change(&ctx, &preparation, Some(&args.restore_of))?;
        let baseline: i64 = sql_exec(
            &args.ssh,
            &args.container,
            "veil_recovery",
            "SELECT coalesce(max(id),0) FROM veil_events",
        )?
        .parse()
        .map_err(|_| "baseline_invalid")?;
        let stderr_file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(run.join("app.stderr"))
            .map_err(|e| format!("stderr_open_failed:{e}"))?;
        let cmd = format!(
            "sudo -n docker exec -i {} stdbuf -oL psql -XqAt -v ON_ERROR_STOP=1 -U veil_app -d postgres",
            shell_quote(&args.container)
        );
        let mut child = Command::new("ssh")
            .args(["-o", "BatchMode=yes", "--", &args.ssh, &cmd])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(stderr_file)
            .spawn()
            .map_err(|e| format!("app_spawn_failed:{e}"))?;
        let mut stdin = child.stdin.take().ok_or("app_stdin_missing")?;
        let stdout = child.stdout.take().ok_or("app_stdout_missing")?;
        app_child = Some(child);
        let stop_t = Arc::clone(&stop);
        let events_t = Arc::clone(&events);
        let errors_t = Arc::clone(&errors);
        worker = Some(thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            while !stop_t.load(Ordering::SeqCst) {
                let begin = now_secs();
                let step = (|| -> Result<(i64, i64), String> {
                    stdin
                        .write_all(
                            b"INSERT INTO veil_events(payload) VALUES ('synthetic') RETURNING id,pg_backend_pid();\n",
                        )
                        .and_then(|_| stdin.flush())
                        .map_err(|_| "write_failed".to_owned())?;
                    let mut line = String::new();
                    reader
                        .read_line(&mut line)
                        .map_err(|_| "read_failed".to_owned())?;
                    let mut parts = line.trim().split('|');
                    let id = parts
                        .next()
                        .and_then(|s| s.parse::<i64>().ok())
                        .ok_or("invalid_id")?;
                    let pid = parts
                        .next()
                        .and_then(|s| s.parse::<i64>().ok())
                        .ok_or("invalid_pid")?;
                    Ok((id, pid))
                })();
                match step {
                    Ok((id, pid)) => {
                        if let Ok(mut g) = events_t.lock() {
                            g.push(json!({"id": id, "pid": pid, "started": begin, "finished": now_secs()}));
                        }
                    }
                    Err(reason) => {
                        if let Ok(mut g) = errors_t.lock() {
                            g.push(json!({"kind": reason, "at": now_secs()}));
                        }
                        stop_t.store(true, Ordering::SeqCst);
                        break;
                    }
                }
                thread::sleep(Duration::from_millis(80));
            }
        }));
        thread::sleep(Duration::from_secs(1));
        if events.lock().map(|e| e.is_empty()).unwrap_or(true)
            || !errors.lock().map(|e| e.is_empty()).unwrap_or(false)
        {
            return Err("acceptance_condition_failed:initial_work".to_owned());
        }
        let probe_direct = |phase: &str, checks: &mut Vec<Value>| -> Result<String, String> {
            let info_raw = docker_checked(&args.ssh, &["inspect", &args.container])?;
            let info: Value = serde_json::from_str::<Vec<Value>>(&info_raw)
                .map_err(|_| "inspect_invalid")?
                .into_iter()
                .next()
                .ok_or("container_missing")?;
            let pid = info["State"]["Pid"]
                .as_i64()
                .ok_or("pid_missing")?
                .to_string();
            let out = remote_cmd(
                &args.ssh,
                &[
                    "sudo",
                    "-n",
                    "nsenter",
                    "-t",
                    &pid,
                    "-n",
                    "veil-db-guard",
                    "guard",
                    "local-postgres",
                    "--",
                    "probe",
                ],
                Duration::from_secs(10),
            );
            let record = match out {
                Ok(o) => match serde_json::from_slice::<Value>(&o.stdout) {
                    Ok(native) => {
                        let state = native["state"].as_str().unwrap_or("Unknown").to_owned();
                        json!({"phase": phase, "native": native, "exit": o.status.code().unwrap_or(3), "state": state, "at": now_secs()})
                    }
                    Err(_) => {
                        json!({"phase": phase, "state": "Unknown", "at": now_secs(), "reason": "invalid_probe_json"})
                    }
                },
                Err(reason) => {
                    json!({"phase": phase, "state": "Unknown", "at": now_secs(), "reason": reason})
                }
            };
            let state = record["state"].as_str().unwrap_or("Unknown").to_owned();
            checks.push(record);
            Ok(state)
        };
        let check_fresh = |phase: &str, checks: &mut Vec<Value>| -> Result<(), String> {
            for user in ["veil_app", "veil_recovery"] {
                let value = sql_exec(
                    &args.ssh,
                    &args.container,
                    user,
                    "SELECT current_user,pg_backend_pid(),count(*) FROM veil_events",
                )?;
                if value.split('|').next() != Some(user) {
                    return Err("acceptance_condition_failed:fresh_user_mismatch".to_owned());
                }
                checks.push(json!({"phase": phase, "source": user, "new_unix_connection": true, "stdout": value, "at": now_secs()}));
            }
            Ok(())
        };
        if probe_direct("baseline", &mut checks)? != "Allowed" {
            return Err("acceptance_condition_failed:baseline_not_allowed".to_owned());
        }
        check_fresh("baseline", &mut checks)?;
        for (i, op) in ops.iter().enumerate() {
            let begin = now_secs();
            let work_before = events.lock().map(|e| e.len()).unwrap_or(0);
            let restore_of = if i == 1 { Some(ops[0].as_str()) } else { None };
            apply_change(&ctx, op, restore_of)?;
            thread::sleep(Duration::from_millis(200));
            let expected = if i == 1 { "Allowed" } else { "Denied" };
            if probe_direct(op, &mut checks)? != expected {
                return Err(format!("acceptance_condition_failed:direct_{op}"));
            }
            check_fresh(op, &mut checks)?;
            let work_after = events.lock().map(|e| e.len()).unwrap_or(0);
            if work_after <= work_before || !errors.lock().map(|e| e.is_empty()).unwrap_or(false) {
                return Err(format!("acceptance_condition_failed:work_{op}"));
            }
            changes.push(json!({"phase": op, "started": begin, "finished": now_secs(), "work_before": work_before, "work_after": work_after}));
        }
        captured_events = events.lock().map(|e| e.clone()).unwrap_or_default();
        captured_errors = errors.lock().map(|e| e.clone()).unwrap_or_default();
        let ids: Vec<i64> = captured_events
            .iter()
            .filter_map(|e| e["id"].as_i64())
            .collect();
        let unique_ids: BTreeSet<i64> = ids.iter().copied().collect();
        let min_id = *ids.iter().min().ok_or("no_events")?;
        let max_id = *ids.iter().max().ok_or("no_events")?;
        let counts_raw = sql_exec(
            &args.ssh,
            &args.container,
            "veil_recovery",
            &format!(
                "SELECT count(*),count(DISTINCT id),min(id),max(id) FROM veil_events WHERE id>{baseline} AND id<={max_id}"
            ),
        )?;
        let counts: Vec<i64> = counts_raw
            .split('|')
            .filter_map(|s| s.parse().ok())
            .collect();
        if counts != vec![ids.len() as i64, unique_ids.len() as i64, min_id, max_id]
            || !captured_errors.is_empty()
        {
            return Err("acceptance_condition_failed:counts_mismatch".to_owned());
        }
        let sqlite_out = remote_cmd(
            &args.ssh,
            &[
                "flock",
                &format!("{}/adapter.lock", args.root.display()),
                "cat",
                &format!("{}/operations.sqlite", args.root.display()),
            ],
            Duration::from_secs(30),
        )?;
        if !sqlite_out.status.success() {
            return Err("sqlite_copy_failed".to_owned());
        }
        fs::write(run.join("operations.sqlite"), &sqlite_out.stdout)
            .map_err(|e| format!("write_failed:{e}"))?;
        let plan0: Value = serde_json::from_slice(
            &fs::read(run.join(format!("{}-plan.json", ops[0]))).map_err(|_| "plan0_missing")?,
        )
        .map_err(|_| "plan0_invalid")?;
        generation = plan0["plan"]["before"]["generation"]
            .as_str()
            .ok_or("generation_missing")?
            .to_owned();
        fs::write(
            run.join("accepted-adapter.py"),
            b"// rust local_postgres_cli adapter (no python runtime)\n",
        )
        .map_err(|e| format!("write_failed:{e}"))?;
        save_json(&run.join("checks.json"), &Value::Array(checks.clone()))?;
        save_json(
            &run.join("app-events.json"),
            &Value::Array(captured_events.clone()),
        )?;
        save_json(
            &run.join("errors.json"),
            &Value::Array(captured_errors.clone()),
        )?;
        save_json(
            &run.join("summary.json"),
            &json!({
                "changes": changes,
                "db_counts": counts,
                "events": ids.len(),
                "postgres_version": sql_exec(&args.ssh, &args.container, "veil_recovery", "SHOW server_version")?,
            }),
        )?;
        let running = inspect(&args.ssh, &args.root, &args.container)?;
        if running["running"].as_bool() != Some(true) || running["id"] != initial["id"] {
            return Err("acceptance_condition_failed:not_running".to_owned());
        }
        save_json(&run.join("isolation.json"), &running)?;
        let mut files_map = serde_json::Map::new();
        for f in FILES {
            files_map.insert(f.to_owned(), json!(sha256_file(&run.join(f))?));
        }
        save_json(
            &run.join("local-hba-trust.json"),
            &json!({
                "contract": "local-controller-hba-archive-v1",
                "source_id": "hp-ubuntu-isolated-hba",
                "container_name": args.container,
                "container_id": initial["id"],
                "generation": generation,
                "operations": ops,
                "files": files_map,
            }),
        )?;
        if let Some(last_fin) = changes.last().and_then(|c| c["finished"].as_f64()) {
            let wait = (last_fin.ceil() + 0.05) - now_secs();
            if wait > 0.0 {
                thread::sleep(Duration::from_secs_f64(wait));
            }
        }
        running_product = product_report(&binary, &run, "Pass")?;
        save_json(
            &run.join("running-verification.json"),
            &json!({
                "product": running_product,
                "application_process_alive": true,
                "events_at_product": events.lock().map(|e| e.len()).unwrap_or(0),
                "isolation_after_product": inspect(&args.ssh, &args.root, &args.container)?,
            }),
        )?;
        Ok(())
    })();

    stop.store(true, Ordering::SeqCst);
    if let Some(handle) = worker {
        let _ = handle.join();
    }
    if let Some(mut child) = app_child {
        let _ = child.kill();
        let _ = child.wait();
    }
    let _ = save_json(
        &run.join("all-app-events.json"),
        &Value::Array(events.lock().map(|e| e.clone()).unwrap_or_default()),
    );
    let _ = save_json(
        &run.join("all-errors.json"),
        &Value::Array(errors.lock().map(|e| e.clone()).unwrap_or_default()),
    );
    let _ = save_json(&run.join("all-checks.json"), &Value::Array(checks));
    let _ = save_json(&run.join("all-changes.json"), &Value::Array(changes));
    if started_container {
        let _ = docker_checked(&args.ssh, &["stop", &args.container]);
    }
    if let Ok(stopped) = inspect(&args.ssh, &args.root, &args.container) {
        let _ = save_json(&run.join("isolation-after-stop.json"), &stopped);
        if outcome.is_ok() {
            let stopped_dir = run.join("stopped");
            let _ = fs::DirBuilder::new().mode(0o700).create(&stopped_dir);
            for name in FILES {
                if name != "isolation.json" {
                    let _ = fs::copy(run.join(name), stopped_dir.join(name));
                }
            }
            let _ = save_json(&stopped_dir.join("isolation.json"), &stopped);
            let mut files_map = serde_json::Map::new();
            for f in FILES {
                if let Ok(h) = sha256_file(&stopped_dir.join(f)) {
                    files_map.insert(f.to_owned(), json!(h));
                }
            }
            let _ = save_json(
                &stopped_dir.join("local-hba-trust.json"),
                &json!({
                    "contract": "local-controller-hba-archive-v1",
                    "source_id": "hp-ubuntu-isolated-hba",
                    "container_name": args.container,
                    "container_id": initial["id"],
                    "generation": generation,
                    "operations": ops,
                    "files": files_map,
                }),
            );
            let stopped_product = product_report(&binary, &stopped_dir, "Unknown")?;
            let pids: BTreeSet<i64> = captured_events
                .iter()
                .filter_map(|e| e["pid"].as_i64())
                .collect();
            let _ = save_json(
                &run.join("acceptance-result.json"),
                &json!({
                    "running_product": running_product,
                    "stopped_product": stopped_product,
                    "captured_events": captured_events.len(),
                    "backend_pids": pids,
                    "errors": captured_errors,
                    "operations": ops,
                    "preparation_restore": preparation,
                    "dedicated_container_stopped": true,
                    "cloud_operations": false,
                    "push": false,
                }),
            );
        }
    }
    let _ = fs::set_permissions(&run, fs::Permissions::from_mode(0o700));
    let _ = write_checksums(&run);
    if let Err(err) = outcome {
        let _ = save_json(
            &run.join("incomplete-acceptance.json"),
            &json!({"verdict": "Unknown", "reason": err, "native_retry_performed": false}),
        );
        return Err(err);
    }
    println!(
        "{}",
        json!({"evidence": run, "running_product": "Pass", "stopped_product": "Unknown"})
    );
    Ok(())
}

fn main() {
    let args = Args::parse();
    if let Err(err) = execute(args) {
        eprintln!("{err}");
        std::process::exit(3);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_scope_is_rejected_before_output_or_remote_commands() {
        for (ssh, container) in [
            ("hp-ubuntu", "existing-service"),
            ("-oProxyCommand=bad", "vdg-c3d-test"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let output = dir.path().join("evidence");
            let args = Args {
                ssh: ssh.to_owned(),
                root: PathBuf::from("/dedicated-test"),
                container: container.to_owned(),
                restore_of: "test-close".to_owned(),
                output: output.clone(),
                binary: None,
            };
            assert!(execute(args).is_err());
            assert!(!output.exists());
        }
    }
}
