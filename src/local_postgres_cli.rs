//! Pure-Rust explicit opt-in controller for a dedicated network-none PostgreSQL lab.
//! Replaces legacy Python scripts with direct Rust execution, flock, FULL synchronous
//! SQLite, atomic writes with fsync, and a native PostgreSQL v3 wire-protocol probe.
use crate::config::GuardError;
use clap::{Args, Parser, Subcommand};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawFd,
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[derive(Debug, Args)]
pub struct LocalPostgresArgs {
    /// Optional SSH host where a matching `veil-db-guard` binary executes the subcommand.
    #[arg(long)]
    pub ssh: Option<String>,
    /// Remote binary path when `--ssh` is set.
    #[arg(long, default_value = "veil-db-guard")]
    pub remote_bin: String,
    #[arg(last = true, required = true)]
    pub arguments: Vec<String>,
}

#[derive(Debug, Parser)]
#[command(name = "local-postgres")]
struct AdapterCli {
    #[command(subcommand)]
    action: AdapterAction,
}

#[derive(Debug, Subcommand)]
enum AdapterAction {
    Plan {
        #[arg(long)]
        root: PathBuf,
        #[arg(long)]
        container: String,
        #[arg(long)]
        operation: String,
        #[arg(long)]
        restore_of: Option<String>,
    },
    Approve {
        #[arg(long)]
        root: PathBuf,
        #[arg(long)]
        container: String,
        #[arg(long)]
        operation: String,
    },
    Apply {
        #[arg(long)]
        root: PathBuf,
        #[arg(long)]
        container: String,
        #[arg(long)]
        operation: String,
        #[arg(long)]
        approval: String,
    },
    Status {
        #[arg(long)]
        root: PathBuf,
        #[arg(long)]
        container: String,
        #[arg(long)]
        operation: String,
    },
    /// Send a bounded PostgreSQL v3 startup + `SELECT current_user` probe to 127.0.0.1:PORT.
    Probe {
        #[arg(long, default_value_t = 5432)]
        port: u16,
        #[arg(long, default_value = "veil_app")]
        user: String,
        #[arg(long, default_value = "postgres")]
        database: String,
        #[arg(long, default_value_t = 3000)]
        timeout_ms: u64,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LabSnapshot {
    pub generation: String,
    pub version: String,
    pub required: bool,
    pub invariant: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LabPlan {
    pub id: String,
    pub action: String,
    pub close_id: Option<String>,
    pub before: LabSnapshot,
    pub container: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApplyOutcome {
    Applied,
    Conflict,
    Unknown,
    Existing(String),
}

impl ApplyOutcome {
    pub fn as_str(&self) -> &str {
        match self {
            Self::Applied => "Applied",
            Self::Conflict => "Conflict",
            Self::Unknown => "Unknown",
            Self::Existing(s) => s.as_str(),
        }
    }
}

pub fn now_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}

/// Canonical JSON SHA-256 matching sorted keys with `", "` / `": "` separators
/// so digests remain compatible with existing local HBA acceptance dossiers.
pub fn canonical_digest(value: &Value) -> String {
    let sorted = sort_json(value);
    let raw = serde_json::to_string(&sorted).expect("json value serializes");
    let mut spaced = String::with_capacity(raw.len() + 16);
    let (mut quoted, mut escaped) = (false, false);
    for c in raw.chars() {
        spaced.push(c);
        if quoted {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                quoted = false;
            }
        } else if c == '"' {
            quoted = true;
        } else if c == ':' || c == ',' {
            spaced.push(' ');
        }
    }
    let mut hasher = Sha256::new();
    hasher.update(spaced.as_bytes());
    format!("{:x}", hasher.finalize())
}

fn sort_json(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut sorted: BTreeMap<String, Value> = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k.clone(), sort_json(v));
            }
            let mut out = Map::new();
            for (k, v) in sorted {
                out.insert(k, v);
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(sort_json).collect()),
        other => other.clone(),
    }
}

pub fn plan_digest(plan: &LabPlan) -> String {
    canonical_digest(&serde_json::to_value(plan).expect("plan serializes"))
}

pub fn valid_ssh_host(host: &str) -> bool {
    !host.is_empty()
        && !host.starts_with('-')
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

pub fn valid_operation_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 80 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

pub fn valid_remote_bin(path: &str) -> bool {
    !path.is_empty()
        && !path.starts_with('-')
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_./".contains(&b))
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn run_command_checked(program: &str, args: &[&str], timeout_secs: u64) -> Result<String, String> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn_failed:{e}"))?;
    let deadline = std::time::Instant::now() + Duration::from_secs(timeout_secs);
    loop {
        match child.try_wait().map_err(|e| format!("wait_failed:{e}"))? {
            Some(status) => {
                let mut stdout = String::new();
                let mut stderr = String::new();
                if let Some(mut s) = child.stdout.take() {
                    let _ = s.read_to_string(&mut stdout);
                }
                if let Some(mut s) = child.stderr.take() {
                    let _ = s.read_to_string(&mut stderr);
                }
                if !status.success() {
                    return Err(format!("command_failed:{}:{}", status, stderr.trim()));
                }
                return Ok(stdout.trim().to_owned());
            }
            None => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("command_timed_out".to_owned());
                }
                std::thread::sleep(Duration::from_millis(25));
            }
        }
    }
}

pub fn docker_output(args: &[&str]) -> Result<String, String> {
    let mut full = Vec::with_capacity(args.len() + 2);
    full.push("-n");
    full.push("docker");
    full.extend_from_slice(args);
    run_command_checked("sudo", &full, 30)
}

pub fn docker_sql(container: &str, statement: &str) -> Result<String, String> {
    docker_output(&[
        "exec",
        container,
        "psql",
        "-XqAt",
        "-v",
        "ON_ERROR_STOP=1",
        "-U",
        "postgres",
        "-d",
        "postgres",
        "-c",
        statement,
    ])
}

pub fn verify_isolation(root: &Path, container: &str) -> Result<Value, String> {
    if !container.starts_with("vdg-c3d-") {
        return Err("isolation_required".to_owned());
    }
    let raw = docker_output(&["inspect", container])?;
    let list: Vec<Value> = serde_json::from_str(&raw).map_err(|_| "inspect_invalid".to_owned())?;
    let info = list.into_iter().next().ok_or("container_missing")?;
    let network_mode = info["HostConfig"]["NetworkMode"].as_str().unwrap_or("");
    let port_bindings_empty = match &info["HostConfig"]["PortBindings"] {
        Value::Null => true,
        Value::Object(m) => m.is_empty(),
        _ => false,
    };
    if network_mode != "none" || !port_bindings_empty {
        return Err("isolation_required".to_owned());
    }
    let expected_source = root.join("config");
    let mounts = info["Mounts"].as_array().ok_or("mounts_missing")?;
    let matches: Vec<&Value> = mounts
        .iter()
        .filter(|m| m["Destination"].as_str() == Some("/veil-config"))
        .collect();
    if matches.len() != 1 {
        return Err("configuration_mount_mismatch".to_owned());
    }
    let actual_source = Path::new(
        matches[0]["Source"]
            .as_str()
            .ok_or("configuration_mount_mismatch")?,
    )
    .canonicalize()
    .map_err(|_| "configuration_mount_mismatch".to_owned())?;
    let expected_canon = expected_source
        .canonicalize()
        .unwrap_or_else(|_| expected_source.clone());
    if actual_source != expected_canon {
        return Err("configuration_mount_mismatch".to_owned());
    }
    Ok(info)
}

pub fn read_snapshot(root: &Path, container: &str) -> Result<LabSnapshot, String> {
    let info = verify_isolation(root, container)?;
    let config = fs::read_to_string(root.join("config/veil-managed.conf"))
        .map_err(|_| "managed_config_missing".to_owned())?;
    let baseline =
        fs::read(root.join("config/pg_hba.conf")).map_err(|_| "baseline_hba_missing".to_owned())?;
    let expected: &[u8] = b"local all all trust\ninclude /veil-config/veil-managed.conf\n";
    if baseline.as_slice() != expected {
        return Err("unmanaged_configuration_changed".to_owned());
    }
    let active_lines: Vec<&str> = config
        .lines()
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
        .collect();
    let required = match active_lines.as_slice() {
        ["host all all 127.0.0.1/32 trust"] => false,
        ["host all all 127.0.0.1/32 reject"] => true,
        _ => return Err("unsupported_managed_configuration".to_owned()),
    };
    let id = info["Id"].as_str().ok_or("container_id_missing")?;
    let system = docker_sql(
        container,
        "SELECT system_identifier FROM pg_control_system()",
    )?;
    Ok(LabSnapshot {
        generation: canonical_digest(&json!([id, system])),
        version: canonical_digest(&json!(config)),
        required,
        invariant: canonical_digest(&json!(hex_encode(&baseline))),
    })
}

pub fn atomic_write(path: &Path, content: &str) -> Result<(), String> {
    let parent = path.parent().ok_or("missing_parent")?;
    let mut rand = [0u8; 16];
    File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut rand))
        .map_err(|_| "entropy_failed".to_owned())?;
    let temporary = parent.join(format!(".pending-{}", hex_encode(&rand)));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(&temporary)
        .map_err(|e| format!("temp_open_failed:{e}"))?;
    file.write_all(content.as_bytes())
        .and_then(|_| file.flush())
        .and_then(|_| file.sync_all())
        .map_err(|e| {
            let _ = fs::remove_file(&temporary);
            format!("temp_write_failed:{e}")
        })?;
    drop(file);
    fs::rename(&temporary, path).map_err(|e| {
        let _ = fs::remove_file(&temporary);
        format!("rename_failed:{e}")
    })?;
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY)
        .open(parent)
        .map_err(|e| format!("dir_open_failed:{e}"))?;
    dir.sync_all().map_err(|e| format!("dir_sync_failed:{e}"))?;
    Ok(())
}

pub fn ensure_schema(db: &Connection) -> Result<(), String> {
    db.execute_batch(
        "PRAGMA synchronous=FULL;
         CREATE TABLE IF NOT EXISTS plans(id TEXT PRIMARY KEY, body TEXT NOT NULL);
         CREATE TABLE IF NOT EXISTS approvals(id TEXT PRIMARY KEY, digest TEXT NOT NULL, expires REAL NOT NULL);
         CREATE TABLE IF NOT EXISTS operations(id TEXT PRIMARY KEY, body TEXT NOT NULL, state TEXT NOT NULL, after_json TEXT, finished REAL);",
    )
    .map_err(|e| format!("sqlite_init_failed:{e}"))
}

pub fn apply_once<FSnap, FReload>(
    root: &Path,
    db: &Connection,
    plan: &LabPlan,
    approval: &str,
    now: f64,
    snapshot_fn: FSnap,
    reload_fn: FReload,
) -> Result<ApplyOutcome, String>
where
    FSnap: Fn() -> Result<LabSnapshot, String>,
    FReload: FnOnce() -> Result<(), String>,
{
    if let Some(state) = db
        .query_row(
            "SELECT state FROM operations WHERE id=?",
            params![plan.id],
            |r| r.get::<_, String>(0),
        )
        .optional()
        .map_err(|e| format!("sqlite_read_failed:{e}"))?
    {
        return Ok(ApplyOutcome::Existing(state));
    }
    let pending: Option<i64> = db
        .query_row(
            "SELECT 1 FROM operations WHERE state IN ('Dispatching','Unknown') LIMIT 1",
            [],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| format!("sqlite_read_failed:{e}"))?;
    if pending.is_some() {
        return Err("unresolved_write".to_owned());
    }
    let issued: Option<(String, f64)> = db
        .query_row(
            "SELECT digest, expires FROM approvals WHERE id=?",
            params![plan.id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|e| format!("sqlite_read_failed:{e}"))?;
    let expected_digest = plan_digest(plan);
    match issued {
        Some((d, expires)) if d == expected_digest && expires > now && approval == d => {}
        _ => return Err("separate_approval_required".to_owned()),
    }
    let current = snapshot_fn()?;
    if current != plan.before {
        return Ok(ApplyOutcome::Conflict);
    }
    if plan.action == "restore" {
        let close_id = plan.close_id.as_deref().ok_or("owned_close_required")?;
        let orig: Option<(String, Option<String>, String)> = db
            .query_row(
                "SELECT body, after_json, state FROM operations WHERE id=?",
                params![close_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|e| format!("sqlite_read_failed:{e}"))?;
        let (orig_body, orig_after, orig_state) = orig.ok_or("owned_close_required")?;
        let orig_plan: LabPlan =
            serde_json::from_str(&orig_body).map_err(|_| "owned_close_required")?;
        let orig_after_snap: LabSnapshot = orig_after
            .as_deref()
            .and_then(|s| serde_json::from_str(s).ok())
            .ok_or("owned_close_required")?;
        if orig_state != "Applied" || orig_after_snap != current || orig_plan.action != "close" {
            return Err("owned_close_required".to_owned());
        }
    }
    let body = serde_json::to_string(plan).map_err(|_| "plan_serialize_failed")?;
    db.execute(
        "INSERT INTO operations VALUES(?,?,?,?,?)",
        params![
            plan.id,
            body,
            "Dispatching",
            Option::<String>::None,
            Option::<f64>::None
        ],
    )
    .map_err(|e| format!("sqlite_write_failed:{e}"))?;
    let rule = if plan.action == "close" {
        "reject"
    } else {
        "trust"
    };
    let text = format!(
        "# veil operation {}\nhost all all 127.0.0.1/32 {rule}\n",
        plan.id
    );
    let effect = (|| -> Result<LabSnapshot, String> {
        atomic_write(&root.join("config/veil-managed.conf"), &text)?;
        reload_fn()?;
        let after = snapshot_fn()?;
        if after.generation != current.generation
            || after.invariant != current.invariant
            || after.version != canonical_digest(&json!(text))
            || after.required != (rule == "reject")
        {
            return Err("readback_mismatch".to_owned());
        }
        Ok(after)
    })();
    match effect {
        Ok(after) => {
            let after_json = serde_json::to_string(&after).map_err(|_| "after_serialize_failed")?;
            db.execute(
                "UPDATE operations SET state=?, after_json=?, finished=? WHERE id=?",
                params!["Applied", after_json, now_secs(), plan.id],
            )
            .map_err(|e| format!("sqlite_update_failed:{e}"))?;
            Ok(ApplyOutcome::Applied)
        }
        Err(_) => {
            let _ = db.execute(
                "UPDATE operations SET state=? WHERE id=?",
                params!["Unknown", plan.id],
            );
            Ok(ApplyOutcome::Unknown)
        }
    }
}

fn validate_private_root(root: &Path, container: &str) -> Result<(), String> {
    let meta = fs::symlink_metadata(root).map_err(|_| "private_owned_root_required".to_owned())?;
    let uid = unsafe { libc::getuid() };
    if !root.is_absolute()
        || meta.file_type().is_symlink()
        || !meta.is_dir()
        || meta.uid() != uid
        || (meta.mode() & 0o077) != 0
    {
        return Err("private_owned_root_required".to_owned());
    }
    let owner: Value = serde_json::from_slice(
        &fs::read(root.join("owner.json")).map_err(|_| "owner_mismatch".to_owned())?,
    )
    .map_err(|_| "owner_mismatch".to_owned())?;
    if owner != json!({"container": container, "contract": "veil-local-postgres-v1"}) {
        return Err("owner_mismatch".to_owned());
    }
    Ok(())
}

struct FileLock(File);
impl FileLock {
    fn acquire_exclusive(path: &Path) -> Result<Self, String> {
        let meta = fs::symlink_metadata(path).ok();
        if meta.is_some_and(|m| m.file_type().is_symlink()) {
            return Err("lock_symlink_forbidden".to_owned());
        }
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|e| format!("lock_open_failed:{e}"))?;
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
            return Err("lock_acquire_failed".to_owned());
        }
        Ok(Self(file))
    }
}
impl Drop for FileLock {
    fn drop(&mut self) {
        let _ = unsafe { libc::flock(self.0.as_raw_fd(), libc::LOCK_UN) };
    }
}

/// Pure-Rust PostgreSQL v3 startup/auth/simple-query probe (replacement for `local_postgres_probe.py`).
pub fn probe_tcp(port: u16, user: &str, database: &str, timeout: Duration) -> Value {
    match probe_tcp_inner(port, user, database, timeout) {
        Ok(v) => v,
        Err(reason) => json!({"state": "Unknown", "reason": reason}),
    }
}

fn read_exact_bounded(stream: &mut TcpStream, n: usize) -> Result<Vec<u8>, &'static str> {
    let mut buf = vec![0u8; n];
    stream.read_exact(&mut buf).map_err(|_| "io_eof")?;
    Ok(buf)
}

fn probe_tcp_inner(
    port: u16,
    user: &str,
    database: &str,
    timeout: Duration,
) -> Result<Value, &'static str> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = TcpStream::connect_timeout(&addr, timeout).map_err(|_| "connect_failed")?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let mut payload = Vec::with_capacity(64);
    payload.extend_from_slice(&196608u32.to_be_bytes());
    payload.extend_from_slice(b"user\0");
    payload.extend_from_slice(user.as_bytes());
    payload.extend_from_slice(b"\0database\0");
    payload.extend_from_slice(database.as_bytes());
    payload.extend_from_slice(b"\0\0");
    let mut packet = Vec::with_capacity(payload.len() + 4);
    packet.extend_from_slice(&((payload.len() + 4) as u32).to_be_bytes());
    packet.extend_from_slice(&payload);
    stream.write_all(&packet).map_err(|_| "write_failed")?;
    let mut queried = false;
    let mut identity: Option<String> = None;
    for _ in 0..64 {
        let tag = read_exact_bounded(&mut stream, 1)?[0];
        let len_bytes = read_exact_bounded(&mut stream, 4)?;
        let len = u32::from_be_bytes(len_bytes.try_into().unwrap()) as usize;
        if !(4..=65536).contains(&len) {
            return Err("invalid_packet_length");
        }
        let body = read_exact_bounded(&mut stream, len - 4)?;
        match tag {
            b'E' => {
                let mut code: Option<String> = None;
                let mut msg: Option<String> = None;
                for field in body.split(|&b| b == 0) {
                    if let Some((&k, v)) = field.split_first() {
                        let s = String::from_utf8_lossy(v).into_owned();
                        if k == b'C' {
                            code = Some(s);
                        } else if k == b'M' {
                            msg = Some(s);
                        }
                    }
                }
                let is_hba_reject = code.as_deref() == Some("28000")
                    && msg
                        .as_deref()
                        .is_some_and(|m| m.contains("pg_hba.conf rejects connection"));
                return Ok(json!({
                    "state": if is_hba_reject { "Denied" } else { "Unknown" },
                    "sqlstate": code,
                    "message": msg,
                }));
            }
            b'R' => {
                if body != [0, 0, 0, 0] {
                    return Err("unexpected_authentication");
                }
            }
            b'Z' => {
                if queried {
                    let allowed = identity.as_deref() == Some(user);
                    return Ok(json!({
                        "state": if allowed { "Allowed" } else { "Unknown" },
                        "identity": identity,
                    }));
                }
                let query = b"SELECT current_user\0";
                let mut q = Vec::with_capacity(query.len() + 5);
                q.push(b'Q');
                q.extend_from_slice(&((query.len() + 4) as u32).to_be_bytes());
                q.extend_from_slice(query);
                stream.write_all(&q).map_err(|_| "query_write_failed")?;
                queried = true;
            }
            b'D' => {
                if body.len() < 6 {
                    return Err("invalid_data_row");
                }
                let cols = u16::from_be_bytes([body[0], body[1]]);
                let size = i32::from_be_bytes([body[2], body[3], body[4], body[5]]);
                if cols != 1 || size < 0 || body.len() < 6 + size as usize {
                    return Err("invalid_data_row");
                }
                identity = Some(
                    std::str::from_utf8(&body[6..6 + size as usize])
                        .map_err(|_| "invalid_utf8")?
                        .to_owned(),
                );
            }
            _ => {}
        }
    }
    Err("missing_result")
}

fn execute_local(argv: &[String]) -> i32 {
    let mut full = Vec::with_capacity(argv.len() + 1);
    full.push("local-postgres".to_owned());
    full.extend_from_slice(argv);
    let cli = match AdapterCli::try_parse_from(&full) {
        Ok(c) => c,
        Err(e)
            if matches!(
                e.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            ) =>
        {
            let _ = e.print();
            return 0;
        }
        Err(e) => {
            println!("{}", json!({"state": "Unknown", "reason": e.to_string()}));
            return 2;
        }
    };
    let result: Result<(Value, i32), String> = match cli.action {
        AdapterAction::Probe {
            port,
            user,
            database,
            timeout_ms,
        } => Ok((
            probe_tcp(port, &user, &database, Duration::from_millis(timeout_ms)),
            0,
        )),
        AdapterAction::Status {
            root,
            container,
            operation,
        } => (|| {
            validate_private_root(&root, &container)?;
            if !valid_operation_id(&operation) {
                return Err("invalid_operation_id".to_owned());
            }
            let _lock = FileLock::acquire_exclusive(&root.join("adapter.lock"))?;
            let db = Connection::open(root.join("operations.sqlite"))
                .map_err(|e| format!("sqlite_open_failed:{e}"))?;
            ensure_schema(&db)?;
            let state: Option<String> = db
                .query_row(
                    "SELECT state FROM operations WHERE id=?",
                    params![operation],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| format!("sqlite_read_failed:{e}"))?;
            let current = read_snapshot(&root, &container)?;
            Ok((
                json!({
                    "state": state.unwrap_or_else(|| "Unknown".to_owned()),
                    "current": current,
                    "operation": operation,
                }),
                0,
            ))
        })(),
        AdapterAction::Plan {
            root,
            container,
            operation,
            restore_of,
        } => (|| {
            validate_private_root(&root, &container)?;
            if !valid_operation_id(&operation) {
                return Err("invalid_operation_id".to_owned());
            }
            let _lock = FileLock::acquire_exclusive(&root.join("adapter.lock"))?;
            let db = Connection::open(root.join("operations.sqlite"))
                .map_err(|e| format!("sqlite_open_failed:{e}"))?;
            ensure_schema(&db)?;
            let before = read_snapshot(&root, &container)?;
            let action = if restore_of.is_some() {
                "restore"
            } else {
                "close"
            };
            if before.required != (action == "restore") {
                return Err("unexpected_current_value".to_owned());
            }
            let plan = LabPlan {
                id: operation.clone(),
                action: action.to_owned(),
                close_id: restore_of,
                before,
                container,
            };
            let old: Option<String> = db
                .query_row(
                    "SELECT body FROM plans WHERE id=?",
                    params![operation],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| format!("sqlite_read_failed:{e}"))?;
            if let Some(old_body) = old {
                let old_plan: LabPlan =
                    serde_json::from_str(&old_body).map_err(|_| "immutable_plan_conflict")?;
                if old_plan != plan {
                    return Err("immutable_plan_conflict".to_owned());
                }
            } else {
                let body = serde_json::to_string(&plan).map_err(|_| "plan_serialize_failed")?;
                db.execute("INSERT INTO plans VALUES(?,?)", params![operation, body])
                    .map_err(|e| format!("sqlite_write_failed:{e}"))?;
            }
            let d = plan_digest(&plan);
            Ok((json!({"plan": plan, "digest": d}), 0))
        })(),
        AdapterAction::Approve {
            root,
            container,
            operation,
        } => (|| {
            validate_private_root(&root, &container)?;
            if !valid_operation_id(&operation) {
                return Err("invalid_operation_id".to_owned());
            }
            let _lock = FileLock::acquire_exclusive(&root.join("adapter.lock"))?;
            let db = Connection::open(root.join("operations.sqlite"))
                .map_err(|e| format!("sqlite_open_failed:{e}"))?;
            ensure_schema(&db)?;
            let body: String = db
                .query_row(
                    "SELECT body FROM plans WHERE id=?",
                    params![operation],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| format!("sqlite_read_failed:{e}"))?
                .ok_or("missing_plan")?;
            let plan: LabPlan = serde_json::from_str(&body).map_err(|_| "invalid_plan")?;
            let d = plan_digest(&plan);
            let existing: Option<String> = db
                .query_row(
                    "SELECT digest FROM approvals WHERE id=?",
                    params![operation],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| format!("sqlite_read_failed:{e}"))?;
            if existing.is_none() {
                db.execute(
                    "INSERT INTO approvals VALUES(?,?,?)",
                    params![operation, d, now_secs() + 120.0],
                )
                .map_err(|e| format!("sqlite_write_failed:{e}"))?;
            }
            Ok((json!({"approval": d, "operation": operation}), 0))
        })(),
        AdapterAction::Apply {
            root,
            container,
            operation,
            approval,
        } => (|| {
            validate_private_root(&root, &container)?;
            if !valid_operation_id(&operation) {
                return Err("invalid_operation_id".to_owned());
            }
            let _lock = FileLock::acquire_exclusive(&root.join("adapter.lock"))?;
            let db = Connection::open(root.join("operations.sqlite"))
                .map_err(|e| format!("sqlite_open_failed:{e}"))?;
            ensure_schema(&db)?;
            let body: String = db
                .query_row(
                    "SELECT body FROM plans WHERE id=?",
                    params![operation],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| format!("sqlite_read_failed:{e}"))?
                .ok_or("missing_plan")?;
            let plan: LabPlan = serde_json::from_str(&body).map_err(|_| "invalid_plan")?;
            let outcome = apply_once(
                &root,
                &db,
                &plan,
                &approval,
                now_secs(),
                || read_snapshot(&root, &container),
                || {
                    if docker_sql(&container, "SELECT pg_reload_conf()")? != "t" {
                        return Err("reload_not_acknowledged".to_owned());
                    }
                    if docker_sql(
                        &container,
                        "SELECT count(*) FROM pg_hba_file_rules WHERE error IS NOT NULL",
                    )? != "0"
                    {
                        return Err("invalid_hba".to_owned());
                    }
                    Ok(())
                },
            )?;
            let code = if outcome == ApplyOutcome::Applied {
                0
            } else {
                3
            };
            Ok((
                json!({
                    "state": outcome.as_str(),
                    "operation": operation,
                    "effect_verified": false,
                }),
                code,
            ))
        })(),
    };
    match result {
        Ok((value, code)) => {
            println!("{value}");
            code
        }
        Err(reason) => {
            println!("{}", json!({"state": "Unknown", "reason": reason}));
            3
        }
    }
}

pub fn execute(args: LocalPostgresArgs) -> Result<i32, GuardError> {
    if let Some(host) = args.ssh {
        if !valid_ssh_host(&host) || !valid_remote_bin(&args.remote_bin) {
            return Err(GuardError::ConfigInvalid);
        }
        let mut command = Command::new("ssh");
        command.args(["-o", "BatchMode=yes", "--", &host, &args.remote_bin]);
        command.args(["guard", "local-postgres", "--"]);
        for arg in &args.arguments {
            command.arg(arg);
        }
        let status = command.status().map_err(|_| GuardError::OperationFailed)?;
        return Ok(status.code().unwrap_or(3));
    }
    Ok(execute_local(&args.arguments))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    fn test_snapshot(root: &Path) -> LabSnapshot {
        let content = fs::read_to_string(root.join("config/veil-managed.conf")).unwrap();
        LabSnapshot {
            generation: "same-instance".to_owned(),
            invariant: "same-other-settings".to_owned(),
            version: canonical_digest(&json!(content)),
            required: content.contains(" reject"),
        }
    }

    fn setup() -> (tempfile::TempDir, Connection) {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("config")).unwrap();
        fs::write(
            dir.path().join("config/veil-managed.conf"),
            "host all all 127.0.0.1/32 trust\n",
        )
        .unwrap();
        let db = Connection::open(dir.path().join("operations.sqlite")).unwrap();
        ensure_schema(&db).unwrap();
        (dir, db)
    }

    fn issue_plan(
        root: &Path,
        db: &Connection,
        id: &str,
        action: &str,
        close_id: Option<&str>,
    ) -> LabPlan {
        let p = LabPlan {
            id: id.to_owned(),
            action: action.to_owned(),
            close_id: close_id.map(str::to_owned),
            before: test_snapshot(root),
            container: "vdg-c3d-lab".to_owned(),
        };
        let d = plan_digest(&p);
        db.execute(
            "INSERT INTO approvals VALUES(?,?,?)",
            params![id, d, now_secs() + 100.0],
        )
        .unwrap();
        p
    }

    #[test]
    fn separate_owned_restore_and_reclose() {
        let (dir, db) = setup();
        let root = dir.path();
        let p1 = issue_plan(root, &db, "close", "close", None);
        assert_eq!(
            apply_once(
                root,
                &db,
                &p1,
                &plan_digest(&p1),
                now_secs(),
                || Ok(test_snapshot(root)),
                || Ok(())
            )
            .unwrap(),
            ApplyOutcome::Applied
        );
        let p2 = issue_plan(root, &db, "restore", "restore", Some("close"));
        assert_eq!(
            apply_once(
                root,
                &db,
                &p2,
                &plan_digest(&p2),
                now_secs(),
                || Ok(test_snapshot(root)),
                || Ok(())
            )
            .unwrap(),
            ApplyOutcome::Applied
        );
        let p3 = issue_plan(root, &db, "reclose", "close", None);
        assert_eq!(
            apply_once(
                root,
                &db,
                &p3,
                &plan_digest(&p3),
                now_secs(),
                || Ok(test_snapshot(root)),
                || Ok(())
            )
            .unwrap(),
            ApplyOutcome::Applied
        );
        assert!(test_snapshot(root).required);
    }

    #[test]
    fn conflict_and_missing_approval_never_modify() {
        let (dir, db) = setup();
        let root = dir.path();
        let p = issue_plan(root, &db, "close", "close", None);
        let file = root.join("config/veil-managed.conf");
        fs::write(
            &file,
            format!("{}# foreign revision\n", fs::read_to_string(&file).unwrap()),
        )
        .unwrap();
        let before = fs::read_to_string(&file).unwrap();
        assert_eq!(
            apply_once(
                root,
                &db,
                &p,
                &plan_digest(&p),
                now_secs(),
                || Ok(test_snapshot(root)),
                || Ok(())
            )
            .unwrap(),
            ApplyOutcome::Conflict
        );
        assert_eq!(fs::read_to_string(&file).unwrap(), before);
        let p2 = issue_plan(root, &db, "new", "close", None);
        db.execute("DELETE FROM approvals", []).unwrap();
        assert_eq!(
            apply_once(
                root,
                &db,
                &p2,
                &plan_digest(&p2),
                now_secs(),
                || Ok(test_snapshot(root)),
                || Ok(())
            )
            .unwrap_err(),
            "separate_approval_required"
        );
        assert_eq!(fs::read_to_string(&file).unwrap(), before);
    }

    #[test]
    fn lost_response_and_dispatching_remain_query_only() {
        let (dir, db) = setup();
        let root = dir.path();
        for simulated_state in ["Unknown", "Dispatching"] {
            db.execute("DELETE FROM operations", []).unwrap();
            db.execute("DELETE FROM approvals", []).unwrap();
            let file = root.join("config/veil-managed.conf");
            fs::write(&file, "host all all 127.0.0.1/32 trust\n").unwrap();
            let p = issue_plan(root, &db, "close", "close", None);
            if simulated_state == "Unknown" {
                let res = apply_once(
                    root,
                    &db,
                    &p,
                    &plan_digest(&p),
                    now_secs(),
                    || Ok(test_snapshot(root)),
                    || Err("timeout".to_owned()),
                )
                .unwrap();
                assert_eq!(res, ApplyOutcome::Unknown);
            } else {
                let body = serde_json::to_string(&p).unwrap();
                db.execute(
                    "INSERT INTO operations VALUES(?,?,?,?,?)",
                    params![
                        p.id,
                        body,
                        "Dispatching",
                        Option::<String>::None,
                        Option::<f64>::None
                    ],
                )
                .unwrap();
            }
            let content = fs::read_to_string(&file).unwrap();
            let called = RefCell::new(false);
            let replay = apply_once(
                root,
                &db,
                &p,
                &plan_digest(&p),
                now_secs(),
                || Ok(test_snapshot(root)),
                || {
                    *called.borrow_mut() = true;
                    Ok(())
                },
            )
            .unwrap();
            assert_eq!(replay, ApplyOutcome::Existing(simulated_state.to_owned()));
            assert!(!*called.borrow());
            assert_eq!(fs::read_to_string(&file).unwrap(), content);
            let other = issue_plan(root, &db, "other", "restore", Some("close"));
            assert_eq!(
                apply_once(
                    root,
                    &db,
                    &other,
                    &plan_digest(&other),
                    now_secs(),
                    || Ok(test_snapshot(root)),
                    || Ok(())
                )
                .unwrap_err(),
                "unresolved_write"
            );
        }
    }

    #[test]
    fn canonical_digest_matches_python_sort_keys_separators() {
        let v = json!({"b": 1, "a": {"z": true, "y": "hello,world:test"}});
        // Python: json.dumps({"b": 1, "a": {"z": True, "y": "hello,world:test"}}, sort_keys=True)
        let expected_str = r#"{"a": {"y": "hello,world:test", "z": true}, "b": 1}"#;
        let mut h = Sha256::new();
        h.update(expected_str.as_bytes());
        assert_eq!(canonical_digest(&v), format!("{:x}", h.finalize()));
    }
}
