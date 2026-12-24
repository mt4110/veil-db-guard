//! Pure-Rust C3-D4 acceptance runner on an existing dedicated HBA lab host.
//! Replaces `scripts/c3d4_pool_lab.py`.
use clap::Parser;
use rusqlite::Connection;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, OpenOptions},
    os::unix::{fs::DirBuilderExt, io::AsRawFd},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::Duration,
};
use veil_db_guard::local_postgres_cli::{
    LabPlan, LabSnapshot, docker_output, docker_sql, plan_digest, read_snapshot, verify_isolation,
};

#[derive(Debug, Parser)]
#[command(about = "Run the C3-D4 acceptance binary on an existing dedicated HBA lab host")]
struct Args {
    #[arg(long)]
    root: PathBuf,
    #[arg(long)]
    container: String,
    #[arg(long)]
    expected_id: String,
    #[arg(long)]
    run: String,
    #[arg(long)]
    binary: PathBuf,
    #[arg(long)]
    schema: PathBuf,
}

fn valid_run_id(id: &str) -> bool {
    let Some(rest) = id.strip_prefix("c3d4-") else {
        return false;
    };
    rest.len() == 12
        && rest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn save_json(path: &Path, value: &Value) -> Result<(), String> {
    let text = serde_json::to_string_pretty(value).map_err(|_| "json_serialize_failed")?;
    fs::write(path, format!("{text}\n")).map_err(|e| format!("write_failed:{e}"))
}

fn verify_placement(
    root: &Path,
    container: &str,
    expected_id: &str,
    info: &Value,
) -> Result<(), String> {
    if info["Id"].as_str() != Some(expected_id) {
        return Err("container_id_mismatch".to_owned());
    }
    if info["HostConfig"]["Privileged"].as_bool() == Some(true) {
        return Err("privileged_container_forbidden".to_owned());
    }
    let mounts = info["Mounts"].as_array().ok_or("mounts_missing")?;
    if mounts.len() != 2 {
        return Err("unexpected_mount_count".to_owned());
    }
    for (target, sub) in [
        ("/veil-config", "config"),
        ("/var/lib/postgresql/data", "data"),
    ] {
        let m = mounts
            .iter()
            .find(|m| m["Destination"].as_str() == Some(target))
            .ok_or("missing_mount")?;
        if m["Type"].as_str() != Some("bind") {
            return Err("mount_not_bind".to_owned());
        }
        let src = Path::new(m["Source"].as_str().ok_or("mount_source_missing")?)
            .canonicalize()
            .map_err(|_| "mount_source_invalid")?;
        if src != root.join(sub) {
            return Err("mount_source_mismatch".to_owned());
        }
    }
    let cmd: Vec<&str> = info["Config"]["Cmd"]
        .as_array()
        .ok_or("cmd_missing")?
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    if cmd
        != [
            "-c",
            "hba_file=/veil-config/pg_hba.conf",
            "-c",
            "listen_addresses=127.0.0.1",
        ]
    {
        return Err("unexpected_container_cmd".to_owned());
    }
    let owner: Value =
        serde_json::from_slice(&fs::read(root.join("owner.json")).map_err(|_| "owner_missing")?)
            .map_err(|_| "owner_invalid")?;
    if owner != json!({"container": container, "contract": "veil-local-postgres-v1"}) {
        return Err("owner_mismatch".to_owned());
    }
    Ok(())
}

fn closed_receipt(root: &Path, container: &str) -> Result<Value, String> {
    let db = Connection::open_with_flags(
        root.join("operations.sqlite"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .map_err(|e| format!("sqlite_open_failed:{e}"))?;
    let pending: Option<i64> = db
        .query_row(
            "SELECT 1 FROM operations WHERE state IN ('Dispatching','Unknown') LIMIT 1",
            [],
            |r| r.get(0),
        )
        .ok();
    if pending.is_some() {
        return Err("unresolved_operation".to_owned());
    }
    let (op, body, state, after_raw, finished): (String, String, String, String, f64) = db
        .query_row(
            "SELECT id,body,state,after_json,finished FROM operations ORDER BY finished DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .map_err(|_| "missing_operation")?;
    let plan: LabPlan = serde_json::from_str(&body).map_err(|_| "invalid_plan")?;
    let after: LabSnapshot = serde_json::from_str(&after_raw).map_err(|_| "invalid_after")?;
    if state != "Applied" || plan.action != "close" || plan.container != container || plan.id != op
    {
        return Err("closed_receipt_mismatch".to_owned());
    }
    let (approval, expiry): (String, f64) = db
        .query_row(
            "SELECT digest,expires FROM approvals WHERE id=?",
            [&op],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|_| "missing_approval")?;
    if approval != plan_digest(&plan) || finished > expiry {
        return Err("approval_mismatch".to_owned());
    }
    let actual = read_snapshot(root, container)?;
    if actual != after || !actual.required {
        return Err("current_state_mismatch".to_owned());
    }
    let expected_conf = format!("# veil operation {op}\nhost all all 127.0.0.1/32 reject\n");
    let actual_conf =
        fs::read_to_string(root.join("config/veil-managed.conf")).map_err(|_| "conf_missing")?;
    if actual_conf != expected_conf {
        return Err("managed_conf_mismatch".to_owned());
    }
    Ok(json!({
        "operation": op,
        "plan": plan,
        "approval_digest": approval,
        "current": actual,
    }))
}

fn setup_fixture(container: &str, schema: &Path) -> Result<(), String> {
    let marker = "veil c3d4 dedicated synthetic fixture";
    let existing = docker_sql(
        container,
        "SELECT coalesce(obj_description(to_regclass('public.veil_pool_events')),'')",
    )?;
    if !existing.is_empty() {
        return if existing == marker {
            Ok(())
        } else {
            Err("unexpected_existing_table".to_owned())
        };
    }
    let schema_sql = fs::read_to_string(schema).map_err(|_| "schema_read_failed")?;
    let stmt = format!(
        "BEGIN;
         DO $fixture$ BEGIN
           IF to_regclass('public.veil_pool_events') IS NULL THEN
             IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname='veil_app') THEN CREATE ROLE veil_app LOGIN; END IF;
             IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname='veil_recovery') THEN CREATE ROLE veil_recovery LOGIN; END IF;
           END IF;
         END $fixture$;
         {schema_sql}
         COMMENT ON TABLE public.veil_pool_events IS '{marker}';
         GRANT pg_read_all_stats TO veil_recovery;
         GRANT SELECT ON pg_catalog.pg_hba_file_rules, public.veil_pool_events TO veil_recovery;
         GRANT EXECUTE ON FUNCTION pg_catalog.pg_hba_file_rules(), pg_catalog.pg_control_system() TO veil_recovery;
         CREATE FUNCTION public.veil_c3d4_wait() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN
           IF NEW.work_id LIKE 'c3d4-%-fault' THEN
             PERFORM pg_advisory_xact_lock(4242);
           END IF;
           RETURN NEW;
         END $$;
         CREATE TRIGGER veil_c3d4_wait BEFORE INSERT ON public.veil_pool_events
           FOR EACH ROW EXECUTE FUNCTION public.veil_c3d4_wait();
         COMMIT;"
    );
    docker_sql(container, &stmt).map(|_| ())
}

fn execute(args: Args) -> Result<(), String> {
    if !valid_run_id(&args.run) {
        return Err("invalid_run_id".to_owned());
    }
    let root = args
        .root
        .canonicalize()
        .map_err(|_| "root_not_found".to_owned())?;
    let out = root.join(&args.run);
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&out)
        .map_err(|e| format!("out_create_failed:{e}"))?;
    let lock_path = root.join("adapter.lock");
    if fs::symlink_metadata(&lock_path)
        .map_err(|_| "lock_missing")?
        .file_type()
        .is_symlink()
    {
        return Err("lock_symlink_forbidden".to_owned());
    }
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lock_path)
        .map_err(|e| format!("lock_open_failed:{e}"))?;
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err("lock_busy".to_owned());
    }
    let info = verify_isolation(&root, &args.container)?;
    verify_placement(&root, &args.container, &args.expected_id, &info)?;
    if info["State"]["Status"].as_str() != Some("exited") {
        return Err("container_must_be_stopped".to_owned());
    }
    let bin_bytes = fs::read(&args.binary).map_err(|_| "binary_read_failed")?;
    let mut hasher = Sha256::new();
    hasher.update(&bin_bytes);
    let binary_sha256 = format!("{:x}", hasher.finalize());
    save_json(
        &out.join("placement.json"),
        &json!({
            "container_id": info["Id"],
            "image": info["Image"],
            "network": info["HostConfig"]["NetworkMode"],
            "mounts": info["Mounts"],
            "ports": info["HostConfig"]["PortBindings"],
            "pre_state": info["State"]["Status"],
            "binary_sha256": binary_sha256,
        }),
    )?;
    let lab = format!("/tmp/{}", args.run);
    let id = info["Id"].as_str().ok_or("id_missing")?;
    let mut created = false;
    let mut orig_mode: Option<String> = None;
    let result: Result<(), String> = (|| {
        docker_output(&["start", id])?;
        let mut ready = false;
        for _ in 0..60 {
            if Command::new("sudo")
                .args([
                    "-n",
                    "docker",
                    "exec",
                    &args.container,
                    "pg_isready",
                    "-q",
                    "-U",
                    "postgres",
                ])
                .status()
                .is_ok_and(|s| s.success())
            {
                ready = true;
                break;
            }
            thread::sleep(Duration::from_millis(500));
        }
        if !ready {
            return Err("database_not_ready".to_owned());
        }
        let closure = closed_receipt(&root, &args.container)?;
        save_json(&out.join("closed-before.json"), &closure)?;
        let socket = docker_sql(&args.container, "SHOW unix_socket_directories")?;
        let server = docker_sql(
            &args.container,
            "SELECT current_setting('server_version'), system_identifier FROM pg_control_system()",
        )?;
        if !server.starts_with("17.") {
            return Err("expected_pg17".to_owned());
        }
        let uid = docker_output(&["exec", &args.container, "id", "-u", "postgres"])?;
        let stat_out = docker_output(&["exec", &args.container, "stat", "-Lc", "%u %a", &socket])?;
        let mut parts = stat_out.split_whitespace();
        if parts.next() != Some(uid.as_str()) {
            return Err("socket_uid_mismatch".to_owned());
        }
        orig_mode = parts.next().map(str::to_owned);
        docker_output(&["exec", &args.container, "chmod", "00700", &socket])?;
        save_json(
            &out.join("database.json"),
            &json!({"socket": socket, "server": server}),
        )?;
        setup_fixture(&args.container, &args.schema)?;
        docker_output(&[
            "exec",
            "-u",
            "postgres",
            &args.container,
            "mkdir",
            "-m",
            "0700",
            &lab,
        ])?;
        created = true;
        docker_output(&[
            "cp",
            &args.binary.display().to_string(),
            &format!("{}:{lab}/acceptance", args.container),
        ])?;
        docker_output(&[
            "exec",
            &args.container,
            "chmod",
            "0755",
            &format!("{lab}/acceptance"),
        ])?;
        let generation = closure["current"]["generation"]
            .as_str()
            .ok_or("generation_missing")?;
        let close_op = closure["operation"].as_str().ok_or("close_op_missing")?;
        let log = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(out.join("training.log"))
            .map_err(|_| "log_open_failed")?;
        let log_err = log.try_clone().map_err(|_| "log_clone_failed")?;
        let status = Command::new("sudo")
            .args([
                "-n",
                "docker",
                "exec",
                "-u",
                "postgres",
                "-e",
                &format!("VEIL_LOCAL_POOL_SOCKET={socket}"),
                "-e",
                "VEIL_LOCAL_POOL_PORT=5432",
                "-e",
                &format!("VEIL_LOCAL_POOL_GENERATION={generation}"),
                "-e",
                &format!("VEIL_LOCAL_POOL_JOURNAL_DIR={lab}"),
                "-e",
                &format!("VEIL_LOCAL_POOL_CLOSE_OPERATION={close_op}"),
                "-e",
                &format!("VEIL_LOCAL_POOL_TRAINING_ID={}", args.run),
                &args.container,
                &format!("{lab}/acceptance"),
                "hp_ubuntu_closed_pool_recovery",
                "--exact",
                "--ignored",
                "--nocapture",
            ])
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(log_err))
            .status()
            .map_err(|e| format!("test_spawn_failed:{e}"))?;
        let after = closed_receipt(&root, &args.container)?;
        save_json(&out.join("closed-after.json"), &after)?;
        if closure != after {
            return Err("closed_state_changed".to_owned());
        }
        if !status.success() {
            return Err(format!("training_failed:{status}"));
        }
        Ok(())
    })();
    if created {
        for suffix in ["", "-wal", "-shm"] {
            let name = format!("{}.sqlite{suffix}", args.run);
            if Command::new("sudo")
                .args([
                    "-n",
                    "docker",
                    "exec",
                    &args.container,
                    "test",
                    "-f",
                    &format!("{lab}/{name}"),
                ])
                .status()
                .is_ok_and(|s| s.success())
            {
                let _ = docker_output(&[
                    "cp",
                    &format!("{}:{lab}/{name}", args.container),
                    &out.join(&name).display().to_string(),
                ]);
            }
        }
    }
    if let Some(m) = orig_mode {
        let _ = docker_output(&[
            "exec",
            &args.container,
            "chmod",
            &format!("0{m:0>4}"),
            "/var/run/postgresql",
        ]);
    }
    let _ = docker_output(&["stop", "--time", "10", id]);
    if let Ok(stopped) = verify_isolation(&root, &args.container) {
        let _ = save_json(
            &out.join("stopped.json"),
            &json!({"container_id": stopped["Id"], "state": stopped["State"]}),
        );
    }
    unsafe {
        libc::flock(lock.as_raw_fd(), libc::LOCK_UN);
    }
    result
}

fn main() {
    let args = Args::parse();
    if let Err(err) = execute(args) {
        eprintln!("{err}");
        std::process::exit(3);
    }
}
