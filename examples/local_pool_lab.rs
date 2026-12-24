//! Pure-Rust disposable local PostgreSQL Unix-only lab runner.
//! Replaces `tests/run_local_pool_lab.py`. Retains lab data and always stops PostgreSQL.
use clap::Parser;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    env,
    fs::{self, DirBuilder},
    io::Write,
    net::TcpListener,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
use veil_db_guard::local_postgres_cli::canonical_digest;

#[derive(Debug, Parser)]
#[command(about = "Run local pool integration tests against a disposable PostgreSQL cluster")]
struct Args {
    #[arg(long)]
    pg_bin: PathBuf,
    #[arg(long)]
    recovery: bool,
}

fn sha256_file(path: &Path) -> Result<String, String> {
    let data = fs::read(path).map_err(|e| format!("read_failed:{e}"))?;
    let mut h = Sha256::new();
    h.update(&data);
    Ok(format!("{:x}", h.finalize()))
}

fn save_json(path: &Path, value: &Value) -> Result<(), String> {
    let text = serde_json::to_string_pretty(value).map_err(|_| "json_serialize_failed")?;
    fs::write(path, format!("{text}\n")).map_err(|e| format!("write_failed:{e}"))
}

fn run_pg(pg: &Path, bin: &str, args: &[&str], evidence: &Path) -> Result<String, String> {
    let mut cmd = Command::new(pg.join(bin));
    cmd.args(args);
    for (k, _) in env::vars() {
        if k.starts_with("PG") {
            cmd.env_remove(&k);
        }
    }
    let out = cmd.output().map_err(|e| format!("spawn_{bin}:{e}"))?;
    if !out.status.success() {
        let _ = fs::write(
            evidence.join("failed-command.log"),
            [out.stdout.as_slice(), out.stderr.as_slice()].concat(),
        );
        return Err(format!("{bin}_failed:{}", out.status));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

fn execute(args: Args) -> Result<(), String> {
    let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let runs_dir = repo.join("runs");
    fs::create_dir_all(&runs_dir).map_err(|e| format!("runs_dir:{e}"))?;
    let evidence = tempfile::Builder::new()
        .prefix("local-pool-integration-")
        .tempdir_in(&runs_dir)
        .map_err(|e| format!("evidence_dir:{e}"))?
        .keep();
    let lab = tempfile::Builder::new()
        .prefix("vdg-pgpool-")
        .tempdir_in("/tmp")
        .map_err(|e| format!("lab_dir:{e}"))?
        .keep();
    let socket = lab.join("socket");
    let journals = lab.join("journals");
    let data = lab.join("data");
    DirBuilder::new()
        .mode(0o700)
        .create(&socket)
        .map_err(|e| format!("socket_dir:{e}"))?;
    DirBuilder::new()
        .mode(0o700)
        .create(&journals)
        .map_err(|e| format!("journals_dir:{e}"))?;
    let pg = args.pg_bin.canonicalize().map_err(|_| "invalid_pg_bin")?;
    let port: u16 = if args.recovery {
        TcpListener::bind("127.0.0.1:0")
            .map_err(|e| format!("port_bind:{e}"))?
            .local_addr()
            .map_err(|e| format!("local_addr:{e}"))?
            .port()
    } else {
        5432
    };
    let port_s = port.to_string();
    let data_s = data.display().to_string();
    let socket_s = socket.display().to_string();
    let log_s = lab.join("postgres.log").display().to_string();

    run_pg(
        &pg,
        "initdb",
        &[
            "-D",
            &data_s,
            "-U",
            "postgres",
            "-A",
            "trust",
            "-E",
            "UTF8",
            "--no-locale",
        ],
        &evidence,
    )?;
    let pg_version = run_pg(&pg, "postgres", &["--version"], &evidence)?;
    save_json(
        &evidence.join("setup.json"),
        &json!({
            "lab": lab,
            "socket": socket,
            "data_retained": true,
            "postgres": pg_version,
        }),
    )?;
    if args.recovery {
        fs::write(
            data.join("pg_hba.conf"),
            "local all all trust\nhost all all 127.0.0.1/32 reject\n",
        )
        .map_err(|e| format!("hba_write:{e}"))?;
    }
    let opts = format!(
        "{} -k {socket_s} -p {port_s}",
        if args.recovery {
            "-h 127.0.0.1"
        } else {
            "-h ''"
        }
    );
    let mut started = false;
    let body: Result<(), String> = (|| {
        started = true;
        run_pg(
            &pg,
            "pg_ctl",
            &["-D", &data_s, "-l", &log_s, "-o", &opts, "-w", "start"],
            &evidence,
        )?;
        let sql = |stmt: &str| {
            run_pg(
                &pg,
                "psql",
                &[
                    "-XqAt",
                    "-v",
                    "ON_ERROR_STOP=1",
                    "-h",
                    &socket_s,
                    "-p",
                    &port_s,
                    "-U",
                    "postgres",
                    "-d",
                    "postgres",
                    "-c",
                    stmt,
                ],
                &evidence,
            )
        };
        let listen = sql("SHOW listen_addresses")?;
        if listen != if args.recovery { "127.0.0.1" } else { "" } {
            return Err("listen_addresses_mismatch".to_owned());
        }
        let schema = fs::read_to_string(repo.join("examples/local-pool/schema.sql"))
            .map_err(|_| "schema_read_failed")?;
        sql(&format!(
            "CREATE ROLE veil_app LOGIN; CREATE ROLE veil_recovery LOGIN; GRANT pg_read_all_stats TO veil_recovery;\n{schema}\nINSERT INTO public.veil_pool_events(work_id,payload,request_nonce) VALUES('preexisting','synthetic',repeat('b',64));"
        ))?;
        if args.recovery {
            sql(
                "GRANT SELECT ON pg_catalog.pg_hba_file_rules TO veil_recovery; GRANT EXECUTE ON FUNCTION pg_catalog.pg_hba_file_rules() TO veil_recovery; GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_system() TO veil_recovery; GRANT SELECT ON public.veil_pool_events TO veil_recovery;",
            )?;
            sql(
                "CREATE FUNCTION public.local_test_wait() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.work_id LIKE '%-fault' THEN PERFORM pg_advisory_xact_lock(4242); END IF; RETURN NEW; END $$; CREATE TRIGGER local_test_wait BEFORE INSERT ON public.veil_pool_events FOR EACH ROW EXECUTE FUNCTION public.local_test_wait();",
            )?;
        }
        let identifier = sql("SELECT system_identifier FROM pg_control_system()")?;
        let generation = canonical_digest(&json!([lab.display().to_string(), identifier]));
        let mut test_cmd = Command::new("cargo");
        test_cmd.current_dir(&repo).args([
            "test",
            "--locked",
            "--offline",
            "--test",
            if args.recovery {
                "local_recovery"
            } else {
                "local_pool_app"
            },
            "--",
            "--ignored",
            "--nocapture",
        ]);
        if args.recovery {
            test_cmd.args([
                "--exact",
                "real_recovery_training_committed_unknown_and_normal_failure_preservation",
            ]);
        }
        let test_out = test_cmd
            .env("VEIL_LOCAL_POOL_SOCKET", &socket_s)
            .env("VEIL_LOCAL_POOL_JOURNAL_DIR", &journals)
            .env("VEIL_LOCAL_POOL_GENERATION", &generation)
            .env("VEIL_LOCAL_POOL_PORT", &port_s)
            .output()
            .map_err(|e| format!("cargo_test_spawn:{e}"))?;
        fs::write(
            evidence.join("integration-test.log"),
            [test_out.stdout.as_slice(), test_out.stderr.as_slice()].concat(),
        )
        .map_err(|e| format!("write_failed:{e}"))?;
        if !test_out.status.success() {
            return Err(format!("cargo_test_failed:{}", test_out.status));
        }
        let build_out = Command::new("cargo")
            .current_dir(&repo)
            .args([
                "build",
                "--locked",
                "--offline",
                "--example",
                "local_pool_app",
            ])
            .output()
            .map_err(|e| format!("cargo_build_spawn:{e}"))?;
        if !build_out.status.success() {
            return Err("cargo_build_failed".to_owned());
        }
        let config = json!({
            "database": "postgres",
            "identity": "veil_app",
            "target_generation": generation,
            "pool_generation": 1,
            "capacity": 2,
            "socket_directory": socket,
            "journal": evidence.join("example.sqlite"),
            "port": port,
        });
        save_json(&evidence.join("app-config.json"), &config)?;
        let binary = repo.join("target/debug/examples/local_pool_app");
        let work = ["example-1", "preexisting", "example-2"]
            .iter()
            .map(|id| json!({"work_id": id, "timeout_millis": 2000}).to_string())
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        let mut child = Command::new(&binary)
            .current_dir(&repo)
            .arg(evidence.join("app-config.json"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|e| format!("app_spawn:{e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(work.as_bytes())
                .map_err(|e| format!("app_stdin:{e}"))?;
        }
        let app_out = child
            .wait_with_output()
            .map_err(|e| format!("app_wait:{e}"))?;
        if !app_out.status.success() {
            return Err("app_failed".to_owned());
        }
        fs::write(evidence.join("app-observations.jsonl"), &app_out.stdout)
            .map_err(|e| format!("write_failed:{e}"))?;
        let obs: Vec<Value> = String::from_utf8_lossy(&app_out.stdout)
            .lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect();
        let outcomes: Vec<&str> = obs
            .iter()
            .filter_map(|o| o["observation"]["attempt"]["outcome"].as_str())
            .collect();
        if outcomes != ["Succeeded", "Failed", "Succeeded"] {
            return Err("unexpected_app_outcomes".to_owned());
        }
        if obs[1]["local_capture"]["kind"].as_str() != Some("sql_error") {
            return Err("missing_archive_bridge".to_owned());
        }
        let mut replay = Command::new(&binary)
            .current_dir(&repo)
            .arg(evidence.join("app-config.json"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|e| format!("replay_spawn:{e}"))?;
        if let Some(mut stdin) = replay.stdin.take() {
            let line = json!({"work_id": "example-1", "timeout_millis": 2000}).to_string() + "\n";
            stdin
                .write_all(line.as_bytes())
                .map_err(|e| format!("replay_stdin:{e}"))?;
        }
        let replay_out = replay
            .wait_with_output()
            .map_err(|e| format!("replay_wait:{e}"))?;
        fs::write(evidence.join("replay-rejection.jsonl"), &replay_out.stdout)
            .map_err(|e| format!("write_failed:{e}"))?;
        let replay_json: Value =
            serde_json::from_slice(&replay_out.stdout).map_err(|_| "replay_json_invalid")?;
        if replay_json["outcome"].as_str() != Some("Unknown") {
            return Err("replayed_work_id".to_owned());
        }
        if sql("SELECT count(*) FROM public.veil_pool_events WHERE work_id='example-1'")? != "1" {
            return Err("unexpected_duplicate_write".to_owned());
        }
        save_json(
            &evidence.join("result.json"),
            &json!({
                "app_outcomes": outcomes,
                "confirmed_sql_failure": "23505",
                "pool_capacity": 2,
                "recovery_training_test": args.recovery,
                "cloud_operations": false,
                "push": false,
            }),
        )?;
        save_json(
            &evidence.join("binary.json"),
            &json!({"sha256": sha256_file(&binary)?}),
        )?;
        Ok(())
    })();
    if started {
        let status = Command::new(pg.join("pg_ctl"))
            .args(["-D", &data_s, "status"])
            .status();
        if status.is_ok_and(|s| s.success()) {
            let _ = run_pg(
                &pg,
                "pg_ctl",
                &["-D", &data_s, "-m", "fast", "-w", "stop"],
                &evidence,
            );
        }
        let stopped = Command::new(pg.join("pg_ctl"))
            .args(["-D", &data_s, "status"])
            .status()
            .is_ok_and(|s| s.code() == Some(3));
        let _ = save_json(
            &evidence.join("cleanup.json"),
            &json!({"postgres_stopped": stopped, "lab_data_retained": lab}),
        );
        if !stopped && body.is_ok() {
            return Err("database_stop_unconfirmed".to_owned());
        }
    }
    for src in [
        "examples/local_pool_lab.rs",
        "src/binding/local_app.rs",
        "examples/local_pool_app.rs",
        "tests/local_pool_app.rs",
    ] {
        let p = repo.join(src);
        if let Some(name) = p.file_name() {
            let _ = fs::copy(&p, evidence.join(name));
        }
    }
    let mut entries: Vec<PathBuf> = fs::read_dir(&evidence)
        .map_err(|_| "readdir_failed")?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.is_file() && p.file_name().is_some_and(|n| n != "SHA256SUMS"))
        .collect();
    entries.sort();
    let mut manifest = String::new();
    for p in entries {
        if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
            manifest.push_str(&format!("{}  {name}\n", sha256_file(&p)?));
        }
    }
    let _ = fs::write(evidence.join("SHA256SUMS"), manifest);
    body?;
    println!(
        "{}",
        json!({"evidence": evidence, "postgres_stopped": true})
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
