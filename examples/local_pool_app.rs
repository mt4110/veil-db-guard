//! Local-only stdin application. No cloud credentials, SQL migration or retries.
#[cfg(unix)]
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    use serde::Deserialize;
    use std::{
        io::{BufRead, Read},
        path::PathBuf,
        time::Duration,
    };
    use veil_db_guard::binding::{
        local_app::{LocalPoolApp, recovery::RecoveryRequest},
        runtime::LocalConnectionBundle,
    };
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Config {
        database: String,
        identity: String,
        target_generation: String,
        pool_generation: u64,
        capacity: usize,
        #[serde(default = "default_port")]
        port: u16,
        socket_directory: PathBuf,
        journal: PathBuf,
    }
    fn default_port() -> u16 {
        5432
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Work {
        work_id: String,
        timeout_millis: u64,
    }
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Input {
        Recovery(RecoveryRequest),
        Work(Work),
    }
    let path = std::env::args_os().nth(1).ok_or("config path required")?;
    let bytes = std::fs::read(path)?;
    if bytes.len() > 16384 {
        return Err("config too large".into());
    }
    let c: Config = serde_json::from_slice(&bytes)?;
    let cancel = tokio_util::sync::CancellationToken::new();
    let bundle = LocalConnectionBundle::new(
        c.database,
        c.identity,
        c.target_generation,
        c.pool_generation,
    )?
    .with_port(c.port)?;
    let app =
        LocalPoolApp::open(bundle, &c.socket_directory, c.capacity, &c.journal, &cancel).await?;
    let mut stdin = std::io::stdin().lock();
    loop {
        let mut line = String::new();
        let size = stdin.by_ref().take(16385).read_line(&mut line)?;
        if size == 0 {
            break;
        }
        if size > 16384 {
            return Err("work record too large".into());
        }
        let input: Input = serde_json::from_str(&line)?;
        let work = match input {
            Input::Work(w) => w,
            Input::Recovery(request) => {
                match app.recovery_request(request, &cancel).await {
                    Ok(result) => println!("{}", serde_json::json!({"recovery":result})),
                    Err(_) => println!(
                        "{}",
                        serde_json::json!({"verdict":"Unknown","reason":"recovery_request_not_accepted","original_work_replayed":false})
                    ),
                }
                continue;
            }
        };
        match app
            .run(
                &work.work_id,
                Duration::from_millis(work.timeout_millis),
                &cancel,
            )
            .await
        {
            Ok(observation) => println!(
                "{}",
                serde_json::json!({"local_capture":observation.capture_record(),"observation":observation})
            ),
            Err(_) => {
                println!(
                    "{}",
                    serde_json::json!({"outcome":"Unknown","reason":"work_not_dispatched_or_journal_unresolved"})
                );
                break;
            }
        }
    }
    Ok(())
}
#[cfg(not(unix))]
fn main() {
    eprintln!("local Unix pool is unsupported on this platform");
    std::process::exit(3);
}
