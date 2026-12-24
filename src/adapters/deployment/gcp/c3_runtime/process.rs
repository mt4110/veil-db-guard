//! Local trial subprocesses. Executables and their arguments come from registration.

use crate::adapters::source::{gce_host::SourceError, process};
use std::{path::Path, process::Stdio, time::Duration};
use tokio::{
    process::Child,
    sync::{mpsc, oneshot},
    task::JoinHandle,
    time::Instant,
};
use tokio_util::sync::CancellationToken;

const MAX_JOB_BYTES: usize = 256 * 1024;
const REAP_TIMEOUT: Duration = Duration::from_secs(2);
const APP_CHECK_INTERVAL: Duration = Duration::from_millis(100);

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub(super) enum ProcessError {
    #[error("invalid trial process specification")]
    InvalidSpec,
    #[error("trial process unavailable")]
    Unavailable,
    #[error("trial process input or output limit exceeded")]
    Limit,
    #[error("trial process deadline elapsed")]
    TimedOut,
    #[error("trial process cancelled")]
    Cancelled,
}

fn check_deadline(deadline: Instant, cancel: &CancellationToken) -> Result<(), ProcessError> {
    if Instant::now() >= deadline {
        return Err(ProcessError::TimedOut);
    }
    if cancel.is_cancelled() {
        return Err(ProcessError::Cancelled);
    }
    Ok(())
}

fn check_program(program: &Path) -> Result<(), ProcessError> {
    if !cfg!(any(target_os = "linux", target_os = "macos")) {
        return Err(ProcessError::Unavailable);
    }
    if !program.is_absolute() {
        return Err(ProcessError::InvalidSpec);
    }
    Ok(())
}

pub(super) async fn run_job(
    program: &Path,
    args: &[String],
    input: &[u8],
    max_output: usize,
    deadline: Instant,
    cancel: &CancellationToken,
) -> Result<Vec<u8>, ProcessError> {
    check_program(program)?;
    if input.len() > MAX_JOB_BYTES || max_output > MAX_JOB_BYTES {
        return Err(ProcessError::Limit);
    }
    check_deadline(deadline, cancel)?;
    process::run_until(program, args, input, max_output, deadline, cancel)
        .await
        .map_err(|error| match error {
            SourceError::Limit => ProcessError::Limit,
            SourceError::TimedOut => ProcessError::TimedOut,
            SourceError::Cancelled => ProcessError::Cancelled,
            _ => ProcessError::Unavailable,
        })
}

enum Cleanup {
    Pending(JoinHandle<Result<(), ProcessError>>),
    Done(Result<(), ProcessError>),
}

pub(super) struct AppProcess {
    pid: u32,
    deadline: Instant,
    cancel: CancellationToken,
    stop: CancellationToken,
    checks: mpsc::Sender<oneshot::Sender<()>>,
    cleanup: Cleanup,
}

impl AppProcess {
    /// An unexpected exit cancels the token shared by this trial's observers.
    pub(super) fn launch(
        program: &Path,
        args: &[String],
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<Self, ProcessError> {
        check_program(program)?;
        let runtime =
            tokio::runtime::Handle::try_current().map_err(|_| ProcessError::Unavailable)?;
        let mut command = process::scrubbed_command(program, args);
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        check_deadline(deadline, cancel)?;
        let child = command.spawn().map_err(|_| ProcessError::Unavailable)?;
        let group = process::ProcessGroup::new(child.id());
        let pid = child.id().ok_or(ProcessError::Unavailable)?;
        let stop = CancellationToken::new();
        let (checks, requests) = mpsc::channel(1);
        let cleanup = runtime.spawn(supervise(
            child,
            group,
            pid,
            deadline,
            cancel.clone(),
            stop.clone(),
            requests,
        ));
        Ok(Self {
            pid,
            deadline,
            cancel: cancel.clone(),
            stop,
            checks,
            cleanup: Cleanup::Pending(cleanup),
        })
    }

    pub(super) fn pid(&self) -> u32 {
        self.pid
    }

    pub(super) async fn ensure_running(&self) -> Result<(), ProcessError> {
        check_deadline(self.deadline, &self.cancel)?;
        let (reply, outcome) = oneshot::channel();
        let running = self.checks.send(reply).await.is_ok() && outcome.await.is_ok();
        check_deadline(self.deadline, &self.cancel)?;
        if !running {
            return Err(ProcessError::Unavailable);
        }
        Ok(())
    }

    pub(super) async fn stop(&mut self) -> Result<(), ProcessError> {
        self.stop.cancel();
        let result = match &mut self.cleanup {
            Cleanup::Pending(task) => task.await.unwrap_or(Err(ProcessError::Unavailable)),
            Cleanup::Done(result) => return *result,
        };
        self.cleanup = Cleanup::Done(result);
        result
    }
}

impl Drop for AppProcess {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

async fn supervise(
    mut child: Child,
    mut group: process::ProcessGroup,
    pid: u32,
    deadline: Instant,
    cancel: CancellationToken,
    stop: CancellationToken,
    mut checks: mpsc::Receiver<oneshot::Sender<()>>,
) -> Result<(), ProcessError> {
    let deadline = tokio::time::sleep_until(deadline);
    tokio::pin!(deadline);
    let mut monitor = tokio::time::interval(APP_CHECK_INTERVAL);
    monitor.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        let reply = tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            _ = stop.cancelled() => break,
            _ = &mut deadline => {
                cancel.cancel();
                break;
            }
            _ = monitor.tick() => None,
            request = checks.recv() => {
                let Some(reply) = request else { break };
                Some(reply)
            }
        };
        if !child_running(pid) {
            // The token is scoped to this trial and shared with its observers.
            cancel.cancel();
            break;
        }
        if let Some(reply) = reply {
            let _ = reply.send(());
        }
    }
    checks.close();
    drop(checks);
    group.kill();
    let _ = child.start_kill();
    tokio::time::timeout(REAP_TIMEOUT, child.wait())
        .await
        .map_err(|_| ProcessError::TimedOut)?
        .map_err(|_| ProcessError::Unavailable)?;
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn child_running(pid: u32) -> bool {
    // Leave the child unreaped until after signalling its process group.
    // This keeps the group ID reserved even if the leader has exited.
    loop {
        let mut info = std::mem::MaybeUninit::<libc::siginfo_t>::zeroed();
        let result = unsafe {
            libc::waitid(
                libc::P_PID,
                pid as libc::id_t,
                info.as_mut_ptr(),
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        };
        if result == 0 {
            return unsafe { info.assume_init().si_pid() == 0 };
        }
        if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
            return false;
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn child_running(_pid: u32) -> bool {
    false
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::PermissionsExt, path::PathBuf};

    fn script(dir: &Path, body: &str) -> PathBuf {
        let executable = dir.join("registered-app");
        fs::write(&executable, format!("#!/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
        executable
    }

    async fn marker(path: &Path, ready: impl Fn(&str) -> bool) -> String {
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if let Ok(value) = fs::read_to_string(path)
                    && ready(&value)
                {
                    return value;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap()
    }

    fn process_state(pid: &str) -> Option<String> {
        let output = std::process::Command::new("/bin/ps")
            .args(["-p", pid, "-o", "stat="])
            .output()
            .unwrap();
        output
            .status
            .success()
            .then(|| String::from_utf8(output.stdout).unwrap().trim().to_owned())
    }

    async fn await_group_stopped(leader: &str, descendant: &str) {
        tokio::time::timeout(Duration::from_secs(3), async {
            while process_state(leader).is_some()
                || process_state(descendant).is_some_and(|state| !state.starts_with('Z'))
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn app_is_started_once_with_closed_stdio_and_scrubbed_env() {
        let directory = tempfile::tempdir().unwrap();
        let path = script(
            directory.path(),
            r#"if IFS= read -r input; then exit 1; fi
/bin/sleep 30 &
printf '%s %s %s\n' "$$" "$!" "${HOME-unset}" >> "$1"
wait"#,
        );
        let record = directory.path().join("app-starts");
        let cancel = CancellationToken::new();
        let mut app = AppProcess::launch(
            &path,
            &[record.to_str().unwrap().into()],
            Instant::now() + Duration::from_secs(5),
            &cancel,
        )
        .unwrap();
        let recorded = marker(&record, |value| value.ends_with('\n')).await;
        let fields: Vec<_> = recorded.split_whitespace().collect();
        assert_eq!(fields.len(), 3);
        assert_eq!(fields[0], app.pid().to_string());
        assert_eq!(fields[2], "unset");
        app.ensure_running().await.unwrap();
        app.ensure_running().await.unwrap();
        cancel.cancel();
        // The supervisor stops while no controller method is running.
        await_group_stopped(fields[0], fields[1]).await;
        assert_eq!(app.ensure_running().await, Err(ProcessError::Cancelled));
        app.stop().await.unwrap();
        assert_eq!(fs::read_to_string(record).unwrap(), recorded);
    }

    #[tokio::test]
    async fn app_deadline_stops_the_group_and_an_early_exit_never_restarts() {
        let directory = tempfile::tempdir().unwrap();
        let path = script(
            directory.path(),
            r#"/bin/sleep 30 &
printf '%s %s\n' "$$" "$!" > "$1"
wait"#,
        );
        let record = directory.path().join("app-starts");
        let cancel = CancellationToken::new();
        let mut app = AppProcess::launch(
            &path,
            &[record.to_str().unwrap().into()],
            Instant::now() + Duration::from_secs(1),
            &cancel,
        )
        .unwrap();
        let recorded = marker(&record, |value| value.ends_with('\n')).await;
        let fields: Vec<_> = recorded.split_whitespace().collect();
        assert_eq!(fields.len(), 2);
        await_group_stopped(fields[0], fields[1]).await;
        assert!(cancel.is_cancelled());
        assert_eq!(app.ensure_running().await, Err(ProcessError::TimedOut));
        app.stop().await.unwrap();

        let path = script(
            directory.path(),
            r#"/bin/sleep 30 </dev/null >/dev/null 2>&1 &
printf '%s %s\n' "$$" "$!" >> "$1"
exit 1"#,
        );
        let record = directory.path().join("early-exit");
        let cancel = CancellationToken::new();
        let mut app = AppProcess::launch(
            &path,
            &[record.to_str().unwrap().into()],
            Instant::now() + Duration::from_secs(5),
            &cancel,
        )
        .unwrap();
        let recorded = marker(&record, |value| value.ends_with('\n')).await;
        let fields: Vec<_> = recorded.split_whitespace().collect();
        assert_eq!(fields.len(), 2);
        await_group_stopped(fields[0], fields[1]).await;
        assert!(cancel.is_cancelled());
        assert_eq!(app.ensure_running().await, Err(ProcessError::Cancelled));
        app.stop().await.unwrap();
        assert_eq!(fs::read_to_string(record).unwrap(), recorded);
    }

    #[tokio::test]
    async fn finite_jobs_use_literal_arguments_and_bounded_stdin_and_stdout() {
        let cancel = CancellationToken::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        assert_eq!(
            run_job(Path::new("cat"), &[], b"data", 4, deadline, &cancel).await,
            Err(ProcessError::InvalidSpec)
        );
        assert_eq!(
            run_job(Path::new("/bin/cat"), &[], b"data", 4, deadline, &cancel).await,
            Ok(b"data".to_vec())
        );
        assert_eq!(
            run_job(Path::new("/bin/cat"), &[], b"data", 3, deadline, &cancel).await,
            Err(ProcessError::Limit)
        );
        assert_eq!(
            run_job(
                Path::new("/bin/cat"),
                &[],
                &vec![0; MAX_JOB_BYTES + 1],
                1,
                deadline,
                &cancel,
            )
            .await,
            Err(ProcessError::Limit)
        );
        assert_eq!(
            run_job(
                Path::new("/usr/bin/printf"),
                &["%s".into(), "${HOME}; exit 1".into()],
                &[],
                64,
                deadline,
                &cancel,
            )
            .await,
            Ok(b"${HOME}; exit 1".to_vec())
        );
        assert_eq!(
            run_job(
                Path::new("/bin/sleep"),
                &["30".into()],
                &[],
                1,
                Instant::now() + Duration::from_millis(100),
                &cancel,
            )
            .await,
            Err(ProcessError::TimedOut)
        );
    }
}
