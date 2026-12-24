//! Small fixed-workload local application using the K11 physical session pool.
//! Its records are controller inputs, never cloud identity/TLS attestations.
use super::{
    BindingError,
    runtime::{LocalConnectionBundle, LocalSessionPool},
};
use crate::core::{
    c3_work::{WorkAttempt, WorkOutcome},
    local_work::sql_outcome,
};
use rusqlite::{Connection, params};
use serde::Serialize;
use std::{
    path::Path,
    sync::Mutex,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio_util::sync::CancellationToken;

#[derive(Debug, Serialize)]
pub struct LocalAppObservation {
    pub contract: &'static str,
    pub attempt: WorkAttempt,
    pub started: f64,
    pub finished: f64,
    pub kind: &'static str,
    pub sqlstate: Option<String>,
    pub checkout: Option<serde_json::Value>,
    pub committed_id: Option<i64>,
    pub backend_pid: Option<i32>,
}
impl LocalAppObservation {
    /// Bounded diagnostic wire for the local-controller archive recipe. The
    /// controller must pin/admit it; this JSON cannot confer trust by itself.
    pub fn capture_record(&self) -> serde_json::Value {
        match self.attempt.outcome {
            WorkOutcome::Succeeded => {
                serde_json::json!({"id":self.committed_id,"pid":self.backend_pid,"started":self.started,"finished":self.finished,"work_id":self.attempt.id,"checkout":self.checkout})
            }
            _ => {
                serde_json::json!({"kind":self.kind,"sqlstate":self.sqlstate,"at":self.finished,"work_id":self.attempt.id,"checkout":self.checkout})
            }
        }
    }
}
fn seconds() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}

pub struct LocalPoolApp {
    pool: LocalSessionPool,
    journal: Mutex<Connection>,
    journal_id: String,
    runtime_id: String,
    socket_directory: std::path::PathBuf,
}
impl LocalPoolApp {
    /// Journal is a NEW private path, or an existing owned journal. An uncertain
    /// operation blocks subsequent work across restarts. No automatic replay.
    pub async fn open(
        bundle: LocalConnectionBundle,
        socket_directory: &Path,
        capacity: usize,
        journal: &Path,
        cancel: &CancellationToken,
    ) -> Result<Self, BindingError> {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let parent = journal.parent().ok_or(BindingError::Invalid)?;
        let meta = std::fs::symlink_metadata(parent).map_err(|_| BindingError::Invalid)?;
        if !journal.is_absolute()
            || !meta.is_dir()
            || meta.uid() != unsafe { libc::geteuid() }
            || meta.mode() & 0o077 != 0
        {
            return Err(BindingError::Invalid);
        }
        let is_new = match std::fs::symlink_metadata(journal) {
            Ok(m)
                if !m.is_file()
                    || m.uid() != unsafe { libc::geteuid() }
                    || m.mode() & 0o077 != 0 =>
            {
                return Err(BindingError::Invalid);
            }
            Ok(_) => false,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(journal)
                    .map_err(|_| BindingError::Pending)?;
                true
            }
            Err(_) => return Err(BindingError::Invalid),
        };
        let mut db = Connection::open(journal).map_err(|_| BindingError::Pending)?;
        db.execute_batch("PRAGMA synchronous=FULL; PRAGMA trusted_schema=OFF;")
            .map_err(|_| BindingError::Pending)?;
        const APPLICATION_ID: i64 = 0x564C4150;
        if !is_new {
            let application_id: i64 = db
                .query_row("PRAGMA application_id", [], |r| r.get(0))
                .map_err(|_| BindingError::Invalid)?;
            if application_id != APPLICATION_ID {
                return Err(BindingError::Invalid);
            }
        }
        db.execute_batch("PRAGMA application_id=1447838032; CREATE TABLE IF NOT EXISTS app_scope(scope TEXT PRIMARY KEY); CREATE TABLE IF NOT EXISTS attempts(id TEXT PRIMARY KEY, outcome TEXT NOT NULL);").map_err(|_|BindingError::Pending)?;
        recovery::initialize(&db)?;
        let scope = bundle.scope_digest();
        let transaction = db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|_| BindingError::Pending)?;
        let old: Option<String> = transaction
            .query_row("SELECT scope FROM app_scope", [], |r| r.get(0))
            .optional()
            .map_err(|_| BindingError::Pending)?;
        if old.as_ref().is_some_and(|v| v != &scope) {
            return Err(BindingError::Invalid);
        }
        transaction
            .execute("INSERT OR IGNORE INTO app_scope VALUES(?)", [&scope])
            .map_err(|_| BindingError::Pending)?;
        let journal_id: Option<String> = transaction
            .query_row("SELECT id FROM recovery_journal", [], |r| r.get(0))
            .optional()
            .map_err(|_| BindingError::Pending)?;
        let journal_id = match journal_id {
            Some(id) => id,
            None => {
                let id = recovery::new_nonce()?;
                transaction
                    .execute("INSERT INTO recovery_journal VALUES(?)", [&id])
                    .map_err(|_| BindingError::Pending)?;
                id
            }
        };
        transaction.commit().map_err(|_| BindingError::Pending)?;
        let pool = LocalSessionPool::open(bundle, socket_directory, capacity, cancel).await?;
        Ok(Self {
            pool,
            journal: Mutex::new(db),
            journal_id,
            runtime_id: recovery::new_nonce()?,
            socket_directory: socket_directory.to_path_buf(),
        })
    }
    pub fn pool(&self) -> &LocalSessionPool {
        &self.pool
    }
    /// INSERT and read-back are fixed synthetic SQL. The schema is created by
    /// the dedicated lab setup, not by application startup.
    pub async fn run(
        &self,
        id: &str,
        timeout: Duration,
        cancel: &CancellationToken,
    ) -> Result<LocalAppObservation, BindingError> {
        if !crate::core::policy::valid_id(id)
            || timeout.is_zero()
            || timeout > Duration::from_secs(3)
        {
            return Err(BindingError::Invalid);
        }
        let started = seconds();
        let nonce = recovery::new_nonce()?;
        let bundle = self.pool.bundle()?;
        {
            let mut db = self.journal.lock().map_err(|_| BindingError::Pending)?;
            let transaction = db
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .map_err(|_| BindingError::Pending)?;
            let unresolved: u64 = transaction
                .query_row(
                    "SELECT count(*) FROM attempts a WHERE outcome IN ('Dispatching','Unknown') AND NOT EXISTS(SELECT 1 FROM recovery_resolutions r JOIN recovery_plans p ON p.id=r.plan_id WHERE r.work_id=a.id AND p.state IN ('Resumed','Admitted'))",
                    [],
                    |r| r.get(0),
                )
                .map_err(|_| BindingError::Pending)?;
            if unresolved > 0 {
                return Err(BindingError::Pending);
            }
            let slot: Option<(u64, u64)> = transaction
                .query_row(
                    "SELECT started,finished FROM recovery_slots WHERE work_id=?",
                    [id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(|_| BindingError::Pending)?;
            recovery::check_slot(&transaction, id, &self.runtime_id, bundle.generation())?;
            if slot.is_some_and(|(start, end)| started < start as f64 || started >= end as f64) {
                return Err(BindingError::Pending);
            }
            transaction
                .execute("INSERT INTO attempts VALUES(?,'Dispatching')", [id])
                .map_err(|_| BindingError::Pending)?;
            transaction
                .execute(
                    "INSERT INTO attempt_context VALUES(?,?,?,?,?,?,NULL)",
                    params![
                        id,
                        nonce,
                        bundle.scope_digest(),
                        bundle.generation(),
                        started,
                        Option::<String>::None
                    ],
                )
                .map_err(|_| BindingError::Pending)?;
            transaction.commit().map_err(|_| BindingError::Pending)?;
        }
        let mut observation = LocalAppObservation {
            contract: "local-unix-pool-work-v1",
            attempt: WorkAttempt {
                id: id.into(),
                started_at: started.floor() as u64,
                finished_at: 0,
                outcome: WorkOutcome::TimedOut,
            },
            started,
            finished: 0.0,
            kind: "unclassified_error",
            sqlstate: None,
            checkout: None,
            committed_id: None,
            backend_pid: None,
        };
        if let Ok(checkout) = self.pool.checkout() {
            if checkout.generation() != bundle.generation() {
                return Err(BindingError::Pending);
            }
            observation.checkout = checkout.sample().and_then(|s| serde_json::to_value(s).ok());
            let backend = serde_json::to_string(&checkout.backend_ref()?)
                .map_err(|_| BindingError::Pending)?;
            self.journal
                .lock()
                .map_err(|_| BindingError::Pending)?
                .execute(
                    "UPDATE attempt_context SET backend=? WHERE id=?",
                    params![backend, id],
                )
                .map_err(|_| BindingError::Pending)?;
            let action = async {
                let row=checkout.client().query_one("INSERT INTO public.veil_pool_events(work_id,payload,request_nonce) VALUES($1,'synthetic',$2) RETURNING id,pg_backend_pid()", &[&id,&nonce]).await?;
                let key: i64 = row.try_get(0)?;
                let pid: i32 = row.try_get(1)?;
                let verified = checkout
                    .client()
                    .query_one(
                        "SELECT count(*) FROM public.veil_pool_events WHERE id=$1 AND work_id=$2 AND request_nonce=$3 AND payload='synthetic'",
                        &[&key, &id, &nonce],
                    )
                    .await?
                    .try_get::<_, i64>(0)?
                    == 1;
                Ok::<_, tokio_postgres::Error>((key, pid, verified))
            };
            let result = tokio::select! {biased;
                _=cancel.cancelled()=>{observation.attempt.outcome=WorkOutcome::Cancelled;None},
                result=tokio::time::timeout(timeout,action)=>Some(result),
            };
            match result {
                Some(Ok(Ok((key, pid, true)))) => {
                    observation.attempt.outcome = WorkOutcome::Succeeded;
                    observation.kind = "succeeded";
                    observation.committed_id = Some(key);
                    observation.backend_pid = Some(pid);
                }
                Some(Ok(Ok((_, _, false)))) => {
                    observation.attempt.outcome = WorkOutcome::Failed;
                    observation.kind = "data_integrity_mismatch";
                }
                Some(Ok(Err(error))) => {
                    observation.sqlstate = error.as_db_error().map(|e| e.code().code().to_owned());
                    observation.attempt.outcome = sql_outcome(observation.sqlstate.as_deref());
                    observation.kind = if observation.sqlstate.is_some() {
                        "sql_error"
                    } else {
                        "unclassified_error"
                    };
                }
                Some(Err(_)) => {
                    observation.kind = "timeout";
                }
                None => {
                    observation.kind = "cancelled";
                }
            }
        }
        observation.finished = seconds();
        observation.attempt.finished_at = observation.finished.ceil() as u64;
        let state = match observation.attempt.outcome {
            WorkOutcome::Succeeded => "Succeeded",
            WorkOutcome::Failed => "Failed",
            _ => "Unknown",
        };
        let body = serde_json::to_string(&observation).map_err(|_| BindingError::Pending)?;
        let mut db = self.journal.lock().map_err(|_| BindingError::Pending)?;
        let tx = db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|_| BindingError::Pending)?;
        tx.execute(
            "UPDATE attempt_context SET finished=? WHERE id=?",
            params![observation.finished, id],
        )
        .map_err(|_| BindingError::Pending)?;
        tx.execute(
            "UPDATE attempts SET outcome=? WHERE id=? AND outcome='Dispatching'",
            params![state, id],
        )
        .map_err(|_| BindingError::Pending)?;
        tx.execute(
            "INSERT INTO attempt_results VALUES(?,?,?)",
            params![id, body, crate::core::hash_bytes(body.as_bytes())],
        )
        .map_err(|_| BindingError::Pending)?;
        tx.commit().map_err(|_| BindingError::Pending)?;
        Ok(observation)
    }
}
use rusqlite::OptionalExtension;
pub mod recovery;
