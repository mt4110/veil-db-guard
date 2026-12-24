//! Local journal authority. Native captures are made here, not imported from JSON
//! verdicts. Local operator trust, no cloud/source authentication assertion.
use super::*;
use crate::core::{
    hash_bytes,
    local_recovery::*,
    policy::{valid_hash, valid_id},
};
use serde::{Deserialize, Serialize};
mod native;
use native::{Capture, Context};

pub(super) fn new_nonce() -> Result<String, BindingError> {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut b = [0; 32];
    SystemRandom::new()
        .fill(&mut b)
        .map_err(|_| BindingError::Pending)?;
    Ok(b.iter().map(|x| format!("{x:02x}")).collect())
}
pub(super) fn initialize(db: &Connection) -> Result<(), BindingError> {
    db.execute_batch("CREATE TABLE IF NOT EXISTS recovery_journal(id TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS attempt_results(id TEXT PRIMARY KEY,body TEXT NOT NULL,digest TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS attempt_context(id TEXT PRIMARY KEY,nonce TEXT NOT NULL,scope TEXT NOT NULL,generation INTEGER NOT NULL,started REAL NOT NULL,backend TEXT,finished REAL);
CREATE TABLE IF NOT EXISTS recovery_plans(id TEXT PRIMARY KEY,body TEXT NOT NULL,digest TEXT NOT NULL,state TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS recovery_slots(work_id TEXT PRIMARY KEY,plan_id TEXT NOT NULL,started INTEGER NOT NULL,finished INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS recovery_approvals(id TEXT PRIMARY KEY,body TEXT NOT NULL,digest TEXT NOT NULL,state TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS recovery_captures(id TEXT PRIMARY KEY,plan_id TEXT NOT NULL,kind TEXT NOT NULL,body TEXT NOT NULL,digest TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS recovery_events(plan_id TEXT NOT NULL,kind TEXT NOT NULL,at INTEGER NOT NULL,reference TEXT NOT NULL,PRIMARY KEY(plan_id,kind));
CREATE TABLE IF NOT EXISTS recovery_resolutions(work_id TEXT PRIMARY KEY,plan_id TEXT NOT NULL,capture_id TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS recovery_reports(plan_id TEXT PRIMARY KEY,body TEXT NOT NULL,digest TEXT NOT NULL);").map_err(|_|BindingError::Pending)
}
fn digest<T: Serialize>(v: &T) -> Result<String, BindingError> {
    Ok(hash_bytes(
        &serde_json::to_vec(v).map_err(|_| BindingError::Invalid)?,
    ))
}
fn encode<T: Serialize>(v: &T) -> Result<String, BindingError> {
    serde_json::to_string(v).map_err(|_| BindingError::Invalid)
}
fn decode<T: serde::de::DeserializeOwned>(v: &str) -> Result<T, BindingError> {
    serde_json::from_str(v).map_err(|_| BindingError::Invalid)
}
fn plan(db: &Connection, id: &str) -> Result<RecoveryPlan, BindingError> {
    let (body, hash): (String, String) = db
        .query_row(
            "SELECT body,digest FROM recovery_plans WHERE id=?",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|_| BindingError::Pending)?;
    let p: RecoveryPlan = decode(&body)?;
    if !p.validate() || p.digest() != hash {
        return Err(BindingError::Invalid);
    }
    Ok(p)
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalRecord {
    pub id: String,
    pub plan_digest: String,
    pub purpose: Purpose,
    pub approver: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub state_digest: String,
}
fn state_digest(db: &Connection, p: &RecoveryPlan) -> Result<String, BindingError> {
    let state: String = db
        .query_row(
            "SELECT state FROM recovery_plans WHERE id=?",
            [&p.id],
            |r| r.get(0),
        )
        .map_err(|_| BindingError::Pending)?;
    let mut stmt = db
        .prepare("SELECT id,digest FROM recovery_captures WHERE plan_id=? ORDER BY id")
        .map_err(|_| BindingError::Pending)?;
    let captures = stmt
        .query_map([&p.id], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })
        .map_err(|_| BindingError::Pending)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| BindingError::Pending)?;
    digest(&(p.digest(), state, captures))
}
fn consume(
    db: &mut Connection,
    p: &RecoveryPlan,
    id: &str,
    purpose: Purpose,
) -> Result<(), BindingError> {
    let tx = db
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(|_| BindingError::Pending)?;
    let (body, hash, status): (String, String, String) = tx
        .query_row(
            "SELECT body,digest,state FROM recovery_approvals WHERE id=?",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .map_err(|_| BindingError::Pending)?;
    let a: ApprovalRecord = decode(&body)?;
    let now = crate::domain::now();
    if status != "Issued"
        || digest(&a)? != hash
        || a.plan_digest != p.digest()
        || a.purpose != purpose
        || now < a.issued_at
        || now >= a.expires_at
        || now >= p.expires_at
        || a.state_digest != state_digest(&tx, p)?
    {
        return Err(BindingError::Pending);
    }
    tx.execute(
        "UPDATE recovery_approvals SET state='Dispatching' WHERE id=?",
        [id],
    )
    .map_err(|_| BindingError::Pending)?;
    if purpose == Purpose::FaultRecord {
        let n=tx.execute("UPDATE recovery_plans SET state='FaultDispatchRecorded' WHERE id=? AND state='Baseline'",[&p.id]).map_err(|_|BindingError::Pending)?;
        if n != 1 {
            return Err(BindingError::Pending);
        }
    }
    if purpose == Purpose::Resume {
        let n=tx.execute("UPDATE recovery_plans SET state='ResumeDispatching' WHERE id=? AND state='Resolved'",[&p.id]).map_err(|_|BindingError::Pending)?;
        if n != 1 {
            return Err(BindingError::Pending);
        }
    }
    tx.commit().map_err(|_| BindingError::Pending)
}
impl LocalPoolApp {
    pub fn recovery_runtime_id(&self) -> &str {
        &self.runtime_id
    }
    pub fn recovery_journal_id(&self) -> &str {
        &self.journal_id
    }
    pub fn register_recovery(&self, p: &RecoveryPlan) -> Result<String, BindingError> {
        let bundle = self.pool.bundle()?;
        if p.backend != self.pool.checkout()?.backend_ref()? || p.created_at > crate::domain::now()
        {
            return Err(BindingError::Invalid);
        }
        if !p.validate()
            || p.journal_id != self.journal_id
            || p.app_instance_id != self.runtime_id
            || p.scope_digest != bundle.scope_digest()
            || p.target_generation != bundle.target_generation()
            || p.database != bundle.database()
            || p.app_identity != bundle.identity()
            || p.pool_generation != bundle.generation()
            || p.port != bundle.port()
            || p.windows[0].started_at < crate::domain::now()
        {
            return Err(BindingError::Invalid);
        }
        let mut db = self.journal.lock().map_err(|_| BindingError::Pending)?;
        let tx = db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|_| BindingError::Pending)?;
        let count: u64 = tx
            .query_row(
                "SELECT count(*) FROM recovery_plans WHERE state!='Admitted'",
                [],
                |r| r.get(0),
            )
            .map_err(|_| BindingError::Pending)?;
        if count > 0 {
            return Err(BindingError::Pending);
        }
        for w in &p.windows {
            for id in &w.work_ids {
                let count: u64 = tx
                    .query_row("SELECT count(*) FROM attempts WHERE id=?", [id], |r| {
                        r.get(0)
                    })
                    .map_err(|_| BindingError::Pending)?;
                if count > 0 {
                    return Err(BindingError::Invalid);
                }
                tx.execute(
                    "INSERT INTO recovery_slots VALUES(?,?,?,?)",
                    params![id, p.id, w.started_at, w.finished_at],
                )
                .map_err(|_| BindingError::Pending)?;
            }
        }
        tx.execute(
            "INSERT INTO recovery_plans VALUES(?,?,?,'Planned')",
            params![p.id, encode(p)?, p.digest()],
        )
        .map_err(|_| BindingError::Pending)?;
        tx.commit().map_err(|_| BindingError::Pending)?;
        Ok(p.digest())
    }
    pub fn approve_recovery(
        &self,
        plan_id: &str,
        id: &str,
        purpose: Purpose,
        approver: &str,
        expires_at: u64,
    ) -> Result<ApprovalRecord, BindingError> {
        if !valid_id(id) || !valid_id(approver) {
            return Err(BindingError::Invalid);
        }
        let mut db = self.journal.lock().map_err(|_| BindingError::Pending)?;
        let tx = db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|_| BindingError::Pending)?;
        let p = plan(&tx, plan_id)?;
        let old: Option<String> = tx
            .query_row(
                "SELECT body FROM recovery_approvals WHERE id=?",
                [id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|_| BindingError::Pending)?;
        if let Some(body) = old {
            let a: ApprovalRecord = decode(&body)?;
            if a.plan_digest != p.digest() || a.purpose != purpose || a.approver != approver {
                return Err(BindingError::Invalid);
            }
            return Ok(a);
        }
        let now = crate::domain::now();
        if expires_at <= now || expires_at > p.expires_at || expires_at - now > 120 {
            return Err(BindingError::Invalid);
        }
        let state: String = tx
            .query_row(
                "SELECT state FROM recovery_plans WHERE id=?",
                [plan_id],
                |r| r.get(0),
            )
            .map_err(|_| BindingError::Pending)?;
        let valid = match purpose {
            Purpose::FaultRecord => state == "Baseline",
            Purpose::Resolve => state == "Armed" || state == "FaultObserved",
            Purpose::Resume => state == "Resolved",
            Purpose::Admit => state == "Resumed",
        };
        if !valid {
            return Err(BindingError::Pending);
        }
        let a = ApprovalRecord {
            id: id.into(),
            plan_digest: p.digest(),
            purpose,
            approver: approver.into(),
            issued_at: now,
            expires_at,
            state_digest: state_digest(&tx, &p)?,
        };
        tx.execute(
            "INSERT INTO recovery_approvals VALUES(?,?,?,'Issued')",
            params![id, encode(&a)?, digest(&a)?],
        )
        .map_err(|_| BindingError::Pending)?;
        tx.commit().map_err(|_| BindingError::Pending)?;
        Ok(a)
    }
    /// Records an approved dispatch boundary only; it never injects a fault.
    pub fn arm_recovery_fault(&self, plan_id: &str, approval: &str) -> Result<(), BindingError> {
        let mut db = self.journal.lock().map_err(|_| BindingError::Pending)?;
        let p = plan(&db, plan_id)?;
        let now = crate::domain::now();
        if p.app_instance_id != self.runtime_id
            || now < p.windows[1].started_at
            || now >= p.windows[1].finished_at
        {
            return Err(BindingError::Pending);
        }
        consume(&mut db, &p, approval, Purpose::FaultRecord)?;
        let tx = db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|_| BindingError::Pending)?;
        tx.execute(
            "INSERT INTO recovery_events VALUES(?,'armed',?,?)",
            params![plan_id, now, approval],
        )
        .map_err(|_| BindingError::Pending)?;
        tx.execute(
            "UPDATE recovery_plans SET state='Armed' WHERE id=? AND state='FaultDispatchRecorded'",
            [plan_id],
        )
        .map_err(|_| BindingError::Pending)?;
        tx.execute(
            "UPDATE recovery_approvals SET state='Consumed' WHERE id=?",
            [approval],
        )
        .map_err(|_| BindingError::Pending)?;
        tx.commit().map_err(|_| BindingError::Pending)
    }
    pub async fn capture_recovery_baseline(
        &self,
        plan_id: &str,
        capture_id: &str,
        cancel: &CancellationToken,
    ) -> Result<(), BindingError> {
        let p = {
            let db = self.journal.lock().map_err(|_| BindingError::Pending)?;
            plan(&db, plan_id)?
        };
        let capture = native::capture(self, &p, None, cancel).await?;
        if capture.backend_gone || !capture.protection.all_required_effects_satisfied {
            return Err(BindingError::Pending);
        }
        let mut db = self.journal.lock().map_err(|_| BindingError::Pending)?;
        let tx = db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|_| BindingError::Pending)?;
        let state: String = tx
            .query_row(
                "SELECT state FROM recovery_plans WHERE id=?",
                [plan_id],
                |r| r.get(0),
            )
            .map_err(|_| BindingError::Pending)?;
        if state != "Planned" {
            return Err(BindingError::Pending);
        }
        persist(&tx, &p, capture_id, "baseline", &capture)?;
        tx.execute(
            "UPDATE recovery_plans SET state='Baseline' WHERE id=?",
            [plan_id],
        )
        .map_err(|_| BindingError::Pending)?;
        tx.commit().map_err(|_| BindingError::Pending)
    }
    pub async fn resolve_recovery_work(
        &self,
        plan_id: &str,
        work_id: &str,
        approval: &str,
        capture_id: &str,
        cancel: &CancellationToken,
    ) -> Result<&'static str, BindingError> {
        let (p, context) = {
            let mut db = self.journal.lock().map_err(|_| BindingError::Pending)?;
            let p = plan(&db, plan_id)?;
            if p.window_for(work_id)
                .is_none_or(|w| w.stage != Stage::Fault)
            {
                return Err(BindingError::Invalid);
            }
            let ctx = work_context(&db, &p, work_id)?;
            consume(&mut db, &p, approval, Purpose::Resolve)?;
            (p, ctx)
        };
        let capture = match native::capture(self, &p, Some(&context), cancel).await {
            Ok(c) => c,
            Err(e) => return Err(e),
        };
        let committed = capture.committed
            && capture.backend_gone
            && capture.protection.all_required_effects_satisfied;
        let mut db = self.journal.lock().map_err(|_| BindingError::Pending)?;
        let tx = db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|_| BindingError::Pending)?;
        // Re-read the immutable nonce/backend context after I/O. Never replace
        // an existing resolution or rewrite the original Unknown outcome.
        if work_context(&tx, &p, work_id)? != context {
            return Err(BindingError::Pending);
        }
        finish_check(&tx, &p, approval, Purpose::Resolve)?;
        persist(&tx, &p, capture_id, "resolution", &capture)?;
        if committed {
            tx.execute(
                "INSERT INTO recovery_resolutions VALUES(?,?,?)",
                params![work_id, plan_id, capture_id],
            )
            .map_err(|_| BindingError::Pending)?;
            let missing:u64=tx.query_row("SELECT count(*) FROM recovery_slots s LEFT JOIN recovery_resolutions r ON r.work_id=s.work_id WHERE s.plan_id=? AND s.work_id IN (SELECT work_id FROM recovery_slots WHERE started=?) AND r.work_id IS NULL",params![plan_id,p.windows[1].started_at],|r|r.get(0)).map_err(|_|BindingError::Pending)?;
            if missing == 0 {
                tx.execute(
                    "UPDATE recovery_plans SET state='Resolved' WHERE id=?",
                    [plan_id],
                )
                .map_err(|_| BindingError::Pending)?;
            }
        }
        tx.execute(
            "UPDATE recovery_approvals SET state='Consumed' WHERE id=?",
            [approval],
        )
        .map_err(|_| BindingError::Pending)?;
        tx.commit().map_err(|_| BindingError::Pending)?;
        Ok(if committed {
            "CommittedConfirmed"
        } else {
            "Unknown"
        })
    }
}
fn persist(
    db: &Connection,
    p: &RecoveryPlan,
    id: &str,
    kind: &str,
    c: &Capture,
) -> Result<(), BindingError> {
    if !valid_id(id) {
        return Err(BindingError::Invalid);
    }
    db.execute(
        "INSERT INTO recovery_captures VALUES(?,?,?,?,?)",
        params![id, p.id, kind, encode(c)?, digest(c)?],
    )
    .map_err(|_| BindingError::Pending)?;
    Ok(())
}
fn work_context(db: &Connection, p: &RecoveryPlan, id: &str) -> Result<Context, BindingError> {
    let (nonce,scope,generation,backend,started,finished,outcome):(String,String,u64,String,f64,Option<f64>,String)=db.query_row("SELECT c.nonce,c.scope,c.generation,c.backend,c.started,c.finished,a.outcome FROM attempt_context c JOIN attempts a ON a.id=c.id WHERE c.id=?",[id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?))).map_err(|_|BindingError::Pending)?;
    let backend: BackendRef = decode(&backend)?;
    if !valid_hash(&nonce)
        || scope != p.scope_digest
        || generation != p.pool_generation
        || backend != p.backend
        || !matches!(outcome.as_str(), "Unknown" | "Dispatching")
    {
        return Err(BindingError::Pending);
    }
    Ok(Context {
        work_id: id.into(),
        nonce,
        backend,
        started,
        finished,
    })
}
impl LocalPoolApp {
    pub async fn inspect_recovery_target(
        &self,
        recovery_identity: &str,
        cancel: &CancellationToken,
    ) -> Result<TargetInfo, BindingError> {
        native::inspect_target(self, recovery_identity, cancel).await
    }
    pub async fn resume_recovery_pool(
        &self,
        plan_id: &str,
        approval: &str,
        capture_id: &str,
        cancel: &CancellationToken,
    ) -> Result<(), BindingError> {
        let p = {
            let mut db = self.journal.lock().map_err(|_| BindingError::Pending)?;
            let p = plan(&db, plan_id)?;
            let state: String = db
                .query_row(
                    "SELECT state FROM recovery_plans WHERE id=?",
                    [plan_id],
                    |r| r.get(0),
                )
                .map_err(|_| BindingError::Pending)?;
            if state != "Resolved"
                || p.app_instance_id != self.runtime_id
                || self.pool.bundle()?.generation() != p.pool_generation
            {
                return Err(BindingError::Pending);
            }
            consume(&mut db, &p, approval, Purpose::Resume)?;
            db.execute(
                "UPDATE recovery_plans SET state='ResumeDispatching' WHERE id=?",
                [plan_id],
            )
            .map_err(|_| BindingError::Pending)?;
            p
        };
        let before = native::capture(self, &p, None, cancel).await?;
        if !before.backend_gone || !before.protection.all_required_effects_satisfied {
            return Err(BindingError::Pending);
        }
        let replacement = LocalConnectionBundle::new(
            p.database.clone(),
            p.app_identity.clone(),
            p.target_generation.clone(),
            p.replacement_generation,
        )?
        .with_port(p.port)?;
        self.pool
            .switch(
                p.pool_generation,
                replacement,
                &self.socket_directory,
                cancel,
            )
            .await?;
        let after = native::capture(self, &p, None, cancel).await?;
        if !after.protection.all_required_effects_satisfied
            || after.pool_generation() != p.replacement_generation
        {
            return Err(BindingError::Pending);
        }
        let mut db = self.journal.lock().map_err(|_| BindingError::Pending)?;
        let tx = db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|_| BindingError::Pending)?;
        finish_check(&tx, &p, approval, Purpose::Resume)?;
        persist(&tx, &p, capture_id, "resume", &after)?;
        tx.execute(
            "INSERT INTO recovery_events VALUES(?,'resumed',?,?)",
            params![plan_id, after.finished(), capture_id],
        )
        .map_err(|_| BindingError::Pending)?;
        tx.execute(
            "UPDATE recovery_plans SET state='Resumed' WHERE id=? AND state='ResumeDispatching'",
            [plan_id],
        )
        .map_err(|_| BindingError::Pending)?;
        tx.execute(
            "UPDATE recovery_approvals SET state='Consumed' WHERE id=?",
            [approval],
        )
        .map_err(|_| BindingError::Pending)?;
        tx.commit().map_err(|_| BindingError::Pending)
    }
    pub fn recovery_status(&self, plan_id: &str) -> Result<TrainingReport, BindingError> {
        let db = self.journal.lock().map_err(|_| BindingError::Pending)?;
        let p = plan(&db, plan_id)?;
        let mut report = training_report(&db, &p)?;
        let saved: Option<(String, String)> = db
            .query_row(
                "SELECT body,digest FROM recovery_reports WHERE plan_id=?",
                [plan_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|_| BindingError::Pending)?;
        if let Some((body, hash)) = saved {
            if hash_bytes(body.as_bytes()) != hash {
                return Err(BindingError::Invalid);
            }
            report.admission_recorded = true;
        }
        Ok(report)
    }
    pub async fn admit_recovery_training(
        &self,
        plan_id: &str,
        approval: &str,
        capture_id: &str,
        cancel: &CancellationToken,
    ) -> Result<TrainingReport, BindingError> {
        let (p, attempts_hash) = {
            let mut db = self.journal.lock().map_err(|_| BindingError::Pending)?;
            let p = plan(&db, plan_id)?;
            if crate::domain::now() < p.windows[2].finished_at
                || p.app_instance_id != self.runtime_id
            {
                return Err(BindingError::Pending);
            }
            consume(&mut db, &p, approval, Purpose::Admit)?;
            let hash = attempts_digest(&db, &p)?;
            (p, hash)
        };
        // Missing native proof does not erase an independently known failure in
        // the normal window. Persist a report even when this capture is absent.
        let capture = native::capture(self, &p, None, cancel).await;
        let mut db = self.journal.lock().map_err(|_| BindingError::Pending)?;
        let tx = db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|_| BindingError::Pending)?;
        finish_check(&tx, &p, approval, Purpose::Admit)?;
        if attempts_digest(&tx, &p)? != attempts_hash {
            return Err(BindingError::Pending);
        }
        if let Ok(c) = capture {
            persist(&tx, &p, capture_id, "post", &c)?;
        }
        let mut report = training_report(&tx, &p)?;
        report.admission_recorded = true;
        let body = encode(&report)?;
        tx.execute(
            "INSERT INTO recovery_reports VALUES(?,?,?)",
            params![plan_id, body, hash_bytes(body.as_bytes())],
        )
        .map_err(|_| BindingError::Pending)?;
        tx.execute(
            "UPDATE recovery_plans SET state='Admitted' WHERE id=? AND state='Resumed'",
            [plan_id],
        )
        .map_err(|_| BindingError::Pending)?;
        tx.execute(
            "UPDATE recovery_approvals SET state='Consumed' WHERE id=?",
            [approval],
        )
        .map_err(|_| BindingError::Pending)?;
        tx.commit().map_err(|_| BindingError::Pending)?;
        Ok(report)
    }
}
fn finish_check(
    db: &Connection,
    p: &RecoveryPlan,
    id: &str,
    purpose: Purpose,
) -> Result<(), BindingError> {
    let (body, hash, state): (String, String, String) = db
        .query_row(
            "SELECT body,digest,state FROM recovery_approvals WHERE id=?",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .map_err(|_| BindingError::Pending)?;
    let a: ApprovalRecord = decode(&body)?;
    let now = crate::domain::now();
    if digest(&a)? != hash
        || a.plan_digest != p.digest()
        || a.purpose != purpose
        || state != "Dispatching"
        || now < a.issued_at
        || now >= a.expires_at
        || now >= p.expires_at
    {
        return Err(BindingError::Pending);
    }
    Ok(())
}
fn attempts(
    db: &Connection,
    p: &RecoveryPlan,
) -> Result<Vec<(String, u64, u64, crate::core::c3_work::WorkOutcome)>, BindingError> {
    let mut stmt=db.prepare("SELECT a.id,c.started,c.finished,a.outcome,r.body,r.digest FROM attempts a JOIN attempt_context c ON c.id=a.id LEFT JOIN attempt_results r ON r.id=a.id WHERE c.scope=? AND c.started>=? AND c.started<=? ORDER BY c.started,a.id").map_err(|_|BindingError::Pending)?;
    let rows = stmt
        .query_map(
            params![
                p.scope_digest,
                p.windows[0].started_at,
                p.windows[2].finished_at
            ],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, f64>(1)?,
                    r.get::<_, Option<f64>>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, Option<String>>(5)?,
                ))
            },
        )
        .map_err(|_| BindingError::Pending)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| BindingError::Pending)?;
    use crate::core::c3_work::WorkOutcome;
    rows.into_iter()
        .map(|(id, s, f, o, body, hash)| {
            let outcome = if let (Some(body), Some(hash)) = (body, hash) {
                if hash_bytes(body.as_bytes()) != hash {
                    return Err(BindingError::Invalid);
                }
                let value: serde_json::Value = decode(&body)?;
                let a: crate::core::c3_work::WorkAttempt =
                    serde_json::from_value(value["attempt"].clone())
                        .map_err(|_| BindingError::Invalid)?;
                if a.id != id {
                    return Err(BindingError::Invalid);
                }
                a.outcome
            } else {
                match o.as_str() {
                    "Succeeded" => WorkOutcome::Succeeded,
                    "Failed" => WorkOutcome::Failed,
                    _ => WorkOutcome::TimedOut,
                }
            };
            Ok((id, s.floor() as u64, f.unwrap_or(s).ceil() as u64, outcome))
        })
        .collect()
}
fn attempts_digest(db: &Connection, p: &RecoveryPlan) -> Result<String, BindingError> {
    digest(&attempts(db, p)?)
}
fn load_captures(
    db: &Connection,
    p: &RecoveryPlan,
    kind: &str,
) -> Result<Vec<Capture>, BindingError> {
    let mut s = db
        .prepare("SELECT body,digest FROM recovery_captures WHERE plan_id=? AND kind=? ORDER BY id")
        .map_err(|_| BindingError::Pending)?;
    let rows = s
        .query_map(params![p.id, kind], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })
        .map_err(|_| BindingError::Pending)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| BindingError::Pending)?;
    rows.into_iter()
        .map(|(body, hash)| {
            if hash_bytes(body.as_bytes()) != hash {
                return Err(BindingError::Invalid);
            }
            native::stored(&body, p)
        })
        .collect()
}
fn training_report(db: &Connection, p: &RecoveryPlan) -> Result<TrainingReport, BindingError> {
    use std::collections::BTreeSet;
    let before = load_captures(db, p, "baseline").unwrap_or_default();
    let mut accepted_fault = vec![];
    let post = load_captures(db, p, "post").unwrap_or_default();
    let at = |kind: &str| {
        db.query_row(
            "SELECT at FROM recovery_events WHERE plan_id=? AND kind=?",
            params![p.id, kind],
            |r| r.get::<_, u64>(0),
        )
        .optional()
        .map_err(|_| BindingError::Pending)
    };
    let fault_at = at("armed")?;
    let resumed_at = at("resumed")?;
    let mut resolved = BTreeSet::new();
    let mut stmt = db
        .prepare("SELECT work_id,capture_id FROM recovery_resolutions WHERE plan_id=?")
        .map_err(|_| BindingError::Pending)?;
    let rows = stmt
        .query_map([&p.id], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })
        .map_err(|_| BindingError::Pending)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| BindingError::Pending)?;
    for (work_id, capture_id) in rows {
        let Ok(ctx) = work_context(db, p, &work_id) else {
            continue;
        };
        let (body, hash): (String, String) = db
            .query_row(
                "SELECT body,digest FROM recovery_captures WHERE id=? AND plan_id=?",
                params![capture_id, p.id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(|_| BindingError::Pending)?;
        if hash_bytes(body.as_bytes()) != hash {
            continue;
        }
        let Ok(c) = native::stored(&body, p) else {
            continue;
        };
        if c.committed
            && c.backend_gone
            && c.matches(&ctx)
            && c.protection.all_required_effects_satisfied
            && fault_at.is_some_and(|at| c.started() >= at)
        {
            resolved.insert(work_id);
            accepted_fault.push(c);
        }
    }
    let post_generation = if post.len() == 1 {
        Some(post[0].pool_generation())
    } else {
        None
    };
    let fault_backend_gone = p.windows[1].work_ids.iter().all(|id| resolved.contains(id));
    let mut protection = vec![];
    if before.len() == 1 && fault_at.is_some_and(|at| before[0].finished() <= at) {
        protection.push(before.into_iter().next().expect("one").protection);
    }
    if let Some(last) = accepted_fault.into_iter().max_by_key(|c| c.finished()) {
        protection.push(last.protection);
    }
    let mut missing_responses = BTreeSet::new();
    for w in &p.windows {
        for id in &w.work_ids {
            let present: u64 = db
                .query_row(
                    "SELECT count(*) FROM attempt_results WHERE id=?",
                    [id],
                    |r| r.get(0),
                )
                .map_err(|_| BindingError::Pending)?;
            if present != 1 {
                missing_responses.insert(id.clone());
            }
        }
    }
    let records = attempts(db, p)?;
    let after_finished = records
        .iter()
        .filter(|a| {
            p.window_for(&a.0)
                .is_some_and(|w| w.stage == Stage::NormalAfter)
        })
        .map(|a| a.2)
        .max();
    if post.len() == 1 && after_finished.is_some_and(|end| post[0].started() >= end) {
        protection.push(post.into_iter().next().expect("one").protection);
    }
    Ok(crate::core::local_recovery::evaluate(
        p,
        crate::core::local_recovery::TrainingInput {
            attempts: records,
            resolved,
            missing_responses,
            fault_at,
            resumed_at,
            protection,
            fault_backend_gone,
            post_generation,
        },
    ))
}
pub use native::TargetInfo;
pub(super) fn check_slot(
    db: &Connection,
    id: &str,
    runtime_id: &str,
    generation: u64,
) -> Result<(), BindingError> {
    let plan_id: Option<String> = db
        .query_row(
            "SELECT plan_id FROM recovery_slots WHERE work_id=?",
            [id],
            |r| r.get(0),
        )
        .optional()
        .map_err(|_| BindingError::Pending)?;
    if let Some(plan_id) = plan_id {
        let p = plan(db, &plan_id)?;
        let w = p.window_for(id).ok_or(BindingError::Invalid)?;
        let expected = if w.stage == Stage::NormalAfter {
            p.replacement_generation
        } else {
            p.pool_generation
        };
        let state: String = db
            .query_row(
                "SELECT state FROM recovery_plans WHERE id=?",
                [&plan_id],
                |r| r.get(0),
            )
            .map_err(|_| BindingError::Pending)?;
        let expected_state = match w.stage {
            Stage::NormalBefore => "Baseline",
            Stage::Fault => "Armed",
            Stage::NormalAfter => "Resumed",
        };
        if state != expected_state {
            return Err(BindingError::Pending);
        }
        if p.app_instance_id != runtime_id || generation != expected {
            return Err(BindingError::Pending);
        }
    }
    Ok(())
}
/// JSON control contains plans and references, never native capture facts or a
/// declared recovery verdict. Only the running application can replace its pool.
#[derive(Debug, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case", deny_unknown_fields)]
pub enum RecoveryRequest {
    InspectTarget {
        recovery_identity: String,
    },
    Register {
        plan: Box<RecoveryPlan>,
    },
    Approve {
        plan_id: String,
        approval_id: String,
        purpose: Purpose,
        approver: String,
        expires_at: u64,
    },
    Baseline {
        plan_id: String,
        capture_id: String,
    },
    ArmFault {
        plan_id: String,
        approval_id: String,
    },
    Resolve {
        plan_id: String,
        work_id: String,
        approval_id: String,
        capture_id: String,
    },
    Resume {
        plan_id: String,
        approval_id: String,
        capture_id: String,
    },
    Admit {
        plan_id: String,
        approval_id: String,
        capture_id: String,
    },
    Status {
        plan_id: String,
    },
}
impl LocalPoolApp {
    pub async fn recovery_request(
        &self,
        request: RecoveryRequest,
        cancel: &CancellationToken,
    ) -> Result<serde_json::Value, BindingError> {
        use serde_json::json;
        let value = match request {
            RecoveryRequest::InspectTarget { recovery_identity } => {
                let target = self
                    .inspect_recovery_target(&recovery_identity, cancel)
                    .await?;
                let backend = self.pool.checkout()?.backend_ref()?;
                json!({"target":target,"backend":backend,"bundle":self.pool.bundle()?,"journal_id":self.journal_id,"app_instance_id":self.runtime_id,"scope_digest":self.pool.bundle()?.scope_digest()})
            }
            RecoveryRequest::Register { plan } => {
                json!({"plan_digest":self.register_recovery(&plan)?})
            }
            RecoveryRequest::Approve {
                plan_id,
                approval_id,
                purpose,
                approver,
                expires_at,
            } => serde_json::to_value(self.approve_recovery(
                &plan_id,
                &approval_id,
                purpose,
                &approver,
                expires_at,
            )?)
            .map_err(|_| BindingError::Invalid)?,
            RecoveryRequest::Baseline {
                plan_id,
                capture_id,
            } => {
                self.capture_recovery_baseline(&plan_id, &capture_id, cancel)
                    .await?;
                json!({"baseline_recorded":true})
            }
            RecoveryRequest::ArmFault {
                plan_id,
                approval_id,
            } => {
                self.arm_recovery_fault(&plan_id, &approval_id)?;
                json!({"dispatch_intent_recorded":true,"native_fault_execution_available":false})
            }
            RecoveryRequest::Resolve {
                plan_id,
                work_id,
                approval_id,
                capture_id,
            } => {
                json!({"resolution":self.resolve_recovery_work(&plan_id,&work_id,&approval_id,&capture_id,cancel).await?})
            }
            RecoveryRequest::Resume {
                plan_id,
                approval_id,
                capture_id,
            } => {
                self.resume_recovery_pool(&plan_id, &approval_id, &capture_id, cancel)
                    .await?;
                json!({"pool_resumed":true})
            }
            RecoveryRequest::Admit {
                plan_id,
                approval_id,
                capture_id,
            } => serde_json::to_value(
                self.admit_recovery_training(&plan_id, &approval_id, &capture_id, cancel)
                    .await?,
            )
            .map_err(|_| BindingError::Invalid)?,
            RecoveryRequest::Status { plan_id } => {
                serde_json::to_value(self.recovery_status(&plan_id)?)
                    .map_err(|_| BindingError::Invalid)?
            }
        };
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn db() -> (Connection, RecoveryPlan) {
        let db = Connection::open_in_memory().unwrap();
        initialize(&db).unwrap();
        let p = crate::core::local_recovery::tests::fixture(crate::domain::now());
        db.execute(
            "INSERT INTO recovery_plans VALUES(?,?,?,'Resolved')",
            params![p.id, encode(&p).unwrap(), p.digest()],
        )
        .unwrap();
        (db, p)
    }
    fn approval(db: &Connection, p: &RecoveryPlan, id: &str, purpose: Purpose, expired: bool) {
        let now = crate::domain::now();
        let a = ApprovalRecord {
            id: id.into(),
            plan_digest: p.digest(),
            purpose,
            approver: "operator".into(),
            issued_at: now - 1,
            expires_at: if expired { now } else { now + 20 },
            state_digest: state_digest(db, p).unwrap(),
        };
        db.execute(
            "INSERT INTO recovery_approvals VALUES(?,?,?,'Issued')",
            params![id, encode(&a).unwrap(), digest(&a).unwrap()],
        )
        .unwrap();
    }
    #[test]
    fn purpose_expiry_and_current_state_are_checked_before_one_shot_resume_intent() {
        let (mut db, p) = db();
        approval(&db, &p, "expired", Purpose::Resume, true);
        assert!(consume(&mut db, &p, "expired", Purpose::Resume).is_err());
        approval(&db, &p, "wrong-purpose", Purpose::Resolve, false);
        assert!(consume(&mut db, &p, "wrong-purpose", Purpose::Resume).is_err());
        approval(&db, &p, "first", Purpose::Resume, false);
        approval(&db, &p, "second", Purpose::Resume, false);
        consume(&mut db, &p, "first", Purpose::Resume).unwrap();
        assert!(consume(&mut db, &p, "first", Purpose::Resume).is_err());
        assert!(consume(&mut db, &p, "second", Purpose::Resume).is_err());
        assert_eq!(
            db.query_row("SELECT state FROM recovery_plans", [], |r| r
                .get::<_, String>(0))
                .unwrap(),
            "ResumeDispatching"
        );
    }
    #[test]
    fn changed_capture_invalidates_approval_and_bad_digest_is_not_a_proof() {
        let (mut db, p) = db();
        approval(&db, &p, "old", Purpose::Resume, false);
        db.execute(
            "INSERT INTO recovery_captures VALUES('other',?,'baseline','{}','bad')",
            [&p.id],
        )
        .unwrap();
        assert!(consume(&mut db, &p, "old", Purpose::Resume).is_err());
        assert!(load_captures(&db, &p, "baseline").is_err());
    }
}
