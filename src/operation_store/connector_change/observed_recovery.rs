//! Recovery from a separately approved current snapshot. Original ownership is
//! never inferred. Providers and connection observers are trusted internal ports;
//! no user-supplied observation file can authorize native dispatch.
use super::*;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryScope {
    pub app_source: String,
    pub recovery_source: String,
    pub exposure_summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workload_digest: Option<String>,
    pub non_production: bool,
    pub exclusive_window_until: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RecoveryAction {
    RecoverObservedConnector,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryPlan {
    pub action: RecoveryAction,
    pub change: Change,
    pub close_id: String,
    pub close_record_digest: String,
    pub scope: RecoveryScope,
    pub observed_at: u64,
    pub expires_at: u64,
}
impl RecoveryPlan {
    pub fn digest(&self) -> Result<String, StoreError> {
        Ok(hash_bytes(
            encoded(&("veil-c3-observed-recovery-v1", self))?.as_bytes(),
        ))
    }
}

/// Normalized, authenticated fresh-connection observations from the registered
/// sources. The observer must bind target generation and the exact snapshot.
/// This type deliberately has no wire deserializer.
#[derive(Debug, Clone, Serialize)]
pub struct Connections {
    pub target: String,
    pub snapshot: Snapshot,
    pub app_source: String,
    pub recovery_source: String,
    pub observed_at: u64,
    pub valid_until: u64,
    pub evidence_refs: Vec<String>,
    pub work_started_at: u64,
    pub work_finished_at: u64,
    pub app_processing_ok: bool,
    pub app_new_connection_ok: bool,
    pub recovery_new_connection_ok: bool,
}
pub trait ConnectionObserver {
    fn observe(
        &mut self,
        target: &str,
        snapshot: &Snapshot,
        scope: &RecoveryScope,
        not_before: u64,
        operation_id: Option<&str>,
        work_start_limit: u64,
    ) -> Result<Connections, StoreError>;

    /// After the authorized operation has finished, the observation can use
    /// a work plan fixed to the pre-dispatch version. The actual connection
    /// result remains associated with the independently read current version.
    fn observe_transition(
        &mut self,
        target: &str,
        snapshots: (&Snapshot, &Snapshot),
        scope: &RecoveryScope,
        not_before: u64,
        operation_id: &str,
        work_start_limit: u64,
    ) -> Result<Connections, StoreError> {
        self.observe(
            target,
            snapshots.1,
            scope,
            not_before,
            Some(operation_id),
            work_start_limit,
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RecoveryState {
    Dispatching,
    Conflict,
    Unknown,
    Accepted {
        operation_id: String,
    },
    Failed,
    /// API completed and scoped state/connections observed. Ownership remains unknown.
    Observed {
        operation_id: String,
        snapshot: Snapshot,
    },
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationReceipt {
    pub source_native_operation: String,
    pub checked_at: u64,
    pub connections_digest: String,
    pub connections: serde_json::Value,
    pub connections_valid_until: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryRecord {
    pub plan: RecoveryPlan,
    pub approval: String,
    pub parent_operation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sent_at: Option<u64>,
    pub state: RecoveryState,
    pub preflight: Option<ValidationReceipt>,
    pub observation: Option<ValidationReceipt>,
}

fn schema(c: &Connection) -> Result<(), StoreError> {
    db(c.execute_batch(
        "CREATE TABLE IF NOT EXISTS observed_recovery_approvals (
        operation_id TEXT PRIMARY KEY REFERENCES operations(id),
        approval_id TEXT NOT NULL UNIQUE REFERENCES approvals(id),
        digest TEXT NOT NULL, expires_at INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS observed_connector_recoveries (
        id TEXT PRIMARY KEY, close_id TEXT NOT NULL UNIQUE REFERENCES connector_changes(id),
        target TEXT NOT NULL, approval_id TEXT NOT NULL UNIQUE REFERENCES approvals(id),
        active INTEGER NOT NULL, body TEXT NOT NULL);
        CREATE UNIQUE INDEX IF NOT EXISTS observed_recovery_active
        ON observed_connector_recoveries(target) WHERE active=1;",
    ))
}
fn exists(c: &Connection) -> Result<bool, StoreError> {
    db(c.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='observed_connector_recoveries')", [], |r| r.get(0)))
}
pub(super) fn target_reserved(c: &Connection, target: &str) -> Result<bool, StoreError> {
    if !exists(c)? {
        return Ok(false);
    }
    db(c.query_row(
        "SELECT EXISTS(SELECT 1 FROM observed_connector_recoveries WHERE target=?1 AND active=1)",
        [target],
        |r| r.get(0),
    ))
}
pub(super) fn source_reserved(c: &Connection, id: &str) -> Result<bool, StoreError> {
    if !exists(c)? {
        return Ok(false);
    }
    db(c.query_row(
        "SELECT EXISTS(SELECT 1 FROM observed_connector_recoveries WHERE close_id=?1)",
        [id],
        |r| r.get(0),
    ))
}
pub(super) fn approval_reserved(c: &Connection, operation: &str) -> Result<bool, StoreError> {
    if !exists(c)? {
        return Ok(false);
    }
    db(c.query_row(
        "SELECT EXISTS(SELECT 1 FROM observed_recovery_approvals WHERE operation_id=?1)",
        [operation],
        |r| r.get(0),
    ))
}
pub(crate) fn check_unresolved(
    c: &Connection,
    prepared: &PreparedChange,
) -> Result<(), StoreError> {
    for target in &prepared.policy.targets {
        if target_reserved(c, &target.resource.native_id)? {
            return Err(StoreError::Unresolved);
        }
    }
    Ok(())
}
pub(crate) fn record_digest(record: &Record) -> Result<String, StoreError> {
    Ok(hash_bytes(
        encoded(&("veil-c3-recovery-source-v1", record))?.as_bytes(),
    ))
}
fn original(c: &Connection, plan: &RecoveryPlan) -> Result<(Record, String), StoreError> {
    validate_change(&plan.change)?;
    if !valid_id(&plan.close_id)
        || !valid_hash(&plan.close_record_digest)
        || plan.change.id == plan.close_id
        || plan.change.action
            != (Action::Restore {
                close_id: plan.close_id.clone(),
            })
        || !valid_id(&plan.scope.app_source)
        || !valid_id(&plan.scope.recovery_source)
        || plan.scope.app_source == plan.scope.recovery_source
        || plan
            .scope
            .workload_digest
            .as_ref()
            .is_some_and(|v| !valid_hash(v))
        || !plan.scope.non_production
        || plan.scope.exposure_summary.trim().is_empty()
        || plan.scope.exposure_summary.len() > 2048
        || plan.observed_at >= plan.expires_at
        || plan.expires_at > plan.scope.exclusive_window_until
        || plan.expires_at - plan.observed_at > 300
    {
        return Err(StoreError::Invalid);
    }
    let close = load(c, &plan.close_id)?.ok_or(StoreError::NotFound)?;
    if close.change.action != Action::Close
        || close.change.target != plan.change.target
        || close.change.before.required != Some(false)
        || close.change.before.generation != plan.change.before.generation
        || close.change.before.invariant_digest != plan.change.before.invariant_digest
        || plan.change.before.version <= close.change.before.version
        || record_digest(&close)? != plan.close_record_digest
    {
        return Err(StoreError::Conflict);
    }
    let op = match &close.state {
        State::Accepted { operation_id } | State::Unattributed { operation_id } => {
            operation_id.clone()
        }
        _ => return Err(StoreError::Unresolved),
    };
    if !valid_id(&op) {
        return Err(StoreError::Invalid);
    }
    Ok((close, op))
}
fn fresh(plan: &RecoveryPlan, now: u64) -> Result<(), StoreError> {
    if now < plan.observed_at || now >= plan.expires_at || now - plan.observed_at > 30 {
        return Err(StoreError::Stale);
    }
    Ok(())
}

fn check_connections(
    observer: &mut impl ConnectionObserver,
    plan: &RecoveryPlan,
    snapshot: &Snapshot,
    not_before: u64,
    now: &mut impl FnMut() -> u64,
    operation_id: Option<&str>,
    work_start_limit: u64,
) -> Result<Connections, StoreError> {
    let evidence = if snapshot != &plan.change.before {
        observer.observe_transition(
            &plan.change.target,
            (&plan.change.before, snapshot),
            &plan.scope,
            not_before,
            operation_id.ok_or(StoreError::Unresolved)?,
            work_start_limit,
        )?
    } else {
        observer.observe(
            &plan.change.target,
            snapshot,
            &plan.scope,
            not_before,
            operation_id,
            work_start_limit,
        )?
    };
    let at = now();
    if evidence.target != plan.change.target
        || evidence.snapshot != *snapshot
        || evidence.app_source != plan.scope.app_source
        || evidence.recovery_source != plan.scope.recovery_source
        || evidence.work_started_at > work_start_limit
        || evidence.work_finished_at < not_before
        || evidence.work_started_at > evidence.work_finished_at
        || evidence.work_finished_at > evidence.observed_at
        || evidence.observed_at < not_before
        || evidence.observed_at > at
        || at.saturating_sub(evidence.observed_at) > 30
        || evidence.valid_until <= at
        || !evidence.app_processing_ok
        || !evidence.app_new_connection_ok
        || !evidence.recovery_new_connection_ok
    {
        return Err(StoreError::Unresolved);
    }
    Ok(evidence)
}
fn inspect(
    provider: &mut impl Provider,
    plan: &RecoveryPlan,
    native: &str,
    observer: &mut impl ConnectionObserver,
    now: &mut impl FnMut() -> u64,
    operation_id: Option<&str>,
) -> Result<ValidationReceipt, StoreError> {
    fresh(plan, now())?;
    if provider.terminal_status(&plan.change.target, native)? != TerminalStatus::Succeeded {
        return Err(StoreError::Unresolved);
    }
    provider.ensure_idle(&plan.change.target)?;
    let snapshot = provider.read(&plan.change.target)?;
    if snapshot != plan.change.before {
        return Err(StoreError::Conflict);
    }
    let connections = check_connections(
        observer,
        plan,
        &snapshot,
        plan.observed_at,
        now,
        operation_id,
        plan.observed_at,
    )?;
    // The observer may take time; read again before the conditional write.
    if provider.read(&plan.change.target)? != snapshot {
        return Err(StoreError::Conflict);
    }
    provider.ensure_idle(&plan.change.target)?;
    fresh(plan, now())?;
    receipt(native, connections, now())
}
fn receipt(
    native: &str,
    connections: Connections,
    at: u64,
) -> Result<ValidationReceipt, StoreError> {
    Ok(ValidationReceipt {
        source_native_operation: native.into(),
        checked_at: at,
        connections_digest: hash_bytes(encoded(&connections)?.as_bytes()),
        connections: serde_json::to_value(&connections).map_err(|_| StoreError::Invalid)?,
        connections_valid_until: connections.valid_until,
    })
}
fn approval(c: &Connection, operation: &str) -> Result<Option<Approval>, StoreError> {
    db(c.query_row("SELECT approval_id,digest,expires_at FROM observed_recovery_approvals WHERE operation_id=?1",[operation],|r| Ok(Approval { id:r.get(0)?,change_digest:r.get(1)?,expires_at:r.get(2)? })).optional())
}
fn supported(prepared: &PreparedChange, plan: &RecoveryPlan) -> Result<(), StoreError> {
    use crate::core::policy::{EngineFamily, PlacementKind};
    let target = prepared
        .policy
        .targets
        .iter()
        .find(|t| t.resource.native_id == plan.change.target)
        .ok_or(StoreError::Approval)?;
    if prepared.policy.targets.len() != 1
        || target.placement.kind != PlacementKind::GcpCloudSql
        || target.placement.region != "asia-northeast1"
        || target.engine.family != EngineFamily::PostgreSql
        || target.engine.version != "16.15"
        || !prepared.policy.protection_profiles.iter().any(|p| {
            prepared
                .policy
                .grants
                .iter()
                .any(|g| g.target == target.id && g.profile == p.id)
                && p.allowed_routes
                    .iter()
                    .any(|r| r.source_ids.contains(&plan.scope.app_source))
                && p.allowed_routes
                    .iter()
                    .any(|r| r.source_ids.contains(&plan.scope.recovery_source))
        })
    {
        return Err(StoreError::Approval);
    }
    Ok(())
}
fn fence(
    c: &Connection,
    plan: &RecoveryPlan,
    grant: &Approval,
    guard: &CliFence<'_>,
    now: u64,
) -> Result<(), StoreError> {
    fresh(plan, now)?;
    let (op, prepared, parent) = validate_scope(
        c,
        &plan.change,
        guard.operation_id,
        guard.execution_identity,
        now,
    )?;
    supported(&prepared, plan)?;
    if parent.id != grant.id
        || now >= grant.expires_at
        || grant.change_digest != plan.digest()?
        || approval(c, &op.id)?.as_ref() != Some(grant)
    {
        return Err(StoreError::Approval);
    }
    check_leases(c, &op, &prepared, guard.lease, now)?;
    check_unresolved_steps(c, None, &prepared)
}

impl OperationStore {
    pub fn prepare_observed_recovery(
        &self,
        change: Change,
        scope: RecoveryScope,
        now: &mut impl FnMut() -> u64,
        provider: &mut impl Provider,
        observer: &mut impl ConnectionObserver,
    ) -> Result<RecoveryPlan, StoreError> {
        let Action::Restore { close_id } = &change.action else {
            return Err(StoreError::Invalid);
        };
        let close = load(&self.connection, close_id)?.ok_or(StoreError::NotFound)?;
        let at = now();
        let plan = RecoveryPlan {
            action: RecoveryAction::RecoverObservedConnector,
            close_id: close_id.clone(),
            close_record_digest: record_digest(&close)?,
            change,
            scope,
            observed_at: at,
            expires_at: at.checked_add(300).ok_or(StoreError::Invalid)?,
        };
        let mut plan = plan;
        plan.expires_at = plan.expires_at.min(plan.scope.exclusive_window_until);
        let (_, native) = original(&self.connection, &plan)?;
        if source_reserved(&self.connection, &plan.close_id)? {
            return Err(StoreError::Conflict);
        }
        let checks = inspect(provider, &plan, &native, observer, now, None)?;
        plan.expires_at = plan.expires_at.min(checks.connections_valid_until);
        Ok(plan)
    }

    /// Local approval only. Every native prerequisite is rechecked on dispatch.
    pub fn issue_observed_recovery_approval(
        &mut self,
        plan: &RecoveryPlan,
        operation: &str,
        identity: &str,
        at: u64,
        valid_for: u64,
    ) -> Result<Approval, StoreError> {
        fresh(plan, at)?;
        if !(1..=300).contains(&valid_for) {
            return Err(StoreError::Approval);
        }
        let tx = db(self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate))?;
        let (close, _) = original(&tx, plan)?;
        let (_, prepared, parent) = validate_scope(&tx, &plan.change, operation, identity, at)?;
        supported(&prepared, plan)?;
        if close.approval == parent.id
            || source_reserved(&tx, &plan.close_id)?
            || load_approval(&tx, operation)?.is_some()
        {
            return Err(StoreError::Approval);
        }
        schema(&tx)?;
        let digest = plan.digest()?;
        if let Some(old) = approval(&tx, operation)? {
            return if old.change_digest == digest && old.id == parent.id && at < old.expires_at {
                Ok(old)
            } else {
                Err(StoreError::Conflict)
            };
        }
        let expires_at = at
            .checked_add(valid_for)
            .ok_or(StoreError::Approval)?
            .min(parent.forward_valid_until)
            .min(plan.expires_at);
        db(tx.execute(
            "INSERT INTO observed_recovery_approvals VALUES (?1,?2,?3,?4)",
            params![operation, parent.id, digest, expires_at],
        ))?;
        db(tx.commit())?;
        Ok(Approval {
            id: parent.id,
            change_digest: digest,
            expires_at,
        })
    }

    pub fn dispatch_observed_recovery(
        &mut self,
        plan: &RecoveryPlan,
        grant: &Approval,
        guard: &CliFence<'_>,
        now: &mut impl FnMut() -> u64,
        provider: &mut impl Provider,
        observer: &mut impl ConnectionObserver,
    ) -> Result<RecoveryRecord, StoreError> {
        let mut record = RecoveryRecord {
            plan: plan.clone(),
            approval: grant.id.clone(),
            parent_operation: guard.operation_id.into(),
            sent_at: None,
            state: RecoveryState::Dispatching,
            preflight: None,
            observation: None,
        };
        {
            let tx = db(self
                .connection
                .transaction_with_behavior(TransactionBehavior::Immediate))?;
            schema(&tx)?;
            if let Some(old) = load_recovery(&tx, &plan.change.id)? {
                return if old.plan == *plan
                    && old.approval == grant.id
                    && old.parent_operation == guard.operation_id
                {
                    Ok(old)
                } else {
                    Err(StoreError::Conflict)
                };
            }
            fence(&tx, plan, grant, guard, now())?;
            let (close, _) = original(&tx, plan)?;
            let other: bool = db(tx.query_row("SELECT EXISTS(SELECT 1 FROM connector_changes WHERE target=?1 AND active=1 AND id<>?2)",params![plan.change.target,plan.close_id],|r|r.get(0)))?;
            if other
                || target_reserved(&tx, &plan.change.target)?
                || source_reserved(&tx, &plan.close_id)?
            {
                return Err(StoreError::Unresolved);
            }
            db(tx.execute(
                "INSERT INTO observed_connector_recoveries VALUES(?1,?2,?3,?4,1,?5)",
                params![
                    plan.change.id,
                    plan.close_id,
                    plan.change.target,
                    grant.id,
                    encoded(&record)?
                ],
            ))?;
            // A fresh re-close needs a fresh approval, even through generic entry points.
            db(tx.execute(
                "UPDATE approvals SET cancelled=1 WHERE id=?1",
                [&close.approval],
            ))?;
            // Transfer only the write reservation. The original body is immutable.
            db(tx.execute(
                "UPDATE connector_changes SET active=0 WHERE id=?1",
                [&plan.close_id],
            ))?;
            db(tx.commit())?;
        }
        let checked = (|| {
            let (_, native) = original(&self.connection, plan)?;
            let checks = inspect(
                provider,
                plan,
                &native,
                observer,
                now,
                Some(guard.operation_id),
            )?;
            fence(&self.connection, plan, grant, guard, now())?;
            Ok(checks)
        })();
        let mut sent_at = None;
        let state = match checked {
            Err(
                StoreError::Conflict | StoreError::Stale | StoreError::Approval | StoreError::Lease,
            ) => RecoveryState::Conflict,
            Err(_) => RecoveryState::Unknown,
            Ok(checks) => {
                let evidence_expires = checks.connections_valid_until;
                save_recovery(
                    &self.connection,
                    &mut record,
                    RecoveryState::Dispatching,
                    Some(checks),
                )?;
                if now() >= evidence_expires
                    || fence(&self.connection, plan, grant, guard, now()).is_err()
                {
                    RecoveryState::Conflict
                } else {
                    let mut before_send = || {
                        let at = now();
                        if at >= evidence_expires {
                            return Err(StoreError::Stale);
                        }
                        fence(&self.connection, plan, grant, guard, at)?;
                        if sent_at.is_some() {
                            return Err(StoreError::Conflict);
                        }
                        sent_at = Some(at);
                        Ok(())
                    };
                    match provider.compare_and_set_checked(
                        &plan.change.target,
                        &plan.change.before,
                        false,
                        &mut before_send,
                    ) {
                        WriteResult::Accepted { operation_id } if valid_id(&operation_id) => {
                            RecoveryState::Accepted { operation_id }
                        }
                        WriteResult::Conflict => RecoveryState::Conflict,
                        _ => RecoveryState::Unknown,
                    }
                }
            }
        };
        save_recovery_with_send(&self.connection, &mut record, state, None, sent_at)?;
        Ok(record)
    }

    pub fn observed_recovery_comparison_record(
        &self,
        id: &str,
    ) -> Result<RecoveryRecord, StoreError> {
        load_recovery(&self.connection, id)?.ok_or(StoreError::NotFound)
    }

    pub fn resume_observed_recovery(
        &self,
        id: &str,
        provider: &mut impl Provider,
        observer: &mut impl ConnectionObserver,
        now: &mut impl FnMut() -> u64,
    ) -> Result<RecoveryRecord, StoreError> {
        let mut record = load_recovery(&self.connection, id)?.ok_or(StoreError::NotFound)?;
        let RecoveryState::Accepted { operation_id } = &record.state else {
            return Ok(record);
        };
        let operation_id = operation_id.clone();
        let mut observation = None;
        let state = match provider.terminal_status(&record.plan.change.target, &operation_id)? {
            TerminalStatus::Pending => return Ok(record),
            TerminalStatus::Failed => RecoveryState::Failed,
            TerminalStatus::Succeeded => {
                let at = now();
                provider.ensure_idle(&record.plan.change.target)?;
                let current = provider.read(&record.plan.change.target)?;
                let before = &record.plan.change.before;
                if current.generation != before.generation
                    || current.invariant_digest != before.invariant_digest
                    || current.version <= before.version
                    || current.required != Some(false)
                {
                    RecoveryState::Conflict
                } else {
                    let preflight = record.preflight.as_ref().ok_or(StoreError::Unresolved)?;
                    let connections = check_connections(
                        observer,
                        &record.plan,
                        &current,
                        at,
                        now,
                        Some(&record.parent_operation),
                        preflight.checked_at,
                    )?;
                    let used = preflight.connections["evidence_refs"]
                        .as_array()
                        .ok_or(StoreError::Unresolved)?;
                    if connections.evidence_refs.iter().any(|id| {
                        used.iter()
                            .any(|earlier| earlier.as_str() == Some(id.as_str()))
                    }) {
                        return Err(StoreError::Unresolved);
                    }
                    if provider.read(&record.plan.change.target)? != current {
                        return Err(StoreError::Conflict);
                    }
                    let checked_at = now();
                    if connections.valid_until <= checked_at
                        || checked_at.saturating_sub(connections.observed_at) > 30
                    {
                        return Err(StoreError::Unresolved);
                    }
                    observation = Some(receipt(&operation_id, connections, checked_at)?);
                    RecoveryState::Observed {
                        operation_id,
                        snapshot: current,
                    }
                }
            }
        };
        save_recovery(&self.connection, &mut record, state, observation)?;
        Ok(record)
    }
}
fn load_recovery(c: &Connection, id: &str) -> Result<Option<RecoveryRecord>, StoreError> {
    db(c.query_row(
        "SELECT body FROM observed_connector_recoveries WHERE id=?1",
        [id],
        |r| r.get::<_, String>(0),
    )
    .optional())?
    .as_deref()
    .map(decoded)
    .transpose()
}
fn save_recovery(
    c: &Connection,
    record: &mut RecoveryRecord,
    state: RecoveryState,
    receipt: Option<ValidationReceipt>,
) -> Result<(), StoreError> {
    save_recovery_with_send(c, record, state, receipt, None)
}
fn save_recovery_with_send(
    c: &Connection,
    record: &mut RecoveryRecord,
    state: RecoveryState,
    receipt: Option<ValidationReceipt>,
    sent_at: Option<u64>,
) -> Result<(), StoreError> {
    let previous = encoded(record)?;
    if sent_at.is_some() {
        record.sent_at = sent_at;
    }
    record.state = state;
    if matches!(record.state, RecoveryState::Dispatching) {
        record.preflight = receipt;
    } else if matches!(record.state, RecoveryState::Observed { .. }) {
        record.observation = receipt;
    }
    // Unknown and post-write failure keep the reservation until reviewed.
    let active = !matches!(record.state, RecoveryState::Observed { .. });
    let tx = db(c.unchecked_transaction())?;
    if db(tx.execute(
        "UPDATE observed_connector_recoveries SET body=?1,active=?2 WHERE id=?3 AND body=?4",
        params![encoded(record)?, active, record.plan.change.id, previous],
    ))? != 1
    {
        return Err(StoreError::Stale);
    }
    if matches!(record.state, RecoveryState::Observed { .. }) {
        db(tx.execute(
            "UPDATE approvals SET cancelled=1 WHERE id=?1",
            [&record.approval],
        ))?;
    }
    db(tx.commit())
}
