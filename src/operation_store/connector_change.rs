//! Local C3-B transaction contract. A trusted caller supplies authorization;
//! a provider must enforce the expected settings revision when it writes.
//! The ordinary CLI does not dispatch writes through this contract.
use super::*;

pub mod observed_recovery;
use serde::Deserialize;

use crate::core::{
    hash_bytes,
    policy::{valid_hash, valid_id},
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    pub generation: String,
    /// Digest of settings outside the single managed field.
    pub invariant_digest: String,
    pub version: u64,
    /// Missing or unknown provider values must remain None.
    pub required: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Change {
    pub id: String,
    pub target: String,
    pub before: Snapshot,
    pub action: Action,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Action {
    Close,
    Restore { close_id: String },
}
impl Change {
    pub fn digest(&self) -> Result<String, StoreError> {
        Ok(hash_bytes(
            encoded(&("veil-c3-connector-v1", self))?.as_bytes(),
        ))
    }
}

/// An already validated, scoped approval from the trusted controller.
/// This type has no wire deserializer and is not a user-facing approval file.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Approval {
    pub id: String,
    pub change_digest: String,
    pub expires_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum WriteResult {
    Accepted { operation_id: String },
    Conflict,
    Unknown,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProviderResult {
    Pending,
    Unattributed,
    Failed,
    /// Exact post-write revision attributable to this operation.
    Applied(Snapshot),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TerminalStatus {
    Pending,
    Succeeded,
    Failed,
}

pub trait Provider {
    fn read(&mut self, target: &str) -> Result<Snapshot, StoreError>;
    /// Write only connectorEnforcement, conditional on the expected snapshot.
    /// Ambiguous results, including a missing response, must return Unknown.
    fn compare_and_set(&mut self, target: &str, expected: &Snapshot, required: bool)
    -> WriteResult;
    /// Recheck the durable dispatch fence immediately before the native send.
    fn compare_and_set_checked(
        &mut self,
        target: &str,
        expected: &Snapshot,
        required: bool,
        before_send: &mut dyn FnMut() -> Result<(), StoreError>,
    ) -> WriteResult {
        if before_send().is_err() {
            return WriteResult::Conflict;
        }
        self.compare_and_set(target, expected, required)
    }
    /// Authenticated operation identity and terminal result, without ownership inference.
    fn terminal_status(
        &mut self,
        _target: &str,
        _operation_id: &str,
    ) -> Result<TerminalStatus, StoreError> {
        Err(StoreError::Unresolved)
    }
    /// Must cover every page and reject malformed or unfinished operations.
    fn ensure_idle(&mut self, _target: &str) -> Result<(), StoreError> {
        Err(StoreError::Unresolved)
    }
    /// Query the acknowledged operation on this target, without any mutation.
    fn query(&mut self, target: &str, operation_id: &str) -> Result<ProviderResult, StoreError>;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum State {
    Dispatching,
    Conflict,
    Unknown,
    Accepted {
        operation_id: String,
    },
    Unattributed {
        operation_id: String,
    },
    Failed,
    Applied {
        operation_id: String,
        snapshot: Snapshot,
    },
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    pub change: Change,
    pub approval: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sent_at: Option<u64>,
    pub state: State,
}

fn load(connection: &Connection, id: &str) -> Result<Option<Record>, StoreError> {
    let row: Option<String> = db(connection
        .query_row(
            "SELECT body FROM connector_changes WHERE id=?1",
            [id],
            |r| r.get(0),
        )
        .optional())?;
    row.as_deref().map(decoded).transpose()
}

pub(super) fn check_unresolved(
    connection: &Connection,
    prepared: &PreparedChange,
) -> Result<(), StoreError> {
    let exists: bool = db(connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='connector_changes')",
        [], |row| row.get(0),
    ))?;
    if exists {
        for target in &prepared.policy.targets {
            let active: bool = db(connection.query_row(
                "SELECT EXISTS(SELECT 1 FROM connector_changes WHERE target=?1 AND active=1)",
                [&target.resource.native_id],
                |row| row.get(0),
            ))?;
            if active {
                return Err(StoreError::Unresolved);
            }
        }
    }
    Ok(())
}

/// Existing CLI operation and its currently held resource lease.
pub struct CliFence<'a> {
    pub operation_id: &'a str,
    pub execution_identity: &'a str,
    pub lease: &'a LeaseSet,
}

fn validate_scope(
    connection: &Connection,
    change: &Change,
    operation_id: &str,
    identity: &str,
    now: u64,
) -> Result<(Operation, PreparedChange, ApprovalGrant), StoreError> {
    let op = get_operation(connection, operation_id)?;
    let prepared = get_change(connection, &op.change_hash)?;
    let grant = get_approval(connection, &op.approval_id)?;
    if op.execution_identity != identity
        || active_desired(connection, &op.policy_id)?.as_deref() != Some(&op.policy_revision_hash)
        || matches!(
            op.state,
            ExecutionState::Completed | ExecutionState::Cancelled | ExecutionState::FailedPartial
        )
        || !prepared.policy.targets.iter().any(|target| {
            target.placement.kind == crate::core::policy::PlacementKind::GcpCloudSql
                && target.resource.native_id == change.target
                && target.resource.generation_fingerprint.as_deref()
                    == Some(&change.before.generation)
                && prepared.plan.steps.iter().any(|step| {
                    step.target_id == target.id
                        && step.action == ActionKind::ConstrainDirectPath
                        && grant.allowed_step_ids.contains(&step.id)
                })
        })
    {
        return Err(StoreError::Approval);
    }
    ensure_approval(connection, &prepared, &grant, identity, now, false)?;
    Ok((op, prepared, grant))
}

fn validate_fence(
    connection: &Connection,
    change: &Change,
    approval: &Approval,
    fence: &CliFence<'_>,
    now: u64,
    baseline_digest: Option<&str>,
) -> Result<(), StoreError> {
    let (op, prepared, grant) = validate_scope(
        connection,
        change,
        fence.operation_id,
        fence.execution_identity,
        now,
    )?;
    if grant.id != approval.id || now >= approval.expires_at {
        return Err(StoreError::Approval);
    }
    let recorded = load_approval(connection, &op.id)?;
    if recorded.as_ref() != Some(approval)
        || c3d_baseline(connection, &op.id)?.as_deref() != baseline_digest
    {
        return Err(StoreError::Approval);
    }
    check_leases(connection, &op, &prepared, fence.lease, now)?;
    observed_recovery::check_unresolved(connection, &prepared)?;
    check_unresolved_steps(connection, None, &prepared)
}

fn load_approval(
    connection: &Connection,
    operation_id: &str,
) -> Result<Option<Approval>, StoreError> {
    let exists: bool = db(connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='connector_approvals')",
        [], |row| row.get(0),
    ))?;
    if !exists {
        return Ok(None);
    }
    db(connection.query_row(
        "SELECT approval_id, change_digest, expires_at FROM connector_approvals WHERE operation_id=?1",
        [operation_id], |row| Ok(Approval { id: row.get(0)?, change_digest: row.get(1)?, expires_at: row.get(2)? }),
    ).optional())
}

fn c3d_baseline(connection: &Connection, operation_id: &str) -> Result<Option<String>, StoreError> {
    let exists: bool = db(connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='connector_c3d_baselines')",
        [],
        |row| row.get(0),
    ))?;
    if !exists {
        return Ok(None);
    }
    let evidence: Option<String> = db(connection
        .query_row(
            "SELECT evidence FROM connector_c3d_baselines WHERE operation_id=?1",
            [operation_id],
            |row| row.get(0),
        )
        .optional())?;
    Ok(evidence.map(|body| hash_bytes(body.as_bytes())))
}

fn validate_change(change: &Change) -> Result<(), StoreError> {
    if !valid_id(&change.id)
        || !valid_execution_identity(&change.target)
        || !valid_hash(&change.before.generation)
        || !valid_hash(&change.before.invariant_digest)
        || change.before.version == 0
        || change.before.version > i64::MAX as u64
        || matches!(&change.action, Action::Restore { close_id } if !valid_id(close_id) || close_id == &change.id)
    {
        return Err(StoreError::Invalid);
    }
    if change.before.required != Some(change.action != Action::Close) {
        return Err(StoreError::Conflict);
    }
    Ok(())
}

fn restore_source(
    connection: &Connection,
    change: &Change,
    approval: &str,
) -> Result<(), StoreError> {
    let Action::Restore { close_id } = &change.action else {
        return Ok(());
    };
    let exists: bool = db(connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='connector_changes')",
        [], |row| row.get(0),
    ))?;
    if !exists {
        return Err(StoreError::NotFound);
    }
    let close = load(connection, close_id)?.ok_or(StoreError::NotFound)?;
    if close.change.action != Action::Close
        || close.change.target != change.target
        || close.approval == approval
        || !matches!(close.state, State::Applied { snapshot, .. } if snapshot == change.before)
    {
        return Err(StoreError::Conflict);
    }
    Ok(())
}

impl OperationStore {
    /// Bind a dedicated, short-lived approval to an existing CLI operation.
    /// Issuance is local only and consumes no native write.
    pub fn issue_connector_approval(
        &mut self,
        change: &Change,
        operation_id: &str,
        identity: &str,
        now: u64,
        valid_for: u64,
    ) -> Result<Approval, StoreError> {
        self.issue_connector_approval_inner(change, operation_id, identity, now, valid_for, None)
    }

    pub(crate) fn issue_c3d_close_approval(
        &mut self,
        change: &Change,
        operation_id: &str,
        identity: &str,
        now: u64,
        valid_for: u64,
        baseline_evidence: &str,
    ) -> Result<Approval, StoreError> {
        if change.action != Action::Close || baseline_evidence.is_empty() {
            return Err(StoreError::Approval);
        }
        self.issue_connector_approval_inner(
            change,
            operation_id,
            identity,
            now,
            valid_for,
            Some(baseline_evidence),
        )
    }

    fn issue_connector_approval_inner(
        &mut self,
        change: &Change,
        operation_id: &str,
        identity: &str,
        now: u64,
        valid_for: u64,
        baseline_evidence: Option<&str>,
    ) -> Result<Approval, StoreError> {
        validate_change(change)?;
        if !(1..=300).contains(&valid_for) {
            return Err(StoreError::Approval);
        }
        let tx = db(self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate))?;
        let (_, _, parent) = validate_scope(&tx, change, operation_id, identity, now)?;
        if observed_recovery::approval_reserved(&tx, operation_id)? {
            return Err(StoreError::Approval);
        }
        restore_source(&tx, change, &parent.id)?;
        let expires_at = now
            .checked_add(valid_for)
            .ok_or(StoreError::Approval)?
            .min(parent.forward_valid_until);
        timestamp(expires_at)?;
        let change_digest = change.digest()?;
        let baseline_digest = baseline_evidence.map(|body| hash_bytes(body.as_bytes()));
        if let Some(existing) = load_approval(&tx, operation_id)? {
            return if existing.id == parent.id
                && existing.change_digest == change_digest
                && now < existing.expires_at
                && c3d_baseline(&tx, operation_id)? == baseline_digest
            {
                Ok(existing)
            } else {
                Err(StoreError::Conflict)
            };
        }
        db(tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS connector_approvals (
            operation_id TEXT PRIMARY KEY REFERENCES operations(id),
            approval_id TEXT NOT NULL UNIQUE REFERENCES approvals(id),
            change_digest TEXT NOT NULL,
            expires_at INTEGER NOT NULL
        )",
        ))?;
        let already_scoped: bool = db(tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM connector_approvals WHERE approval_id=?1)",
            [&parent.id],
            |r| r.get(0),
        ))?;
        if already_scoped {
            return Err(StoreError::Conflict);
        }
        db(tx.execute(
            "INSERT INTO connector_approvals(operation_id,approval_id,change_digest,expires_at) VALUES(?1,?2,?3,?4)",
            params![operation_id, parent.id, change_digest, expires_at],
        ))?;
        if let Some(evidence) = baseline_evidence {
            db(tx.execute_batch(
                "CREATE TABLE IF NOT EXISTS connector_c3d_baselines (
                    operation_id TEXT PRIMARY KEY REFERENCES connector_approvals(operation_id),
                    evidence TEXT NOT NULL
                )",
            ))?;
            db(tx.execute(
                "INSERT INTO connector_c3d_baselines(operation_id,evidence) VALUES(?1,?2)",
                params![operation_id, evidence],
            ))?;
        }
        db(tx.commit())?;
        Ok(Approval {
            id: parent.id,
            change_digest,
            expires_at,
        })
    }

    pub fn dispatch_fenced_connector_change(
        &mut self,
        change: &Change,
        approval: &Approval,
        fence: &CliFence<'_>,
        now: &mut impl FnMut() -> u64,
        provider: &mut impl Provider,
    ) -> Result<Record, StoreError> {
        self.dispatch_connector_inner(change, approval, Some(fence), now, provider, None)
    }

    pub(crate) fn dispatch_c3d_connector_close(
        &mut self,
        change: &Change,
        approval: &Approval,
        fence: &CliFence<'_>,
        now: &mut impl FnMut() -> u64,
        provider: &mut impl Provider,
        baseline_digest: &str,
    ) -> Result<Record, StoreError> {
        if change.action != Action::Close || !valid_hash(baseline_digest) {
            return Err(StoreError::Approval);
        }
        self.dispatch_connector_inner(
            change,
            approval,
            Some(fence),
            now,
            provider,
            Some(baseline_digest),
        )
    }

    #[cfg(test)]
    pub fn dispatch_connector_change(
        &mut self,
        change: &Change,
        approval: &Approval,
        now: u64,
        provider: &mut impl Provider,
    ) -> Result<Record, StoreError> {
        self.dispatch_connector_inner(change, approval, None, &mut || now, provider, None)
    }

    fn dispatch_connector_inner(
        &mut self,
        change: &Change,
        approval: &Approval,
        fence: Option<&CliFence<'_>>,
        now: &mut impl FnMut() -> u64,
        provider: &mut impl Provider,
        baseline_digest: Option<&str>,
    ) -> Result<Record, StoreError> {
        validate_change(change)?;
        let required = change.action == Action::Close;
        if !valid_id(&approval.id)
            || approval.change_digest != change.digest()?
            || now() >= approval.expires_at
        {
            return Err(StoreError::Approval);
        }
        let mut record = Record {
            change: change.clone(),
            approval: approval.id.clone(),
            sent_at: None,
            state: State::Dispatching,
        };
        {
            let tx = db(self
                .connection
                .transaction_with_behavior(TransactionBehavior::Immediate))?;
            if let Some(fence) = fence {
                validate_fence(&tx, change, approval, fence, now(), baseline_digest)?;
            }
            db(tx.execute_batch(
                "CREATE TABLE IF NOT EXISTS connector_changes(
                    id TEXT PRIMARY KEY, target TEXT NOT NULL, approval TEXT NOT NULL UNIQUE,
                    close_id TEXT UNIQUE REFERENCES connector_changes(id), active INTEGER NOT NULL,
                    body TEXT NOT NULL
                 );
                 CREATE UNIQUE INDEX IF NOT EXISTS connector_changes_active
                 ON connector_changes(target) WHERE active=1;",
            ))?;
            if let Some(old) = load(&tx, &change.id)? {
                return if old.change == *change && old.approval == approval.id {
                    Ok(old)
                } else {
                    Err(StoreError::Conflict)
                };
            }
            if observed_recovery::target_reserved(&tx, &change.target)? {
                return Err(StoreError::Unresolved);
            }
            restore_source(&tx, change, &approval.id)?;
            let close_id = match &change.action {
                Action::Close => None,
                Action::Restore { close_id } => Some(close_id),
            };
            let occupied: bool = db(tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM connector_changes WHERE (target=?1 AND active=1)
                 OR approval=?2 OR close_id=?3)",
                params![change.target, approval.id, close_id],
                |r| r.get(0),
            ))?;
            if occupied {
                return Err(StoreError::Conflict);
            }
            db(tx.execute(
                "INSERT INTO connector_changes(id,target,approval,close_id,active,body)
                VALUES(?1,?2,?3,?4,1,?5)",
                params![
                    change.id,
                    change.target,
                    approval.id,
                    close_id,
                    encoded(&record)?
                ],
            ))?;
            db(tx.commit())?;
        }
        let current = provider.read(&change.target);
        if let Some(fence) = fence {
            let checked = (|| {
                let tx = db(self.connection.unchecked_transaction())?;
                validate_fence(&tx, change, approval, fence, now(), baseline_digest)?;
                db(tx.commit())
            })();
            if let Err(error) = checked {
                self.save_connector_state(&mut record, State::Conflict)?;
                return Err(error);
            }
        }
        let mut sent_at = None;
        let state = match current {
            Ok(current) if current == change.before => {
                let mut before_send = || {
                    let at = now();
                    if let Some(fence) = fence {
                        validate_fence(
                            &self.connection,
                            change,
                            approval,
                            fence,
                            at,
                            baseline_digest,
                        )?;
                    }
                    if sent_at.is_some() {
                        return Err(StoreError::Conflict);
                    }
                    sent_at = Some(at);
                    Ok(())
                };
                match provider.compare_and_set_checked(
                    &change.target,
                    &change.before,
                    required,
                    &mut before_send,
                ) {
                    WriteResult::Accepted { operation_id } if valid_id(&operation_id) => {
                        State::Accepted { operation_id }
                    }
                    WriteResult::Conflict => State::Conflict,
                    _ => State::Unknown,
                }
            }
            Ok(_) | Err(StoreError::Conflict) => State::Conflict,
            Err(_) => State::Unknown,
        };
        self.save_connector_state_with_send(&mut record, state, sent_at)?;
        Ok(record)
    }

    pub fn resume_connector_change(
        &mut self,
        id: &str,
        provider: &mut impl Provider,
    ) -> Result<Record, StoreError> {
        let mut record = load(&self.connection, id)?.ok_or(StoreError::NotFound)?;
        if observed_recovery::source_reserved(&self.connection, id)? {
            return Ok(record);
        }
        // Dispatching can still have a live writer. Never convert it to an
        // ownership receipt, nor race the writer's durable acknowledgement.
        let (State::Accepted { operation_id } | State::Unattributed { operation_id }) =
            &record.state
        else {
            if matches!(record.state, State::Unknown | State::Dispatching) {
                let _ = provider.read(&record.change.target);
            }
            return Ok(record);
        };
        let state = match provider.query(&record.change.target, operation_id)? {
            ProviderResult::Pending => return Ok(record),
            ProviderResult::Unattributed => State::Unattributed {
                operation_id: operation_id.clone(),
            },
            ProviderResult::Failed => State::Failed,
            ProviderResult::Applied(snapshot) => {
                let before = &record.change.before;
                if snapshot.generation != before.generation
                    || snapshot.invariant_digest != before.invariant_digest
                    || snapshot.version <= before.version
                    || snapshot.required != Some(record.change.action == Action::Close)
                    || provider.read(&record.change.target)? != snapshot
                {
                    return Err(StoreError::Conflict);
                }
                State::Applied {
                    operation_id: operation_id.clone(),
                    snapshot,
                }
            }
        };
        self.save_connector_state(&mut record, state)?;
        Ok(record)
    }

    pub fn connector_comparison_record(&self, id: &str) -> Result<Record, StoreError> {
        load(&self.connection, id)?.ok_or(StoreError::NotFound)
    }

    pub fn connector_comparison_parent(&self, id: &str) -> Result<String, StoreError> {
        let record = self.connector_comparison_record(id)?;
        db(self.connection.query_row(
            "SELECT operation_id FROM connector_approvals WHERE approval_id=?1 AND change_digest=?2",
            params![record.approval, record.change.digest()?],
            |r| r.get(0),
        ).optional())?.ok_or(StoreError::NotFound)
    }

    fn save_connector_state(&self, record: &mut Record, state: State) -> Result<(), StoreError> {
        self.save_connector_state_with_send(record, state, None)
    }

    fn save_connector_state_with_send(
        &self,
        record: &mut Record,
        state: State,
        sent_at: Option<u64>,
    ) -> Result<(), StoreError> {
        let previous = encoded(record)?;
        if sent_at.is_some() {
            record.sent_at = sent_at;
        }
        record.state = state;
        let active = matches!(
            record.state,
            State::Dispatching
                | State::Accepted { .. }
                | State::Unattributed { .. }
                | State::Unknown
        );
        let updated = db(self.connection.execute(
            "UPDATE connector_changes SET active=?1,body=?2 WHERE id=?3 AND body=?4",
            params![active, encoded(record)?, record.change.id, previous],
        ))?;
        if updated != 1 {
            return Err(StoreError::Stale);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fake {
        snapshot: Snapshot,
        writes: usize,
        conflict_at_write: bool,
        lose_response: bool,
    }
    impl Provider for Fake {
        fn read(&mut self, _: &str) -> Result<Snapshot, StoreError> {
            Ok(self.snapshot.clone())
        }
        fn compare_and_set(&mut self, _: &str, expected: &Snapshot, required: bool) -> WriteResult {
            self.writes += 1;
            if self.conflict_at_write || &self.snapshot != expected {
                return WriteResult::Conflict;
            }
            self.snapshot.required = Some(required);
            self.snapshot.version += 1;
            if self.lose_response {
                WriteResult::Unknown
            } else {
                WriteResult::Accepted {
                    operation_id: format!("native-{}", self.writes),
                }
            }
        }
        fn query(&mut self, _: &str, _: &str) -> Result<ProviderResult, StoreError> {
            Ok(ProviderResult::Applied(self.snapshot.clone()))
        }
    }

    fn fixture() -> (Fake, Change) {
        let snapshot = Snapshot {
            generation: "a".repeat(64),
            invariant_digest: "b".repeat(64),
            version: 1,
            required: Some(false),
        };
        (
            Fake {
                snapshot: snapshot.clone(),
                writes: 0,
                conflict_at_write: false,
                lose_response: false,
            },
            Change {
                id: "close".into(),
                target: "projects/test/instances/pg".into(),
                before: snapshot,
                action: Action::Close,
            },
        )
    }
    fn approve(change: &Change, id: &str) -> Approval {
        Approval {
            id: id.into(),
            change_digest: change.digest().unwrap(),
            expires_at: 100,
        }
    }
    fn restore(change: &Change, fake: &Fake) -> Change {
        Change {
            id: "restore".into(),
            target: change.target.clone(),
            before: fake.snapshot.clone(),
            action: Action::Restore {
                close_id: change.id.clone(),
            },
        }
    }

    #[test]
    fn closes_and_restores_only_owned_snapshot_under_separate_approval() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ledger.sqlite");
        let mut store = OperationStore::open(&path).unwrap();
        let (mut fake, close) = fixture();
        let approval = approve(&close, "approve-close");
        assert!(matches!(
            store
                .dispatch_connector_change(&close, &approval, 1, &mut fake)
                .unwrap()
                .state,
            State::Accepted { .. }
        ));
        assert!(matches!(
            store
                .resume_connector_change(&close.id, &mut fake)
                .unwrap()
                .state,
            State::Applied { .. }
        ));
        let restore = restore(&close, &fake);
        assert_eq!(
            store.dispatch_connector_change(&restore, &approval, 2, &mut fake),
            Err(StoreError::Approval)
        );
        assert_eq!(
            store.dispatch_connector_change(
                &restore,
                &approve(&restore, &approval.id),
                2,
                &mut fake
            ),
            Err(StoreError::Conflict)
        );
        drop(store);
        let mut store = OperationStore::open_existing(&path).unwrap();
        let restore_approval = approve(&restore, "approve-restore");
        store
            .dispatch_connector_change(&restore, &restore_approval, 2, &mut fake)
            .unwrap();
        assert!(matches!(
            store
                .resume_connector_change(&restore.id, &mut fake)
                .unwrap()
                .state,
            State::Applied { .. }
        ));
        assert_eq!(fake.snapshot.required, Some(false));
        assert_eq!(
            fake.snapshot.invariant_digest,
            close.before.invariant_digest
        );
        assert_eq!(fake.writes, 2);
    }

    #[test]
    fn settings_conflict_stops_before_or_during_write() {
        for race in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let mut store = OperationStore::open(&dir.path().join("ledger.sqlite")).unwrap();
            let (mut fake, close) = fixture();
            if race {
                fake.conflict_at_write = true;
            } else {
                fake.snapshot.version += 1;
            }
            let grant = approve(&close, "approval");
            assert_eq!(
                store
                    .dispatch_connector_change(&close, &grant, 1, &mut fake)
                    .unwrap()
                    .state,
                State::Conflict
            );
            store.resume_connector_change(&close.id, &mut fake).unwrap();
            assert_eq!(fake.writes, usize::from(race));
            assert_eq!(fake.snapshot.required, Some(false));
        }
    }

    #[test]
    fn restore_cannot_rebase_an_intervening_change() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = OperationStore::open(&dir.path().join("ledger.sqlite")).unwrap();
        let (mut fake, close) = fixture();
        store
            .dispatch_connector_change(&close, &approve(&close, "close-approval"), 1, &mut fake)
            .unwrap();
        store.resume_connector_change(&close.id, &mut fake).unwrap();
        let restore = restore(&close, &fake);
        fake.snapshot.version += 1;
        let mut rebased = restore.clone();
        rebased.before = fake.snapshot.clone();
        assert_eq!(
            store.dispatch_connector_change(
                &rebased,
                &approve(&rebased, "rebased-approval"),
                2,
                &mut fake
            ),
            Err(StoreError::Conflict)
        );
        assert_eq!(
            store
                .dispatch_connector_change(
                    &restore,
                    &approve(&restore, "restore-approval"),
                    2,
                    &mut fake
                )
                .unwrap()
                .state,
            State::Conflict
        );
        assert_eq!(fake.writes, 1);
        assert_eq!(fake.snapshot.required, Some(true));
    }

    #[test]
    fn lost_response_after_mutation_stays_query_only_across_reopen() {
        for undo in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("ledger.sqlite");
            let mut store = OperationStore::open(&path).unwrap();
            let (mut fake, close) = fixture();
            let change = if undo {
                store
                    .dispatch_connector_change(
                        &close,
                        &approve(&close, "close-approval"),
                        1,
                        &mut fake,
                    )
                    .unwrap();
                store.resume_connector_change(&close.id, &mut fake).unwrap();
                restore(&close, &fake)
            } else {
                close.clone()
            };
            let approval = approve(&change, "dispatch-approval");
            fake.lose_response = true;
            assert_eq!(
                store
                    .dispatch_connector_change(&change, &approval, 2, &mut fake)
                    .unwrap()
                    .state,
                State::Unknown
            );
            drop(store);
            let mut store = OperationStore::open_existing(&path).unwrap();
            assert_eq!(
                store
                    .resume_connector_change(&change.id, &mut fake)
                    .unwrap()
                    .state,
                State::Unknown
            );
            assert_eq!(
                store
                    .dispatch_connector_change(&change, &approval, 3, &mut fake)
                    .unwrap()
                    .state,
                State::Unknown
            );
            let mut alternate = change;
            alternate.id = "another-operation".into();
            assert_eq!(
                store.dispatch_connector_change(
                    &alternate,
                    &approve(&alternate, "alternate-approval"),
                    3,
                    &mut fake
                ),
                Err(StoreError::Conflict)
            );
            assert_eq!(fake.writes, 1 + usize::from(undo));
        }
    }
}
