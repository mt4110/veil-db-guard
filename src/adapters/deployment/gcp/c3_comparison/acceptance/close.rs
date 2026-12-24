//! In-process B1 and B2 gate. The live proof cannot be reconstructed from a report.
use super::*;
use crate::{
    adapters::{
        deployment::gcp::connector_change::{CloseFence, DedicatedConnectorScope},
        evidence::{RunEvidenceArchive, SystemEvidenceClock},
    },
    domain::now,
    operation_store::connector_change::{
        Approval, Change, CliFence, Record, State,
        observed_recovery::{RecoveryRecord, record_digest as recovery_source_digest},
    },
};
use std::path::{Path, PathBuf};
use tokio_util::sync::CancellationToken;

pub enum ClosePreflight {
    Ready(Box<CloseBaseline>),
    Unknown,
    Fail,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum CloseDispatch {
    Recorded { record: Box<Record> },
    Unknown,
}

/// Created only by A1 or A2 capture against the real SQLite ledger and archive.
pub struct CloseBaseline {
    ledger_path: PathBuf,
    after: Readback,
    trial_digest: String,
    work_digest: String,
    close_id: String,
    parent: String,
    parent_change_hash: String,
    approval_id: String,
    work_started_at: u64,
    baseline_operation: String,
    context_requests: Vec<String>,
    requests: Vec<(String, String)>,
    valid_until: u64,
    reclose: Option<RecloseChain>,
    runtime: Option<(CancellationToken, tokio::time::Instant)>,
}

#[derive(Serialize)]
struct RecloseChain {
    close_id: String,
    restore_id: String,
    close_native_operation: String,
    restore_native_operation: String,
    records_digest: String,
}

/// Exact evidence-bound local approval. Keep it in the capturing process.
pub struct CloseAuthorization {
    grant: Approval,
    digest: String,
    exclusive_window_until: u64,
}

impl Controller {
    /// Capture A1 from the concrete registered-source pipeline. Missing management
    /// reads must be passed as None so a verified processing failure is retained.
    pub fn capture_close_baseline(
        &mut self,
        work_plan: &WorkPlan,
        readbacks: Option<(Readback, Readback)>,
        ledger_path: &Path,
        archive: &RunEvidenceArchive,
        pinned_configs: &BTreeMap<String, Vec<u8>>,
        reader: &mut GcloudProvider,
    ) -> Result<ClosePreflight, StoreError> {
        self.capture_close_preflight(
            Round::Baseline,
            work_plan,
            readbacks,
            ledger_path,
            archive,
            pinned_configs,
            reader,
        )
    }

    /// Capture A2 once, using its observed recovery of this trial's B1 and
    /// authenticated direct SQL, work and fresh connections. A generic A2
    /// capture is for reporting and cannot later authorize B2.
    pub fn capture_reclose_baseline(
        &mut self,
        work_plan: &WorkPlan,
        readbacks: Option<(Readback, Readback)>,
        ledger_path: &Path,
        archive: &RunEvidenceArchive,
        pinned_configs: &BTreeMap<String, Vec<u8>>,
        reader: &mut GcloudProvider,
    ) -> Result<ClosePreflight, StoreError> {
        self.capture_close_preflight(
            Round::Restore,
            work_plan,
            readbacks,
            ledger_path,
            archive,
            pinned_configs,
            reader,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn capture_close_preflight(
        &mut self,
        baseline: Round,
        work_plan: &WorkPlan,
        readbacks: Option<(Readback, Readback)>,
        ledger_path: &Path,
        archive: &RunEvidenceArchive,
        pinned_configs: &BTreeMap<String, Vec<u8>>,
        reader: &mut GcloudProvider,
    ) -> Result<ClosePreflight, StoreError> {
        let (close_round, close_index) = match baseline {
            Round::Baseline => (Round::Close, 0),
            Round::Restore => (Round::Reclose, 2),
            _ => return Err(StoreError::Invalid),
        };
        let i = baseline.index();
        let at = now();
        if self.report(None, at).verdict == Verdict::Fail {
            return Ok(ClosePreflight::Fail);
        }
        if at < self.plan.comparison.approved_at || at >= self.plan.comparison.expires_at {
            return Ok(ClosePreflight::Unknown);
        }
        let ledger_path = ledger_path
            .canonicalize()
            .map_err(|_| StoreError::Unresolved)?;
        if self.staged_work[i]
            .as_ref()
            .is_some_and(|work| !work.same_ledger(&ledger_path))
        {
            return Err(StoreError::Conflict);
        }
        let operations = OperationStore::open_existing(&ledger_path)?;
        let mut ledger =
            EvidenceStore::open_existing(&ledger_path).map_err(|_| StoreError::Unresolved)?;
        let baseline_work = &self.plan.work[i];
        let baseline_operation = baseline_work.operation_id.clone();
        let mut request_ids = baseline_work.runtime_requests.clone();
        request_ids.extend([
            baseline_work.app_connection_request.clone(),
            baseline_work.recovery_connection_request.clone(),
            self.plan.direct_requests[i].clone(),
        ]);
        let context_requests = ledger.context_requests(&baseline_operation).ok();
        self.capture(
            baseline,
            readbacks,
            Capture {
                work_plan,
                ledger: &mut ledger,
                archive,
                operations: &operations,
                api: reader,
                clock: &SystemEvidenceClock,
                pinned_configs,
            },
        )?;
        let at = now();
        if self.report(None, at).verdict == Verdict::Fail {
            return Ok(ClosePreflight::Fail);
        }
        let Some((round, joined, work)) = self.rounds[i].as_ref().and_then(complete_baseline)
        else {
            return Ok(ClosePreflight::Unknown);
        };
        let (reclose, recovery_deadline) = if matches!(baseline, Round::Restore) {
            let Some((chain, deadline)) = self.reclose_chain(&operations, joined) else {
                return Ok(ClosePreflight::Unknown);
            };
            (Some(chain), deadline)
        } else {
            (None, u64::MAX)
        };
        let Some((requests, valid_until)) = current_requests(&mut ledger, &request_ids, at) else {
            return Ok(ClosePreflight::Unknown);
        };
        let mut expected: Vec<_> = work.admission_ids.iter().map(String::as_str).collect();
        expected.push(&joined.direct_admission);
        expected.sort_unstable();
        let mut actual: Vec<_> = requests
            .iter()
            .map(|(_, admission)| admission.as_str())
            .collect();
        actual.sort_unstable();
        let close = &self.plan.work[close_round.index()];
        let valid_until = valid_until
            .min(work.valid_until)
            .min(self.plan.comparison.expires_at)
            .min(close.finished_at)
            .min(recovery_deadline);
        if actual != expected || at >= valid_until {
            return Ok(ClosePreflight::Unknown);
        }
        let Some(context_requests) = context_requests.filter(|ids| {
            ledger
                .context_requests(&baseline_operation)
                .is_ok_and(|current| &current == ids)
        }) else {
            return Ok(ClosePreflight::Unknown);
        };
        Ok(ClosePreflight::Ready(Box::new(CloseBaseline {
            ledger_path,
            after: joined.after.clone(),
            trial_digest: self.plan.digest(),
            work_digest: round.work_plan_digest.clone(),
            close_id: self.plan.changes[close_index].clone(),
            parent: close.operation_id.clone(),
            parent_change_hash: close.change_hash.clone(),
            approval_id: self.plan.comparison.phases[close_index + 1]
                .approval
                .clone()
                .ok_or(StoreError::Invalid)?,
            work_started_at: close.started_at,
            baseline_operation,
            context_requests,
            requests,
            valid_until,
            reclose,
            runtime: None,
        })))
    }

    fn reclose_chain(
        &self,
        store: &OperationStore,
        joined: &Joined,
    ) -> Option<(RecloseChain, u64)> {
        let b1 = self.rounds[Round::Close.index()]
            .as_ref()?
            .joined
            .as_ref()?;
        let b1_operation = b1.phase.as_ref()?.operation.as_ref()?;
        let a2_operation = joined.phase.as_ref()?.operation.as_ref()?;
        let close_id = &self.plan.changes[0];
        let restore_id = &self.plan.changes[1];
        let b1_record = store.connector_comparison_record(close_id).ok()?;
        let a2_record = store.observed_recovery_comparison_record(restore_id).ok()?;
        let b1_parent = store.connector_comparison_parent(close_id).ok()?;
        if b1_parent != self.plan.work[Round::Close.index()].operation_id
            || a2_record.parent_operation != self.plan.work[Round::Restore.index()].operation_id
            || a2_record.plan.scope.app_source != self.plan.comparison.app_source
            || a2_record.plan.scope.recovery_source != self.plan.comparison.recovery_source
        {
            return None;
        }
        let chain = RecloseChain::new(
            close_id,
            restore_id,
            (b1_operation, a2_operation),
            (&b1_record, &a2_record),
            (&b1.after.snapshot, &joined.after.snapshot),
        )?;
        Some((chain, a2_record.plan.scope.exclusive_window_until))
    }
}

impl RecloseChain {
    fn new(
        close_id: &str,
        restore_id: &str,
        operations: (&Operation, &Operation),
        records: (&Record, &RecoveryRecord),
        snapshots: (&Snapshot, &Snapshot),
    ) -> Option<Self> {
        let (b1_operation, a2_operation) = operations;
        let (b1_record, a2_record) = records;
        let (b1, a2) = snapshots;
        let (State::Accepted {
            operation_id: close_native,
        }
        | State::Unattributed {
            operation_id: close_native,
        }) = &b1_record.state
        else {
            return None;
        };
        let RecoveryState::Observed {
            operation_id: restore_native,
            snapshot,
        } = &a2_record.state
        else {
            return None;
        };
        let preflight = a2_record.preflight.as_ref()?;
        let observation = a2_record.observation.as_ref()?;
        let a2_change = &a2_record.plan.change;
        if b1_record.change.id != close_id
            || a2_change.id != restore_id
            || a2_record.plan.close_id != close_id
            || recovery_source_digest(b1_record).ok().as_ref()
                != Some(&a2_record.plan.close_record_digest)
            || !matches!(&a2_change.action, Action::Restore { close_id: id } if id == close_id)
            || b1_record.change.action != Action::Close
            || b1_record.approval != b1_operation.approval
            || a2_record.approval != a2_operation.approval
            || a2_record.approval == b1_record.approval
            || b1_record.sent_at != Some(b1_operation.sent_at)
            || a2_record.sent_at != Some(a2_operation.sent_at)
            || close_native != &b1_operation.id
            || restore_native != &a2_operation.id
            || close_native == restore_native
            || &preflight.source_native_operation != close_native
            || &observation.source_native_operation != restore_native
            || b1.required != Some(true)
            || a2.required != Some(false)
            || a2_change.before != *b1
            || snapshot != a2
            || a2.version <= b1.version
            || !a2_record.plan.scope.non_production
        {
            return None;
        }
        Some(Self {
            close_id: close_id.into(),
            restore_id: restore_id.into(),
            close_native_operation: close_native.clone(),
            restore_native_operation: restore_native.clone(),
            records_digest: Self::digest(b1_record, a2_record)?,
        })
    }

    fn digest(close: &Record, restore: &RecoveryRecord) -> Option<String> {
        serde_json::to_vec(&("veil-c3-d-reclose-chain-v1", close, restore))
            .ok()
            .map(|body| hash_bytes(&body))
    }

    fn current(&self, store: &OperationStore) -> bool {
        let Ok(close) = store.connector_comparison_record(&self.close_id) else {
            return false;
        };
        let Ok(restore) = store.observed_recovery_comparison_record(&self.restore_id) else {
            return false;
        };
        Self::digest(&close, &restore).as_ref() == Some(&self.records_digest)
    }
}

pub(super) fn complete_baseline(
    round: &RoundRecord,
) -> Option<(&RoundRecord, &Joined, &c3_work::SourceWorkReport)> {
    let work = round.work.as_ref()?;
    let joined = round.joined.as_ref()?;
    let phase = joined.phase.as_ref()?;
    // Phase construction already binds the request to the plan's exact
    // attempt IDs. Check the admitted observations, including the tighter
    // bound at the start of the after-read, before accepting any as controls.
    let expected = attempt_ids(&phase.request_id);
    let actual: BTreeSet<_> = phase.attempts.iter().map(|a| &a.id).collect();
    (work.verdict == WorkVerdict::Pass
        && phase.enforcement_required == Some(false)
        && joined.complete_attempts
        && phase.attempts.len() == expected.len()
        && actual == expected.iter().collect()
        && phase
            .attempts
            .iter()
            .all(|a| a.outcome == AttemptOutcome::SqlVerified)
        && phase.app.is_some()
        && phase.recovery.is_some())
    .then_some((round, joined, work))
}

fn current_requests(
    ledger: &mut EvidenceStore,
    ids: &[String],
    at: u64,
) -> Option<(Vec<(String, String)>, u64)> {
    let mut valid_until = u64::MAX;
    let mut requests = Vec::with_capacity(ids.len());
    for id in ids {
        let issued = ledger.issued(id).ok()?;
        ledger.ensure_current(&issued, at).ok()?;
        let admission = ledger.admission(id).ok()?;
        if at >= admission.valid_until {
            return None;
        }
        valid_until = valid_until
            .min(admission.valid_until)
            .min(issued.request.expires_at);
        requests.push((id.clone(), admission.id));
    }
    Some((requests, valid_until))
}

impl CloseBaseline {
    pub(in crate::adapters::deployment::gcp) fn bind_runtime(
        &mut self,
        cancel: CancellationToken,
        deadline: tokio::time::Instant,
    ) {
        self.runtime = Some((cancel, deadline));
    }

    fn current(&self, ledger: &mut EvidenceStore, at: u64) -> bool {
        let ids: Vec<_> = self.requests.iter().map(|(id, _)| id.clone()).collect();
        at < self.valid_until
            && self.runtime.as_ref().is_none_or(|(cancel, deadline)| {
                !cancel.is_cancelled() && tokio::time::Instant::now() < *deadline
            })
            && self
                .reclose
                .as_ref()
                .is_none_or(|chain| chain.current(ledger.operation_store()))
            && ledger
                .context_requests(&self.baseline_operation)
                .is_ok_and(|ids| ids == self.context_requests)
            && current_requests(ledger, &ids, at)
                .is_some_and(|(current, _)| current == self.requests)
    }

    fn matches(&self, readback: &Readback) -> bool {
        readback.scope == self.after.scope
            && readback.snapshot == self.after.snapshot
            && readback.operations == self.after.operations
            && readback.binding == self.after.binding
    }

    fn validate_change(&self, change: &Change, store: &OperationStore) -> Result<(), StoreError> {
        let parent = store.get(&self.parent)?;
        if change.action != Action::Close
            || change.id != self.close_id
            || change.target != self.after.binding.native_id
            || change.before != self.after.snapshot
            || parent.change_hash != self.parent_change_hash
            || parent.approval_id != self.approval_id
        {
            return Err(StoreError::Conflict);
        }
        Ok(())
    }

    /// Bind the operator's B1 or B2 approval to these exact admissions.
    /// A generic connector approval cannot be upgraded in place.
    pub fn approve(
        &self,
        change: &Change,
        identity: &str,
        scope: &DedicatedConnectorScope<'_>,
    ) -> Result<Option<CloseAuthorization>, StoreError> {
        let at = now();
        let mut store = OperationStore::open_existing(&self.ledger_path)?;
        self.validate_change(change, &store)?;
        if !scope.non_production
            || scope.target != change.target
            || scope.generation != change.before.generation
            || scope.direct_probe_source != self.after.binding.source_public_ip
        {
            return Err(StoreError::Approval);
        }
        let mut ledger =
            EvidenceStore::open_existing(&self.ledger_path).map_err(|_| StoreError::Unresolved)?;
        if !self.current(&mut ledger, at) {
            return Ok(None);
        }
        let exclusive_window_until = scope.exclusive_window_until;
        let expires_at = exclusive_window_until.min(self.valid_until);
        let Some(valid_for) = expires_at.checked_sub(at).filter(|n| *n > 0) else {
            return Ok(None);
        };
        let evidence = self.authorization_evidence(change, identity, exclusive_window_until)?;
        let digest = hash_bytes(evidence.as_bytes());
        let grant = store.issue_c3d_close_approval(
            change,
            &self.parent,
            identity,
            at,
            valid_for,
            &evidence,
        )?;
        Ok(Some(CloseAuthorization {
            grant,
            digest,
            exclusive_window_until,
        }))
    }

    fn authorization_evidence(
        &self,
        change: &Change,
        identity: &str,
        exclusive_window_until: u64,
    ) -> Result<String, StoreError> {
        let mut evidence = serde_json::json!({
            "contract": "veil-c3-d-close-approval-v1",
            "trial_digest": self.trial_digest,
            "baseline_work_digest": self.work_digest,
            "baseline_operation": self.baseline_operation,
            "request_admission_pairs": self.requests,
            "management_scope": self.after.scope,
            "settings": self.after.snapshot,
            "operations": self.after.operations,
            "readback_finished_at": self.after.finished_at,
            "parent_operation": self.parent,
            "approval_id": self.approval_id,
            "change_digest": change.digest()?,
            "execution_identity": identity,
            "exclusive_window_until": exclusive_window_until,
            "evidence_valid_until": self.valid_until,
        });
        if let Some(chain) = &self.reclose {
            evidence["reclose"] = serde_json::to_value(chain).map_err(|_| StoreError::Invalid)?;
        }
        serde_json::to_string(&evidence).map_err(|_| StoreError::Invalid)
    }

    /// Submit at most one PATCH. The caller obtains a fresh authenticated
    /// management readback after A1 or A2. On response loss use ledger resume only.
    pub fn dispatch(
        self,
        writer: &mut GcloudProvider,
        change: &Change,
        authorization: CloseAuthorization,
        fence: &CliFence<'_>,
        latest: Option<&Readback>,
    ) -> Result<CloseDispatch, StoreError> {
        let mut store = OperationStore::open_existing(&self.ledger_path)?;
        self.validate_change(change, &store)?;
        if fence.operation_id != self.parent
            || authorization.digest
                != hash_bytes(
                    self.authorization_evidence(
                        change,
                        fence.execution_identity,
                        authorization.exclusive_window_until,
                    )?
                    .as_bytes(),
                )
        {
            return Err(StoreError::Approval);
        }
        let at = now();
        let Some(latest) = latest.filter(|r| {
            r.started_at >= self.after.finished_at
                && r.finished_at > self.after.finished_at
                && r.finished_at <= at
        }) else {
            return Ok(CloseDispatch::Unknown);
        };
        if !self.matches(latest) {
            return Err(StoreError::Conflict);
        }
        let mut ledger =
            EvidenceStore::open_existing(&self.ledger_path).map_err(|_| StoreError::Unresolved)?;
        if !self.current(&mut ledger, at) || at < self.work_started_at {
            return Ok(CloseDispatch::Unknown);
        }
        let scope = DedicatedConnectorScope {
            target: &change.target,
            generation: &change.before.generation,
            direct_probe_source: self.after.binding.source_public_ip,
            non_production: true,
            exclusive_window_until: authorization.exclusive_window_until,
        };
        let record = writer.dispatch_dedicated_connector_close(
            &scope,
            &mut store,
            change,
            &authorization.grant,
            fence,
            CloseFence {
                digest: &authorization.digest,
                operations: &self.after.operations,
                evidence_current: &mut |at| self.current(&mut ledger, at),
            },
        )?;
        if matches!(record.state, State::Unknown | State::Dispatching) {
            Ok(CloseDispatch::Unknown)
        } else {
            Ok(CloseDispatch::Recorded {
                record: Box::new(record),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::operation_store::connector_change::observed_recovery::{
        RecoveryAction, RecoveryPlan, RecoveryScope, ValidationReceipt,
    };

    const TARGET: &str = "projects/fixture/instances/postgres";

    #[test]
    fn reclose_requires_the_observed_restore_of_this_close_and_current_version() {
        let snapshot = |version, required| Snapshot {
            generation: "a".repeat(64),
            invariant_digest: "b".repeat(64),
            version,
            required: Some(required),
        };
        let operation = |id: &str, approval: &str, sent_at| Operation {
            id: id.into(),
            approval: approval.into(),
            plan_digest: "c".repeat(64),
            scope: "d".repeat(64),
            sent_at,
            finished_at: sent_at + 2,
            succeeded: true,
        };
        let receipt = |id: &str| ValidationReceipt {
            source_native_operation: id.into(),
            checked_at: 30,
            connections_digest: "e".repeat(64),
            connections: serde_json::json!({}),
            connections_valid_until: 60,
        };
        let close = Record {
            change: Change {
                id: "b1".into(),
                target: TARGET.into(),
                before: snapshot(1, false),
                action: Action::Close,
            },
            approval: "b1-approval".into(),
            sent_at: Some(10),
            state: State::Unattributed {
                operation_id: "native-b1".into(),
            },
        };
        let restored = snapshot(3, false);
        let restore = RecoveryRecord {
            plan: RecoveryPlan {
                action: RecoveryAction::RecoverObservedConnector,
                change: Change {
                    id: "a2".into(),
                    target: TARGET.into(),
                    before: snapshot(2, true),
                    action: Action::Restore {
                        close_id: "b1".into(),
                    },
                },
                close_id: "b1".into(),
                close_record_digest: recovery_source_digest(&close).unwrap(),
                scope: RecoveryScope {
                    app_source: "app".into(),
                    recovery_source: "recovery".into(),
                    exposure_summary: "fixture".into(),
                    workload_digest: None,
                    non_production: true,
                    exclusive_window_until: 100,
                },
                observed_at: 30,
                expires_at: 60,
            },
            approval: "a2-approval".into(),
            parent_operation: "a2-parent".into(),
            sent_at: Some(35),
            state: RecoveryState::Observed {
                operation_id: "native-a2".into(),
                snapshot: restored.clone(),
            },
            preflight: Some(receipt("native-b1")),
            observation: Some(receipt("native-a2")),
        };
        let close_operation = operation("native-b1", "b1-approval", 10);
        let restore_operation = operation("native-a2", "a2-approval", 35);
        let check = |record: &RecoveryRecord, current: &Snapshot| {
            RecloseChain::new(
                "b1",
                "a2",
                (&close_operation, &restore_operation),
                (&close, record),
                (&restore.plan.change.before, current),
            )
        };
        let proof = check(&restore, &restored).unwrap();
        assert_eq!(proof.close_native_operation, "native-b1");
        assert_eq!(proof.restore_native_operation, "native-a2");
        assert!(check(&restore, &snapshot(4, false)).is_none());

        let mut foreign = restore.clone();
        foreign.plan.close_id = "foreign-close".into();
        assert!(check(&foreign, &restored).is_none());
        let mut wrong_fingerprint = restore.clone();
        wrong_fingerprint.plan.close_record_digest = "f".repeat(64);
        assert!(check(&wrong_fingerprint, &restored).is_none());
        let mut unknown = restore.clone();
        unknown.state = RecoveryState::Unknown;
        assert!(check(&unknown, &restored).is_none());
        let mut wrong_native = restore.clone();
        wrong_native.observation = Some(receipt("foreign-restore"));
        assert!(check(&wrong_native, &restored).is_none());
        let mut changed = restore;
        changed.plan.scope.exclusive_window_until += 1;
        assert_ne!(
            RecloseChain::digest(&close, &changed).as_deref(),
            Some(proof.records_digest.as_str())
        );
    }
}
