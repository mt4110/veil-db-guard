use super::*;
use crate::core::runtime_cutover::RuntimeCutoverCandidate;
use rusqlite::OpenFlags;

/// Historical recovery verified from the private application journal and the
/// independent observer's signed baseline and resolution. The caller supplies
/// the registered scope and must verify provider evidence separately.
#[derive(Debug)]
pub struct RecoveryReceipt {
    target_native_id: String,
    target_generation: String,
    settings_digest: String,
    change_hash: String,
    close_operation_id: String,
    plan_digest: String,
    normal_before_digest: String,
    normal_after_digest: String,
    dispatched_at: u64,
    fault_at: u64,
    resumed_at: u64,
    old_pool_generation: u64,
    replacement: Option<CheckoutIdentity>,
}

impl RecoveryReceipt {
    /// Read a completed recovery without opening a pool or modifying the journal.
    pub fn read(scope: &FaultScope, journal: &Path) -> Result<Self, BindingError> {
        Self::read_for_app(scope, journal, unsafe { libc::geteuid() })
    }

    /// A privileged local collector may verify the app's private journal using
    /// the expected UID from its registered process selection. The journal and
    /// its parent must still be private and owned by that app.
    pub fn read_for_app(
        scope: &FaultScope,
        journal: &Path,
        uid: u32,
    ) -> Result<Self, BindingError> {
        let reader = unsafe { libc::geteuid() };
        if reader != 0 && reader != uid {
            return Err(BindingError::Invalid);
        }
        check_journal_parent(journal, uid)?;
        // Normalize parent aliases such as macOS /var before SQLite's
        // no-follow open. Keep the final component unresolved.
        let parent = journal.parent().ok_or(BindingError::Invalid)?;
        let name = journal.file_name().ok_or(BindingError::Invalid)?;
        let journal = parent
            .canonicalize()
            .map_err(|_| BindingError::Pending)?
            .join(name);
        check_journal_parent(&journal, uid)?;
        let meta = std::fs::symlink_metadata(&journal).map_err(|_| BindingError::Pending)?;
        if !private_journal_file(&meta, uid) {
            return Err(BindingError::Invalid);
        }
        let mut db = Connection::open_with_flags(
            journal,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(|_| BindingError::Pending)?;
        db.execute_batch("PRAGMA trusted_schema=OFF;")
            .map_err(|_| BindingError::Pending)?;
        let tx = db.transaction().map_err(|_| BindingError::Pending)?;
        let application_id: i64 = tx
            .pragma_query_value(None, "application_id", |row| row.get(0))
            .map_err(|_| BindingError::Pending)?;
        if application_id != APPLICATION_ID {
            return Err(BindingError::Invalid);
        }
        let scope_digest: String = tx
            .query_row("SELECT digest FROM fault_scope WHERE id=1", [], |row| {
                row.get(0)
            })
            .map_err(|_| BindingError::Pending)?;
        if scope_digest != scope.digest() {
            return Err(BindingError::Invalid);
        }
        let (plan, state, request, resolution) = stored(&tx)?.ok_or(BindingError::Pending)?;
        if state != RecoveryState::Resumed {
            return Err(BindingError::Pending);
        }
        let request = request.ok_or(BindingError::Pending)?;
        if !plan.valid_for(scope)
            || !valid_hash(&request.nonce)
            || request.dispatched_at < plan.work.not_before
            || request.dispatched_at >= plan.work.deadline
        {
            return Err(BindingError::Invalid);
        }
        let plan_digest = plan.digest();
        let fault_at = completion(&tx, &plan_digest, ApprovalPhase::Fault)?;
        let resumed_at = completion(&tx, &plan_digest, ApprovalPhase::Resume)?;
        if fault_at < request.dispatched_at
            || resumed_at < fault_at
            || resumed_at > plan.expires_at
            || resumed_at > crate::domain::now()
        {
            return Err(BindingError::Invalid);
        }
        let baseline: String = tx
            .query_row("SELECT baseline FROM fault_plan WHERE id=1", [], |row| {
                row.get(0)
            })
            .map_err(|_| BindingError::Pending)?;
        let baseline: RecoveryStatement =
            serde_json::from_str(&baseline).map_err(|_| BindingError::Invalid)?;
        baseline.verify_at(
            scope,
            RecoveryProbe::Baseline(&plan),
            request.dispatched_at.saturating_add(MAX_CLOCK_SKEW),
        )?;
        let resolution = resolution.ok_or(BindingError::Pending)?;
        let statement: RecoveryStatement =
            serde_json::from_str(&resolution).map_err(|_| BindingError::Invalid)?;
        statement.verify_at(
            scope,
            RecoveryProbe::Resolve(&request),
            resumed_at.saturating_add(MAX_CLOCK_SKEW),
        )?;
        if !baseline.confirmed
            || !statement.confirmed
            || request.dispatched_at.saturating_sub(baseline.observed_at) > MAX_CLOCK_SKEW
            || fault_at.saturating_sub(statement.observed_at) > MAX_CLOCK_SKEW
        {
            return Err(BindingError::Pending);
        }
        for (phase, resolution) in [
            (ApprovalPhase::Fault, None),
            (ApprovalPhase::Resume, Some(resolution.as_str())),
        ] {
            let count: i64 = tx
                .query_row(
                    "SELECT count(*) FROM fault_approvals WHERE plan=?1 AND phase=?2
                     AND resolution IS ?3 AND expires>?4 AND expires<=?5 AND consumed=1",
                    params![
                        plan_digest,
                        phase.name(),
                        resolution,
                        request.dispatched_at,
                        plan.expires_at
                    ],
                    |row| row.get(0),
                )
                .map_err(|_| BindingError::Pending)?;
            if count != 1 {
                return Err(BindingError::Pending);
            }
        }
        let replacement = replacement_checkout(&tx, &plan)?;
        Ok(Self {
            target_native_id: scope.target_native_id.clone(),
            target_generation: scope.target_generation.clone(),
            settings_digest: scope.settings_digest.clone(),
            change_hash: scope.change_hash.clone(),
            close_operation_id: scope.close_operation_id.clone(),
            plan_digest,
            normal_before_digest: plan.normal_before,
            normal_after_digest: plan.normal_after,
            dispatched_at: request.dispatched_at,
            fault_at,
            resumed_at,
            old_pool_generation: plan.checkout.pool_generation,
            replacement,
        })
    }

    pub fn target_native_id(&self) -> &str {
        &self.target_native_id
    }

    pub fn target_generation(&self) -> &str {
        &self.target_generation
    }

    pub fn settings_digest(&self) -> &str {
        &self.settings_digest
    }

    pub fn change_hash(&self) -> &str {
        &self.change_hash
    }

    pub fn close_operation_id(&self) -> &str {
        &self.close_operation_id
    }

    pub fn plan_digest(&self) -> &str {
        &self.plan_digest
    }

    pub fn normal_before_digest(&self) -> &str {
        &self.normal_before_digest
    }

    pub fn normal_after_digest(&self) -> &str {
        &self.normal_after_digest
    }

    pub fn dispatched_at(&self) -> u64 {
        self.dispatched_at
    }

    pub fn fault_at(&self) -> u64 {
        self.fault_at
    }

    pub fn resumed_at(&self) -> u64 {
        self.resumed_at
    }

    pub fn original_outcome(&self) -> WorkVerdict {
        WorkVerdict::Unknown
    }

    pub fn state(&self) -> RecoveryState {
        RecoveryState::Resumed
    }

    pub(crate) fn matches_replacement_plan(&self, plan: &WorkPlan) -> bool {
        self.replacement.is_some()
            && self.normal_after_digest == plan.digest()
            && self.change_hash == plan.change_hash
            && self.close_operation_id == plan.operation_id
            && self.target_native_id == plan.target_native_id
            && self.target_generation == plan.target_generation
            && self.settings_digest == plan.settings_digest
            && self.resumed_at <= plan.started_at
    }

    pub(crate) fn matches_replacement_checkout(&self, candidate: &RuntimeCutoverCandidate) -> bool {
        let context = &candidate.context;
        let native = &context.address.target.native_ref;
        self.replacement.as_ref().is_some_and(|replacement| {
            candidate.switch.previous_generation == self.old_pool_generation
                && candidate.switch.active_generation == replacement.pool_generation
                && candidate.switch.checkout_sequence == replacement.checkout_sequence
                && candidate.switch.switched_at >= self.fault_at
                && candidate.switch.checked_out_at >= candidate.switch.switched_at
                && candidate.app.socket_inode == replacement.socket_inode
                && candidate.app.session.backend_pid == replacement.backend.pid
                && i64::try_from(candidate.app.session.backend_started_at_micros).ok()
                    == Some(replacement.backend.started_at_micros)
                && context.change_hash == self.change_hash
                && context.operation_id == self.close_operation_id
                && native.native_id == self.target_native_id
                && native.generation_fingerprint.as_deref() == Some(self.target_generation.as_str())
        })
    }

    pub(crate) fn matches_replacement_socket(&self, cookie: u64) -> bool {
        cookie != 0
            && self
                .replacement
                .as_ref()
                .and_then(|replacement| replacement.socket_cookie)
                == Some(cookie)
    }
}

fn replacement_checkout(
    db: &Connection,
    plan: &FaultPlan,
) -> Result<Option<CheckoutIdentity>, BindingError> {
    // Earlier journals remain readable as recovery history. They cannot
    // prove which replacement checkout supplied a subsequent observation.
    let table: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='fault_replacement')",
        [], |row| row.get(0),
    ).map_err(|_| BindingError::Pending)?;
    if !table {
        return Ok(None);
    }
    let body: Option<String> = db
        .query_row(
            "SELECT body FROM fault_replacement WHERE plan=?1",
            [plan.digest()],
            |row| row.get(0),
        )
        .optional()
        .map_err(|_| BindingError::Pending)?;
    let Some(body) = body else { return Ok(None) };
    let checkout: CheckoutIdentity =
        serde_json::from_str(&body).map_err(|_| BindingError::Invalid)?;
    if !checkout.is_replacement_for(plan) {
        return Err(BindingError::Invalid);
    }
    Ok(Some(checkout))
}

fn completion(db: &Connection, digest: &str, phase: ApprovalPhase) -> Result<u64, BindingError> {
    db.query_row(
        "SELECT observed_at FROM fault_completion WHERE plan=?1 AND phase=?2",
        params![digest, phase.name()],
        |row| row.get(0),
    )
    .map_err(|_| BindingError::Pending)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovered_witness_must_use_the_exact_journaled_checkout() {
        let (_, mut candidate, _) = crate::core::runtime_cutover::tests::fixture();
        let native = &mut candidate.context.address.target.native_ref;
        let receipt = RecoveryReceipt {
            target_native_id: native.native_id.clone(),
            target_generation: native.generation_fingerprint.clone().unwrap(),
            settings_digest: "a".repeat(64),
            change_hash: candidate.context.change_hash.clone(),
            close_operation_id: candidate.context.operation_id.clone(),
            plan_digest: "b".repeat(64),
            normal_before_digest: "c".repeat(64),
            normal_after_digest: "d".repeat(64),
            dispatched_at: candidate.switch.switched_at - 1,
            fault_at: candidate.switch.switched_at,
            resumed_at: candidate.switch.checked_out_at,
            old_pool_generation: candidate.switch.previous_generation,
            replacement: Some(CheckoutIdentity {
                pool_generation: candidate.switch.active_generation,
                checkout_sequence: candidate.switch.checkout_sequence,
                socket_inode: candidate.app.socket_inode,
                socket_cookie: Some(123),
                backend: BackendRef {
                    pid: candidate.app.session.backend_pid,
                    started_at_micros: candidate.app.session.backend_started_at_micros as i64,
                    marker: "vdg-replacement".into(),
                },
            }),
        };
        assert!(receipt.matches_replacement_checkout(&candidate));
        assert!(receipt.matches_replacement_socket(123));
        assert!(!receipt.matches_replacement_socket(124));
        candidate.app.session.backend_pid += 1;
        assert!(!receipt.matches_replacement_checkout(&candidate));
        candidate.app.session.backend_pid -= 1;
        candidate.app.socket_inode += 1;
        assert!(!receipt.matches_replacement_checkout(&candidate));
        candidate.app.socket_inode -= 1;
        candidate.switch.checkout_sequence += 1;
        assert!(!receipt.matches_replacement_checkout(&candidate));
        candidate.switch.checkout_sequence -= 1;
        let legacy = RecoveryReceipt {
            replacement: None,
            ..receipt
        };
        assert!(!legacy.matches_replacement_checkout(&candidate));
        assert!(!legacy.matches_replacement_socket(123));
    }
}
