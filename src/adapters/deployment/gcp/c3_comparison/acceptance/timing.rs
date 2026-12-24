//! Verify normal-work evidence before the management after-read completes.
//! The 30-second evaluation bound and 45-second direct-observation bound
//! apply independently. Staged positives are never write authorizations.
use super::*;
use crate::{adapters::evidence::RunEvidenceArchive, domain::now};
use std::path::{Path, PathBuf};

pub(super) struct StagedWork {
    plan_digest: String,
    ledger_path: PathBuf,
    context_requests: Option<Vec<String>>,
    report: Option<c3_work::SourceWorkReport>,
}

impl Controller {
    /// Schedule A1's after-read from the verified timestamps used by the
    /// comparison. The comparison still verifies the completed readback.
    pub(in crate::adapters::deployment::gcp) fn baseline_after_not_before(
        &self,
        plan: &WorkPlan,
        ledger_path: &Path,
        archive: &RunEvidenceArchive,
    ) -> Option<u64> {
        let staged = self.staged_work[Round::Baseline.index()].as_ref()?;
        if !staged.same_ledger(&ledger_path.canonicalize().ok()?) {
            return None;
        }
        let mut ledger = EvidenceStore::open_existing(ledger_path).ok()?;
        let at = now();
        let work = staged.current(&mut ledger, plan, at)?;
        if work.verdict != WorkVerdict::Pass {
            return None;
        }
        let id = self.direct_request_id(Round::Baseline);
        let issued = ledger.issued(id).ok()?;
        ledger.ensure_current(&issued, at).ok()?;
        if at >= ledger.admission(id).ok()?.valid_until {
            return None;
        }
        let direct = c3_direct::read_phase(&mut ledger, archive, id).ok()?;
        if direct.operation_id() != plan.operation_id
            || issued.request.change_hash != plan.change_hash
            || direct.source_id() != plan.app_source
            || direct.binding().native_id != plan.target_native_id
            || direct.binding().generation != plan.target_generation
        {
            return None;
        }
        Some(after_not_before(
            direct.capture_finished_at(),
            [
                direct.latest_attempt_finished_at()?,
                work.app_connected_at?,
                work.recovery_connected_at?,
            ],
        ))
    }

    /// Evaluate one round's signed normal work and two fresh connections as
    /// soon as they are admitted, while direct/management evidence is pending.
    pub(in crate::adapters::deployment::gcp) fn stage_normal_work(
        &mut self,
        round: Round,
        work_plan: &WorkPlan,
        ledger_path: &Path,
        archive: &RunEvidenceArchive,
        pinned_configs: &BTreeMap<String, Vec<u8>>,
    ) -> Result<WorkVerdict, StoreError> {
        self.evaluate_round_work(
            round,
            work_plan,
            ledger_path,
            archive,
            pinned_configs,
            false,
        )
    }

    pub(in crate::adapters::deployment::gcp) fn stage_normal_failure(
        &mut self,
        round: Round,
        work_plan: &WorkPlan,
        ledger_path: &Path,
        archive: &RunEvidenceArchive,
        pinned_configs: &BTreeMap<String, Vec<u8>>,
    ) -> Result<WorkVerdict, StoreError> {
        self.evaluate_round_work(round, work_plan, ledger_path, archive, pinned_configs, true)
    }

    fn evaluate_round_work(
        &mut self,
        round: Round,
        work_plan: &WorkPlan,
        ledger_path: &Path,
        archive: &RunEvidenceArchive,
        pinned_configs: &BTreeMap<String, Vec<u8>>,
        failure_only: bool,
    ) -> Result<WorkVerdict, StoreError> {
        let i = round.index();
        let at = now();
        if self.rounds[i].is_some()
            || self.staged_work[i].is_some()
            || self.plan.work[i] != work_template(work_plan)
            || at < self.plan.comparison.approved_at
            || at >= self.plan.comparison.expires_at
        {
            return Err(StoreError::Conflict);
        }
        let ledger_path = ledger_path
            .canonicalize()
            .map_err(|_| StoreError::Unresolved)?;
        let mut ledger =
            EvidenceStore::open_existing(&ledger_path).map_err(|_| StoreError::Unresolved)?;
        let change = ledger
            .operation_store()
            .load_change(&work_plan.change_hash)?;
        let mut ids = ledger.context_requests(&work_plan.operation_id).ok();
        let report = c3_work::evaluate_with_confirmed_failure(
            &mut ledger,
            archive,
            &change,
            work_plan,
            pinned_configs,
            now(),
        )
        .ok();
        if !ledger
            .context_requests(&work_plan.operation_id)
            .ok()
            .is_some_and(|current| ids.as_ref() == Some(&current))
        {
            ids = None;
        }
        let staged = StagedWork::record(work_plan, ledger_path, ids, report, now());
        let verdict = staged
            .report
            .as_ref()
            .map_or(WorkVerdict::Unknown, |r| r.verdict);
        if !failure_only || verdict == WorkVerdict::Fail {
            self.staged_work[i] = Some(staged);
        }
        Ok(verdict)
    }
}

fn after_not_before(direct_capture_end: u64, strictly_before: [u64; 3]) -> u64 {
    let strict_end = strictly_before.into_iter().max().unwrap_or_default();
    direct_capture_end
        .saturating_add(MAX_CLOCK_SKEW_SECONDS)
        .max(strict_end.saturating_add(MAX_CLOCK_SKEW_SECONDS + 1))
}

impl StagedWork {
    fn record(
        plan: &WorkPlan,
        ledger_path: PathBuf,
        context_requests: Option<Vec<String>>,
        report: Option<c3_work::SourceWorkReport>,
        evaluated_at: u64,
    ) -> Self {
        // A confirmed failure remains historical even when later verification
        // overruns. Never promote a late or incomplete positive.
        let report = report.filter(|r| {
            r.verdict == WorkVerdict::Fail
                || (r.verdict == WorkVerdict::Pass
                    && (plan.finished_at
                        ..=plan
                            .finished_at
                            .saturating_add(c3_work::WORK_EVALUATION_SECONDS))
                        .contains(&evaluated_at)
                    && evaluated_at < r.valid_until
                    && context_requests.is_some())
        });
        Self {
            plan_digest: plan.digest(),
            ledger_path,
            context_requests,
            report,
        }
    }

    pub(super) fn same_ledger(&self, ledger_path: &Path) -> bool {
        self.ledger_path == ledger_path
    }

    pub(super) fn confirmed_failure(&self) -> Option<&c3_work::SourceWorkReport> {
        self.report
            .as_ref()
            .filter(|r| r.verdict == WorkVerdict::Fail)
    }

    pub(super) fn current(
        &self,
        ledger: &mut impl EvidenceLedger,
        plan: &WorkPlan,
        now: u64,
    ) -> Option<c3_work::SourceWorkReport> {
        let report = self.report.as_ref()?;
        if self.plan_digest != plan.digest() {
            return None;
        }
        if report.verdict == WorkVerdict::Fail {
            return Some(report.clone());
        }
        if now >= report.valid_until
            || ledger.context_requests(&plan.operation_id).ok().as_ref()
                != Some(self.context_requests.as_ref()?)
        {
            return None;
        }
        let mut admissions = Vec::new();
        for id in plan.runtime_requests.iter().chain([
            &plan.app_connection_request,
            &plan.recovery_connection_request,
        ]) {
            let issued = ledger.issued(id).ok()?;
            ledger.ensure_current(&issued, now).ok()?;
            let admission = ledger.admission(id).ok()?;
            if now >= admission.valid_until {
                return None;
            }
            admissions.push(admission.id);
        }
        admissions.sort_unstable();
        if admissions != report.admission_ids {
            return None;
        }
        Some(report.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{fixture, work_report};
    use super::*;

    #[test]
    fn after_read_waits_for_direct_capture_and_strict_sample_boundaries() {
        assert_eq!(after_not_before(107, [106, 104, 105]), 112);
        assert_eq!(after_not_before(107, [107, 104, 105]), 113);
        assert_eq!(after_not_before(107, [106, 109, 105]), 115);
        assert_eq!(after_not_before(107, [106, 104, 110]), 116);
    }

    #[test]
    fn normal_work_is_evaluated_before_the_slower_management_readback() {
        let plan = &fixture().work[0];
        let record = |verdict, seconds| {
            StagedWork::record(
                plan,
                PathBuf::from("ledger"),
                Some(vec!["runtime".into()]),
                Some(work_report(verdict)),
                plan.finished_at + seconds,
            )
        };
        // With 12s of skew separation and 24s of after-read, evaluation
        // at the end would miss 30s. The early evaluation fits.
        assert!(record(WorkVerdict::Pass, 12).report.is_some());
        assert!(record(WorkVerdict::Pass, 36).report.is_none());
        assert!(record(WorkVerdict::Unknown, 12).report.is_none());
        assert!(record(WorkVerdict::Fail, 36).confirmed_failure().is_some());
    }
}
