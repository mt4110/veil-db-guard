//! Bounded application work during one approved change. A complete set of
//! scheduled attempts is required; timeouts and missing evidence stay Unknown.
use super::{
    hash_bytes,
    policy::{valid_hash, valid_id},
    runtime_cutover::RuntimeCutoverCandidate,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkSlot {
    pub id: String,
    pub not_before: u64,
    pub deadline: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkPlan {
    pub operation_id: String,
    pub change_hash: String,
    pub target_native_id: String,
    pub target_generation: String,
    pub settings_digest: String,
    pub app_source: String,
    pub recovery_source: String,
    pub workload_digest: String,
    pub started_at: u64,
    pub finished_at: u64,
    pub max_gap_seconds: u64,
    pub slots: Vec<WorkSlot>,
    pub runtime_requests: Vec<String>,
    pub app_connection_request: String,
    pub recovery_connection_request: String,
}
impl WorkPlan {
    pub fn validate(&self) -> bool {
        if self.started_at == 0
            || self.finished_at < self.started_at
            || self.finished_at - self.started_at > 120
            || !(1..=10).contains(&self.max_gap_seconds)
            || self.slots.is_empty()
            || self.slots.len() > 8
            || self.runtime_requests.is_empty()
            || self.runtime_requests.len() > 8
            || ![&self.operation_id, &self.app_source, &self.recovery_source]
                .iter()
                .all(|v| valid_id(v))
            || self.app_source == self.recovery_source
            || ![
                &self.change_hash,
                &self.target_generation,
                &self.settings_digest,
                &self.workload_digest,
            ]
            .iter()
            .all(|v| valid_hash(v))
            || self.target_native_id.is_empty()
            || self.target_native_id.len() > 512
        {
            return false;
        }
        let mut ids = BTreeSet::new();
        let mut end = self.started_at;
        for slot in &self.slots {
            if !valid_id(&slot.id)
                || !ids.insert(&slot.id)
                || slot.not_before < end
                || slot.deadline < slot.not_before
                || slot.deadline > self.finished_at
                || slot.not_before.saturating_sub(end) > self.max_gap_seconds
            {
                return false;
            }
            end = slot.deadline;
        }
        let requests = self.runtime_requests.iter().chain([
            &self.app_connection_request,
            &self.recovery_connection_request,
        ]);
        let mut unique = BTreeSet::new();
        requests
            .into_iter()
            .all(|r| valid_id(r) && unique.insert(r))
            && self.finished_at.saturating_sub(end) <= self.max_gap_seconds
    }
    pub fn digest(&self) -> String {
        hash_bytes(
            &serde_json::to_vec(&("veil-c3-work-plan-v1", self)).expect("work plan serializes"),
        )
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WorkOutcome {
    Succeeded,
    Failed,
    TimedOut,
    Cancelled,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkAttempt {
    pub id: String,
    pub started_at: u64,
    pub finished_at: u64,
    pub outcome: WorkOutcome,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkObservation {
    pub plan_digest: String,
    pub candidate: RuntimeCutoverCandidate,
    pub attempt: WorkAttempt,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WorkVerdict {
    Pass,
    Fail,
    Unknown,
}
#[derive(Debug, Clone, Serialize)]
pub struct WorkReport {
    pub plan_digest: String,
    pub verdict: WorkVerdict,
    pub missing_slots: Vec<String>,
    pub failed_slots: Vec<String>,
    pub unknown_slots: Vec<String>,
    pub admission_ids: Vec<String>,
}
/// Constructed only after admitted source, signature and same-checkout checks.
#[derive(Debug, Clone)]
pub struct VerifiedWork {
    pub(crate) attempt: WorkAttempt,
    pub(crate) admission_id: String,
}
pub fn evaluate(plan: &WorkPlan, work: &[VerifiedWork]) -> WorkReport {
    let mut report = WorkReport {
        plan_digest: plan.digest(),
        verdict: WorkVerdict::Unknown,
        missing_slots: vec![],
        failed_slots: vec![],
        unknown_slots: vec![],
        admission_ids: vec![],
    };
    if !plan.validate() {
        return report;
    }
    let mut last_finished = plan.started_at;
    for slot in &plan.slots {
        let samples = work
            .iter()
            .filter(|w| w.attempt.id == slot.id)
            .collect::<Vec<_>>();
        if samples.is_empty() {
            report.missing_slots.push(slot.id.clone());
            continue;
        }
        if samples.len() != 1 {
            report.failed_slots.push(slot.id.clone());
            continue;
        }
        let sample = samples[0];
        let a = &sample.attempt;
        report.admission_ids.push(sample.admission_id.clone());
        if a.started_at.saturating_sub(last_finished) > plan.max_gap_seconds {
            report.unknown_slots.push(slot.id.clone());
        }
        last_finished = last_finished.max(a.finished_at.min(plan.finished_at));
        if a.started_at < slot.not_before || a.finished_at < a.started_at {
            report.unknown_slots.push(slot.id.clone());
        } else if a.outcome == WorkOutcome::Failed || a.finished_at > slot.deadline {
            // An explicit timeout is never upgraded to a proved processing failure.
            if matches!(a.outcome, WorkOutcome::TimedOut | WorkOutcome::Cancelled) {
                report.unknown_slots.push(slot.id.clone());
            } else {
                report.failed_slots.push(slot.id.clone());
            }
        } else if a.outcome != WorkOutcome::Succeeded {
            report.unknown_slots.push(slot.id.clone());
        }
    }
    if plan.finished_at.saturating_sub(last_finished) > plan.max_gap_seconds {
        report
            .unknown_slots
            .push(plan.slots.last().expect("validated slots").id.clone());
    }
    report.unknown_slots.sort();
    report.unknown_slots.dedup();
    report.admission_ids.sort();
    report.admission_ids.dedup();
    report.verdict = if !report.failed_slots.is_empty() {
        WorkVerdict::Fail
    } else if report.missing_slots.is_empty() && report.unknown_slots.is_empty() {
        WorkVerdict::Pass
    } else {
        WorkVerdict::Unknown
    };
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    fn plan() -> WorkPlan {
        WorkPlan {
            operation_id: "operation".into(),
            change_hash: "a".repeat(64),
            target_native_id: "target".into(),
            target_generation: "b".repeat(64),
            settings_digest: "c".repeat(64),
            app_source: "app".into(),
            recovery_source: "recovery".into(),
            workload_digest: "d".repeat(64),
            started_at: 100,
            finished_at: 110,
            max_gap_seconds: 5,
            slots: vec![
                WorkSlot {
                    id: "first".into(),
                    not_before: 100,
                    deadline: 104,
                },
                WorkSlot {
                    id: "second".into(),
                    not_before: 105,
                    deadline: 110,
                },
            ],
            runtime_requests: vec!["runtime".into()],
            app_connection_request: "app-new".into(),
            recovery_connection_request: "recovery-new".into(),
        }
    }
    fn work(p: &WorkPlan) -> Vec<VerifiedWork> {
        p.slots
            .iter()
            .map(|s| VerifiedWork {
                attempt: WorkAttempt {
                    id: s.id.clone(),
                    started_at: s.not_before,
                    finished_at: s.deadline,
                    outcome: WorkOutcome::Succeeded,
                },
                admission_id: "e".repeat(64),
            })
            .collect()
    }
    #[test]
    fn missing_duplicate_deadline_and_timeout_do_not_pass() {
        let p = plan();
        let mut w = work(&p);
        assert_eq!(evaluate(&p, &w).verdict, WorkVerdict::Pass);
        assert_eq!(evaluate(&p, &w[..1]).verdict, WorkVerdict::Unknown);
        w.push(w[0].clone());
        assert_eq!(evaluate(&p, &w).verdict, WorkVerdict::Fail);
        w = work(&p);
        w[0].attempt.finished_at += 1;
        assert_eq!(evaluate(&p, &w).verdict, WorkVerdict::Fail);
        w[0].attempt.outcome = WorkOutcome::TimedOut;
        assert_eq!(evaluate(&p, &w).verdict, WorkVerdict::Unknown);
    }
    #[test]
    fn invalid_or_sparse_work_schedule_cannot_claim_continuity() {
        let mut p = plan();
        p.slots[1].not_before = 110;
        p.max_gap_seconds = 1;
        assert!(!p.validate());
        assert_eq!(evaluate(&p, &work(&p)).verdict, WorkVerdict::Unknown);
    }
}
