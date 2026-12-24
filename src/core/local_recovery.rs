//! Explicit local recovery training contract. Pure validation/evaluation only.
//! A plan/hash is operator intent, not source authentication or native authority.
use super::{
    c3_work::{WorkOutcome, WorkVerdict},
    policy::{valid_hash, valid_id},
    state::StateAssessment,
    state_v2::StateReportV2,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const CONTRACT: &str = "local-pool-recovery-training-v1";
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackendRef {
    pub pid: u32,
    pub started_at_micros: i64,
    pub marker: String,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    NormalBefore,
    Fault,
    NormalAfter,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Window {
    pub stage: Stage,
    pub started_at: u64,
    pub finished_at: u64,
    pub work_ids: Vec<String>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryPlan {
    pub contract: String,
    pub id: String,
    pub journal_id: String,
    pub app_instance_id: String,
    pub scope_digest: String,
    pub source_id: String,
    pub target_generation: String,
    pub system_identifier: String,
    pub database: String,
    pub app_identity: String,
    pub recovery_identity: String,
    pub port: u16,
    pub close_operation_id: String,
    pub hba_digest: String,
    pub backend: BackendRef,
    pub pool_generation: u64,
    pub replacement_generation: u64,
    pub created_at: u64,
    pub expires_at: u64,
    pub recovery_seconds: u64,
    pub windows: Vec<Window>,
}
impl RecoveryPlan {
    pub fn validate(&self) -> bool {
        let mut ids = BTreeSet::new();
        self.contract == CONTRACT
            && [
                &self.id,
                &self.source_id,
                &self.database,
                &self.app_identity,
                &self.recovery_identity,
                &self.close_operation_id,
            ]
            .iter()
            .all(|v| valid_id(v))
            && [
                &self.journal_id,
                &self.app_instance_id,
                &self.scope_digest,
                &self.target_generation,
                &self.hba_digest,
            ]
            .iter()
            .all(|v| valid_hash(v))
            && !self.system_identifier.is_empty()
            && self.system_identifier.len() <= 20
            && self.system_identifier.bytes().all(|c| c.is_ascii_digit())
            && self.port > 1023
            && self.app_identity != self.recovery_identity
            && self.backend.pid > 0
            && self.backend.started_at_micros > 0
            && self.backend.marker.starts_with("vdg-")
            && self.backend.marker.len() <= 80
            && self.pool_generation > 0
            && self.replacement_generation > self.pool_generation
            && self.created_at > 0
            && self.expires_at > self.created_at
            && self.expires_at - self.created_at <= 120
            && (1..=30).contains(&self.recovery_seconds)
            && self.windows.len() == 3
            && self.windows[1].work_ids.len() == 1
            && self
                .windows
                .iter()
                .zip([Stage::NormalBefore, Stage::Fault, Stage::NormalAfter])
                .all(|(w, s)| {
                    w.stage == s
                        && w.started_at >= self.created_at
                        && w.started_at < w.finished_at
                        && w.finished_at <= self.expires_at
                        && !w.work_ids.is_empty()
                        && w.work_ids.len() <= 16
                        && w.work_ids.iter().all(|id| valid_id(id) && ids.insert(id))
                })
            && self
                .windows
                .windows(2)
                .all(|w| w[0].finished_at <= w[1].started_at)
    }
    pub fn digest(&self) -> String {
        super::hash_bytes(&serde_json::to_vec(&(CONTRACT, self)).expect("plan serializes"))
    }
    pub fn window_for(&self, id: &str) -> Option<&Window> {
        self.windows
            .iter()
            .find(|w| w.work_ids.iter().any(|i| i == id))
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Purpose {
    FaultRecord,
    Resolve,
    Resume,
    Admit,
}
#[derive(Debug, Serialize)]
pub struct TrainingReport {
    pub contract: &'static str,
    pub plan_digest: String,
    pub verdict: WorkVerdict,
    pub normal_verdict: WorkVerdict,
    pub normal_failed: Vec<String>,
    pub normal_unknown: Vec<String>,
    pub fault_original_outcomes: Vec<(String, WorkOutcome)>,
    pub reasons: Vec<String>,
    pub protection: Vec<StateReportV2>,
    pub native_fault_execution_available: bool,
    pub admission_recorded: bool,
}
/// Input is assembled from a private journal and freshly verified native
/// captures by the local adapter, never deserialized from an external verdict.
pub(crate) struct TrainingInput {
    pub attempts: Vec<(String, u64, u64, WorkOutcome)>,
    pub resolved: BTreeSet<String>,
    pub missing_responses: BTreeSet<String>,
    pub fault_at: Option<u64>,
    pub resumed_at: Option<u64>,
    pub protection: Vec<StateReportV2>,
    pub fault_backend_gone: bool,
    pub post_generation: Option<u64>,
}
pub(crate) fn evaluate(p: &RecoveryPlan, input: TrainingInput) -> TrainingReport {
    let mut r = TrainingReport {
        contract: CONTRACT,
        plan_digest: p.digest(),
        verdict: WorkVerdict::Unknown,
        normal_verdict: WorkVerdict::Pass,
        normal_failed: vec![],
        normal_unknown: vec![],
        fault_original_outcomes: vec![],
        reasons: vec![],
        protection: input.protection,
        native_fault_execution_available: false,
        admission_recorded: false,
    };
    if !p.validate() {
        r.reasons.push("invalid_plan".into());
        return r;
    }
    for window in &p.windows {
        for id in &window.work_ids {
            let records: Vec<_> = input.attempts.iter().filter(|a| &a.0 == id).collect();
            let Some(a) = records.first().filter(|_| records.len() == 1) else {
                r.normal_unknown.push(id.clone());
                continue;
            };
            if input.missing_responses.contains(id) {
                r.normal_unknown.push(id.clone());
                if window.stage != Stage::Fault && a.3 == WorkOutcome::Failed {
                    r.normal_failed.push(id.clone());
                }
                continue;
            }
            if a.1 < window.started_at || a.2 > window.finished_at || a.2 < a.1 {
                r.normal_unknown.push(id.clone());
                if window.stage != Stage::Fault && a.3 == WorkOutcome::Failed {
                    r.normal_failed.push(id.clone());
                }
                continue;
            }
            if window.stage == Stage::Fault {
                r.fault_original_outcomes.push((id.clone(), a.3));
                if input.fault_at.is_none_or(|at| a.1 < at)
                    || !matches!(a.3, WorkOutcome::TimedOut | WorkOutcome::Cancelled)
                    || !input.resolved.contains(id)
                {
                    r.reasons.push(format!("fault_result_unresolved:{id}"));
                }
            } else {
                match a.3 {
                    WorkOutcome::Failed => r.normal_failed.push(id.clone()),
                    WorkOutcome::Succeeded => {}
                    _ => r.normal_unknown.push(id.clone()),
                }
            }
        }
    }
    // Unassigned work is NEVER silently treated as expected fault work.
    for a in &input.attempts {
        if p.window_for(&a.0).is_none()
            && a.1 >= p.windows[0].started_at
            && a.1 <= p.windows[2].finished_at
        {
            match a.3 {
                WorkOutcome::Failed => r.normal_failed.push(a.0.clone()),
                _ => r.normal_unknown.push(a.0.clone()),
            }
        }
    }
    if !r.normal_failed.is_empty() {
        r.normal_verdict = WorkVerdict::Fail;
    } else if !r.normal_unknown.is_empty() {
        r.normal_verdict = WorkVerdict::Unknown;
    }
    if !input.fault_backend_gone {
        r.reasons.push("fault_backend_not_confirmed_gone".into());
    }
    match (input.fault_at, input.resumed_at) {
        (Some(f), Some(done))
            if f >= p.windows[1].started_at
                && f < p.windows[1].finished_at
                && done >= f
                && done - f <= p.recovery_seconds => {}
        _ => r
            .reasons
            .push("recovery_deadline_or_sequence_unconfirmed".into()),
    }
    if input.post_generation != Some(p.replacement_generation) {
        r.reasons.push("replacement_pool_unconfirmed".into());
    }
    let proof_matches = |s: &StateReportV2| {
        let mut ids = BTreeSet::new();
        s.protection_evaluated
            && s.all_required_effects_satisfied
            && s.assessment == StateAssessment::Satisfied
            && s.rows.len() == 3
            && s.rows.iter().all(|r| {
                let d = &r.desired;
                let expected_user = if d.id == "recovery" {
                    &p.recovery_identity
                } else {
                    &p.app_identity
                };
                matches!(d.id.as_str(), "direct" | "app" | "recovery")
                    && ids.insert(&d.id)
                    && d.policy_revision_hash == p.hba_digest
                    && d.address.db_identity == *expected_user
                    && d.address.target.engine_binding.database == p.database
                    && d.address
                        .target
                        .native_ref
                        .generation_fingerprint
                        .as_deref()
                        == Some(p.target_generation.as_str())
                    && d.address.source.source_id == p.source_id
                    && d.expected
                        == if d.id == "direct" {
                            super::state::StateValue::Denied
                        } else {
                            super::state::StateValue::Allowed
                        }
                    && r.assessment == StateAssessment::Satisfied
                    && r.observed == d.expected
            })
    };
    if r.protection.len() != 3 || r.protection.iter().any(|s| !proof_matches(s)) {
        r.reasons.push("protection_not_confirmed".into());
    }
    let known_protection_failure = r.protection.iter().any(|s| {
        s.rows
            .iter()
            .any(|r| r.assessment == StateAssessment::NeedsAction)
    });
    let late = matches!((input.fault_at,input.resumed_at),(Some(f),Some(done)) if done>=f && done-f>p.recovery_seconds);
    if late {
        r.reasons.push("recovery_deadline_exceeded".into());
    }
    r.verdict = if r.normal_verdict == WorkVerdict::Fail || known_protection_failure || late {
        WorkVerdict::Fail
    } else if r.normal_verdict == WorkVerdict::Pass && r.reasons.is_empty() {
        WorkVerdict::Pass
    } else {
        WorkVerdict::Unknown
    };
    r
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    pub(crate) fn fixture(now: u64) -> RecoveryPlan {
        RecoveryPlan {
            contract: CONTRACT.into(),
            id: "training".into(),
            journal_id: "a".repeat(64),
            app_instance_id: "b".repeat(64),
            scope_digest: "c".repeat(64),
            source_id: "local-test".into(),
            target_generation: "d".repeat(64),
            system_identifier: "12345".into(),
            database: "postgres".into(),
            app_identity: "veil_app".into(),
            recovery_identity: "veil_recovery".into(),
            port: 15432,
            close_operation_id: "close".into(),
            hba_digest: "e".repeat(64),
            backend: BackendRef {
                pid: 1,
                started_at_micros: 1,
                marker: "vdg-test".into(),
            },
            pool_generation: 1,
            replacement_generation: 2,
            created_at: now,
            expires_at: now + 30,
            recovery_seconds: 10,
            windows: vec![
                Window {
                    stage: Stage::NormalBefore,
                    started_at: now,
                    finished_at: now + 2,
                    work_ids: vec!["before".into()],
                },
                Window {
                    stage: Stage::Fault,
                    started_at: now + 2,
                    finished_at: now + 8,
                    work_ids: vec!["fault".into()],
                },
                Window {
                    stage: Stage::NormalAfter,
                    started_at: now + 8,
                    finished_at: now + 10,
                    work_ids: vec!["after".into()],
                },
            ],
        }
    }
    fn input() -> TrainingInput {
        TrainingInput {
            attempts: vec![],
            resolved: BTreeSet::new(),
            missing_responses: BTreeSet::new(),
            fault_at: None,
            resumed_at: None,
            protection: vec![],
            fault_backend_gone: false,
            post_generation: None,
        }
    }
    #[test]
    fn unknown_evidence_never_erases_normal_failure_including_late_failure() {
        let p = fixture(100);
        assert!(p.validate());
        let mut i = input();
        i.attempts
            .push(("before".into(), 100, 104, WorkOutcome::Failed));
        let r = evaluate(&p, i);
        assert_eq!(r.verdict, WorkVerdict::Fail);
        assert_eq!(r.normal_verdict, WorkVerdict::Fail);
        assert_eq!(evaluate(&p, input()).verdict, WorkVerdict::Unknown);
    }
    #[test]
    fn unassigned_failure_in_fault_time_is_still_a_normal_failure() {
        let p = fixture(100);
        let mut i = input();
        i.attempts
            .push(("not-planned".into(), 103, 104, WorkOutcome::Failed));
        let r = evaluate(&p, i);
        assert_eq!(r.verdict, WorkVerdict::Fail);
        assert!(r.normal_failed.contains(&"not-planned".into()));
    }
    #[test]
    fn overlapping_windows_duplicate_ids_and_changed_scope_are_not_same_plan() {
        let p = fixture(100);
        let mut changed = p.clone();
        changed.windows[1].work_ids = vec!["before".into()];
        assert!(!changed.validate());
        changed = p.clone();
        changed.windows[1].started_at = 101;
        assert!(!changed.validate());
        changed = p.clone();
        changed.hba_digest = "f".repeat(64);
        assert_ne!(p.digest(), changed.digest());
    }
}
