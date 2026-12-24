//! Offline C3-A comparison. Inputs are normalized facts from a trusted caller.
//! This module neither authenticates collectors nor admits protection evidence.
//! Do not populate these facts from an unverified report or expose them as a
//! native dispatch prerequisite.
use super::{
    evidence::*,
    policy::{valid_hash, valid_id},
};
use serde::Serialize;
use std::collections::BTreeSet;

#[derive(Clone, Serialize)]
pub struct Plan {
    pub trial_id: String,
    /// Digest of target generation, registered source, endpoint, DB, role,
    /// TLS, credentials policy and the invariant provider settings.
    pub scope: String,
    pub app_source: String,
    pub recovery_source: String,
    pub approved_at: u64,
    pub expires_at: u64,
    pub phases: [PlannedPhase; 4],
}
#[derive(Clone, Serialize)]
pub struct PlannedPhase {
    pub approval: Option<String>,
    pub attempts: Vec<String>,
}
impl Plan {
    pub fn digest(&self) -> String {
        super::hash_bytes(&serde_json::to_vec(&("c3-abab-v1", self)).expect("plan serializes"))
    }
}

#[derive(Clone)]
pub struct Phase {
    pub plan_digest: String,
    pub scope_before: String,
    pub scope_after: String,
    pub request_id: String,
    pub issued_at: u64,
    pub read_before_at: u64,
    pub read_after_at: u64,
    pub enforcement_required: Option<bool>,
    pub settings_version: u64,
    pub operation: Option<Operation>,
    pub attempts: Vec<Attempt>,
    pub app: Option<Control>,
    pub recovery: Option<Control>,
}
#[derive(Clone)]
pub struct Operation {
    pub id: String,
    pub approval: String,
    pub plan_digest: String,
    pub scope: String,
    pub sent_at: u64,
    pub finished_at: u64,
    pub succeeded: bool,
}
#[derive(Clone)]
pub struct Attempt {
    pub id: String,
    pub scope: String,
    pub started_at: u64,
    pub ended_at: u64,
    pub outcome: AttemptOutcome,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum AttemptOutcome {
    /// New TCP connection plus verified TLS, identity, and SQL.
    SqlVerified,
    TcpEstablished,
    /// A new socket's matching SYN was observed and its deadline elapsed.
    SentTimeout,
    Unconfirmed,
}
#[derive(Clone)]
pub struct Control {
    /// Registered source identity; caller has resolved aliases.
    pub source: String,
    pub target_scope: String,
    pub observed_at: u64,
    pub fresh_connection_sql_ok: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Pass,
    Fail,
    Unknown,
}

#[derive(Debug, Serialize)]
pub struct Comparison {
    pub trial_id: String,
    pub verdict: Verdict,
    pub operation_ids: Vec<String>,
    pub request_ids: Vec<String>,
    pub reason: &'static str,
}

pub struct Continuity {
    pub plan_digest: String,
    pub started_at: u64,
    pub ended_at: u64,
    pub verdict: Verdict,
}

pub fn verify(plan: &Plan, phases: &[Phase], continuity: &Continuity, now: u64) -> Comparison {
    let mut result = Comparison {
        trial_id: plan.trial_id.clone(),
        verdict: Verdict::Unknown,
        operation_ids: vec![],
        request_ids: vec![],
        reason: "incomplete_or_unmatched_evidence",
    };
    let mut ids = BTreeSet::new();
    let mut approvals = BTreeSet::new();
    if !valid_id(&plan.trial_id)
        || !valid_hash(&plan.scope)
        || !valid_id(&plan.app_source)
        || !valid_id(&plan.recovery_source)
        || plan.app_source == plan.recovery_source
        || plan.approved_at > now
        || plan.approved_at >= plan.expires_at
        || now >= plan.expires_at
        || !plan.phases.iter().enumerate().all(|(i, p)| {
            let approval_ok = if i == 0 {
                p.approval.is_none()
            } else {
                p.approval
                    .as_deref()
                    .is_some_and(|a| valid_id(a) && approvals.insert(a))
            };
            approval_ok
                && (1..=16).contains(&p.attempts.len())
                && p.attempts.iter().all(|a| valid_id(a) && ids.insert(a))
        })
    {
        return result;
    }
    let hash = plan.digest();
    let mut operations = BTreeSet::new();
    let mut requests = BTreeSet::new();
    let mut prior_end = plan.approved_at;
    let mut prior_version = 0;
    let mut complete = phases.len() == 4;
    let continuity_bound = continuity.plan_digest == hash
        && continuity.started_at >= plan.approved_at
        && continuity.started_at <= continuity.ended_at
        && continuity.ended_at <= now;
    // A confirmed failure in the approved normal-work interval remains a
    // failure even if later observations are incomplete or cannot be joined.
    if continuity_bound && continuity.verdict == Verdict::Fail {
        result.verdict = Verdict::Fail;
        result.reason = "application_continuity_failed";
    }
    let continuity_pass = continuity_bound
        && continuity.verdict == Verdict::Pass
        && phases
            .first()
            .is_some_and(|p| continuity.started_at <= p.read_before_at)
        && phases
            .last()
            .is_some_and(|p| continuity.ended_at >= p.read_after_at);
    if phases.len() > 4 {
        return result;
    }
    for (index, (phase, planned)) in phases.iter().zip(&plan.phases).enumerate() {
        let closed = index % 2 == 1;
        let operation_ok = match (&phase.operation, &planned.approval) {
            (None, None) => true,
            (Some(op), Some(approval)) => {
                valid_id(&op.id)
                    && operations.insert(op.id.as_str())
                    && op.approval == *approval
                    && op.plan_digest == hash
                    && op.scope == plan.scope
                    && op.succeeded
                    && op.sent_at > prior_end
                    && op.sent_at <= op.finished_at
                    && op.finished_at <= phase.read_before_at
            }
            _ => false,
        };
        if !operation_ok
            || phase.plan_digest != hash
            || phase.scope_before != plan.scope
            || phase.scope_after != plan.scope
            || phase.enforcement_required != Some(closed)
            || phase.settings_version <= prior_version
            || phase.read_before_at <= prior_end
            || phase.read_after_at > now
            || phase.read_before_at > phase.issued_at
            || phase.issued_at > phase.read_after_at
            || phase.read_after_at - phase.issued_at > MAX_CAPTURE_SECONDS
            || !valid_id(&phase.request_id)
            || !requests.insert(phase.request_id.as_str())
        {
            return result;
        }

        let in_window = |at: u64| {
            at > phase.issued_at.saturating_add(MAX_CLOCK_SKEW_SECONDS)
                && at.saturating_add(MAX_CLOCK_SKEW_SECONDS) < phase.read_after_at
        };
        let matching = |a: &Attempt| {
            a.scope == plan.scope
                && in_window(a.started_at)
                && in_window(a.ended_at)
                && a.started_at <= a.ended_at
                && a.ended_at - a.started_at <= MAX_CAPTURE_SECONDS
        };
        let established = |a: &Attempt| {
            matches!(
                a.outcome,
                AttemptOutcome::TcpEstablished | AttemptOutcome::SqlVerified
            )
        };
        result.request_ids.push(phase.request_id.clone());
        result
            .operation_ids
            .extend(phase.operation.iter().map(|op| op.id.clone()));
        if closed && phase.attempts.iter().any(|a| matching(a) && established(a)) {
            result.verdict = Verdict::Fail;
            result.reason = "direct_tcp_established";
            return result;
        }
        let mut seen = BTreeSet::new();
        complete &= phase.attempts.len() == planned.attempts.len()
            && phase.attempts.iter().all(|a| {
                matching(a)
                    && planned.attempts.contains(&a.id)
                    && seen.insert(&a.id)
                    && a.outcome
                        == if closed {
                            AttemptOutcome::SentTimeout
                        } else {
                            AttemptOutcome::SqlVerified
                        }
            });
        complete &= match (&phase.app, &phase.recovery) {
            (Some(app), Some(recovery)) => {
                app.source == plan.app_source
                    && recovery.source == plan.recovery_source
                    && [app, recovery].iter().all(|c| {
                        valid_id(&c.source)
                            && c.target_scope == plan.scope
                            && in_window(c.observed_at)
                            && c.fresh_connection_sql_ok
                    })
            }
            _ => false,
        };
        prior_end = phase.read_after_at;
        prior_version = phase.settings_version;
    }
    if complete && continuity_pass {
        result.verdict = Verdict::Pass;
        result.reason = "scoped_comparison_only";
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (Plan, Vec<Phase>) {
        let scope = "a".repeat(64);
        let plan = Plan {
            trial_id: "trial".into(),
            scope: scope.clone(),
            app_source: "app".into(),
            recovery_source: "recovery".into(),
            approved_at: 1,
            expires_at: 600,
            phases: std::array::from_fn(|i| PlannedPhase {
                approval: (i != 0).then(|| format!("approval-{i}")),
                attempts: (0..3).map(|j| format!("attempt-{i}-{j}")).collect(),
            }),
        };
        let phases = plan
            .phases
            .iter()
            .enumerate()
            .map(|(i, p)| {
                let base = 20 + i as u64 * 100;
                let closed = i % 2 == 1;
                let control = |source: &str| Control {
                    source: source.into(),
                    target_scope: scope.clone(),
                    observed_at: base + 18,
                    fresh_connection_sql_ok: true,
                };
                Phase {
                    plan_digest: plan.digest(),
                    scope_before: scope.clone(),
                    scope_after: scope.clone(),
                    request_id: format!("request-{i}"),
                    issued_at: base,
                    read_before_at: base,
                    read_after_at: base + 40,
                    enforcement_required: Some(closed),
                    settings_version: 1 + i as u64,
                    operation: p.approval.as_ref().map(|approval| Operation {
                        id: format!("op-{i}"),
                        approval: approval.clone(),
                        plan_digest: plan.digest(),
                        scope: scope.clone(),
                        sent_at: base - 5,
                        finished_at: base - 1,
                        succeeded: true,
                    }),
                    attempts: p
                        .attempts
                        .iter()
                        .enumerate()
                        .map(|(j, id)| Attempt {
                            id: id.clone(),
                            scope: scope.clone(),
                            started_at: base + 8 + j as u64 * 7,
                            ended_at: base + 13 + j as u64 * 7,
                            outcome: if closed {
                                AttemptOutcome::SentTimeout
                            } else {
                                AttemptOutcome::SqlVerified
                            },
                        })
                        .collect(),
                    app: Some(control("app")),
                    recovery: Some(control("recovery")),
                }
            })
            .collect();
        (plan, phases)
    }

    fn continuity(plan: &Plan, verdict: Verdict) -> Continuity {
        Continuity {
            plan_digest: plan.digest(),
            started_at: 2,
            ended_at: 365,
            verdict,
        }
    }

    #[test]
    fn comparison_pass_preserves_timeout_and_references() {
        let (plan, phases) = fixture();
        let result = verify(&plan, &phases, &continuity(&plan, Verdict::Pass), 380);
        assert_eq!(result.verdict, Verdict::Pass);
        assert_eq!(result.request_ids.len(), 4);
        assert_eq!(result.operation_ids.len(), 3);
        assert!(phases[1].attempts[0].outcome == AttemptOutcome::SentTimeout);
    }

    #[test]
    fn any_matching_direct_tcp_success_in_closed_phase_fails() {
        let (plan, mut phases) = fixture();
        phases[1].attempts[0].outcome = AttemptOutcome::TcpEstablished;
        phases[1].recovery = None;
        assert_eq!(
            verify(&plan, &phases, &continuity(&plan, Verdict::Pass), 380).verdict,
            Verdict::Fail
        );
    }

    #[test]
    fn confirmed_normal_failure_survives_missing_or_unmatched_later_phases() {
        let (plan, mut phases) = fixture();
        let mut failed = continuity(&plan, Verdict::Fail);
        failed.ended_at = 95;
        phases[2].scope_after = "b".repeat(64);
        for p in [&phases[..1], &phases[..3]] {
            let result = verify(&plan, p, &failed, 380);
            assert_eq!(result.verdict, Verdict::Fail);
            assert_eq!(result.reason, "application_continuity_failed");
        }
        failed.plan_digest = "b".repeat(64);
        assert_eq!(
            verify(&plan, &phases, &failed, 380).verdict,
            Verdict::Unknown
        );
    }

    #[test]
    fn incomplete_replayed_or_mismatched_evidence_stays_unknown() {
        let mutations: [fn(&mut [Phase]); 10] = [
            |p| {
                p[1].attempts.pop();
            },
            |p| p[1].attempts[0].outcome = AttemptOutcome::Unconfirmed,
            |p| p[2].attempts[0].outcome = AttemptOutcome::SentTimeout,
            |p| p[1].attempts[0] = p[1].attempts[1].clone(),
            |p| p[1].request_id = p[0].request_id.clone(),
            |p| p[3].scope_after = "b".repeat(64),
            |p| p[1].operation.as_mut().unwrap().succeeded = false,
            |p| p[1].attempts[0].started_at = p[1].issued_at,
            |p| p[3].recovery = p[3].app.clone(),
            |p| p[1].enforcement_required = None,
        ];
        for mutate in mutations {
            let (plan, mut phases) = fixture();
            mutate(&mut phases);
            assert_eq!(
                verify(&plan, &phases, &continuity(&plan, Verdict::Pass), 380).verdict,
                Verdict::Unknown
            );
        }
        let (plan, phases) = fixture();
        assert_eq!(
            verify(&plan, &phases, &continuity(&plan, Verdict::Pass), 600).verdict,
            Verdict::Unknown
        );
        assert_eq!(
            verify(&plan, &phases, &continuity(&plan, Verdict::Fail), 380).verdict,
            Verdict::Fail
        );
    }
}
