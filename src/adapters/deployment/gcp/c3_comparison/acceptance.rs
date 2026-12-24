//! One in-process C3-D trial. A report is history, never a write authorization.
use super::super::direct_denial::{PROVIDER_CONTRACT, Rejection, verify_attempt};
use super::*;
use crate::{
    adapters::source::{c3_direct, c3_work},
    binding::runtime::gcp_recovery::RecoveryReceipt,
    core::{
        c3_work::{WorkPlan, WorkVerdict},
        closure_comparison::{self, AttemptOutcome, Comparison, Continuity, Verdict},
        evidence::MAX_CAPTURE_SECONDS,
        ports::{EvidenceArchive, EvidenceLedger},
    },
};
use serde::Serialize;
use std::collections::BTreeMap;

/// Order: A1, B1, after pool recovery (still B1), A2, B2.
#[derive(Clone, Copy, Debug)]
pub enum Round {
    Baseline,
    Close,
    PoolRecovered,
    Restore,
    Reclose,
}

mod close;
pub use close::{CloseAuthorization, CloseBaseline, CloseDispatch, ClosePreflight};
mod timing;
use timing::StagedWork;
impl Round {
    fn index(self) -> usize {
        match self {
            Self::Baseline => 0,
            Self::Close => 1,
            Self::PoolRecovered => 2,
            Self::Restore => 3,
            Self::Reclose => 4,
        }
    }
    fn closed(self) -> bool {
        matches!(self, Self::Close | Self::PoolRecovered | Self::Reclose)
    }
    fn comparison_index(self) -> Option<usize> {
        match self {
            Self::Baseline => Some(0),
            Self::Close => Some(1),
            Self::PoolRecovered => None,
            Self::Restore => Some(2),
            Self::Reclose => Some(3),
        }
    }
}

#[derive(Serialize)]
pub struct TrialPlan {
    pub comparison: Plan,
    pub target_native_id: String,
    pub target_generation: String,
    /// Work templates freeze the requests, IDs and windows; settings_digest
    /// is the zero hash until a real readback is available at the round.
    pub work: [WorkPlan; 5],
    pub pool_before: WorkPlan,
    pub direct_requests: [String; 5],
    /// IDs in the dedicated connector ledger, in B1/A2/B2 order.
    pub changes: [String; 3],
}
const UNBOUND_SETTINGS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn work_template(work: &WorkPlan) -> WorkPlan {
    let mut template = work.clone();
    template.settings_digest = UNBOUND_SETTINGS.into();
    template
}

/// IDs issued to the existing registered-source collector for this trial.
pub fn direct_request_ids(trial_id: &str) -> [String; 5] {
    std::array::from_fn(|i| {
        hash_bytes(
            &serde_json::to_vec(&("veil-c3-d-direct-request-v1", trial_id, i))
                .expect("request identity serializes"),
        )
    })
}

impl TrialPlan {
    fn valid(&self) -> bool {
        let mut ids = BTreeSet::new();
        let mut work_ids = BTreeSet::new();
        let mut parents = BTreeSet::new();
        let mut changes = BTreeSet::new();
        let p = &self.comparison;
        valid_id(&p.trial_id)
            && valid_hash(&p.scope)
            && self.direct_requests == direct_request_ids(&p.trial_id)
            && valid_hash(&self.target_generation)
            && target_parts(&self.target_native_id).is_ok()
            && p.approved_at < p.expires_at
            && self
                .changes
                .iter()
                .all(|v| valid_id(v) && changes.insert(v))
            && p.phases[0].approval.is_none()
            && p.phases
                .iter()
                .skip(1)
                .all(|phase| phase.approval.as_deref().is_some_and(valid_id))
            && p.phases
                .iter()
                .skip(1)
                .filter_map(|v| v.approval.as_ref())
                .collect::<BTreeSet<_>>()
                .len()
                == 3
            && self
                .work
                .iter()
                .chain([&self.pool_before])
                .enumerate()
                .all(|(i, work)| {
                    let parent_ok = if matches!(i, 2 | 5) {
                        work.operation_id == self.work[1].operation_id
                            && work.change_hash == self.work[1].change_hash
                    } else {
                        parents.insert(&work.operation_id)
                    };
                    let direct_ok = self.direct_requests.get(i).is_none_or(|direct| {
                        let phase = match i {
                            0 | 1 => Some(i),
                            2 => None,
                            _ => Some(i - 1),
                        };
                        valid_id(direct)
                            && ids.insert(direct)
                            && phase.is_none_or(|n| p.phases[n].attempts == attempt_ids(direct))
                    });
                    work.validate()
                        && work.settings_digest == UNBOUND_SETTINGS
                        && work.target_native_id == self.target_native_id
                        && work.target_generation == self.target_generation
                        && work.app_source == p.app_source
                        && work.recovery_source == p.recovery_source
                        && work.workload_digest == self.work[0].workload_digest
                        && work.started_at >= p.approved_at
                        && work.finished_at < p.expires_at
                        && parent_ok
                        && direct_ok
                        && work
                            .runtime_requests
                            .iter()
                            .chain([
                                &work.app_connection_request,
                                &work.recovery_connection_request,
                            ])
                            .all(|id| ids.insert(id))
                        && work.slots.iter().all(|s| work_ids.insert(&s.id))
                })
            && self
                .work
                .windows(2)
                .all(|w| w[0].finished_at <= w[1].started_at)
            && self.work[1].finished_at <= self.pool_before.started_at
            && self.pool_before.finished_at <= self.work[2].started_at
    }

    pub fn digest(&self) -> String {
        hash_bytes(&serde_json::to_vec(&("veil-c3-d-trial-v1", self)).expect("trial serializes"))
    }
}

fn work_matches_sources(work: &c3_work::SourceWorkReport, readback: &Readback) -> bool {
    work.app_source.as_ref().is_some_and(|r| {
        r.registration_id == readback.source_registration
            && r.revision_digest == readback.source_revision
    }) && work.recovery_source.as_ref().is_some_and(|r| {
        r.registration_id == readback.recovery_registration
            && r.revision_digest == readback.recovery_revision
    })
}

struct Joined {
    phase: Option<Phase>,
    before_started_at: u64,
    after: Readback,
    direct_admission: String,
    post_fault_confirmed: bool,
    direct_rejection: Option<Rejection>,
    complete_attempts: bool,
}

struct RoundRecord {
    work_plan_digest: String,
    work: Option<c3_work::SourceWorkReport>,
    joined: Option<Joined>,
}

struct PoolBeforeRecord {
    bound_plan_digest: Option<String>,
    work: Option<c3_work::SourceWorkReport>,
}

pub struct Controller {
    plan: TrialPlan,
    rounds: [Option<RoundRecord>; 5],
    pool_before: Option<PoolBeforeRecord>,
    staged_work: [Option<StagedWork>; 5],
}

pub struct Capture<'a, L, A, P, C> {
    pub work_plan: &'a WorkPlan,
    pub ledger: &'a mut L,
    pub archive: &'a A,
    pub operations: &'a OperationStore,
    pub api: &'a mut P,
    pub clock: &'a C,
    pub pinned_configs: &'a BTreeMap<String, Vec<u8>>,
}

#[derive(Serialize)]
pub struct TrialReport {
    pub trial_id: String,
    pub trial_digest: String,
    pub verdict: Verdict,
    pub comparison: Comparison,
    pub pool_recovery_confirmed: bool,
    pub cloud_sql_rejection_confirmed: bool,
    pub cloud_sql_provider_contract: Rejection,
    pub closed_round_rejections: [Option<Rejection>; 5],
    pub normal_rounds: [WorkVerdict; 5],
    pub pre_fault_normal: WorkVerdict,
    pub pool_receipt_plan_digest: Option<String>,
    pub missing_rounds: Vec<usize>,
    pub admission_ids: Vec<String>,
}

impl Controller {
    /// Report A1 evidence independently of the product verdict. An A1 pass
    /// cannot authorize a change.
    pub(in crate::adapters::deployment::gcp) fn baseline_verdict(&self) -> WorkVerdict {
        let index = Round::Baseline.index();
        let round = self.rounds[index].as_ref();
        let work = round.and_then(|record| record.work.as_ref()).or_else(|| {
            self.staged_work[index]
                .as_ref()
                .and_then(StagedWork::confirmed_failure)
        });
        if work.is_some_and(|report| report.verdict == WorkVerdict::Fail) {
            return WorkVerdict::Fail;
        }
        if round.and_then(close::complete_baseline).is_some() {
            WorkVerdict::Pass
        } else {
            WorkVerdict::Unknown
        }
    }

    pub fn new(plan: TrialPlan) -> Result<Self, StoreError> {
        if !plan.valid() {
            return Err(StoreError::Invalid);
        }
        Ok(Self {
            plan,
            rounds: Default::default(),
            pool_before: None,
            staged_work: Default::default(),
        })
    }

    pub(in crate::adapters::deployment::gcp) fn direct_request_id(&self, round: Round) -> &str {
        &self.plan.direct_requests[round.index()]
    }

    /// Freeze the real settings digest before the scheduled work begins.
    /// Transition work uses the pre-dispatch readback.
    pub fn bind_work(&self, round: Round, basis: &Readback) -> Result<WorkPlan, StoreError> {
        let required = matches!(round, Round::PoolRecovered | Round::Restore);
        if basis.snapshot.required != Some(required) {
            return Err(StoreError::Conflict);
        }
        self.bind_template(&self.plan.work[round.index()], basis)
    }

    pub fn bind_pool_before(&self, basis: &Readback) -> Result<WorkPlan, StoreError> {
        if basis.snapshot.required != Some(true) {
            return Err(StoreError::Conflict);
        }
        self.bind_template(&self.plan.pool_before, basis)
    }

    /// Supply the worker's fault/recovery fence from the same B1 and a fresh,
    /// authenticated readback. Timeouts qualify the direct-route comparison
    /// here while the provider's individual rejection still stays Unknown.
    #[cfg(target_os = "linux")]
    pub fn pool_closure_observation(
        &self,
        latest: &Readback,
    ) -> Option<crate::binding::c3_worker::ClosureObservation> {
        let now = crate::domain::now();
        let round = self.rounds[Round::Close.index()].as_ref()?;
        let joined = round.joined.as_ref()?;
        let phase = joined.phase.as_ref()?;
        if self.report(None, now).verdict == Verdict::Fail
            || now >= self.plan.comparison.expires_at
            || latest.finished_at > now
            || now - latest.finished_at > MAX_CLOCK_SKEW_SECONDS
            || latest.finished_at < joined.after.finished_at
            || latest.scope != joined.after.scope
            || latest.snapshot != joined.after.snapshot
            || latest.snapshot.required != Some(true)
            || latest.operations != joined.after.operations
            || self.pool_before.as_ref().is_none_or(|before| {
                before.bound_plan_digest.is_none()
                    || before.work.as_ref().is_none_or(|work| {
                        work.verdict != WorkVerdict::Pass || now >= work.valid_until
                    })
            })
            || !round
                .work
                .as_ref()
                .is_some_and(|work| work.verdict == WorkVerdict::Pass)
            || phase.app.is_none()
            || phase.recovery.is_none()
            || !joined.complete_attempts
            || phase.attempts.len() != c3_direct::ATTEMPTS_PER_PHASE
            || phase
                .attempts
                .iter()
                .any(|attempt| attempt.outcome != AttemptOutcome::SentTimeout)
        {
            return None;
        }
        Some(crate::binding::c3_worker::ClosureObservation {
            snapshot: latest.snapshot.clone(),
            observed_at: latest.finished_at,
        })
    }

    fn bind_template(&self, template: &WorkPlan, basis: &Readback) -> Result<WorkPlan, StoreError> {
        if basis.scope != self.plan.comparison.scope
            || basis.binding.native_id != self.plan.target_native_id
            || basis.snapshot.generation != self.plan.target_generation
            || basis.finished_at > template.started_at
        {
            return Err(StoreError::Conflict);
        }
        let mut work = template.clone();
        work.settings_digest = c3_work::settings_digest(&basis.snapshot);
        Ok(work)
    }

    /// Records only observations. PATCH dispatch and query-only resume stay
    /// with the dedicated operation ledger. Missing evidence is retained and
    /// the same round cannot be replaced by a later, successful observation.
    pub fn capture<L: EvidenceLedger, A: EvidenceArchive, P: Api, C: EvidenceClock>(
        &mut self,
        round: Round,
        readbacks: Option<(Readback, Readback)>,
        ctx: Capture<'_, L, A, P, C>,
    ) -> Result<(), StoreError> {
        let i = round.index();
        let now = ctx.clock.now();
        if self.rounds[i].is_some()
            || now < self.plan.comparison.approved_at
            || now >= self.plan.comparison.expires_at
        {
            return Err(StoreError::Conflict);
        }
        let work_plan = ctx.work_plan;
        if self.plan.work[i] != work_template(work_plan) {
            return Err(StoreError::Conflict);
        }
        let change = ctx.operations.load_change(&work_plan.change_hash)?;
        // Evaluate normal work independently so missing Admin/direct evidence
        // cannot erase a confirmed processing failure.
        let work = match &self.staged_work[i] {
            Some(staged) => staged.current(ctx.ledger, work_plan, now),
            None => c3_work::evaluate_with_confirmed_failure(
                ctx.ledger,
                ctx.archive,
                &change,
                work_plan,
                ctx.pinned_configs,
                now,
            )
            .ok(),
        };
        let joined = (|| {
            let (before, after) = readbacks?;
            let id = &self.plan.direct_requests[i];
            let issued = ctx.ledger.issued(id).ok()?;
            ctx.ledger.ensure_current(&issued, now).ok()?;
            if issued.request.change_hash != work_plan.change_hash {
                return None;
            }
            let direct = c3_direct::read_phase(ctx.ledger, ctx.archive, id).ok()?;
            let p = &self.plan.comparison;
            if after.finished_at > now
                || before.scope != p.scope
                || after.scope != p.scope
                || before.snapshot != after.snapshot
                || before.operations != after.operations
                || before.snapshot.required != Some(round.closed())
                || direct.binding() != &before.binding
                || direct.binding().native_id != self.plan.target_native_id
                || direct.binding().generation != self.plan.target_generation
                || direct.source_id() != p.app_source
                || direct.source_registration() != before.source_registration
                || direct.source_registration() != after.source_registration
                || direct.source_revision() != before.source_revision
                || direct.source_revision() != after.source_revision
                || direct.operation_id() != work_plan.operation_id
                || before.finished_at > direct.issued_at()
                || direct
                    .capture_finished_at()
                    .saturating_add(MAX_CLOCK_SKEW_SECONDS)
                    > after.started_at
                || after.finished_at.saturating_sub(direct.issued_at()) > MAX_CAPTURE_SECONDS
            {
                return None;
            }
            let in_window = |t: u64| {
                t > direct.issued_at().saturating_add(MAX_CLOCK_SKEW_SECONDS)
                    && t.saturating_add(MAX_CLOCK_SKEW_SECONDS) < after.started_at
            };
            let controls = |time: Option<u64>, source: &str| {
                Some(Control {
                    source: source.into(),
                    target_scope: p.scope.clone(),
                    observed_at: time.filter(|t| in_window(*t))?,
                    fresh_connection_sql_ok: true,
                })
            };
            let connected = work.as_ref().filter(|w| work_matches_sources(w, &before));
            let app = controls(connected.and_then(|w| w.app_connected_at), &p.app_source);
            let recovery = controls(
                connected.and_then(|w| w.recovery_connected_at),
                &p.recovery_source,
            );
            let previous = i
                .checked_sub(1)
                .and_then(|j| self.rounds[j].as_ref())
                .and_then(|r| r.joined.as_ref())
                .map(|r| &r.after);
            let op = match round {
                Round::Close => Some(PhaseChange::Close(&self.plan.changes[0])),
                Round::Restore => Some(PhaseChange::Restore(&self.plan.changes[1])),
                Round::Reclose => Some(PhaseChange::Close(&self.plan.changes[2])),
                _ => None,
            };
            let op = match op {
                Some(op) => {
                    Some(operation(ctx.api, ctx.operations, &before.binding, op, ctx.clock).ok()?)
                }
                None => None,
            };
            let settings_basis = op.as_ref().map_or(&before.snapshot, |op| &op.change_before);
            if c3_work::settings_digest(settings_basis) != work_plan.settings_digest
                || op.as_ref().is_some_and(|op| {
                    work_plan.started_at > op.sent_at
                        || work_plan.finished_at < op.finished_at
                        || (matches!(round, Round::Restore)
                            && op.original_close_id.as_deref()
                                != Some(self.plan.changes[0].as_str()))
                })
            {
                return None;
            }
            let attempts = direct.attempts(&before.invariant_digest).ok()?;
            let complete_attempts = attempts
                .iter()
                .all(|a| in_window(a.started_at) && in_window(a.ended_at));
            let direct_rejection = round.closed().then(|| {
                if attempts.iter().any(|attempt| {
                    in_window(attempt.started_at)
                        && in_window(attempt.ended_at)
                        && verify_attempt(attempt.outcome) == Rejection::DirectConnectionEstablished
                }) {
                    Rejection::DirectConnectionEstablished
                } else {
                    Rejection::Unknown
                }
            });
            let phase = if let Some(index) = round.comparison_index() {
                Some(
                    super::phase(
                        p,
                        index,
                        PhaseEvidence {
                            previous,
                            before: &before,
                            after: &after,
                            change: op.as_ref(),
                            direct: &direct,
                            app: app.clone(),
                            recovery: recovery.clone(),
                        },
                    )
                    .ok()?,
                )
            } else {
                let previous = previous?;
                if previous.snapshot != before.snapshot
                    || previous.operations != before.operations
                    || previous.finished_at >= before.started_at
                {
                    return None;
                }
                None
            };
            let post_fault_confirmed = matches!(round, Round::PoolRecovered)
                && app.is_some()
                && recovery.is_some()
                && complete_attempts
                && attempts.len() == c3_direct::ATTEMPTS_PER_PHASE
                && attempts
                    .iter()
                    .all(|a| a.outcome == AttemptOutcome::SentTimeout);
            Some(Joined {
                phase,
                before_started_at: before.started_at,
                after,
                direct_admission: direct.admission_id().into(),
                post_fault_confirmed,
                direct_rejection,
                complete_attempts,
            })
        })();
        self.rounds[i] = Some(RoundRecord {
            work_plan_digest: work_plan.digest(),
            work,
            joined,
        });
        Ok(())
    }

    /// Capture the normal pre-fault window after B1. It uses the observed
    /// closed version, unlike the B1 work that straddled the PATCH.
    pub fn capture_pool_before<L: EvidenceLedger, A: EvidenceArchive, P: Api, C: EvidenceClock>(
        &mut self,
        ctx: Capture<'_, L, A, P, C>,
    ) -> Result<(), StoreError> {
        let plan = ctx.work_plan;
        let now = ctx.clock.now();
        if self.pool_before.is_some()
            || self.plan.pool_before != work_template(plan)
            || now >= self.plan.comparison.expires_at
        {
            return Err(StoreError::Conflict);
        }
        let close = self.rounds[1].as_ref().and_then(|r| r.joined.as_ref());
        let bound = close.is_some_and(|close| {
            c3_work::settings_digest(&close.after.snapshot) == plan.settings_digest
                && close.after.finished_at <= plan.started_at
        });
        let change = ctx.operations.load_change(&plan.change_hash)?;
        let work = c3_work::evaluate_with_confirmed_failure(
            ctx.ledger,
            ctx.archive,
            &change,
            plan,
            ctx.pinned_configs,
            now,
        )
        .ok();
        self.pool_before = Some(PoolBeforeRecord {
            bound_plan_digest: bound.then(|| plan.digest()),
            work: work.filter(|w| {
                w.verdict == WorkVerdict::Fail
                    || (bound && close.is_some_and(|r| work_matches_sources(w, &r.after)))
            }),
        });
        Ok(())
    }

    pub fn report(&self, receipt: Option<&RecoveryReceipt>, now: u64) -> TrialReport {
        let work = |i: usize| {
            self.rounds[i]
                .as_ref()
                .and_then(|r| r.work.as_ref())
                .or_else(|| {
                    self.staged_work[i]
                        .as_ref()
                        .and_then(StagedWork::confirmed_failure)
                })
        };
        let joined = |i: usize| self.rounds[i].as_ref().and_then(|r| r.joined.as_ref());
        let normal_rounds =
            std::array::from_fn(|i| work(i).map_or(WorkVerdict::Unknown, |w| w.verdict));
        let pre_fault_work = self.pool_before.as_ref().and_then(|r| r.work.as_ref());
        let pre_fault_normal = pre_fault_work.map_or(WorkVerdict::Unknown, |w| w.verdict);
        let normal_fail =
            normal_rounds.contains(&WorkVerdict::Fail) || pre_fault_normal == WorkVerdict::Fail;
        let normal_pass = normal_rounds.iter().all(|v| *v == WorkVerdict::Pass)
            && pre_fault_normal == WorkVerdict::Pass;
        let mut phases = Vec::with_capacity(4);
        for i in [0, 1, 3, 4] {
            let Some(phase) = joined(i).and_then(|r| r.phase.as_ref()) else {
                break;
            };
            phases.push(phase.clone());
        }
        let p = &self.plan.comparison;
        let comparison = closure_comparison::verify(
            p,
            &phases,
            &Continuity {
                plan_digest: p.digest(),
                started_at: self.plan.work[0].started_at,
                ended_at: joined(4).map_or(self.plan.work[4].finished_at, |r| r.after.finished_at),
                verdict: if normal_fail {
                    Verdict::Fail
                } else if normal_pass {
                    Verdict::Pass
                } else {
                    Verdict::Unknown
                },
            },
            now,
        );
        let pool_recovery_confirmed = receipt.is_some_and(|r| {
            let b1 = &self.plan.work[1];
            let post = &self.plan.work[2];
            let Some((closed, recovered)) = joined(1).zip(joined(2)) else {
                return false;
            };
            recovered.post_fault_confirmed
                && work(2).is_some_and(|work| {
                    work.verdict == WorkVerdict::Pass
                        && matches!(
                            work.runtime_candidates.as_slice(),
                            [candidate] if r.matches_replacement_checkout(candidate)
                                && work.runtime_socket_cookies
                                    .get(&candidate.context.request_digest)
                                    .is_some_and(|cookie| r.matches_replacement_socket(*cookie))
                        )
                })
                && r.target_native_id() == self.plan.target_native_id
                && r.target_generation() == self.plan.target_generation
                && r.change_hash() == b1.change_hash
                && r.settings_digest() == c3_work::settings_digest(&closed.after.snapshot)
                && r.close_operation_id() == b1.operation_id
                && self
                    .pool_before
                    .as_ref()
                    .and_then(|before| before.bound_plan_digest.as_deref())
                    == Some(r.normal_before_digest())
                && self.rounds[2]
                    .as_ref()
                    .is_some_and(|round| r.normal_after_digest() == round.work_plan_digest)
                && r.original_outcome() == WorkVerdict::Unknown
                && closed.after.finished_at < r.dispatched_at()
                && self.plan.pool_before.finished_at <= r.dispatched_at()
                && r.dispatched_at() <= r.fault_at()
                && r.fault_at() <= r.resumed_at()
                && r.resumed_at() <= post.started_at
                && r.resumed_at() <= recovered.before_started_at
                && pre_fault_work.is_some_and(|w| w.observed_at <= r.dispatched_at())
        });
        let closed_round_rejections = std::array::from_fn(|i| {
            matches!(i, 1 | 2 | 4).then(|| {
                joined(i)
                    .and_then(|r| r.direct_rejection)
                    .unwrap_or(Rejection::Unknown)
            })
        });
        let bypass =
            closed_round_rejections.contains(&Some(Rejection::DirectConnectionEstablished));
        // Comparison success alone does not identify the provider decision.
        let verdict = if normal_fail || bypass || comparison.verdict == Verdict::Fail {
            Verdict::Fail
        } else {
            Verdict::Unknown
        };
        let mut admission_ids = BTreeSet::new();
        for i in 0..5 {
            if let Some(w) = work(i) {
                admission_ids.extend(w.admission_ids.iter().cloned());
            }
            if let Some(j) = joined(i) {
                admission_ids.insert(j.direct_admission.clone());
            }
        }
        if let Some(w) = pre_fault_work {
            admission_ids.extend(w.admission_ids.iter().cloned());
        }
        TrialReport {
            trial_id: p.trial_id.clone(),
            trial_digest: self.plan.digest(),
            verdict,
            comparison,
            pool_recovery_confirmed,
            cloud_sql_rejection_confirmed: false,
            cloud_sql_provider_contract: PROVIDER_CONTRACT,
            closed_round_rejections,
            normal_rounds,
            pre_fault_normal,
            pool_receipt_plan_digest: receipt
                .filter(|_| pool_recovery_confirmed)
                .map(|r| r.plan_digest().to_owned()),
            missing_rounds: (0..5).filter(|i| joined(*i).is_none()).collect(),
            admission_ids: admission_ids.into_iter().collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{
        c3_work::{WorkReport, WorkSlot},
        closure_comparison::{Attempt, PlannedPhase},
    };

    const TARGET: &str = "projects/fixture/instances/postgres";

    pub(super) fn fixture() -> TrialPlan {
        let direct_requests = direct_request_ids("fixture");
        let work = |i: usize, start: u64| WorkPlan {
            operation_id: format!("operation-{}", if matches!(i, 2 | 5) { 1 } else { i }),
            change_hash: "a".repeat(64),
            target_native_id: TARGET.into(),
            target_generation: "b".repeat(64),
            settings_digest: UNBOUND_SETTINGS.into(),
            app_source: "app".into(),
            recovery_source: "recovery".into(),
            workload_digest: "c".repeat(64),
            started_at: start,
            finished_at: start + 5,
            max_gap_seconds: 10,
            slots: vec![WorkSlot {
                id: format!("slot-{i}"),
                not_before: start,
                deadline: start + 5,
            }],
            runtime_requests: vec![format!("work-{i}")],
            app_connection_request: format!("app-new-{i}"),
            recovery_connection_request: format!("recovery-new-{i}"),
        };
        TrialPlan {
            comparison: Plan {
                trial_id: "fixture".into(),
                scope: "d".repeat(64),
                app_source: "app".into(),
                recovery_source: "recovery".into(),
                approved_at: 1,
                expires_at: 290,
                phases: std::array::from_fn(|i| PlannedPhase {
                    approval: (i > 0).then(|| format!("approval-{i}")),
                    attempts: attempt_ids(&direct_requests[if i < 2 { i } else { i + 1 }]),
                }),
            },
            target_native_id: TARGET.into(),
            target_generation: "b".repeat(64),
            direct_requests,
            changes: std::array::from_fn(|i| format!("change-{i}")),
            work: std::array::from_fn(|i| work(i, [10, 50, 118, 140, 200][i])),
            pool_before: work(5, 99),
        }
    }

    pub(super) fn work_report(verdict: WorkVerdict) -> c3_work::SourceWorkReport {
        c3_work::SourceWorkReport {
            work: WorkReport {
                plan_digest: "c".repeat(64),
                verdict,
                missing_slots: vec![],
                failed_slots: vec![],
                unknown_slots: vec![],
                admission_ids: vec![],
            },
            verdict,
            runtime_candidates: vec![],
            runtime_socket_cookies: BTreeMap::new(),
            app_new_connection: WorkVerdict::Unknown,
            recovery_new_connection: WorkVerdict::Unknown,
            app_source: None,
            recovery_source: None,
            app_connected_at: None,
            recovery_connected_at: None,
            admission_ids: vec!["admitted-work".into()],
            observed_at: 250,
            valid_until: 280,
        }
    }

    #[test]
    fn scope_rejects_cross_trial_reuse() {
        let mut p = fixture();
        assert!(p.valid());
        p.work[2].operation_id = "another-close".into();
        assert!(!p.valid());
        let mut p = fixture();
        p.pool_before.runtime_requests = p.work[1].runtime_requests.clone();
        assert!(!p.valid());
        let mut p = fixture();
        p.work[4].target_generation = "f".repeat(64);
        assert!(!p.valid());
        let mut p = fixture();
        p.changes[2] = p.changes[0].clone();
        assert!(!p.valid());
        let mut p = fixture();
        p.comparison.phases[3].approval = p.comparison.phases[2].approval.clone();
        assert!(!p.valid());
        let mut p = fixture();
        p.work[4].operation_id = p.work[3].operation_id.clone();
        assert!(!p.valid());
        let mut p = fixture();
        p.comparison.trial_id = "other-trial".into();
        assert!(!p.valid());
    }

    #[test]
    fn confirmed_normal_fail_survives_missing_rounds_and_expiry() {
        let mut controller = Controller::new(fixture()).unwrap();
        assert_eq!(controller.report(None, 250).verdict, Verdict::Unknown);
        controller.rounds[1] = Some(RoundRecord {
            work_plan_digest: "f".repeat(64),
            work: Some(work_report(WorkVerdict::Fail)),
            joined: None,
        });
        for now in [250, 400] {
            let report = controller.report(None, now);
            assert_eq!(report.verdict, Verdict::Fail);
            assert_eq!(report.normal_rounds[1], WorkVerdict::Fail);
            assert!(report.missing_rounds.contains(&1));
        }
    }

    #[test]
    fn verified_pre_fault_failure_does_not_require_a_bound_close() {
        let mut controller = Controller::new(fixture()).unwrap();
        controller.pool_before = Some(PoolBeforeRecord {
            bound_plan_digest: None,
            work: Some(work_report(WorkVerdict::Fail)),
        });
        let report = controller.report(None, 250);
        assert_eq!(report.verdict, Verdict::Fail);
        assert_eq!(report.pre_fault_normal, WorkVerdict::Fail);
        assert!(!report.pool_recovery_confirmed);
    }

    #[test]
    fn completed_comparison_cannot_stand_in_for_native_rejection_or_pool_receipt() {
        let mut controller = Controller::new(fixture()).unwrap();
        let p = &controller.plan.comparison;
        for (i, index) in [0, 1, 3, 4].into_iter().enumerate() {
            let t = [20, 60, 150, 210][i];
            let closed = i % 2 == 1;
            let phase = Phase {
                plan_digest: p.digest(),
                scope_before: p.scope.clone(),
                scope_after: p.scope.clone(),
                request_id: controller.plan.direct_requests[index].clone(),
                issued_at: t,
                read_before_at: t,
                read_after_at: t + 25,
                enforcement_required: Some(closed),
                settings_version: i as u64 + 1,
                operation: p.phases[i].approval.as_ref().map(|approval| Operation {
                    id: format!("native-op-{i}"),
                    approval: approval.clone(),
                    plan_digest: p.digest(),
                    scope: p.scope.clone(),
                    sent_at: t - 10,
                    finished_at: t - 2,
                    succeeded: true,
                }),
                attempts: p.phases[i]
                    .attempts
                    .iter()
                    .map(|id| Attempt {
                        id: id.clone(),
                        scope: p.scope.clone(),
                        started_at: t + 8,
                        ended_at: t + 11,
                        outcome: if closed {
                            AttemptOutcome::SentTimeout
                        } else {
                            AttemptOutcome::SqlVerified
                        },
                    })
                    .collect(),
                app: Some(Control {
                    source: p.app_source.clone(),
                    target_scope: p.scope.clone(),
                    observed_at: t + 10,
                    fresh_connection_sql_ok: true,
                }),
                recovery: Some(Control {
                    source: p.recovery_source.clone(),
                    target_scope: p.scope.clone(),
                    observed_at: t + 10,
                    fresh_connection_sql_ok: true,
                }),
            };
            controller.rounds[index] = Some(RoundRecord {
                work_plan_digest: "f".repeat(64),
                work: Some(work_report(WorkVerdict::Pass)),
                joined: Some(Joined {
                    before_started_at: t,
                    after: Readback {
                        started_at: t + 24,
                        finished_at: t + 25,
                        snapshot: Snapshot {
                            generation: "b".repeat(64),
                            invariant_digest: "d".repeat(64),
                            version: i as u64 + 1,
                            required: Some(closed),
                        },
                        binding: Binding {
                            target_id: "fixture".into(),
                            native_id: TARGET.into(),
                            generation: "b".repeat(64),
                            region: "asia-northeast1".into(),
                            route_id: "direct".into(),
                            subject_id: "app".into(),
                            database: "fixture".into(),
                            role: "probe".into(),
                            local_ip: "10.0.0.2".parse().unwrap(),
                            source_public_ip: "34.84.12.1".parse().unwrap(),
                            target_public_ip: "34.84.12.2".parse().unwrap(),
                            tls_hostname: "fixture.invalid".into(),
                            ca_sha256: "c".repeat(64),
                            fixture_marker: "e".repeat(64),
                        },
                        source_registration: "app-registration".into(),
                        source_revision: "a".repeat(64),
                        recovery_registration: "recovery-registration".into(),
                        recovery_revision: "b".repeat(64),
                        invariant_digest: "d".repeat(64),
                        scope: p.scope.clone(),
                        operations: BTreeSet::new(),
                    },
                    phase: Some(phase),
                    direct_admission: format!("capture-{i}"),
                    post_fault_confirmed: false,
                    direct_rejection: closed.then_some(Rejection::Unknown),
                    complete_attempts: true,
                }),
            });
        }
        controller.rounds[2] = Some(RoundRecord {
            work_plan_digest: "e".repeat(64),
            work: Some(work_report(WorkVerdict::Pass)),
            joined: None,
        });
        controller.pool_before = Some(PoolBeforeRecord {
            bound_plan_digest: Some("b".repeat(64)),
            work: Some(work_report(WorkVerdict::Pass)),
        });
        assert_eq!(controller.baseline_verdict(), WorkVerdict::Pass);
        {
            let baseline = controller.rounds[0].as_mut().unwrap();
            assert!(close::complete_baseline(baseline).is_some());
            let phase = baseline.joined.as_mut().unwrap().phase.as_mut().unwrap();
            phase.attempts[0].outcome = AttemptOutcome::SentTimeout;
            assert!(close::complete_baseline(baseline).is_none());
            let phase = baseline.joined.as_mut().unwrap().phase.as_mut().unwrap();
            phase.attempts[0].outcome = AttemptOutcome::SqlVerified;
            let recovery = phase.recovery.take();
            assert!(close::complete_baseline(baseline).is_none());
            baseline
                .joined
                .as_mut()
                .unwrap()
                .phase
                .as_mut()
                .unwrap()
                .recovery = recovery;
        }
        let report = controller.report(None, 250);
        assert_eq!(report.comparison.verdict, Verdict::Pass);
        assert_eq!(report.verdict, Verdict::Unknown);
        assert!(!report.pool_recovery_confirmed);
        assert!(!report.cloud_sql_rejection_confirmed);
        assert_eq!(report.cloud_sql_provider_contract, Rejection::Unsupported);
        assert_eq!(
            report.closed_round_rejections,
            [
                None,
                Some(Rejection::Unknown),
                Some(Rejection::Unknown),
                None,
                Some(Rejection::Unknown),
            ]
        );
        // A scoped, admitted connection establishment is an observed
        // contradiction even if other rounds have no native reason evidence.
        controller.rounds[1]
            .as_mut()
            .unwrap()
            .joined
            .as_mut()
            .unwrap()
            .direct_rejection = Some(Rejection::DirectConnectionEstablished);
        assert_eq!(controller.report(None, 250).verdict, Verdict::Fail);
    }
}
