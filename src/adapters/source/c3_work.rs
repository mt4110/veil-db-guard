//! Reload registered-source admissions and exact archives for every C3 check.
//! Wire verdicts and old successful samples cannot supply a positive result.
use super::{
    gce_host::CollectorConfig,
    runtime_witness::{SignedStatement, Statement, WORK_DOMAIN},
};
use crate::{
    core::{
        admission::*,
        c3_work::*,
        change::PreparedChange,
        evidence::*,
        operation::StoreError,
        policy::RouteKind,
        ports::{EvidenceArchive, EvidenceClock, EvidenceLedger},
        runtime_cutover::RuntimeCutoverCandidate,
        source::{SourceBinding, SourcePurpose},
        state::StateValue,
    },
    operation_store::connector_change::{
        Snapshot,
        observed_recovery::{ConnectionObserver, Connections, RecoveryScope},
    },
};
use std::collections::BTreeMap;

#[derive(Debug, Clone, serde::Serialize)]
pub struct SourceWorkReport {
    pub work: WorkReport,
    /// One independently corroborated checkout per request with signed work.
    #[serde(skip)]
    pub(crate) runtime_candidates: Vec<RuntimeCutoverCandidate>,
    #[serde(skip)]
    pub(crate) runtime_socket_cookies: BTreeMap<String, u64>,
    pub app_new_connection: WorkVerdict,
    pub recovery_new_connection: WorkVerdict,
    #[serde(skip)]
    pub(crate) app_source: Option<SourceBinding>,
    #[serde(skip)]
    pub(crate) recovery_source: Option<SourceBinding>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_connected_at: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recovery_connected_at: Option<u64>,
    pub verdict: WorkVerdict,
    pub admission_ids: Vec<String>,
    pub observed_at: u64,
    pub valid_until: u64,
}
pub fn settings_digest(snapshot: &Snapshot) -> String {
    crate::config::hash_bytes(
        &serde_json::to_vec(&("veil-c3-settings-v1", snapshot)).expect("snapshot serializes"),
    )
}

pub(crate) const WORK_EVALUATION_SECONDS: u64 = 30;
fn confirmed(c: &AssuranceCoverage) -> bool {
    [
        &c.target,
        &c.principal,
        &c.source,
        &c.route,
        &c.transport,
        &c.temporal,
        &c.completeness,
    ]
    .iter()
    .all(|a| matches!(a, Assurance::Verified { .. }))
}
struct Loaded {
    issued: IssuedObservation,
    facts: VerifiedObservationFacts,
    payloads: Vec<EvidencePayload>,
}
struct AdmittedWork {
    samples: Vec<VerifiedWork>,
    candidate: Option<RuntimeCutoverCandidate>,
    replacement_socket_cookie: Option<(String, u64)>,
    valid_until: u64,
}
fn load<L: EvidenceLedger, A: EvidenceArchive>(
    ledger: &mut L,
    archive: &A,
    change: &PreparedChange,
    plan: &WorkPlan,
    id: &str,
    now: u64,
) -> Result<Loaded, AdmissionError> {
    let issued = ledger.issued(id)?;
    validate_request_scope(&issued.request, change)?;
    validate_source_actor_binding(&issued, change)?;
    if issued.request.operation_id != plan.operation_id
        || issued.request.change_hash != plan.change_hash
    {
        return Err(AdmissionError::ScopeMismatch);
    }
    if issued
        .snapshot
        .gce()
        .and_then(|s| s.gce_host.as_ref())
        .is_none()
    {
        return Err(AdmissionError::VerifierUnavailable);
    }
    let facts = load_admitted(ledger, archive, id, now)?;
    if !matches!(
        facts.admission().verification_recipe.as_str(),
        "gce-host-network-root-v1" | "k11-runtime-cutover-v1"
    ) {
        return Err(AdmissionError::VerifierUnavailable);
    }
    let (_, payloads) = archive.read(&issued, &facts.admission().archive)?;
    Ok(Loaded {
        issued,
        facts,
        payloads,
    })
}
fn matching<'a>(
    loaded: &'a Loaded,
    plan: &WorkPlan,
    source: &str,
    effect: &EffectKindV2,
) -> Vec<&'a ObservationClaim> {
    loaded
        .facts
        .claims()
        .iter()
        .filter(|c| {
            c.address.target.native_ref.native_id == plan.target_native_id
                && c.address.target.native_ref.generation_fingerprint.as_ref()
                    == Some(&plan.target_generation)
                && c.address.source.source_id == source
                && c.address.effect == *effect
                && c.address.route.kind == RouteKind::NativeConnector
                && c.finished_at >= plan.finished_at
                && c.denial_cause.is_none()
                && loaded
                    .facts
                    .assurances()
                    .iter()
                    .any(|a| a.claim_id == c.id && confirmed(&a.coverage))
        })
        .collect()
}
fn new_connection(
    loaded: &Loaded,
    plan: &WorkPlan,
    source: &str,
    purpose: SourcePurpose,
) -> (WorkVerdict, Option<u64>) {
    let claims = matching(loaded, plan, source, &EffectKindV2::NewConnections);
    let [claim] = claims.as_slice() else {
        return (WorkVerdict::Unknown, None);
    };
    let Some(case) = loaded
        .issued
        .request
        .cases
        .iter()
        .find(|c| c.id == claim.case_id)
    else {
        return (WorkVerdict::Unknown, None);
    };
    let expected = if purpose == SourcePurpose::Recovery {
        FixedObservationCase::TargetHealth
    } else {
        FixedObservationCase::NewConnection
    };
    if case.kind != expected || case.purpose != purpose || claim.started_at < plan.finished_at {
        return (WorkVerdict::Unknown, None);
    }
    match claim.observed {
        StateValue::Allowed => (WorkVerdict::Pass, Some(claim.finished_at)),
        StateValue::Denied => (WorkVerdict::Fail, None),
        _ => (WorkVerdict::Unknown, None),
    }
}

fn admitted_work(
    loaded: &Loaded,
    plan: &WorkPlan,
    pinned_configs: &BTreeMap<String, Vec<u8>>,
    now: u64,
) -> Result<AdmittedWork, AdmissionError> {
    let mut work = AdmittedWork {
        samples: vec![],
        candidate: None,
        replacement_socket_cookie: None,
        valid_until: loaded.facts.admission().valid_until,
    };
    let bytes = pinned_configs
        .get(loaded.issued.snapshot.registration_id())
        .ok_or(AdmissionError::NotFound)?;
    if bytes.len() > 65536
        || crate::config::hash_bytes(bytes) != loaded.issued.snapshot.collector_config_digest()
    {
        return Err(AdmissionError::Integrity);
    }
    let config: CollectorConfig =
        serde_json::from_slice(bytes).map_err(|_| AdmissionError::Invalid)?;
    config
        .validate_request(&loaded.issued)
        .map_err(|_| AdmissionError::ScopeMismatch)?;
    let claims = matching(
        loaded,
        plan,
        &plan.app_source,
        &EffectKindV2::RuntimeBinding,
    );
    let [claim] = claims.as_slice() else {
        return Err(AdmissionError::VerifierUnavailable);
    };
    if claim.observed != StateValue::Present {
        return Err(AdmissionError::VerifierUnavailable);
    }
    let case = loaded
        .issued
        .request
        .cases
        .iter()
        .find(|c| c.id == claim.case_id)
        .ok_or(AdmissionError::ScopeMismatch)?;
    let binding = config
        .runtime_unix
        .iter()
        .find(|b| b.matches(&claim.address))
        .ok_or(AdmissionError::ScopeMismatch)?;
    let policy = binding
        .witnesses
        .as_ref()
        .ok_or(AdmissionError::VerifierUnavailable)?;
    let intent = binding
        .cutover_intent(&loaded.issued, case)
        .map_err(|_| AdmissionError::ScopeMismatch)?;
    let context = intent.context();
    let selected = intent.selection();
    let mut count = 0;
    for payload in loaded
        .payloads
        .iter()
        .filter(|p| p.id.starts_with("c3-work-"))
    {
        count += 1;
        if count > 8 || !claim.evidence_refs.contains(&payload.id) {
            return Err(AdmissionError::Integrity);
        }
        let signed: SignedStatement =
            serde_json::from_slice(&payload.bytes).map_err(|_| AdmissionError::Invalid)?;
        let statement: Statement<WorkObservation> = signed
            .verify(&policy.pool_key, WORK_DOMAIN)
            .map_err(|_| AdmissionError::Integrity)?;
        let observation = statement.observation;
        if &statement.context != context
            || &observation.candidate.context != context
            || observation.candidate.bundle_digest != selected.bundle_digest
            || observation.candidate.switch.previous_generation != selected.previous_generation
            || observation.candidate.switch.active_generation != selected.active_generation
            || work
                .candidate
                .as_ref()
                .is_some_and(|candidate| candidate != &observation.candidate)
            || observation.plan_digest != plan.digest()
            || statement.observed_at > now
            || statement.valid_until <= now
            || observation.attempt.started_at < loaded.issued.request.issued_at
            || observation.attempt.started_at < observation.candidate.switch.checked_out_at
            || statement.observed_at > claim.finished_at
            || observation.attempt.finished_at > statement.observed_at
            || !plan.slots.iter().any(|s| s.id == observation.attempt.id)
        {
            return Err(AdmissionError::ScopeMismatch);
        }
        work.valid_until = work.valid_until.min(statement.valid_until);
        work.candidate = Some(observation.candidate);
        work.samples.push(VerifiedWork {
            attempt: observation.attempt,
            admission_id: loaded.facts.admission_id().into(),
        });
    }
    if let Some(candidate) = &work.candidate
        && policy
            .replacement
            .as_ref()
            .is_some_and(|pin| pin.request_id == loaded.issued.request.request_id)
        && claim
            .evidence_refs
            .iter()
            .any(|id| id == "k11-pool-witness")
        && let Some(payload) = loaded.payloads.iter().find(|p| p.id == "k11-pool-witness")
    {
        let signed: SignedStatement =
            serde_json::from_slice(&payload.bytes).map_err(|_| AdmissionError::Integrity)?;
        let pool = signed.pool(policy).map_err(|_| AdmissionError::Integrity)?;
        let app = &pool.observation.application;
        if pool.context != candidate.context
            || pool.observation.bundle_digest != candidate.bundle_digest
            || pool.observation.switch != candidate.switch
            || app.process != candidate.app.process
            || app.socket_fd != candidate.app.socket_fd
            || app.socket_inode != candidate.app.socket_inode
            || app.socket_cookie == 0
        {
            return Err(AdmissionError::ScopeMismatch);
        }
        work.replacement_socket_cookie =
            Some((candidate.context.request_digest.clone(), app.socket_cookie));
    }
    Ok(work)
}

fn ensure_latest_connections(
    ledger: &mut impl EvidenceLedger,
    plan: &WorkPlan,
    app: &Loaded,
    recovery: &Loaded,
) -> Result<(), AdmissionError> {
    let ids = ledger.context_requests(&plan.operation_id)?;
    if ids.len() > 32768 {
        return Err(AdmissionError::Limit);
    }
    for id in ids {
        let issued = ledger.issued(&id)?;
        for selected in [app, recovery] {
            if id == selected.issued.request.request_id {
                continue;
            }
            let same_case = issued.request.cases.iter().any(|case| {
                selected.issued.request.cases.iter().any(|known| {
                    case.kind == known.kind
                        && case.purpose == known.purpose
                        && case.address == known.address
                })
            });
            if same_case && issued.request.issued_at >= selected.issued.request.issued_at {
                // Even an unfinished newer request prevents reusing old success.
                return Err(AdmissionError::Conflict);
            }
        }
    }
    Ok(())
}

fn load_runtime_work<L: EvidenceLedger, A: EvidenceArchive>(
    ledger: &mut L,
    archive: &A,
    change: &PreparedChange,
    plan: &WorkPlan,
    id: &str,
    now: u64,
) -> Result<Loaded, AdmissionError> {
    let loaded = load(ledger, archive, change, plan, id, now)?;
    if loaded.issued.request.source.source_id != plan.app_source
        || loaded.facts.admission().verification_recipe != "k11-runtime-cutover-v1"
    {
        return Err(AdmissionError::ScopeMismatch);
    }
    Ok(loaded)
}

fn validate_plan(change: &PreparedChange, plan: &WorkPlan, now: u64) -> Result<(), AdmissionError> {
    if !plan.validate() {
        return Err(AdmissionError::Invalid);
    }
    if plan.change_hash != change.change_hash {
        return Err(AdmissionError::ScopeMismatch);
    }
    if plan.finished_at > now || now.saturating_sub(plan.finished_at) > WORK_EVALUATION_SECONDS {
        return Err(AdmissionError::Expired);
    }
    Ok(())
}

/// A missing connection admission can withhold success, but does not remove
/// a failure authenticated independently by the application runtime witness.
fn admitted_normal_failure<L: EvidenceLedger, A: EvidenceArchive>(
    ledger: &mut L,
    archive: &A,
    change: &PreparedChange,
    plan: &WorkPlan,
    configs: &BTreeMap<String, Vec<u8>>,
    now: u64,
) -> Option<SourceWorkReport> {
    validate_plan(change, plan, now).ok()?;
    let mut work = vec![];
    let mut runtime_candidates = vec![];
    let mut runtime_socket_cookies = BTreeMap::new();
    let mut valid_until = u64::MAX;
    let mut observed_at = 0;
    for id in &plan.runtime_requests {
        let sample = (|| {
            let loaded = load_runtime_work(ledger, archive, change, plan, id, now)?;
            let admitted = admitted_work(&loaded, plan, configs, now)?;
            ledger.ensure_current(&loaded.issued, now)?;
            Ok::<_, AdmissionError>((admitted, loaded.facts.admission().capture_finished_at))
        })();
        if let Ok((admitted, finished)) = sample {
            work.extend(admitted.samples);
            runtime_candidates.extend(admitted.candidate);
            runtime_socket_cookies.extend(admitted.replacement_socket_cookie);
            valid_until = valid_until.min(admitted.valid_until);
            observed_at = observed_at.max(finished);
        }
    }
    let work = evaluate_work(plan, &work);
    (work.verdict == WorkVerdict::Fail).then(|| SourceWorkReport {
        admission_ids: work.admission_ids.clone(),
        work,
        runtime_candidates,
        runtime_socket_cookies,
        app_new_connection: WorkVerdict::Unknown,
        recovery_new_connection: WorkVerdict::Unknown,
        app_source: None,
        recovery_source: None,
        app_connected_at: None,
        recovery_connected_at: None,
        verdict: WorkVerdict::Fail,
        observed_at,
        valid_until,
    })
}

pub fn evaluate<L: EvidenceLedger, A: EvidenceArchive>(
    ledger: &mut L,
    archive: &A,
    change: &PreparedChange,
    plan: &WorkPlan,
    pinned_configs: &BTreeMap<String, Vec<u8>>,
    now: u64,
) -> Result<SourceWorkReport, AdmissionError> {
    validate_plan(change, plan, now)?;
    let app = load(
        ledger,
        archive,
        change,
        plan,
        &plan.app_connection_request,
        now,
    )?;
    let recovery = load(
        ledger,
        archive,
        change,
        plan,
        &plan.recovery_connection_request,
        now,
    )?;
    if app
        .issued
        .snapshot
        .gce()
        .zip(recovery.issued.snapshot.gce())
        .is_none_or(|(a, b)| {
            a.native_identity.service_account_id == b.native_identity.service_account_id
        })
        || app.issued.snapshot.same_host(&recovery.issued.snapshot)
        || app.issued.request.source.source_id != plan.app_source
        || recovery.issued.request.source.source_id != plan.recovery_source
    {
        return Err(AdmissionError::ScopeMismatch);
    }
    ensure_latest_connections(ledger, plan, &app, &recovery)?;
    let mut work = vec![];
    let mut runtime_candidates = vec![];
    let mut runtime_socket_cookies = BTreeMap::new();
    let mut ids = vec![
        app.facts.admission_id().into(),
        recovery.facts.admission_id().into(),
    ];
    let mut observed_at = app
        .facts
        .admission()
        .capture_finished_at
        .max(recovery.facts.admission().capture_finished_at);
    let mut valid_until = app
        .facts
        .admission()
        .valid_until
        .min(recovery.facts.admission().valid_until);
    for id in &plan.runtime_requests {
        let loaded = load_runtime_work(ledger, archive, change, plan, id, now)?;
        if loaded.issued.snapshot != app.issued.snapshot {
            return Err(AdmissionError::ScopeMismatch);
        }
        let admitted = admitted_work(&loaded, plan, pinned_configs, now)?;
        work.extend(admitted.samples);
        runtime_candidates.extend(admitted.candidate);
        runtime_socket_cookies.extend(admitted.replacement_socket_cookie);
        valid_until = valid_until.min(admitted.valid_until);
        observed_at = observed_at.max(loaded.facts.admission().capture_finished_at);
        valid_until = valid_until.min(loaded.facts.admission().valid_until);
        ids.push(loaded.facts.admission_id().into());
        // Recheck the current source head after reading every archived work proof.
        ledger.ensure_current(&loaded.issued, now)?;
    }
    ledger.ensure_current(&app.issued, now)?;
    ledger.ensure_current(&recovery.issued, now)?;
    ensure_latest_connections(ledger, plan, &app, &recovery)?;
    let work = evaluate_work(plan, &work);
    let (app_new_connection, app_connected_at) =
        new_connection(&app, plan, &plan.app_source, SourcePurpose::Application);
    let (recovery_new_connection, recovery_connected_at) = new_connection(
        &recovery,
        plan,
        &plan.recovery_source,
        SourcePurpose::Recovery,
    );
    let verdict = if [work.verdict, app_new_connection, recovery_new_connection]
        .contains(&WorkVerdict::Fail)
    {
        WorkVerdict::Fail
    } else if [work.verdict, app_new_connection, recovery_new_connection]
        .iter()
        .all(|v| *v == WorkVerdict::Pass)
    {
        WorkVerdict::Pass
    } else {
        WorkVerdict::Unknown
    };
    ids.sort();
    ids.dedup();
    Ok(SourceWorkReport {
        work,
        runtime_candidates,
        runtime_socket_cookies,
        app_new_connection,
        recovery_new_connection,
        app_source: Some(app.issued.request.source),
        recovery_source: Some(recovery.issued.request.source),
        app_connected_at,
        recovery_connected_at,
        verdict,
        admission_ids: ids,
        observed_at,
        valid_until,
    })
}
fn evaluate_work(plan: &WorkPlan, work: &[VerifiedWork]) -> WorkReport {
    crate::core::c3_work::evaluate(plan, work)
}

/// A refresh callback selects or captures the exact current round through the
/// existing registered-source capture/admission pipeline. It supplies IDs, never
/// a verdict. Every observation reloads SQLite, archive and current source heads.
pub struct RegisteredConnectionObserver<'a, L, A, C, F> {
    pub ledger: &'a mut L,
    pub archive: &'a A,
    pub change: &'a PreparedChange,
    pub pinned_configs: BTreeMap<String, Vec<u8>>,
    pub clock: C,
    pub refresh: F,
}
pub struct ObservationNeed<'a> {
    pub target: &'a str,
    pub snapshot: &'a Snapshot,
    pub work_basis: &'a Snapshot,
    pub scope: &'a RecoveryScope,
    pub not_before: u64,
    pub operation_id: Option<&'a str>,
    pub work_start_limit: u64,
}
impl<L: EvidenceLedger, A: EvidenceArchive, C: EvidenceClock, F> ConnectionObserver
    for RegisteredConnectionObserver<'_, L, A, C, F>
where
    F: FnMut(ObservationNeed<'_>) -> Result<WorkPlan, AdmissionError>,
{
    fn observe(
        &mut self,
        target: &str,
        snapshot: &Snapshot,
        scope: &RecoveryScope,
        not_before: u64,
        operation_id: Option<&str>,
        work_start_limit: u64,
    ) -> Result<Connections, StoreError> {
        self.observe_need(ObservationNeed {
            target,
            snapshot,
            work_basis: snapshot,
            scope,
            not_before,
            operation_id,
            work_start_limit,
        })
    }

    fn observe_transition(
        &mut self,
        target: &str,
        (work_basis, snapshot): (&Snapshot, &Snapshot),
        scope: &RecoveryScope,
        not_before: u64,
        operation_id: &str,
        work_start_limit: u64,
    ) -> Result<Connections, StoreError> {
        if work_basis.generation != snapshot.generation
            || work_basis.invariant_digest != snapshot.invariant_digest
            || work_basis.version >= snapshot.version
            || work_basis.required != Some(true)
            || snapshot.required != Some(false)
        {
            return Err(StoreError::Unresolved);
        }
        self.observe_need(ObservationNeed {
            target,
            snapshot,
            work_basis,
            scope,
            not_before,
            operation_id: Some(operation_id),
            work_start_limit,
        })
    }
}

impl<L: EvidenceLedger, A: EvidenceArchive, C: EvidenceClock, F>
    RegisteredConnectionObserver<'_, L, A, C, F>
where
    F: FnMut(ObservationNeed<'_>) -> Result<WorkPlan, AdmissionError>,
{
    fn observe_need(&mut self, need: ObservationNeed<'_>) -> Result<Connections, StoreError> {
        let ObservationNeed {
            target,
            snapshot,
            work_basis,
            scope,
            not_before,
            operation_id,
            work_start_limit,
        } = need;
        let plan = (self.refresh)(need).map_err(|_| StoreError::Unresolved)?;
        if plan.target_native_id != target
            || plan.target_generation != snapshot.generation
            || (plan.settings_digest != settings_digest(snapshot)
                && plan.settings_digest != settings_digest(work_basis))
            || scope.workload_digest.as_deref() != Some(plan.workload_digest.as_str())
            || plan.app_source != scope.app_source
            || plan.recovery_source != scope.recovery_source
            || plan.started_at > work_start_limit
            || plan.finished_at < not_before
            || (work_basis != snapshot && plan.finished_at <= not_before)
            || operation_id.is_some_and(|id| id != plan.operation_id)
        {
            return Err(StoreError::Unresolved);
        }
        let report = evaluate(
            self.ledger,
            self.archive,
            self.change,
            &plan,
            &self.pinned_configs,
            self.clock.now(),
        )
        .map_err(|_| StoreError::Unresolved)?;
        Ok(Connections {
            target: target.into(),
            snapshot: snapshot.clone(),
            app_source: scope.app_source.clone(),
            recovery_source: scope.recovery_source.clone(),
            observed_at: report.observed_at,
            valid_until: report.valid_until,
            evidence_refs: report.admission_ids,
            work_started_at: plan.started_at,
            work_finished_at: plan.finished_at,
            app_processing_ok: report.work.verdict == WorkVerdict::Pass,
            app_new_connection_ok: report.app_new_connection == WorkVerdict::Pass,
            recovery_new_connection_ok: report.recovery_new_connection == WorkVerdict::Pass,
        })
    }
}

#[cfg(test)]
pub(super) fn test_runtime_work<L: EvidenceLedger, A: EvidenceArchive>(
    ledger: &mut L,
    archive: &A,
    change: &PreparedChange,
    plan: &WorkPlan,
    configs: &BTreeMap<String, Vec<u8>>,
    now: u64,
) -> WorkReport {
    let loaded = load(
        ledger,
        archive,
        change,
        plan,
        &plan.runtime_requests[0],
        now,
    )
    .unwrap();
    let admitted = admitted_work(&loaded, plan, configs, now).unwrap();
    evaluate_work(plan, &admitted.samples)
}
#[cfg(test)]
mod tests;

pub(crate) fn evaluate_with_confirmed_failure<L: EvidenceLedger, A: EvidenceArchive>(
    ledger: &mut L,
    archive: &A,
    change: &PreparedChange,
    plan: &WorkPlan,
    configs: &BTreeMap<String, Vec<u8>>,
    now: u64,
) -> Result<SourceWorkReport, AdmissionError> {
    evaluate(ledger, archive, change, plan, configs, now).or_else(|error| {
        admitted_normal_failure(ledger, archive, change, plan, configs, now).ok_or(error)
    })
}

/// Product status is computed from current admitted evidence, never the C3-A
/// synthetic comparison verdict or serialized work reports.
#[derive(Debug, serde::Serialize)]
pub struct ProductReport {
    pub verdict: WorkVerdict,
    pub work: SourceWorkReport,
    pub protection: crate::core::state_v2::StateReportV2,
    pub direct_effect_ids: Vec<String>,
    pub application_acceptance_complete: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protection_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub work_error: Option<String>,
}
pub fn evaluate_product<L: EvidenceLedger, A: EvidenceArchive>(
    ledger: &mut L,
    archive: &A,
    change: &PreparedChange,
    plan: &WorkPlan,
    configs: &BTreeMap<String, Vec<u8>>,
    now: u64,
) -> Result<ProductReport, AdmissionError> {
    let (work, work_error) = match evaluate(ledger, archive, change, plan, configs, now) {
        Ok(work) => (work, None),
        Err(error) => (
            admitted_normal_failure(ledger, archive, change, plan, configs, now).ok_or(error)?,
            Some(error.to_string()),
        ),
    };
    let protection = (|| {
        let ids = ledger.context_requests(&plan.operation_id)?;
        // An outstanding current request must not be hidden by older success.
        for id in &ids {
            let issued = ledger.issued(id)?;
            if issued.request.operation_id != plan.operation_id
                || issued.request.change_hash != change.change_hash
            {
                return Err(AdmissionError::ScopeMismatch);
            }
        }
        evaluate_admitted_change(ledger, archive, change, &ids, now)
    })();
    let mut report = match protection {
        Ok(protection) => assemble_product(work, protection, plan),
        Err(error) if work.verdict == WorkVerdict::Fail => {
            // The work failure was independently admitted. A missing protection
            // result can prevent Pass, but cannot undo that failure.
            let mut report = assemble_product(
                work,
                crate::core::state_v2::StateReportV2 {
                    schema_version: 2,
                    evaluated_at: now,
                    assessment: crate::core::state::StateAssessment::Unknown,
                    rows: vec![],
                    protection_evaluated: false,
                    all_required_effects_satisfied: false,
                    derived_controls: vec![],
                },
                plan,
            );
            report.protection_error = Some(error.to_string());
            report
        }
        Err(error) => return Err(error),
    };
    report.work_error = work_error;
    Ok(report)
}
fn assemble_product(
    work: SourceWorkReport,
    protection: crate::core::state_v2::StateReportV2,
    plan: &WorkPlan,
) -> ProductReport {
    use crate::core::state::StateAssessment;
    let direct = protection
        .rows
        .iter()
        .filter(|row| {
            row.desired.address.target.native_ref.native_id == plan.target_native_id
                && row.desired.address.source.source_id == plan.app_source
                && row.desired.address.route.kind == RouteKind::Direct
                && row.desired.address.effect == EffectKindV2::NewConnections
                && row.desired.expected == StateValue::Denied
        })
        .collect::<Vec<_>>();
    let direct_effect_ids = direct.iter().map(|row| row.desired.id.clone()).collect();
    let denied = !direct.is_empty()
        && direct.iter().all(|row| {
            row.assessment == StateAssessment::Satisfied && row.observed == StateValue::Denied
        });
    let bypass = direct.iter().any(|row| {
        row.observed == StateValue::Allowed
            && matches!(
                row.assessment,
                StateAssessment::NeedsAction | StateAssessment::FailedPartial
            )
    });
    let verdict = if work.verdict == WorkVerdict::Fail || bypass {
        WorkVerdict::Fail
    } else if work.verdict == WorkVerdict::Pass
        && denied
        && protection.all_required_effects_satisfied
    {
        WorkVerdict::Pass
    } else {
        WorkVerdict::Unknown
    };
    ProductReport {
        verdict,
        work,
        protection,
        direct_effect_ids,
        application_acceptance_complete: false,
        protection_error: None,
        work_error: None,
    }
}
