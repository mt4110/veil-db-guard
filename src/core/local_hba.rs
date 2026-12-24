//! Local-controller HBA facts are deliberately separate from GCE/AWS source trust.
//! Only the archive adapter can construct this input; wire verdicts cannot mint facts.
use super::{
    admission::{EvidenceAdmission, EvidenceArchiveRef},
    evidence::*,
    policy::*,
    source::{SourceBoundaryKind, SourceSnapshotRef},
    state::*,
    state_v2::{self, StateReportV2},
};
use serde::Serialize;

pub(crate) struct LocalHbaCapture {
    pub source_id: String,
    pub database: String,
    pub app_identity: String,
    pub recovery_identity: String,
    pub container_id: String,
    pub generation: String,
    pub digest: String,
    pub collector_build_digest: String,
    pub stopped: bool,
    pub boundary: SourceBoundaryKind,
    pub phases: Vec<LocalHbaPhase>,
    pub work: super::local_work::LocalWorkReport,
}
pub(crate) struct LocalHbaPhase {
    pub id: String,
    pub revision: String,
    pub started: u64,
    pub finished: u64,
    pub expected: StateValue,
    pub direct: StateValue,
    pub app: bool,
    pub recovery: bool,
}
#[derive(Debug, Serialize)]
pub(crate) struct LocalHbaReport {
    pub evaluation_contract: EvaluationContract,
    pub trust_contract: &'static str,
    pub scope: &'static str,
    pub verdict: &'static str,
    pub historical_verdict: &'static str,
    pub historical_phases: Vec<StateReportV2>,
    pub local_admissions: Vec<EvidenceAdmission>,
    pub current: StateReportV2,
    pub historical_work_continuity_confirmed: bool,
    pub historical_work: super::local_work::LocalWorkReport,
    pub current_reasons: Vec<&'static str>,
    pub stopped_at_archive_capture: bool,
    pub native_dispatch_available: bool,
}
const FACETS: [AssuranceFacet; 7] = [
    AssuranceFacet::Target,
    AssuranceFacet::Principal,
    AssuranceFacet::Source,
    AssuranceFacet::Route,
    AssuranceFacet::Transport,
    AssuranceFacet::Temporal,
    AssuranceFacet::Completeness,
];
pub(crate) fn state(
    c: &LocalHbaCapture,
    phase: &LocalHbaPhase,
    now: u64,
    current: bool,
) -> Result<(StateReportV2, EvidenceAdmission), StateError> {
    let target = TargetHandle {
        registration_id: c.source_id.clone(),
        native_ref: ResourceIdentity {
            native_id: c.container_id.clone(),
            generation_fingerprint: Some(c.generation.clone()),
        },
        placement: PlacementRef {
            kind: PlacementKind::SelfManaged,
            account_id: c.source_id.clone(),
            region: "local".into(),
        },
        engine_binding: EngineRef {
            family: EngineFamily::PostgreSql,
            version: "17".into(),
            database: c.database.clone(),
        },
        generation_assurance: GenerationAssurance::Confirmed,
    };
    let source = SourceSnapshotRef {
        source_id: c.source_id.clone(),
        registration_id: c.source_id.clone(),
        revision_digest: c.digest.clone(),
        boundary: c.boundary,
    };
    let mut claims = Vec::new();
    let mut desired = Vec::new();
    for (id, user, route, expected, observed) in [
        (
            "direct",
            c.app_identity.as_str(),
            "loopback-tcp",
            phase.expected,
            phase.direct,
        ),
        (
            "app",
            c.app_identity.as_str(),
            "local-unix",
            StateValue::Allowed,
            if phase.app {
                StateValue::Allowed
            } else {
                StateValue::Unknown
            },
        ),
        (
            "recovery",
            c.recovery_identity.as_str(),
            "local-unix",
            StateValue::Allowed,
            if phase.recovery {
                StateValue::Allowed
            } else {
                StateValue::Unknown
            },
        ),
    ] {
        let address = EffectAddress {
            target_id: "local-postgres".into(),
            target: target.clone(),
            grant_id: id.into(),
            subject_id: user.into(),
            db_identity: user.into(),
            source: source.clone(),
            route: StateRoute {
                id: route.into(),
                kind: RouteKind::Direct,
            },
            effect: EffectKindV2::NewConnections,
        };
        desired.push(RequiredEffectV2 {
            backend_tls_trust: None,
            id: id.into(),
            policy_revision_hash: phase.revision.clone(),
            address: address.clone(),
            expected,
            accepted_denial_layers: vec![],
            required_assurance: FACETS.to_vec(),
        });
        let denied = observed == StateValue::Denied;
        let mut claim = ObservationClaim {
            runtime_capture: None,
            postgres_login_failure: None,
            login_catalog: vec![],
            id: id.into(),
            case_id: id.into(),
            policy_revision_hash: phase.revision.clone(),
            address,
            started_at: phase.started,
            finished_at: phase.finished,
            observed,
            layer: if denied {
                StateLayer::RouteEnforcement
            } else {
                StateLayer::Authentication
            },
            denial_cause: denied.then_some(DenialCause::RouteBlocked),
            connection: None,
            controls: vec![],
            transport: vec![],
            sql_context: None,
            evidence_refs: vec![c.digest.clone()],
            permission_inventory: None,
        };
        if denied {
            // Config receipt + exact native HBA error corroborate the probe. This is
            // one trusted controller's capture, not an independent network observer.
            let mut decision = claim.clone();
            decision.id = "hba-decision".into();
            claim.controls.push(ControlReference {
                bundle_digest: None,
                claim_id: decision.id.clone(),
                purpose: ControlPurpose::NativeBoundaryDecision,
            });
            claim.controls.push(ControlReference {
                bundle_digest: None,
                claim_id: "app".into(),
                purpose: ControlPurpose::TargetHealth,
            });
            claims.push(decision);
        }
        claims.push(claim);
    }
    let verified = Assurance::Verified {
        evidence_refs: vec![c.digest.clone()],
    };
    let coverage = AssuranceCoverage {
        target: verified.clone(),
        principal: verified.clone(),
        source: verified.clone(),
        route: verified.clone(),
        transport: verified.clone(),
        temporal: verified.clone(),
        completeness: verified,
    };
    let assurances: Vec<_> = claims
        .iter()
        .map(|claim| ClaimAssurance {
            claim_id: claim.id.clone(),
            coverage: coverage.clone(),
        })
        .collect();
    let admission = EvidenceAdmission {
        schema_version: 1,
        id: phase.id.clone(),
        request_digest: c.digest.clone(),
        bundle_digest: c.digest.clone(),
        policy_revision_hash: phase.revision.clone(),
        change_hash: phase.revision.clone(),
        operation_id: phase.id.clone(),
        source_snapshot_digest: c.digest.clone(),
        source_trust_epoch: 1,
        collector_build_id: c.collector_build_digest.clone(),
        verifier_build_id: crate::BUILD_ID.into(),
        evaluation_contract: EvaluationContract::LocalControllerHbaV2,
        verification_recipe: "local-controller-hba-archive-v1".into(),
        source_evidence_refs: vec![c.digest.clone()],
        accepted_at: phase.finished,
        valid_until: phase.started.saturating_add(60),
        capture_started_at: phase.started,
        capture_finished_at: phase.finished,
        assurances: assurances.clone(),
        archive: EvidenceArchiveRef {
            run_id: phase.id.clone(),
            manifest_digest: c.digest.clone(),
            bundle_digest: c.digest.clone(),
            request_digest: c.digest.clone(),
        },
    };
    let facts = VerifiedObservationFacts::admitted(
        c.digest.clone(),
        c.digest.clone(),
        phase.id.clone(),
        claims,
        assurances,
        admission.clone(),
    );
    let report = state_v2::evaluate_state_v2(&StateEvaluationInputV2 {
        contract: EvaluationContract::LocalControllerHbaV2,
        now,
        max_age_seconds: 60,
        desired,
        evidence: if current && c.stopped {
            vec![]
        } else {
            vec![facts]
        },
        permission_removals: vec![],
    })?;
    Ok((report, admission))
}
pub(crate) fn evaluate(c: LocalHbaCapture, now: u64) -> Result<LocalHbaReport, StateError> {
    let historical: Vec<_> = c
        .phases
        .iter()
        .map(|p| state(&c, p, p.finished, false))
        .collect::<Result<Vec<_>, _>>()?;
    let (historical_phases, local_admissions): (Vec<_>, Vec<_>) = historical.into_iter().unzip();
    let last = c.phases.last().ok_or(StateError::Invalid)?;
    let current = state(&c, last, now, true)?.0;
    let verdict = |report: &StateReportV2| {
        if c.work.verdict == super::c3_work::WorkVerdict::Fail
            || report
                .rows
                .iter()
                .any(|r| r.assessment == StateAssessment::NeedsAction)
        {
            "Fail"
        } else if report.all_required_effects_satisfied
            && c.work.verdict == super::c3_work::WorkVerdict::Pass
        {
            "Pass"
        } else {
            "Unknown"
        }
    };
    let historical_verdict = if historical_phases.iter().any(|r| verdict(r) == "Fail") {
        "Fail"
    } else if historical_phases.iter().all(|r| verdict(r) == "Pass") {
        "Pass"
    } else {
        "Unknown"
    };
    Ok(LocalHbaReport {
        evaluation_contract: EvaluationContract::LocalControllerHbaV2,
        trust_contract: "local-controller-hba-archive-v1",
        scope: "isolated PostgreSQL: Unix application/recovery and loopback TCP HBA; no TLS/IAM assertion",
        verdict: if c.stopped || now < last.finished || now >= last.started.saturating_add(60) {
            "Unknown"
        } else if verdict(&current) == "Pass" {
            historical_verdict
        } else {
            verdict(&current)
        },
        historical_verdict,
        historical_phases,
        local_admissions,
        historical_work_continuity_confirmed: c.work.verdict == super::c3_work::WorkVerdict::Pass,
        current_reasons: if c.stopped {
            vec!["target_stopped"]
        } else if now < last.finished {
            vec!["capture_not_finished"]
        } else if now >= last.started.saturating_add(60) {
            vec!["stale_evidence"]
        } else if c.work.verdict == super::c3_work::WorkVerdict::Fail {
            vec!["confirmed_work_failure"]
        } else if c.work.verdict == super::c3_work::WorkVerdict::Unknown {
            vec!["work_observation_incomplete"]
        } else if !current.all_required_effects_satisfied {
            vec!["current_effects_not_satisfied"]
        } else {
            vec![]
        },
        historical_work: c.work,
        current,
        stopped_at_archive_capture: c.stopped,
        native_dispatch_available: false,
    })
}
