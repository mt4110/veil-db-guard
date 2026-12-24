//! SQLite/archive and native verifier composition with local host/DB fixtures.
use super::*;
use crate::{
    adapters::{
        capabilities_for_policy,
        evidence::RunEvidenceArchive,
        source::{
            gce_host::*,
            runtime_unix,
            runtime_witness::{RuntimeWitnessPolicy, RuntimeWitnessReplacement, sign_statement},
        },
    },
    core::{
        approval,
        change::{OperationLimits, prepare_change},
        operation::BeginRequest,
        plan::build_plan,
        policy::*,
        ports::EvidenceClock,
        runtime_binding::RuntimeCaptureContext,
        runtime_cutover::*,
        source::*,
        state_v2::desired_for_change_v2,
    },
    evidence_store::{EvidenceStore, ObservationRequestSpec},
    operation_store::OperationStore,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use ring::signature::{Ed25519KeyPair, KeyPair};
struct Clock;
impl EvidenceClock for Clock {
    fn now(&self) -> u64 {
        115
    }
}
struct Lab {
    dir: tempfile::TempDir,
    ledger: EvidenceStore,
    archive: RunEvidenceArchive,
    change: PreparedChange,
    plan: WorkPlan,
    configs: BTreeMap<String, Vec<u8>>,
    app_snapshot: SourceRegistrationSnapshot,
    current: Snapshot,
}
impl Lab {
    fn new(outcome: WorkOutcome, omit: bool) -> Self {
        Self::with_replacement(outcome, omit, None)
    }

    fn with_replacement(
        outcome: WorkOutcome,
        omit: bool,
        replacement: Option<RuntimeWitnessReplacement>,
    ) -> Self {
        let (fixture, mut config) = crate::adapters::source::testsupport::fixture();
        let mut snapshot = fixture.snapshot.gce().unwrap().clone();
        let (selection, wire) = runtime_unix::fixture_separate_users();
        let kernel = runtime_unix::validate_wire(&wire, &selection).unwrap();
        let peer = kernel.peer_observation();
        let connector_key = Ed25519KeyPair::from_seed_unchecked(&[1; 32]).unwrap();
        let pool_key = Ed25519KeyPair::from_seed_unchecked(&[2; 32]).unwrap();
        let witnesses = RuntimeWitnessPolicy {
            connector_key: STANDARD.encode(connector_key.public_key().as_ref()),
            pool_key: STANDARD.encode(pool_key.public_key().as_ref()),
            bundle_digest: "1".repeat(64),
            previous_generation: 1,
            active_generation: 2,
            credential_binding_digest: "2".repeat(64),
            not_before: 101,
            replacement,
        };
        config.schema_version = 2;
        config.postgres = Some(crate::adapters::source::postgres::PostgresCollectorConfig {
            proxy_sha256: "f".repeat(64),
            collect_connect_denial_audit: false,
            collect_iam_inventory: false,
            c3_public_connector: None,
        });
        config.runtime_unix.push(RuntimeUnixBinding {
            target_id: "billing-db".into(),
            grant_id: "billing-access".into(),
            subject_id: "billing-app".into(),
            route_id: "app-connector".into(),
            selection,
            witnesses: Some(witnesses.clone()),
        });
        let (_, pgcase, _) = crate::adapters::source::postgres::tests::sample();
        let generation = pgcase
            .address
            .target
            .native_ref
            .generation_fingerprint
            .clone()
            .unwrap();
        config.endpoints[0].generation_digest = generation.clone();
        let config_bytes = serde_json::to_vec(&config).unwrap();
        snapshot.collector_config_digest = crate::config::hash_bytes(&config_bytes);
        let mut recovery = snapshot.clone();
        recovery.registration_id = "recovery-source-registration".into();
        recovery.native_identity.instance_id = "9876543211".into();
        recovery.native_identity.service_account =
            "recovery@vdg-example-000000.iam.gserviceaccount.com".into();
        recovery.native_identity.service_account_id = "123456789012345678902".into();
        recovery.credential_reference = "recovery-native-identity".into();
        let mut recovery_config = config.clone();
        recovery_config.registration_id = recovery.registration_id.clone();
        recovery_config.runtime_unix.clear();
        recovery.collector_config_digest =
            crate::config::hash_bytes(&serde_json::to_vec(&recovery_config).unwrap());
        let mut policy =
            parse_policy(include_str!("../../../../examples/core-policy-v2.yaml")).unwrap();
        policy.targets[0].resource.generation_fingerprint = Some(generation.clone());
        for (i, s) in policy.subjects.iter_mut().enumerate() {
            s.identity.immutable_id = Some(if i == 0 {
                snapshot.native_identity.service_account_id.clone()
            } else {
                recovery.native_identity.service_account_id.clone()
            });
            s.identity.credential_source.kind = CredentialSourceKind::WorkloadIdentity;
        }
        policy.source_bindings[0].revision_digest = snapshot.revision_digest().unwrap();
        policy.source_bindings[1].revision_digest = recovery.revision_digest().unwrap();
        let native = build_plan(
            &policy,
            capabilities_for_policy(&policy).unwrap(),
            vec![],
            100,
        )
        .unwrap();
        let change =
            prepare_change(&policy, &native, &[], None, OperationLimits::default()).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ledger.sqlite");
        let mut operations = OperationStore::open(&path).unwrap();
        operations.register_change(&change).unwrap();
        let grant =
            approval::issue(&change, "parent-round", "operator", "runner", 300, 400, 100).unwrap();
        operations.register_approval(&change, &grant).unwrap();
        operations
            .begin(&BeginRequest {
                request_id: "request-round".into(),
                operation_id: "round".into(),
                change_hash: change.change_hash.clone(),
                approval_id: grant.id,
                expected_desired_head: None,
                execution_identity: "runner".into(),
                now: 100,
            })
            .unwrap();
        drop(operations);
        let mut ledger = EvidenceStore::open(&path).unwrap();
        ledger.register_source(&snapshot, None).unwrap();
        ledger.register_source(&recovery, None).unwrap();
        let current = Snapshot {
            generation: generation.clone(),
            invariant_digest: "b".repeat(64),
            version: 2,
            required: Some(true),
        };
        let plan = WorkPlan {
            operation_id: "round".into(),
            change_hash: change.change_hash.clone(),
            target_native_id: policy.targets[0].resource.native_id.clone(),
            target_generation: generation,
            settings_digest: settings_digest(&current),
            app_source: "billing-runtime".into(),
            recovery_source: "recovery-runtime".into(),
            workload_digest: "e".repeat(64),
            started_at: 111,
            finished_at: 115,
            max_gap_seconds: 5,
            slots: vec![
                WorkSlot {
                    id: "first".into(),
                    not_before: 111,
                    deadline: 112,
                },
                WorkSlot {
                    id: "second".into(),
                    not_before: 113,
                    deadline: 115,
                },
            ],
            runtime_requests: vec!["runtime".into()],
            app_connection_request: "app-new".into(),
            recovery_connection_request: "recovery-new".into(),
        };
        let archive_path = dir.path().join("archive");
        std::fs::create_dir(&archive_path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&archive_path, std::fs::Permissions::from_mode(0o700))
                .unwrap();
        }
        let mut archive = RunEvidenceArchive::open(&archive_path).unwrap();
        let desired = desired_for_change_v2(&policy, None, &[], 100).unwrap();
        for (id, source, kind, effect, purpose, route) in [
            (
                "runtime",
                "billing-runtime",
                FixedObservationCase::RuntimeBinding,
                EffectKindV2::RuntimeBinding,
                SourcePurpose::Application,
                "app-connector",
            ),
            (
                "app-new",
                "billing-runtime",
                FixedObservationCase::NewConnection,
                EffectKindV2::NewConnections,
                SourcePurpose::Application,
                "app-connector",
            ),
            (
                "recovery-new",
                "recovery-runtime",
                FixedObservationCase::TargetHealth,
                EffectKindV2::NewConnections,
                SourcePurpose::Recovery,
                "recovery-connector",
            ),
        ] {
            let address = desired
                .iter()
                .find(|d| {
                    d.address.source.source_id == source
                        && d.address.effect == effect
                        && d.address.route.id == route
                })
                .unwrap()
                .address
                .clone();
            let case = RequestedCase {
                backend_tls_trust: None,
                login_catalog_targets: vec![],
                mysql_account_host: None,
                id: id.into(),
                kind,
                address,
                purpose,
                endpoint: "db.example.invalid".into(),
                port: 5432,
                address_family: AddressFamily::Ipv4,
            };
            let issued = ledger
                .issue_request(
                    &ObservationRequestSpec {
                        request_id: id.into(),
                        operation_id: "round".into(),
                        source_id: source.into(),
                        ttl_seconds: 120,
                        cases: vec![case.clone()],
                    },
                    100,
                )
                .unwrap_or_else(|e| panic!("issue {id}: {e:?}"));
            let capture = if id == "runtime" {
                let (digest, previous_generation, active_generation) = match &witnesses.replacement
                {
                    Some(pin) => (
                        &pin.bundle_digest,
                        witnesses.active_generation,
                        pin.active_generation,
                    ),
                    None => (
                        &witnesses.bundle_digest,
                        witnesses.previous_generation,
                        witnesses.active_generation,
                    ),
                };
                let context = RuntimeCaptureContext::for_case(&issued, &case).unwrap();
                let session = PostgresSessionIdentity {
                    database: "billing".into(),
                    session_user: case.address.db_identity.clone(),
                    backend_pid: 123,
                    backend_started_at_micros: 106_000_000,
                };
                let switch = PoolSwitchLink {
                    previous_generation,
                    active_generation,
                    checkout_sequence: 1,
                    switched_at: 107,
                    checked_out_at: 108,
                };
                let candidate = RuntimeCutoverCandidate {
                    context: context.clone(),
                    bundle_digest: digest.clone(),
                    app: AppSessionLink {
                        process: peer.application.process.clone(),
                        socket_fd: peer.application.socket_fd,
                        socket_inode: peer.application.socket_inode,
                        session: session.clone(),
                    },
                    switch: switch.clone(),
                };
                let connector = sign_statement(
                    &connector_key,
                    b"veil-db-guard/k11/connector/v1\0",
                    &context,
                    109,
                    140,
                    &NativePostgresSessionObservation {
                        connector: peer.connector.clone(),
                        session,
                        current_user: case.address.db_identity.clone(),
                        tls_peer_native_id: plan.target_native_id.clone(),
                        tls_peer_target_generation: plan.target_generation.clone(),
                        tls_peer_certificate_digest: "3".repeat(64),
                        native_iam_principal: snapshot.native_identity.service_account.clone(),
                        credential_binding_digest: witnesses.credential_binding_digest.clone(),
                    },
                )
                .unwrap();
                let pool = sign_statement(
                    &pool_key,
                    b"veil-db-guard/k11/pool/v1\0",
                    &context,
                    109,
                    140,
                    &NativePoolUseObservation {
                        application: peer.application.clone(),
                        bundle_digest: digest.clone(),
                        switch,
                    },
                )
                .unwrap();
                let mut work = vec![];
                for (index, slot) in plan.slots.iter().enumerate() {
                    if omit && index == 1 {
                        continue;
                    }
                    work.push(
                        sign_statement(
                            &pool_key,
                            WORK_DOMAIN,
                            &context,
                            115,
                            140,
                            &WorkObservation {
                                plan_digest: plan.digest(),
                                candidate: candidate.clone(),
                                attempt: WorkAttempt {
                                    id: slot.id.clone(),
                                    started_at: slot.not_before,
                                    finished_at: slot.deadline,
                                    outcome,
                                },
                            },
                        )
                        .unwrap(),
                    );
                }
                let bytes=serde_json::to_vec(&serde_json::json!({"candidate":candidate,"connector":connector,"pool":pool,"work":work})).unwrap();
                test_corroborate_runtime_capture(
                    &issued,
                    &config_bytes,
                    &kernel,
                    &bytes,
                    CaptureWindow {
                        sent_at: 110,
                        received_at: 115,
                        elapsed_millis: 5000,
                    },
                    116,
                )
                .unwrap()
            } else {
                test_capture_postgres(
                    &issued,
                    if source == "billing-runtime" {
                        &config
                    } else {
                        &recovery_config
                    },
                )
            };
            test_admit_capture(&mut ledger, &mut archive, &issued, capture, 115);
        }
        let configs = BTreeMap::from([(snapshot.registration_id.clone(), config_bytes)]);
        Self {
            dir,
            ledger,
            archive,
            change,
            plan,
            configs,
            app_snapshot: snapshot,
            current,
        }
    }
    fn report(&mut self) -> Result<SourceWorkReport, AdmissionError> {
        evaluate(
            &mut self.ledger,
            &self.archive,
            &self.change,
            &self.plan,
            &self.configs,
            115,
        )
    }
}
#[test]
fn admitted_source_work_and_connections_feed_the_recovery_observer() {
    let mut lab = Lab::new(WorkOutcome::Succeeded, false);
    assert_eq!(
        test_runtime_work(
            &mut lab.ledger,
            &lab.archive,
            &lab.change,
            &lab.plan,
            &lab.configs,
            115
        )
        .verdict,
        WorkVerdict::Pass
    );
    let report = lab.report().unwrap();
    assert_eq!(report.verdict, WorkVerdict::Pass);
    assert_eq!(report.admission_ids.len(), 3);
    let plan = lab.plan.clone();
    let mut observer = RegisteredConnectionObserver {
        ledger: &mut lab.ledger,
        archive: &lab.archive,
        change: &lab.change,
        pinned_configs: lab.configs.clone(),
        clock: Clock,
        refresh: move |_: ObservationNeed<'_>| Ok(plan.clone()),
    };
    let scope = RecoveryScope {
        app_source: "billing-runtime".into(),
        recovery_source: "recovery-runtime".into(),
        workload_digest: Some(lab.plan.workload_digest.clone()),
        exposure_summary: "Dedicated lab".into(),
        non_production: true,
        exclusive_window_until: 140,
    };
    let facts = observer
        .observe(
            &lab.plan.target_native_id,
            &lab.current,
            &scope,
            115,
            Some("round"),
            115,
        )
        .unwrap();
    assert!(
        facts.app_processing_ok && facts.app_new_connection_ok && facts.recovery_new_connection_ok
    );
    assert_eq!(facts.evidence_refs.len(), 3);
    let mut other = lab.current.clone();
    other.version += 1;
    assert!(
        observer
            .observe(
                &lab.plan.target_native_id,
                &other,
                &scope,
                115,
                Some("round"),
                115,
            )
            .is_err()
    );
    assert!(
        observer
            .observe(
                &lab.plan.target_native_id,
                &lab.current,
                &scope,
                115,
                Some("other-operation"),
                115,
            )
            .is_err()
    );
}
#[test]
fn replacement_work_reloads_with_one_exact_candidate_for_all_slots() {
    let pin = RuntimeWitnessReplacement {
        request_id: "runtime".into(),
        bundle_digest: "4".repeat(64),
        active_generation: 3,
    };
    let mut lab = Lab::with_replacement(WorkOutcome::Succeeded, false, Some(pin.clone()));
    let report = lab.report().unwrap();
    assert_eq!(report.verdict, WorkVerdict::Pass);
    let [candidate] = report.runtime_candidates.as_slice() else {
        panic!("expected one candidate from two work slots");
    };
    assert_eq!(candidate.bundle_digest, pin.bundle_digest);
    assert_eq!(candidate.switch.previous_generation, 2);
    assert_eq!(candidate.switch.active_generation, pin.active_generation);
}

#[test]
fn incomplete_timeout_and_failure_work_are_distinct() {
    for (outcome, omit, expected) in [
        (WorkOutcome::Succeeded, true, WorkVerdict::Unknown),
        (WorkOutcome::TimedOut, false, WorkVerdict::Unknown),
        (WorkOutcome::Failed, false, WorkVerdict::Fail),
    ] {
        let mut lab = Lab::new(outcome, omit);
        assert_eq!(lab.report().unwrap().verdict, expected);
    }
}
#[test]
fn registry_revocation_expiry_and_wrong_archive_cannot_reuse_success() {
    let mut lab = Lab::new(WorkOutcome::Succeeded, false);
    assert_eq!(lab.report().unwrap().verdict, WorkVerdict::Pass);
    assert!(
        evaluate(
            &mut lab.ledger,
            &lab.archive,
            &lab.change,
            &lab.plan,
            &lab.configs,
            141
        )
        .is_err()
    );
    let mut updated = lab.app_snapshot.clone();
    updated.trust_epoch += 1;
    lab.ledger
        .register_source(&updated, Some(&lab.app_snapshot.revision_digest().unwrap()))
        .unwrap();
    assert!(lab.report().is_err());
    let path = lab.dir.path().join("ledger.sqlite");
    let mut reopened = EvidenceStore::open_existing(&path).unwrap();
    assert!(
        evaluate(
            &mut reopened,
            &lab.archive,
            &lab.change,
            &lab.plan,
            &lab.configs,
            115
        )
        .is_err()
    );
}

#[test]
fn registered_admissions_authorize_one_recovery_but_never_reuse_prechange_connections() {
    use crate::operation_store::connector_change::*;
    struct Native {
        snapshot: Snapshot,
        writes: usize,
    }
    impl Provider for Native {
        fn read(&mut self, _: &str) -> Result<Snapshot, StoreError> {
            Ok(self.snapshot.clone())
        }
        fn compare_and_set(&mut self, _: &str, before: &Snapshot, required: bool) -> WriteResult {
            assert_eq!(before, &self.snapshot);
            self.writes += 1;
            self.snapshot.version += 1;
            self.snapshot.required = Some(required);
            WriteResult::Accepted {
                operation_id: format!("native-{}", self.writes),
            }
        }
        fn query(&mut self, _: &str, _: &str) -> Result<ProviderResult, StoreError> {
            Ok(ProviderResult::Unattributed)
        }
        fn terminal_status(&mut self, _: &str, _: &str) -> Result<TerminalStatus, StoreError> {
            Ok(TerminalStatus::Succeeded)
        }
        fn ensure_idle(&mut self, _: &str) -> Result<(), StoreError> {
            Ok(())
        }
    }
    let mut lab = Lab::new(WorkOutcome::Succeeded, false);
    let mut store = OperationStore::open_existing(&lab.dir.path().join("ledger.sqlite")).unwrap();
    let grant = approval::issue(
        &lab.change,
        "parent-close",
        "operator",
        "runner",
        300,
        400,
        100,
    )
    .unwrap();
    store.register_approval(&lab.change, &grant).unwrap();
    store
        .begin(&BeginRequest {
            request_id: "close-request".into(),
            operation_id: "close-parent".into(),
            change_hash: lab.change.change_hash.clone(),
            approval_id: grant.id,
            expected_desired_head: Some(lab.change.plan.policy_revision_hash.clone()),
            execution_identity: "runner".into(),
            now: 100,
        })
        .unwrap();
    let mut before = lab.current.clone();
    before.version = 1;
    before.required = Some(false);
    let close = Change {
        id: "close".into(),
        target: lab.plan.target_native_id.clone(),
        before: before.clone(),
        action: Action::Close,
    };
    let mut provider = Native {
        snapshot: before,
        writes: 0,
    };
    let lease = store
        .acquire_leases("close-parent", "worker", 100, 120)
        .unwrap();
    let approved = store
        .issue_connector_approval(&close, "close-parent", "runner", 100, 120)
        .unwrap();
    store
        .dispatch_fenced_connector_change(
            &close,
            &approved,
            &CliFence {
                operation_id: "close-parent",
                execution_identity: "runner",
                lease: &lease,
            },
            &mut || 100,
            &mut provider,
        )
        .unwrap();
    let original = store
        .resume_connector_change("close", &mut provider)
        .unwrap();
    store.release_leases(&lease).unwrap();
    let plan = lab.plan.clone();
    let mut observer = RegisteredConnectionObserver {
        ledger: &mut lab.ledger,
        archive: &lab.archive,
        change: &lab.change,
        pinned_configs: lab.configs.clone(),
        clock: Clock,
        refresh: move |_: ObservationNeed<'_>| Ok(plan.clone()),
    };
    let scope = RecoveryScope {
        app_source: "billing-runtime".into(),
        recovery_source: "recovery-runtime".into(),
        workload_digest: Some(lab.plan.workload_digest.clone()),
        exposure_summary: "Dedicated lab".into(),
        non_production: true,
        exclusive_window_until: 140,
    };
    let recovery = store
        .prepare_observed_recovery(
            Change {
                id: "recover".into(),
                target: close.target,
                before: lab.current,
                action: Action::Restore {
                    close_id: "close".into(),
                },
            },
            scope,
            &mut || 115,
            &mut provider,
            &mut observer,
        )
        .unwrap();
    let grant = store
        .issue_observed_recovery_approval(&recovery, "round", "runner", 115, 30)
        .unwrap();
    let lease = store.acquire_leases("round", "worker", 115, 30).unwrap();
    let record = store
        .dispatch_observed_recovery(
            &recovery,
            &grant,
            &CliFence {
                operation_id: "round",
                execution_identity: "runner",
                lease: &lease,
            },
            &mut || 115,
            &mut provider,
            &mut observer,
        )
        .unwrap();
    assert_eq!(
        record.preflight.as_ref().unwrap().connections["evidence_refs"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
    // The after-change snapshot differs. Old successful connections cannot complete recovery.
    assert_eq!(
        store.resume_observed_recovery("recover", &mut provider, &mut observer, &mut || 115),
        Err(StoreError::Unresolved)
    );
    assert_eq!(
        store
            .resume_connector_change("close", &mut provider)
            .unwrap(),
        original
    );
    assert_eq!(provider.writes, 2);
}

#[test]
fn archived_work_tampering_and_missing_connection_admission_stay_unknown() {
    let mut lab = Lab::new(WorkOutcome::Succeeded, false);
    let mut missing = lab.plan.clone();
    missing.recovery_connection_request = "not-admitted".into();
    assert!(
        evaluate(
            &mut lab.ledger,
            &lab.archive,
            &lab.change,
            &missing,
            &lab.configs,
            115
        )
        .is_err()
    );
    let issued = lab.ledger.issued("runtime").unwrap();
    let receipt = lab.ledger.admission("runtime").unwrap();
    let (_, payloads) = lab.archive.read(&issued, &receipt.archive).unwrap();
    let payload = payloads.iter().find(|p| p.id == "c3-work-0").unwrap();
    let file = lab
        .dir
        .path()
        .join("archive")
        .join(&receipt.archive.run_id)
        .join("evidence-artifacts.json");
    let mut artifacts: Vec<EvidencePayload> =
        serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    let stored = artifacts.iter_mut().find(|p| p.id == payload.id).unwrap();
    stored.bytes = b"tampered".to_vec();
    std::fs::write(file, serde_json::to_vec(&artifacts).unwrap()).unwrap();
    assert!(lab.report().is_err());
}

#[test]
fn a_newer_pending_connection_request_prevents_falling_back_to_older_success() {
    let mut lab = Lab::new(WorkOutcome::Succeeded, false);
    assert_eq!(lab.report().unwrap().verdict, WorkVerdict::Pass);
    let issued = lab.ledger.issued(&lab.plan.app_connection_request).unwrap();
    lab.ledger
        .issue_request(
            &ObservationRequestSpec {
                request_id: "app-newer-pending".into(),
                operation_id: lab.plan.operation_id.clone(),
                source_id: lab.plan.app_source.clone(),
                ttl_seconds: 120,
                cases: issued.request.cases,
            },
            101,
        )
        .unwrap();
    assert!(lab.report().is_err());
}

#[test]
fn healthy_work_without_direct_denial_never_becomes_product_pass() {
    let mut lab = Lab::new(WorkOutcome::Succeeded, false);
    let report = evaluate_product(
        &mut lab.ledger,
        &lab.archive,
        &lab.change,
        &lab.plan,
        &lab.configs,
        115,
    )
    .unwrap();
    assert_eq!(report.work.verdict, WorkVerdict::Pass);
    assert_eq!(report.verdict, WorkVerdict::Unknown);
    assert!(!report.direct_effect_ids.is_empty());
    assert!(!report.application_acceptance_complete);
    assert!(!report.protection.all_required_effects_satisfied);
}

#[test]
fn product_status_requires_denial_and_all_policy_effects_and_preserves_failure() {
    use crate::core::state::StateAssessment;
    let mut lab = Lab::new(WorkOutcome::Succeeded, false);
    let base = evaluate_product(
        &mut lab.ledger,
        &lab.archive,
        &lab.change,
        &lab.plan,
        &lab.configs,
        115,
    )
    .unwrap();
    // Assembly-only cases model the common evaluator's output, not native proof.
    let mut state = base.protection.clone();
    for row in &mut state.rows {
        row.assessment = StateAssessment::Satisfied;
        row.observed = row.desired.expected;
    }
    state.all_required_effects_satisfied = true;
    assert_eq!(
        assemble_product(base.work.clone(), state.clone(), &lab.plan).verdict,
        WorkVerdict::Pass
    );
    let direct = state
        .rows
        .iter_mut()
        .find(|r| {
            r.desired.address.route.kind == RouteKind::Direct
                && r.desired.address.effect == EffectKindV2::NewConnections
        })
        .unwrap();
    direct.observed = StateValue::Allowed;
    direct.assessment = StateAssessment::NeedsAction;
    assert_eq!(
        assemble_product(base.work.clone(), state.clone(), &lab.plan).verdict,
        WorkVerdict::Fail
    );
    let direct = state
        .rows
        .iter_mut()
        .find(|r| {
            r.desired.address.route.kind == RouteKind::Direct
                && r.desired.address.effect == EffectKindV2::NewConnections
        })
        .unwrap();
    direct.observed = StateValue::Unknown;
    direct.assessment = StateAssessment::Unknown;
    assert_eq!(
        assemble_product(base.work.clone(), state, &lab.plan).verdict,
        WorkVerdict::Unknown
    );
    let mut failed = base.work;
    failed.verdict = WorkVerdict::Fail;
    assert_eq!(
        assemble_product(failed, base.protection, &lab.plan).verdict,
        WorkVerdict::Fail
    );
}

#[test]
fn missing_product_evidence_cannot_erase_admitted_normal_work_failure() {
    let mut lab = Lab::new(WorkOutcome::Failed, false);
    let issued = lab.ledger.issued("runtime").unwrap();
    lab.ledger
        .issue_request(
            &ObservationRequestSpec {
                request_id: "pending-runtime".into(),
                operation_id: lab.plan.operation_id.clone(),
                source_id: lab.plan.app_source.clone(),
                ttl_seconds: 120,
                cases: issued.request.cases,
            },
            101,
        )
        .unwrap();
    assert_eq!(lab.report().unwrap().work.verdict, WorkVerdict::Fail);
    let report = evaluate_product(
        &mut lab.ledger,
        &lab.archive,
        &lab.change,
        &lab.plan,
        &lab.configs,
        115,
    )
    .unwrap();
    assert_eq!(report.verdict, WorkVerdict::Fail);
    assert!(!report.protection.protection_evaluated);
    assert!(report.protection_error.is_some());
    assert!(!report.application_acceptance_complete);
}

#[test]
fn missing_recovery_archive_cannot_erase_independently_admitted_normal_failure() {
    for outcome in [WorkOutcome::Succeeded, WorkOutcome::Failed] {
        let mut lab = Lab::new(outcome, false);
        let receipt = lab.ledger.admission("recovery-new").unwrap();
        let archive = lab.dir.path().join("archive").join(receipt.archive.run_id);
        std::fs::rename(&archive, archive.with_extension("hidden")).unwrap();
        let result = evaluate_product(
            &mut lab.ledger,
            &lab.archive,
            &lab.change,
            &lab.plan,
            &lab.configs,
            115,
        );
        if outcome == WorkOutcome::Failed {
            let report = result.unwrap();
            assert_eq!(report.verdict, WorkVerdict::Fail);
            assert_eq!(report.work.recovery_new_connection, WorkVerdict::Unknown);
            assert!(report.work_error.is_some());
        } else {
            assert!(result.is_err());
        }
    }
}

#[cfg(unix)]
#[test]
fn trial_controller_retains_admitted_work_failure_without_direct_or_admin_readback() {
    use crate::{
        adapters::{
            deployment::gcp::{
                c3_comparison::acceptance::{
                    Capture, Controller, Round, TrialPlan, direct_request_ids,
                },
                connector_change::{Api, PatchError},
            },
            source::c3_direct::attempt_ids,
        },
        core::closure_comparison::{Plan, PlannedPhase, Verdict},
    };
    struct Unavailable;
    impl Api for Unavailable {
        fn get(&mut self, _: &str) -> Result<serde_json::Value, StoreError> {
            panic!("no API readback supplied")
        }
        fn patch(
            &mut self,
            _: &str,
            _: &serde_json::Value,
        ) -> Result<serde_json::Value, PatchError> {
            panic!("reporting never sends a PATCH")
        }
    }

    let mut lab = Lab::new(WorkOutcome::Failed, false);
    let mut baseline = lab.plan.clone();
    baseline.settings_digest = "0".repeat(64);
    let other = |i: usize, started_at: u64| {
        let mut work = baseline.clone();
        work.operation_id = format!("parent-{}", if matches!(i, 2 | 5) { 1 } else { i });
        work.started_at = started_at;
        work.finished_at = started_at + 1;
        work.slots = vec![WorkSlot {
            id: format!("scheduled-{i}"),
            not_before: started_at,
            deadline: started_at + 1,
        }];
        work.runtime_requests = vec![format!("runtime-{i}")];
        work.app_connection_request = format!("app-{i}");
        work.recovery_connection_request = format!("recovery-{i}");
        work
    };
    let direct = direct_request_ids("read-only-test");
    let mut trial = Controller::new(TrialPlan {
        comparison: Plan {
            trial_id: "read-only-test".into(),
            scope: "a".repeat(64),
            app_source: baseline.app_source.clone(),
            recovery_source: baseline.recovery_source.clone(),
            approved_at: 100,
            expires_at: 250,
            phases: std::array::from_fn(|i| PlannedPhase {
                approval: (i > 0).then(|| format!("approval-{i}")),
                attempts: attempt_ids(&direct[[0, 1, 3, 4][i]]),
            }),
        },
        target_native_id: baseline.target_native_id.clone(),
        target_generation: baseline.target_generation.clone(),
        work: [
            baseline.clone(),
            other(1, 120),
            other(2, 140),
            other(3, 150),
            other(4, 160),
        ],
        direct_requests: direct,
        changes: std::array::from_fn(|i| format!("change-{i}")),
        pool_before: other(5, 130),
    })
    .unwrap();
    let operations = OperationStore::open_existing(&lab.dir.path().join("ledger.sqlite")).unwrap();
    let mut api = Unavailable;
    macro_rules! capture {
        () => {
            Capture {
                work_plan: &lab.plan,
                ledger: &mut lab.ledger,
                archive: &lab.archive,
                operations: &operations,
                api: &mut api,
                clock: &Clock,
                pinned_configs: &lab.configs,
            }
        };
    }
    trial.capture(Round::Baseline, None, capture!()).unwrap();
    assert_eq!(
        trial.capture(Round::Baseline, None, capture!()),
        Err(StoreError::Conflict)
    );
    let report = trial.report(None, 115);
    assert_eq!(report.verdict, Verdict::Fail);
    assert_eq!(report.normal_rounds[0], WorkVerdict::Fail);
    assert!(!report.admission_ids.is_empty());
    assert!(report.missing_rounds.contains(&0));
}

#[test]
fn transition_accepts_pre_dispatch_work_plan_only_with_later_connection_evidence() {
    let mut lab = Lab::new(WorkOutcome::Succeeded, false);
    let target = lab.plan.target_native_id.clone();
    let plan = lab.plan.clone();
    let scope = RecoveryScope {
        app_source: plan.app_source.clone(),
        recovery_source: plan.recovery_source.clone(),
        workload_digest: Some(plan.workload_digest.clone()),
        non_production: true,
        exclusive_window_until: 250,
        exposure_summary: "dedicated fixture".into(),
    };
    let mut after = lab.current.clone();
    after.version += 1;
    after.required = Some(false);
    let mut observer = RegisteredConnectionObserver {
        ledger: &mut lab.ledger,
        archive: &lab.archive,
        change: &lab.change,
        pinned_configs: lab.configs,
        clock: Clock,
        refresh: |need: ObservationNeed<'_>| {
            assert_eq!(settings_digest(need.work_basis), plan.settings_digest);
            Ok(plan.clone())
        },
    };
    let result = observer
        .observe_transition(
            &target,
            (&lab.current, &after),
            &scope,
            114,
            &plan.operation_id,
            111,
        )
        .unwrap();
    assert_eq!(result.snapshot, after);
    assert!(
        result.app_processing_ok
            && result.app_new_connection_ok
            && result.recovery_new_connection_ok
    );
    assert!(
        observer
            .observe_transition(
                &target,
                (&lab.current, &after),
                &scope,
                115,
                &plan.operation_id,
                111,
            )
            .is_err()
    );
}
