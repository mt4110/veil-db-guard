//! Real SQLite and scoped approvals, injected provider/connection facts only.
use std::path::Path;
use veil_db_guard::{
    adapters::capabilities_for,
    core::{
        approval::issue,
        change::{OperationLimits, PreparedChange, prepare_change},
        operation::*,
        plan::build_plan,
        policy::parse_policy,
    },
    operation_store::{
        OperationStore,
        connector_change::{observed_recovery::*, *},
    },
};

#[derive(Clone)]
struct Fake {
    snapshot: Snapshot,
    writes: usize,
    terminal: TerminalStatus,
    idle: bool,
    conflict: bool,
    lose_response: bool,
    panic_on_write: bool,
}
impl Provider for Fake {
    fn read(&mut self, _: &str) -> Result<Snapshot, StoreError> {
        Ok(self.snapshot.clone())
    }
    fn compare_and_set(&mut self, _: &str, before: &Snapshot, required: bool) -> WriteResult {
        self.writes += 1;
        if self.panic_on_write {
            panic!("simulated process interruption");
        }
        if self.conflict || &self.snapshot != before {
            return WriteResult::Conflict;
        }
        self.snapshot.version += 1;
        self.snapshot.required = Some(required);
        if self.lose_response {
            WriteResult::Unknown
        } else {
            WriteResult::Accepted {
                operation_id: format!("native-{}", self.writes),
            }
        }
    }
    fn query(&mut self, _: &str, _: &str) -> Result<ProviderResult, StoreError> {
        Ok(ProviderResult::Unattributed)
    }
    fn terminal_status(&mut self, _: &str, _: &str) -> Result<TerminalStatus, StoreError> {
        Ok(self.terminal)
    }
    fn ensure_idle(&mut self, _: &str) -> Result<(), StoreError> {
        if self.idle {
            Ok(())
        } else {
            Err(StoreError::Unresolved)
        }
    }
}
#[derive(Clone)]
struct Observer {
    at: u64,
    good: bool,
}
impl ConnectionObserver for Observer {
    fn observe(
        &mut self,
        target: &str,
        snapshot: &Snapshot,
        scope: &RecoveryScope,
        _: u64,
        _: Option<&str>,
        _: u64,
    ) -> Result<Connections, StoreError> {
        Ok(Connections {
            target: target.into(),
            snapshot: snapshot.clone(),
            app_source: scope.app_source.clone(),
            recovery_source: scope.recovery_source.clone(),
            observed_at: self.at,
            valid_until: self.at + 10,
            evidence_refs: vec![],
            work_started_at: self.at,
            work_finished_at: self.at,
            app_processing_ok: self.good,
            app_new_connection_ok: true,
            recovery_new_connection_ok: true,
        })
    }
}
fn begin(store: &mut OperationStore, prepared: &PreparedChange, name: &str, at: u64) -> Operation {
    let grant = issue(
        prepared,
        &format!("approve-{name}"),
        "operator",
        "runner",
        at + 300,
        at + 500,
        at,
    )
    .unwrap();
    store.register_approval(prepared, &grant).unwrap();
    store
        .begin(&BeginRequest {
            request_id: format!("request-{name}"),
            operation_id: name.into(),
            change_hash: prepared.change_hash.clone(),
            approval_id: grant.id,
            expected_desired_head: store.desired_head(&prepared.policy.policy_id).unwrap(),
            execution_identity: "runner".into(),
            now: at,
        })
        .unwrap()
}
fn fixture(path: &Path, at: u64) -> (OperationStore, PreparedChange, Fake, Observer, Record) {
    let mut store = OperationStore::open(path).unwrap();
    let mut policy = parse_policy(include_str!("../examples/core-policy.yaml")).unwrap();
    policy.targets[0].resource.generation_fingerprint = Some("a".repeat(64));
    let plan = build_plan(
        &policy,
        policy.targets.iter().flat_map(capabilities_for).collect(),
        vec![],
        at,
    )
    .unwrap();
    let prepared = prepare_change(&policy, &plan, &[], None, OperationLimits::default()).unwrap();
    store.register_change(&prepared).unwrap();
    let op = begin(&mut store, &prepared, "close-parent", at);
    let mut fake = Fake {
        snapshot: Snapshot {
            generation: "a".repeat(64),
            invariant_digest: "b".repeat(64),
            version: 1,
            required: Some(false),
        },
        writes: 0,
        terminal: TerminalStatus::Succeeded,
        idle: true,
        conflict: false,
        lose_response: false,
        panic_on_write: false,
    };
    let change = Change {
        id: "close".into(),
        target: prepared.policy.targets[0].resource.native_id.clone(),
        before: fake.snapshot.clone(),
        action: Action::Close,
    };
    let grant = store
        .issue_connector_approval(&change, &op.id, "runner", at, 120)
        .unwrap();
    let lease = store.acquire_leases(&op.id, "worker", at, 120).unwrap();
    store
        .dispatch_fenced_connector_change(
            &change,
            &grant,
            &CliFence {
                operation_id: &op.id,
                execution_identity: "runner",
                lease: &lease,
            },
            &mut || at,
            &mut fake,
        )
        .unwrap();
    let record = store.resume_connector_change("close", &mut fake).unwrap();
    assert!(matches!(record.state, State::Unattributed { .. }));
    store.release_leases(&lease).unwrap();
    (store, prepared, fake, Observer { at, good: true }, record)
}
fn recovery(store: &OperationStore, fake: &mut Fake, obs: &mut Observer, at: u64) -> RecoveryPlan {
    let scope = RecoveryScope {
        app_source: "billing-runtime".into(),
        recovery_source: "recovery-runtime".into(),
        workload_digest: None,
        exposure_summary:
            "Dedicated non-production lab, direct access may resume for inventoried clients".into(),
        non_production: true,
        exclusive_window_until: at + 300,
    };
    store
        .prepare_observed_recovery(
            Change {
                id: "recover".into(),
                target: "projects/vdg-example-000000/instances/billing-postgres".into(),
                before: fake.snapshot.clone(),
                action: Action::Restore {
                    close_id: "close".into(),
                },
            },
            scope,
            &mut || at,
            fake,
            obs,
        )
        .unwrap()
}
fn dispatch(
    store: &mut OperationStore,
    plan: &RecoveryPlan,
    grant: &Approval,
    lease: &LeaseSet,
    at: u64,
    fake: &mut Fake,
    obs: &mut Observer,
) -> RecoveryRecord {
    store
        .dispatch_observed_recovery(
            plan,
            grant,
            &CliFence {
                operation_id: "recovery-parent",
                execution_identity: "runner",
                lease,
            },
            &mut || at,
            fake,
            obs,
        )
        .unwrap()
}

#[test]
fn separate_cli_approval_recovers_and_preserves_unknown_original() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ledger.sqlite");
    let at = veil_db_guard::domain::now();
    let (mut store, prepared, mut fake, mut obs, original) = fixture(&path, at);
    let plan = recovery(&store, &mut fake, &mut obs, at);
    begin(&mut store, &prepared, "recovery-parent", at);
    let plan_path = dir.path().join("recovery.json");
    std::fs::write(&plan_path, serde_json::to_vec(&plan).unwrap()).unwrap();
    let run = || {
        std::process::Command::new(env!("CARGO_BIN_EXE_veil-db-guard"))
            .args([
                "guard",
                "approve-observed-connector-recovery",
                "--ledger",
                path.to_str().unwrap(),
                "--operation",
                "recovery-parent",
                "--execution-identity",
                "runner",
                "--plan",
                plan_path.to_str().unwrap(),
            ])
            .output()
            .unwrap()
    };
    let first = run();
    assert!(first.status.success(), "{first:?}");
    assert_eq!(first.stdout, run().stdout);
    let payload: serde_json::Value = serde_json::from_slice(&first.stdout).unwrap();
    assert_eq!(payload["original_ownership"], "unknown");
    assert_eq!(payload["native_dispatch_available"], false);
    let grant = store
        .issue_observed_recovery_approval(&plan, "recovery-parent", "runner", at, 120)
        .unwrap();
    let lease = store
        .acquire_leases("recovery-parent", "worker", at, 120)
        .unwrap();
    assert!(matches!(
        dispatch(&mut store, &plan, &grant, &lease, at, &mut fake, &mut obs).state,
        RecoveryState::Accepted { .. }
    ));
    let done = store
        .resume_observed_recovery("recover", &mut fake, &mut obs, &mut || at)
        .unwrap();
    assert!(matches!(done.state, RecoveryState::Observed { .. }));
    assert_eq!(
        store.resume_connector_change("close", &mut fake).unwrap(),
        original
    );
    drop(store);
    let mut store = OperationStore::open_existing(&path).unwrap();
    assert_eq!(
        dispatch(&mut store, &plan, &grant, &lease, at, &mut fake, &mut obs),
        done
    );
    assert_eq!(fake.writes, 2);
    assert_eq!(fake.snapshot.required, Some(false));
    let op = store.get("recovery-parent").unwrap();
    let first_step = &prepared
        .plan
        .steps
        .iter()
        .find(|s| s.dependencies.is_empty())
        .unwrap()
        .id;
    assert_eq!(
        store.dispatch(&op.id, first_step, op.version, &lease, "runner", at),
        Err(StoreError::Approval)
    );
    let source_op = store.get("close-parent").unwrap();
    assert_eq!(
        store.dispatch(
            &source_op.id,
            first_step,
            source_op.version,
            &lease,
            "runner",
            at
        ),
        Err(StoreError::Approval)
    );
}

#[test]
fn missing_approval_stale_state_or_expired_evidence_never_writes() {
    for case in 0..10 {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ledger.sqlite");
        let (mut store, prepared, mut fake, mut obs, original) = fixture(&path, 100);
        let plan = recovery(&store, &mut fake, &mut obs, 100);
        begin(&mut store, &prepared, "recovery-parent", 100);
        let grant = store
            .issue_observed_recovery_approval(&plan, "recovery-parent", "runner", 100, 120)
            .unwrap();
        let lease = store
            .acquire_leases("recovery-parent", "worker", 100, 120)
            .unwrap();
        let at = match case {
            0 => {
                fake.snapshot.version += 1;
                100
            }
            1 => {
                fake.snapshot.generation = "c".repeat(64);
                100
            }
            2 => {
                fake.snapshot.invariant_digest = "c".repeat(64);
                100
            }
            3 => {
                fake.idle = false;
                100
            }
            4 => {
                fake.terminal = TerminalStatus::Pending;
                100
            }
            5 => {
                fake.terminal = TerminalStatus::Failed;
                100
            }
            6 => {
                obs.good = false;
                100
            }
            7 => {
                obs.at = 99;
                100
            }
            8 => 131,
            _ => 100,
        };
        if case == 9 {
            let forged = Approval {
                id: "close-approval".into(),
                change_digest: plan.digest().unwrap(),
                expires_at: 120,
            };
            assert_eq!(
                store.dispatch_observed_recovery(
                    &plan,
                    &forged,
                    &CliFence {
                        operation_id: "recovery-parent",
                        execution_identity: "runner",
                        lease: &lease
                    },
                    &mut || at,
                    &mut fake,
                    &mut obs
                ),
                Err(StoreError::Approval)
            );
        } else {
            let result = store.dispatch_observed_recovery(
                &plan,
                &grant,
                &CliFence {
                    operation_id: "recovery-parent",
                    execution_identity: "runner",
                    lease: &lease,
                },
                &mut || at,
                &mut fake,
                &mut obs,
            );
            assert!(
                !matches!(
                    result,
                    Ok(RecoveryRecord {
                        state: RecoveryState::Accepted { .. },
                        ..
                    })
                ),
                "case {case}"
            );
        }
        assert_eq!(fake.writes, 1, "case {case}");
        assert_eq!(
            store.resume_connector_change("close", &mut fake).unwrap(),
            original
        );
    }
}

#[test]
fn write_conflict_response_loss_and_process_interruption_never_resend() {
    for case in 0..3 {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ledger.sqlite");
        let (mut store, prepared, mut fake, mut obs, original) = fixture(&path, 100);
        let plan = recovery(&store, &mut fake, &mut obs, 100);
        begin(&mut store, &prepared, "recovery-parent", 100);
        let grant = store
            .issue_observed_recovery_approval(&plan, "recovery-parent", "runner", 100, 120)
            .unwrap();
        let lease = store
            .acquire_leases("recovery-parent", "worker", 100, 120)
            .unwrap();
        fake.conflict = case == 0;
        fake.lose_response = case == 1;
        fake.panic_on_write = case == 2;
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            dispatch(&mut store, &plan, &grant, &lease, 100, &mut fake, &mut obs)
        }));
        match case {
            0 => assert_eq!(result.unwrap().state, RecoveryState::Conflict),
            1 => assert_eq!(result.unwrap().state, RecoveryState::Unknown),
            _ => assert!(result.is_err()),
        }
        drop(store);
        let mut store = OperationStore::open_existing(&path).unwrap();
        let old = store
            .resume_observed_recovery("recover", &mut fake, &mut obs, &mut || 101)
            .unwrap();
        assert_eq!(
            dispatch(&mut store, &plan, &grant, &lease, 101, &mut fake, &mut obs),
            old
        );
        let mut alternate = plan.clone();
        alternate.change.id = "other-recovery".into();
        assert!(
            store
                .issue_observed_recovery_approval(&alternate, "recovery-parent", "runner", 101, 120)
                .is_err()
        );
        assert_eq!(
            store.resume_connector_change("close", &mut fake).unwrap(),
            original
        );
        assert_eq!(fake.writes, 2);
    }
}

#[test]
fn observation_failure_never_reports_recovered() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ledger.sqlite");
    let (mut store, prepared, mut fake, mut obs, original) = fixture(&path, 100);
    let plan = recovery(&store, &mut fake, &mut obs, 100);
    begin(&mut store, &prepared, "recovery-parent", 100);
    let grant = store
        .issue_observed_recovery_approval(&plan, "recovery-parent", "runner", 100, 120)
        .unwrap();
    let lease = store
        .acquire_leases("recovery-parent", "worker", 100, 120)
        .unwrap();
    dispatch(&mut store, &plan, &grant, &lease, 100, &mut fake, &mut obs);
    obs.good = false;
    assert_eq!(
        store.resume_observed_recovery("recover", &mut fake, &mut obs, &mut || 100),
        Err(StoreError::Unresolved)
    );
    obs.good = true;
    fake.snapshot.invariant_digest = "c".repeat(64);
    assert_eq!(
        store
            .resume_observed_recovery("recover", &mut fake, &mut obs, &mut || 100)
            .unwrap()
            .state,
        RecoveryState::Conflict
    );
    assert_eq!(fake.writes, 2);
    assert_eq!(
        store.resume_connector_change("close", &mut fake).unwrap(),
        original
    );
}

#[test]
fn cloud_sql_terminal_checks_and_operation_listing_fail_closed() {
    use serde_json::{Value, json};
    use veil_db_guard::adapters::deployment::gcp::connector_change::{Adapter, Api, PatchError};
    struct Wire {
        operation: Value,
        listing: Value,
    }
    impl Api for Wire {
        fn get(&mut self, path: &str) -> Result<Value, StoreError> {
            Ok(if path.contains('?') {
                self.listing.clone()
            } else {
                self.operation.clone()
            })
        }
        fn patch(&mut self, _: &str, _: &Value) -> Result<Value, PatchError> {
            panic!("read-only test");
        }
    }
    let op = json!({"name":"close-op","targetProject":"vdg-example-000000","targetId":"billing-postgres","operationType":"UPDATE","status":"DONE"});
    let target = "projects/vdg-example-000000/instances/billing-postgres";
    let mut adapter = Adapter {
        api: Wire {
            operation: op.clone(),
            listing: json!({"items":[op.clone()]}),
        },
    };
    assert_eq!(
        adapter.terminal_status(target, "close-op").unwrap(),
        TerminalStatus::Succeeded
    );
    adapter.ensure_idle(target).unwrap();
    for value in [
        json!({}),
        json!({"nextPageToken":"more","items":[op.clone()]}),
        json!({"items":[{"status":"DONE"}]}),
        json!({"items":[{"name":"other","targetProject":"elsewhere","targetId":"billing-postgres","status":"DONE"}]}),
    ] {
        adapter.api.listing = value;
        assert!(adapter.ensure_idle(target).is_err());
    }
    adapter.api.operation["error"] = json!({"errors":[{"code":"FAILED"}]});
    assert_eq!(
        adapter.terminal_status(target, "close-op").unwrap(),
        TerminalStatus::Failed
    );
    adapter.api.operation = op.clone();
    adapter.api.operation["status"] = json!("RUNNING");
    assert_eq!(
        adapter.terminal_status(target, "close-op").unwrap(),
        TerminalStatus::Pending
    );
    adapter.api.listing = json!({"items":[adapter.api.operation.clone()]});
    assert!(adapter.ensure_idle(target).is_err());
    adapter.api.operation = op.clone();
    adapter.api.operation["targetId"] = json!("other");
    assert!(adapter.terminal_status(target, "close-op").is_err());
    adapter.api.operation = op;
    adapter.api.operation["status"] = json!("MISSING");
    assert!(adapter.terminal_status(target, "close-op").is_err());
}

#[test]
fn concurrent_workers_share_one_durable_reservation() {
    use std::sync::{Arc, Barrier};
    struct Paused {
        fake: Fake,
        entered: Arc<Barrier>,
        release: Arc<Barrier>,
    }
    impl Provider for Paused {
        fn read(&mut self, t: &str) -> Result<Snapshot, StoreError> {
            self.fake.read(t)
        }
        fn query(&mut self, t: &str, o: &str) -> Result<ProviderResult, StoreError> {
            self.fake.query(t, o)
        }
        fn terminal_status(&mut self, t: &str, o: &str) -> Result<TerminalStatus, StoreError> {
            self.fake.terminal_status(t, o)
        }
        fn ensure_idle(&mut self, t: &str) -> Result<(), StoreError> {
            self.fake.ensure_idle(t)
        }
        fn compare_and_set(&mut self, t: &str, s: &Snapshot, v: bool) -> WriteResult {
            self.entered.wait();
            self.release.wait();
            self.fake.compare_and_set(t, s, v)
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ledger.sqlite");
    let (mut store, prepared, mut fake, mut obs, _) = fixture(&path, 100);
    let plan = recovery(&store, &mut fake, &mut obs, 100);
    begin(&mut store, &prepared, "recovery-parent", 100);
    let grant = store
        .issue_observed_recovery_approval(&plan, "recovery-parent", "runner", 100, 120)
        .unwrap();
    let mut second = OperationStore::open_existing(&path).unwrap();
    let peer_grant = second
        .issue_observed_recovery_approval(&plan, "recovery-parent", "runner", 100, 120)
        .unwrap();
    let lease = store
        .acquire_leases("recovery-parent", "worker", 100, 120)
        .unwrap();
    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    let mut paused = Paused {
        fake: fake.clone(),
        entered: entered.clone(),
        release: release.clone(),
    };
    let first_plan = plan.clone();
    let first_lease = lease.clone();
    let mut first_obs = obs.clone();
    let worker = std::thread::spawn(move || {
        let result = store
            .dispatch_observed_recovery(
                &first_plan,
                &grant,
                &CliFence {
                    operation_id: "recovery-parent",
                    execution_identity: "runner",
                    lease: &first_lease,
                },
                &mut || 100,
                &mut paused,
                &mut first_obs,
            )
            .unwrap();
        (result, paused.fake.writes)
    });
    entered.wait();
    let result = dispatch(
        &mut second,
        &plan,
        &peer_grant,
        &lease,
        100,
        &mut fake,
        &mut obs,
    );
    release.wait();
    assert_eq!(result.state, RecoveryState::Dispatching);
    let (first, writes) = worker.join().unwrap();
    assert!(matches!(first.state, RecoveryState::Accepted { .. }));
    assert_eq!(writes, 2);
    assert_eq!(fake.writes, 1);
    let op = second.get("recovery-parent").unwrap();
    let first_step = &prepared
        .plan
        .steps
        .iter()
        .find(|s| s.dependencies.is_empty())
        .unwrap()
        .id;
    assert_eq!(
        second.dispatch(&op.id, first_step, op.version, &lease, "runner", 100),
        Err(StoreError::Unresolved)
    );
}

#[test]
fn missing_original_acknowledgement_cannot_be_bypassed_with_new_approval() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ledger.sqlite");
    let (mut store, prepared, mut fake, mut obs, _) = fixture(&path, 100);
    let plan = recovery(&store, &mut fake, &mut obs, 100);
    begin(&mut store, &prepared, "recovery-parent", 100);
    // Emulate an older ledger left after an unacknowledged close submission.
    // Neither current values nor a new approval may turn it into a known result.
    let db = rusqlite::Connection::open(&path).unwrap();
    let raw: String = db
        .query_row(
            "SELECT body FROM connector_changes WHERE id='close'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let mut record: Record = serde_json::from_str(&raw).unwrap();
    record.state = State::Unknown;
    db.execute(
        "UPDATE connector_changes SET body=?1 WHERE id='close'",
        [serde_json::to_string(&record).unwrap()],
    )
    .unwrap();
    assert!(
        store
            .issue_observed_recovery_approval(&plan, "recovery-parent", "runner", 100, 120)
            .is_err()
    );
    assert!(
        store
            .prepare_observed_recovery(
                plan.change.clone(),
                plan.scope.clone(),
                &mut || 100,
                &mut fake,
                &mut obs
            )
            .is_err()
    );
    assert_eq!(fake.writes, 1);
    assert_eq!(
        store
            .resume_connector_change("close", &mut fake)
            .unwrap()
            .state,
        State::Unknown
    );
}
