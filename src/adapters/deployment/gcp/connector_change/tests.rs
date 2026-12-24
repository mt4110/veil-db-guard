//! C3-D request/ledger checks with local process doubles. These run no SDK or network.
#![cfg(unix)]

use crate::{
    adapters::{
        capabilities_for,
        deployment::gcp::{
            GcloudProvider,
            connector_change::{Adapter, Api, CloseFence, DedicatedConnectorScope},
            generation_fingerprint,
        },
    },
    core::{
        approval::issue,
        change::{OperationLimits, prepare_change},
        operation::{BeginRequest, StoreError},
        plan::build_plan,
        policy::parse_policy,
    },
    domain::now,
    operation_store::{
        OperationStore,
        connector_change::{Action, Change, CliFence, Provider, State},
    },
};
use serde_json::{Value, json};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};
use tempfile::TempDir;
use tokio_util::sync::CancellationToken;

const PROJECT: &str = "vdg-example-000000";
const INSTANCE: &str = "billing-postgres";
const TARGET: &str = "projects/vdg-example-000000/instances/billing-postgres";
const CREATED: &str = "2026-11-01T00:00:00Z";
const EMAIL: &str = "runner@vdg-example-000000.iam.gserviceaccount.com";
const UNIQUE_ID: &str = "100000000000000000001";
const IDENTITY: &str =
    "gcp-service-account:runner@vdg-example-000000.iam.gserviceaccount.com:100000000000000000001";

fn script(root: &Path, name: &str, code: &str) -> PathBuf {
    let path = root.join(name);
    fs::write(&path, format!("#!/bin/sh\nset -eu\n{code}")).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    path
}

fn tools(
    dir: &TempDir,
    patch_status: &str,
    pending_operation: bool,
    instance_read: Option<Value>,
) -> Adapter<GcloudProvider> {
    let root = dir.path().canonicalize().unwrap();
    let gcloud = script(
        &root,
        "fixture-gcloud",
        r#"case "$1 $2" in
    "config list") printf '{}' ;;
    "auth print-access-token") printf 'synthetic-token' ;;
    *) exit 99 ;;
esac
"#,
    );
    let mut before = json!({
        "project": PROJECT, "name": INSTANCE, "createTime": CREATED, "state": "RUNNABLE",
        "region": "asia-northeast1", "databaseInstalledVersion": "POSTGRES_16_15",
        "instanceType": "CLOUD_SQL_INSTANCE",
        "settings": {
            "settingsVersion": "1", "connectorEnforcement": "NOT_REQUIRED", "edition": "ENTERPRISE",
            "availabilityType": "ZONAL", "ipConfiguration": {
                "ipv4Enabled": true, "authorizedNetworks": [{ "value": "192.0.2.8/32" }]
            },
            "databaseFlags": []
        }
    });
    if let Some(replacement) = instance_read {
        before["settings"]["ipConfiguration"] = replacement;
    }
    fs::write(root.join("before.json"), before.to_string()).unwrap();
    let mut after = before;
    after["settings"]["settingsVersion"] = json!("2");
    after["settings"]["connectorEnforcement"] = json!("REQUIRED");
    fs::write(root.join("after.json"), after.to_string()).unwrap();
    let operation = json!({
        "name": "patch-1", "targetProject": PROJECT, "targetId": INSTANCE,
        "operationType": "UPDATE", "status": "DONE"
    });
    let mut active = operation.clone();
    active["status"] = json!("RUNNING");
    let items = if pending_operation {
        vec![active]
    } else {
        vec![]
    };
    fs::write(root.join("operation.json"), operation.to_string()).unwrap();
    fs::write(
        root.join("operations.json"),
        json!({"items":items}).to_string(),
    )
    .unwrap();
    fs::write(
        root.join("identity.json"),
        json!({"email":EMAIL,"uniqueId":UNIQUE_ID}).to_string(),
    )
    .unwrap();
    let curl = script(
        &root,
        "fixture-curl",
        &format!(
            r#"cd -- "$(dirname -- "$0")"
request=$(/bin/cat)
status=200
case "$request" in
    *'request = "PATCH"'*)
        [ "$1" = "-q" ]
        case " $* " in *" --retry 0 "*) ;; *) exit 99 ;; esac
        case " $* " in *" --http1.1 "*) ;; *) exit 99 ;; esac
        case "$request" in
            *'url = "https://sqladmin.googleapis.com/v1/{TARGET}"'*) ;;
            *) exit 99 ;;
        esac
        printf '%s\n' "$request" >> patches
        status={patch_status}
        case "$status" in
            200|lost) : > applied ;;
        esac
        case "$status" in
            200) /bin/cat operation.json ;;
            lost) exit 23 ;;
            412) printf '%s' '{{"error":{{"errors":[{{"reason":"staleData"}}]}}}}' ;;
            *) printf '{{}}' ;;
        esac
        ;;
    *'https://iam.googleapis.com/v1/projects/-/serviceAccounts/{EMAIL}'*) /bin/cat identity.json ;;
    *'/operations?instance={INSTANCE}&maxResults=100'*) /bin/cat operations.json ;;
    *'/operations/patch-1'*) printf 'get\n' >> operation-reads; /bin/cat operation.json ;;
    *'https://sqladmin.googleapis.com/v1/{TARGET}'*)
        if [ -f applied ]; then /bin/cat after.json; else /bin/cat before.json; fi
        ;;
    *) exit 99 ;;
esac
printf '\n%s' "$status"
"#
        ),
    );
    Adapter {
        api: GcloudProvider::new(gcloud, curl, IDENTITY, CancellationToken::new()).unwrap(),
    }
}

fn run_fixture(
    status: &str,
    expected: State,
    should_patch: bool,
    pending: bool,
    instance: Option<Value>,
) {
    run_fixture_with_gate(
        status,
        expected,
        should_patch,
        pending,
        instance,
        Gate::Current,
    );
}

enum Gate {
    Current,
    Expired,
    DifferentOperations,
}

fn run_fixture_with_gate(
    status: &str,
    expected: State,
    should_patch: bool,
    pending: bool,
    instance: Option<Value>,
    gate: Gate,
) {
    let dir = tempfile::tempdir().unwrap();
    let mut adapter = tools(&dir, status, pending, instance);
    let at = now();
    let path = dir.path().join("ledger.sqlite");
    let mut store = OperationStore::open(&path).unwrap();
    let generation = generation_fingerprint(PROJECT, INSTANCE, CREATED);
    let mut policy = parse_policy(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/examples/core-policy.yaml"
    )))
    .unwrap();
    policy.targets[0].resource.generation_fingerprint = Some(generation.clone());
    let plan = build_plan(
        &policy,
        policy.targets.iter().flat_map(capabilities_for).collect(),
        vec![],
        at,
    )
    .unwrap();
    let first_step = plan
        .steps
        .iter()
        .find(|s| s.dependencies.is_empty())
        .unwrap()
        .id
        .clone();
    let prepared = prepare_change(&policy, &plan, &[], None, OperationLimits::default()).unwrap();
    store.register_change(&prepared).unwrap();
    let grant = issue(
        &prepared,
        "approval",
        "operator",
        IDENTITY,
        at + 300,
        at + 500,
        at,
    )
    .unwrap();
    store.register_approval(&prepared, &grant).unwrap();
    let parent = store
        .begin(&BeginRequest {
            request_id: "request".into(),
            operation_id: "close-parent".into(),
            change_hash: prepared.change_hash,
            approval_id: grant.id,
            expected_desired_head: None,
            execution_identity: IDENTITY.into(),
            now: at,
        })
        .unwrap();
    let change = Change {
        id: "close".into(),
        target: TARGET.into(),
        before: adapter.read(TARGET).unwrap(),
        action: Action::Close,
    };
    assert!(Api::patch(&mut adapter.api, &format!("/v1/{TARGET}"), &json!({})).is_err());
    assert!(!dir.path().join("patches").exists());
    let evidence = r#"{"fixture":"baseline"}"#;
    let digest = crate::core::hash_bytes(evidence.as_bytes());
    let grant = store
        .issue_c3d_close_approval(&change, &parent.id, IDENTITY, at, 120, evidence)
        .unwrap();
    let lease = store.acquire_leases(&parent.id, "worker", at, 120).unwrap();
    let fence = CliFence {
        operation_id: &parent.id,
        execution_identity: IDENTITY,
        lease: &lease,
    };
    assert_eq!(
        store.issue_connector_approval(&change, &parent.id, IDENTITY, at, 120),
        Err(StoreError::Conflict)
    );
    assert_eq!(
        store.dispatch_fenced_connector_change(&change, &grant, &fence, &mut now, &mut adapter),
        Err(StoreError::Approval)
    );
    let operations = if matches!(gate, Gate::DifferentOperations) {
        std::collections::BTreeSet::from(["different-operation".into()])
    } else {
        std::collections::BTreeSet::new()
    };
    let mut evidence_current = |_| !matches!(gate, Gate::Expired);
    macro_rules! baseline {
        () => {
            CloseFence {
                digest: &digest,
                operations: &operations,
                evidence_current: &mut evidence_current,
            }
        };
    }
    let mut scope = DedicatedConnectorScope {
        target: TARGET,
        generation: &generation,
        direct_probe_source: "192.0.2.8".parse().unwrap(),
        non_production: false,
        exclusive_window_until: at + 120,
    };
    assert_eq!(
        adapter.api.dispatch_dedicated_connector_close(
            &scope,
            &mut store,
            &change,
            &grant,
            &fence,
            baseline!()
        ),
        Err(StoreError::Approval)
    );
    scope.non_production = true;
    assert_eq!(
        adapter.api.dispatch_dedicated_connector_close(
            &scope,
            &mut store,
            &change,
            &grant,
            &fence,
            CloseFence {
                digest: &"f".repeat(64),
                ..baseline!()
            },
        ),
        Err(StoreError::Approval)
    );
    let record = adapter
        .api
        .dispatch_dedicated_connector_close(
            &scope,
            &mut store,
            &change,
            &grant,
            &fence,
            baseline!(),
        )
        .unwrap();
    let initial = match &expected {
        State::Unattributed { operation_id } => State::Accepted {
            operation_id: operation_id.clone(),
        },
        state => state.clone(),
    };
    assert_eq!(record.state, initial);
    drop(store);

    let mut store = OperationStore::open_existing(&path).unwrap();
    assert_eq!(
        store
            .resume_connector_change(&change.id, &mut adapter)
            .unwrap()
            .state,
        expected
    );
    assert_eq!(
        adapter
            .api
            .dispatch_dedicated_connector_close(
                &scope,
                &mut store,
                &change,
                &grant,
                &fence,
                baseline!()
            )
            .unwrap()
            .state,
        expected
    );
    let patches = dir.path().join("patches");
    if should_patch {
        let patches = fs::read_to_string(patches).unwrap();
        assert_eq!(patches.matches("request = \"PATCH\"").count(), 1);
        let body = patches
            .lines()
            .find_map(|line| line.strip_prefix("data = "))
            .unwrap();
        let body: String = serde_json::from_str(body).unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&body).unwrap(),
            json!({"settings":{"settingsVersion":"1","connectorEnforcement":"REQUIRED"}})
        );
    } else {
        assert!(!patches.exists());
    }
    if matches!(expected, State::Unknown | State::Unattributed { .. }) {
        assert_eq!(
            store.dispatch(
                &parent.id,
                &first_step,
                parent.version,
                &lease,
                IDENTITY,
                now()
            ),
            Err(StoreError::Unresolved)
        );
    }
    if matches!(expected, State::Unattributed { .. }) {
        assert_eq!(
            fs::read_to_string(dir.path().join("operation-reads")).unwrap(),
            "get\n"
        );
    } else {
        assert!(!dir.path().join("operation-reads").exists());
    }
}

#[test]
fn scoped_patch_persists_operation_and_resumes_by_id_only() {
    run_fixture(
        "200",
        State::Unattributed {
            operation_id: "patch-1".into(),
        },
        true,
        false,
        None,
    );
}

#[test]
fn stale_version_and_ambiguous_responses_are_never_replayed() {
    run_fixture("412", State::Conflict, true, false, None);
    run_fixture("lost", State::Unknown, true, false, None);
    run_fixture("503", State::Unknown, true, false, None);
}

#[test]
fn pending_operation_and_extra_network_refuse_to_send() {
    run_fixture("200", State::Conflict, false, true, None);
    run_fixture(
        "200",
        State::Conflict,
        false,
        false,
        Some(json!({
            "ipv4Enabled": true, "authorizedNetworks": [
                {"value": "192.0.2.8/32"}, {"value": "192.0.2.9/32"}
            ]
        })),
    );
}

#[test]
fn expired_evidence_and_operation_history_drift_send_no_patch() {
    run_fixture_with_gate("200", State::Unknown, false, false, None, Gate::Expired);
    run_fixture_with_gate(
        "200",
        State::Conflict,
        false,
        false,
        None,
        Gate::DifferentOperations,
    );
}
