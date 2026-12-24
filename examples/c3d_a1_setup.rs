//! Produce local input files for a disposable, read-only C3-D A1 trial.
use base64::{Engine, engine::general_purpose::STANDARD};
use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use serde::{Deserialize, Serialize};
use std::{
    error::Error,
    fs::OpenOptions,
    io::{Read, Write},
    net::Ipv4Addr,
    os::unix::fs::{OpenOptionsExt, fchown},
    path::{Path, PathBuf},
};
use veil_db_guard::{
    adapters::{
        capabilities_for_policy,
        source::{
            c3_direct::{Binding, CASE_ID},
            gce_host::{
                CollectorConfig, CollectorEndpoint, LinuxHostContext, RuntimeUnixBinding,
                attest_gce_jwt_creation_time,
            },
            postgres::{
                C3PublicConnectorBinding, PostgresCollectorConfig,
                runtime_credential_binding_digest,
            },
            runtime_unix::{RuntimeUnixProcessSelection, RuntimeUnixSelection},
            runtime_witness::RuntimeWitnessPolicy,
        },
    },
    binding::runtime::ConnectionBundle,
    config::hash_bytes,
    core::{
        admission::{IssuedObservation, validate_request_scope, validate_source_actor_binding},
        change::{OperationLimits, PreparedChange, prepare_change},
        evidence::{
            AddressFamily, EffectKindV2, EvaluationContract, FixedObservationCase,
            ObservationRequest, RequestedCase,
        },
        plan::build_plan,
        policy::{
            AuthenticationRequirement, CredentialSourceKind, EffectKind, PolicyRevision,
            ProfileKind, parse_policy,
        },
        source::{GceVmIdentity, SourcePurpose, SourceRegistrationSnapshot, SourceUse},
        state_v2::desired_for_change_v2,
    },
    domain::now,
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const TARGET: &str = "billing-db";
const APP: &str = "billing-app";
const APP_SOURCE: &str = "billing-runtime";
const APP_GRANT: &str = "billing-access";
const APP_ROUTE: &str = "app-connector";
const RECOVERY: &str = "recovery-operator";
const RECOVERY_ROUTE: &str = "recovery-connector";
const DIRECT: &str = "direct-probe";
const DIRECT_GRANT: &str = "direct-probe-access";
const DIRECT_PROFILE: &str = "direct-probe-profile";
const DIRECT_ROUTE: &str = "application-direct";
const APP_UID: u32 = 38101;
const CONNECTOR_UID: u32 = 38102;
const WORKER_GID: u32 = 38103;
const WORKERS: &str = "/run/vdg-a1-workers";

#[derive(Deserialize)]
struct Values {
    project: String,
    region: String,
    engine_version: String,
    database: String,
    native_id: String,
    generation: String,
    target_public_ip: Ipv4Addr,
    tls_hostname: String,
    ca_sha256: String,
    fixture_marker: String,
    direct_role: String,
    app_local_ip: Ipv4Addr,
    app_public_ip: Ipv4Addr,
    app_db_role: String,
    app_registration_id: String,
    recovery_registration_id: String,
    proxy_sha256: String,
    app_context: LinuxHostContext,
    recovery_context: LinuxHostContext,
    app_boot_id: String,
    collector_binary_digest: String,
    trial_id: String,
    reader_identity: String,
    gcloud: PathBuf,
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.len() == 1 && args[0] == "identity-pin" {
        return identity_pin().await;
    }
    let [command, values, out] = args.as_slice() else {
        return Err(
            "usage: c3d_a1_setup configs|plan LIVE_VALUES_JSON OUTPUT_DIRECTORY, or identity-pin < EXPECTED_IDENTITY_JSON".into(),
        );
    };
    let out = Path::new(out);
    let values: Values = load(Path::new(values))?;
    match command.to_str() {
        Some("configs") => configs(&values, out),
        Some("plan") => plan(&values, out),
        _ => Err("unknown setup stage".into()),
    }
}

async fn identity_pin() -> Result<()> {
    const MAX_INPUT: usize = 8 * 1024;
    let mut bytes = Vec::new();
    std::io::stdin()
        .take((MAX_INPUT + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_INPUT {
        return Err("identity pin input too large".into());
    }
    let expected: GceVmIdentity =
        serde_json::from_slice(&bytes).map_err(|_| "invalid identity pin input")?;
    let created_at =
        attest_gce_jwt_creation_time(&expected, &tokio_util::sync::CancellationToken::new())
            .await?;
    println!("{}", serde_json::json!({"jwt_created_at_unix": created_at}));
    Ok(())
}

fn load<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T> {
    let bytes = veil_db_guard::config::read_bounded(path, 1_048_576)?;
    Ok(serde_json::from_slice(&bytes)?)
}

fn save(path: &Path, value: &impl Serialize) -> Result<()> {
    save_bytes(path, &serde_json::to_vec(value)?, 0o600)
}

fn save_bytes(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    write_file(path, bytes, mode, None)
}

fn write_file(path: &Path, bytes: &[u8], mode: u32, owner: Option<u32>) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)?;
    file.write_all(bytes)?;
    if let Some(uid) = owner {
        fchown(&file, Some(uid), Some(WORKER_GID))?;
    }
    file.sync_all()?;
    Ok(())
}

fn worker_key(dir: &Path, uid: u32) -> Result<String> {
    let key = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
        .map_err(|_| "key generation failed")?;
    let pair = Ed25519KeyPair::from_pkcs8(key.as_ref()).map_err(|_| "key generation failed")?;
    let path = dir.join("witness.pk8");
    write_file(&path, key.as_ref(), 0o600, Some(uid))?;
    Ok(STANDARD.encode(pair.public_key().as_ref()))
}

fn collector(values: &Values, recovery: bool) -> CollectorConfig {
    let endpoint = CollectorEndpoint {
        target_id: TARGET.into(),
        native_id: values.native_id.clone(),
        generation_digest: values.generation.clone(),
        database: values.database.clone(),
        endpoint: values.tls_hostname.clone(),
        ip: values.target_public_ip.into(),
        port: 5432,
    };
    CollectorConfig {
        schema_version: 2,
        registration_id: if recovery {
            &values.recovery_registration_id
        } else {
            &values.app_registration_id
        }
        .clone(),
        context: if recovery {
            &values.recovery_context
        } else {
            &values.app_context
        }
        .clone(),
        endpoints: vec![endpoint],
        postgres: Some(PostgresCollectorConfig {
            proxy_sha256: values.proxy_sha256.clone(),
            collect_connect_denial_audit: false,
            collect_iam_inventory: false,
            c3_public_connector: Some(C3PublicConnectorBinding {
                purpose: if recovery {
                    SourcePurpose::Recovery
                } else {
                    SourcePurpose::Application
                },
                target_id: TARGET.into(),
                native_id: values.native_id.clone(),
                generation: values.generation.clone(),
                database: values.database.clone(),
                grant_id: APP_GRANT.into(),
                subject_id: if recovery { RECOVERY } else { APP }.into(),
                route_id: if recovery { RECOVERY_ROUTE } else { APP_ROUTE }.into(),
                target_public_ip: values.target_public_ip,
                tls_hostname: values.tls_hostname.clone(),
            }),
        }),
        c3_direct: (!recovery).then(|| Binding {
            target_id: TARGET.into(),
            native_id: values.native_id.clone(),
            generation: values.generation.clone(),
            region: values.region.clone(),
            route_id: DIRECT_ROUTE.into(),
            subject_id: DIRECT.into(),
            database: values.database.clone(),
            role: values.direct_role.clone(),
            local_ip: values.app_local_ip,
            source_public_ip: values.app_public_ip,
            target_public_ip: values.target_public_ip,
            tls_hostname: values.tls_hostname.clone(),
            ca_sha256: values.ca_sha256.clone(),
            fixture_marker: values.fixture_marker.clone(),
        }),
        route_denial: None,
        kernel_origin: None,
        runtime: None,
        runtime_unix: vec![],
    }
}

fn configs(values: &Values, out: &Path) -> Result<()> {
    let workers = Path::new(WORKERS);
    let app_dir = workers.join("app");
    let connector_dir = workers.join("connector");
    let active_dir = workers.join("active");
    let socket = active_dir.join(".s.PGSQL.5432");
    let app_key = worker_key(&app_dir, APP_UID)?;
    let connector_key = worker_key(&connector_dir, CONNECTOR_UID)?;
    for (dir, uid, config) in [
        (
            &app_dir,
            APP_UID,
            serde_json::json!({
                "control": {"path": app_dir.join("control.sock"), "operator_uid": 0, "operator_gid": WORKER_GID},
                "worker": {"old_directory": workers.join("old"), "active_directory": active_dir, "pool_key": app_dir.join("witness.pk8")}
            }),
        ),
        (
            &connector_dir,
            CONNECTOR_UID,
            serde_json::json!({
                "control": {"path": connector_dir.join("control.sock"), "operator_uid": 0, "operator_gid": WORKER_GID},
                "worker": {"socket_path": socket, "witness_key_path": connector_dir.join("witness.pk8"), "rsa_key_path": connector_dir.join("upstream-rsa.pk8")}
            }),
        ),
    ] {
        let path = dir.join("worker.json");
        write_file(&path, &serde_json::to_vec(&config)?, 0o600, Some(uid))?;
    }
    // This template is replaced with verified PIDs and FDs before registration.
    let selector = |pid, uid| RuntimeUnixProcessSelection {
        selector: veil_db_guard::core::runtime_binding::RuntimeProcessSelector {
            pid,
            expected_boot_id: values.app_boot_id.clone(),
            expected_start_ticks: 1,
            expected_executable_digest: values.collector_binary_digest.clone(),
        },
        fd: 3,
        expected_uid: uid,
    };
    let mut app = collector(values, false);
    app.runtime_unix.push(RuntimeUnixBinding {
        target_id: TARGET.into(),
        grant_id: APP_GRANT.into(),
        subject_id: APP.into(),
        route_id: APP_ROUTE.into(),
        selection: RuntimeUnixSelection {
            app: selector(1, APP_UID),
            connector: selector(2, CONNECTOR_UID),
            socket_path: socket.to_str().ok_or("invalid socket path")?.into(),
            path_uid: CONNECTOR_UID,
            path_gid: WORKER_GID,
            path_mode: 0o660,
        },
        witnesses: Some(RuntimeWitnessPolicy {
            connector_key,
            pool_key: app_key,
            bundle_digest: "1".repeat(64),
            previous_generation: 1,
            active_generation: 2,
            credential_binding_digest: "2".repeat(64),
            not_before: now().saturating_sub(1),
            replacement: None,
        }),
    });
    save(&out.join("app-collector.json"), &app)?;
    save(
        &out.join("recovery-collector.json"),
        &collector(values, true),
    )
}

fn policy(
    values: &Values,
    app: &SourceRegistrationSnapshot,
    recovery: &SourceRegistrationSnapshot,
) -> Result<PolicyRevision> {
    let mut policy = parse_policy(include_str!("core-policy-v2.yaml"))?;
    let target = &mut policy.targets[0];
    target.placement.account_id = values.project.clone();
    target.placement.region = values.region.clone();
    target.resource.native_id = values.native_id.clone();
    target.resource.generation_fingerprint = Some(values.generation.clone());
    target.engine.version = values.engine_version.clone();
    target.engine.database = values.database.clone();
    target.managed_surface.db_identities =
        vec![values.app_db_role.clone(), values.direct_role.clone()];
    target.managed_surface.sql_scopes.clear();
    for (subject, source) in policy.subjects.iter_mut().zip([app, recovery]) {
        subject.identity.principal = source.native_identity.service_account.clone();
        subject.identity.immutable_id = Some(source.native_identity.service_account_id.clone());
        subject.identity.credential_source.kind = CredentialSourceKind::WorkloadIdentity;
        subject.identity.credential_source.reference = source.credential_reference.clone();
    }
    let mut direct_subject = policy.subjects[0].clone();
    direct_subject.id = DIRECT.into();
    policy.subjects.push(direct_subject);
    let grant = &mut policy.grants[0];
    grant.db_identity = values.app_db_role.clone();
    grant.sql_access = Default::default();
    let mut direct_grant = grant.clone();
    direct_grant.id = DIRECT_GRANT.into();
    direct_grant.subject = DIRECT.into();
    direct_grant.db_identity = values.direct_role.clone();
    direct_grant.profile = DIRECT_PROFILE.into();
    policy.grants.push(direct_grant);
    // The direct password role is a probe credential, distinct from the app's
    // IAM database login. Both observations still bind the registered app VM.
    let mut direct_profile = policy.protection_profiles[0].clone();
    direct_profile.id = DIRECT_PROFILE.into();
    direct_profile.kind = ProfileKind::NativePathV1;
    direct_profile.authentication = AuthenticationRequirement::NativeDatabase;
    direct_profile.allowed_routes.truncate(1);
    direct_profile.management_exceptions.clear();
    direct_profile.required_effects = vec![EffectKind::NewConnectionsDenied];
    policy.protection_profiles.push(direct_profile);
    let evaluation = policy
        .evaluation
        .as_mut()
        .ok_or("missing source evaluation")?;
    let mut direct_denial = evaluation.denial_requirements[0].clone();
    direct_denial.profile_id = DIRECT_PROFILE.into();
    evaluation.denial_requirements.push(direct_denial);
    for (binding, source) in policy.source_bindings.iter_mut().zip([app, recovery]) {
        binding.registration_id = source.registration_id.clone();
        binding.revision_digest = source.revision_digest()?;
    }
    policy.source_bindings[0].allowed_uses.push(SourceUse {
        subject_id: DIRECT.into(),
        purpose: SourcePurpose::Application,
    });
    policy.validate()?;
    Ok(policy)
}

fn prepare(policy: &PolicyRevision, at: u64) -> Result<PreparedChange> {
    let plan = build_plan(policy, capabilities_for_policy(policy)?, vec![], at)?;
    Ok(prepare_change(
        policy,
        &plan,
        &[],
        None,
        OperationLimits {
            max_repair_executions: 0,
            ..Default::default()
        },
    )?)
}

fn validate_case(
    change: &PreparedChange,
    case: &RequestedCase,
    source: &SourceRegistrationSnapshot,
    config: &CollectorConfig,
    at: u64,
) -> Result<()> {
    let binding = change
        .policy
        .source_bindings
        .iter()
        .find(|binding| binding.snapshot_ref() == case.address.source)
        .ok_or("A1 case source missing")?;
    let issued = IssuedObservation {
        request: ObservationRequest {
            schema_version: 1,
            request_id: case.id.clone(),
            nonce: "0".repeat(64),
            policy_revision_hash: change.plan.policy_revision_hash.clone(),
            change_hash: change.change_hash.clone(),
            operation_id: "a1-input-check".into(),
            source: binding.clone(),
            source_trust_epoch: source.trust_epoch,
            evaluation_contract: EvaluationContract::SourceBoundV2,
            collector_build_id: source.collector_build_id.clone(),
            verifier_build_id: veil_db_guard::BUILD_ID.into(),
            issued_at: at,
            expires_at: at + 120,
            cases: vec![case.clone()],
        },
        snapshot: source.clone().into(),
    };
    validate_request_scope(&issued.request, change)?;
    validate_source_actor_binding(&issued, change)?;
    config.validate_request(&issued)?;
    Ok(())
}

fn plan(values: &Values, out: &Path) -> Result<()> {
    let mut app: SourceRegistrationSnapshot = load(&out.join("app-registration.json"))?;
    let recovery: SourceRegistrationSnapshot = load(&out.join("recovery-registration.json"))?;
    if [&app, &recovery]
        .iter()
        .any(|source| source.native_identity.jwt_created_at_unix.is_none())
    {
        return Err("A1 source is missing the enrolled JWT creation time".into());
    }
    let mut collector: CollectorConfig = load(&out.join("app-collector.json"))?;
    let at = now();
    let provisional = prepare(&policy(values, &app, &recovery)?, at)?;
    let [runtime] = collector.runtime_unix.as_mut_slice() else {
        return Err("expected one app runtime template".into());
    };
    let witness = runtime
        .witnesses
        .as_mut()
        .ok_or("missing runtime witness pins")?;
    witness.bundle_digest = ConnectionBundle::prepare(
        &provisional,
        APP_GRANT,
        APP_SOURCE,
        APP_ROUTE,
        witness.active_generation,
    )?
    .witness_scope_digest();
    witness.credential_binding_digest =
        runtime_credential_binding_digest(&app, &provisional.policy.targets[0].resource)?;
    let config = serde_json::to_vec(&collector)?;
    app.collector_config_digest = hash_bytes(&config);
    let change = prepare(&policy(values, &app, &recovery)?, at)?;
    let effects = desired_for_change_v2(&change.policy, None, &[], at)?;
    let case =
        |id: &str, subject: &str, route: &str, effect, kind, purpose| -> Result<RequestedCase> {
            let matches = effects.iter().filter(|row| {
                row.address.subject_id == subject
                    && row.address.route.id == route
                    && row.address.effect == effect
            });
            let mut matches = matches;
            let row = matches.next().ok_or("missing A1 effect")?;
            if matches.next().is_some() {
                return Err("ambiguous A1 effect".into());
            }
            Ok(RequestedCase {
                id: id.into(),
                kind,
                address: row.address.clone(),
                purpose,
                endpoint: values.tls_hostname.clone(),
                port: 5432,
                address_family: AddressFamily::Ipv4,
                backend_tls_trust: None,
                login_catalog_targets: vec![],
                mysql_account_host: None,
            })
        };
    let runtime = case(
        "a1-runtime",
        APP,
        APP_ROUTE,
        EffectKindV2::RuntimeBinding,
        FixedObservationCase::RuntimeBinding,
        SourcePurpose::Application,
    )?;
    let app_connection = case(
        "a1-app-new",
        APP,
        APP_ROUTE,
        EffectKindV2::NewConnections,
        FixedObservationCase::NewConnection,
        SourcePurpose::Application,
    )?;
    let recovery_connection = case(
        "a1-recovery-new",
        RECOVERY,
        RECOVERY_ROUTE,
        EffectKindV2::NewConnections,
        FixedObservationCase::TargetHealth,
        SourcePurpose::Recovery,
    )?;
    let direct = case(
        CASE_ID,
        DIRECT,
        DIRECT_ROUTE,
        EffectKindV2::NewConnections,
        FixedObservationCase::DirectPath,
        SourcePurpose::Application,
    )?;
    let recovery_config: CollectorConfig = load(&out.join("recovery-collector.json"))?;
    for case in [&runtime, &app_connection, &direct] {
        validate_case(&change, case, &app, &collector, at)?;
    }
    validate_case(
        &change,
        &recovery_connection,
        &recovery,
        &recovery_config,
        at,
    )?;
    save_bytes(&out.join("pinned-app-collector.json"), &config, 0o600)?;
    save(&out.join("pinned-app-registration.json"), &app)?;
    save(&out.join("prepared-change.json"), &change)?;
    save(
        &out.join("input.json"),
        &serde_json::json!({
            "trial_id": values.trial_id, "run_parent": "/run/vdg-a1/evidence",
            "worker": "/usr/local/libexec/c3d_worker", "setpriv": "/usr/bin/setpriv",
            "app_worker_config": format!("{WORKERS}/app/worker.json"),
            "connector_worker_config": format!("{WORKERS}/connector/worker.json"),
            "app_registration": out.join("pinned-app-registration.json"),
            "app_pinned_config": out.join("pinned-app-collector.json"),
            "recovery_registration": out.join("recovery-registration.json"),
            "recovery_pinned_config": out.join("recovery-collector.json"),
            "prepared_change": out.join("prepared-change.json"),
            "ssh_identity_file": out.join("collector-key"),
            "gcloud": values.gcloud, "curl": "/usr/bin/curl", "reader_identity": values.reader_identity,
            "app_instance_name": "a1-app",
            "runtime_case": runtime, "app_connection_case": app_connection,
            "recovery_connection_case": recovery_connection, "direct_case": direct,
        }),
    )
}
