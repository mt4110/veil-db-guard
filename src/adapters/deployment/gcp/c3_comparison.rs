//! Read-only management evidence for the historical C3-A comparison.
//! Provider JSON is normalized through the authenticated Admin API transport.
//! The local dispatch record supplies the approval and send time.
use super::connector_change::{
    Api, dedicated_instance, idle_operations, operation_matches, parse_snapshot, target_parts,
};
use super::{CloudSqlProvider, GcloudProvider, ReadbackTransportProfile};
use crate::{
    adapters::{
        evidence::SystemEvidenceClock,
        source::c3_direct::{AdmittedPhase, Binding, attempt_ids},
    },
    core::{
        closure_comparison::{Control, Operation, Phase, Plan},
        evidence::{MAX_CAPTURE_SECONDS, MAX_CLOCK_SKEW_SECONDS},
        hash_bytes,
        operation::StoreError,
        policy::{valid_hash, valid_id},
        ports::EvidenceClock,
        source::SourceRegistrationSnapshot,
    },
    evidence_store::EvidenceStore,
    operation_store::{
        OperationStore,
        connector_change::{Action, Snapshot, State, observed_recovery::RecoveryState},
    },
};
use std::{
    collections::BTreeSet,
    sync::Mutex,
    time::{Duration, Instant},
};

mod database;
mod gce_source;
mod iam;
mod network;
pub use gce_source::GceSourceObservation;

pub struct ReadbackRequest<'a> {
    pub app_registration: &'a str,
    pub app_instance_name: &'a str,
    pub app_pinned_config: &'a [u8],
    pub recovery_registration: &'a str,
}

/// Authentication mode for the dedicated readback timing comparison.
#[derive(Clone, Copy)]
pub enum ReadbackAuth {
    Scoped,
    PerRequest,
}

#[derive(Clone, serde::Serialize)]
pub struct ReadbackTiming {
    phase: &'static str,
    started_ms: u128,
    elapsed_ms: u128,
    completed: bool,
}

pub struct ReadbackProfile {
    started: Instant,
    timings: Mutex<Vec<ReadbackTiming>>,
    transport: Mutex<ReadbackTransportProfile>,
}

#[derive(serde::Serialize)]
pub struct ReadbackMetrics {
    phases: Vec<ReadbackTiming>,
    transport: ReadbackTransportProfile,
}

impl Default for ReadbackProfile {
    fn default() -> Self {
        Self {
            started: Instant::now(),
            timings: Mutex::new(Vec::new()),
            transport: Mutex::new(ReadbackTransportProfile::default()),
        }
    }
}

impl ReadbackProfile {
    pub fn snapshot(&self) -> ReadbackMetrics {
        let mut result = self.timings.lock().expect("timing mutex").clone();
        result.sort_by_key(|entry| (entry.started_ms, entry.phase));
        ReadbackMetrics {
            phases: result,
            transport: *self.transport.lock().expect("transport timing mutex"),
        }
    }

    fn record(&self, phase: &'static str, started: Instant, completed: bool) {
        let timing = ReadbackTiming {
            phase,
            started_ms: started.duration_since(self.started).as_millis(),
            elapsed_ms: started.elapsed().as_millis(),
            completed,
        };
        self.timings.lock().expect("timing mutex").push(timing);
    }

    fn measure<T>(
        &self,
        phase: &'static str,
        work: impl FnOnce() -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        let started = Instant::now();
        let result = work();
        self.record(phase, started, result.is_ok());
        result
    }
}

#[derive(Clone, Copy)]
struct ReadWindow<'a> {
    started_at: u64,
    clock: &'a (dyn EvidenceClock + Sync),
}

impl ReadWindow<'_> {
    fn check(self) -> Result<(), StoreError> {
        check_read_window(self.started_at, self.clock.now())
    }
}

fn check_read_window(started_at: u64, now: u64) -> Result<(), StoreError> {
    if started_at == 0 || now < started_at || now - started_at >= MAX_CAPTURE_SECONDS {
        return Err(StoreError::Stale);
    }
    Ok(())
}

struct IndependentInvariants {
    started_at: u64,
    finished_at: u64,
    iam_digest: String,
    network_digest: String,
    database: database::Observation,
}

fn collect_independent(
    clock: &impl EvidenceClock,
    iam: impl FnOnce() -> Result<String, StoreError> + Send,
    network: impl FnOnce() -> Result<String, StoreError> + Send,
    database: impl FnOnce() -> Result<database::Observation, StoreError> + Send,
) -> Result<IndependentInvariants, StoreError> {
    let started_at = clock.now();
    let (iam_digest, network_digest, database) = std::thread::scope(|scope| {
        let iam = scope.spawn(iam);
        let network = scope.spawn(network);
        let database = scope.spawn(database);
        // Join every branch, including on a failed read. No partial result is
        // released and a missing observation never becomes an empty digest.
        let results = (iam.join(), network.join(), database.join());
        Ok::<_, StoreError>((
            results.0.map_err(|_| StoreError::Unresolved)??,
            results.1.map_err(|_| StoreError::Unresolved)??,
            results.2.map_err(|_| StoreError::Unresolved)??,
        ))
    })?;
    let finished_at = clock.now();
    if started_at == 0 || finished_at < started_at || finished_at - started_at > MAX_CAPTURE_SECONDS
    {
        return Err(StoreError::Stale);
    }
    if ![&iam_digest, &network_digest, &database.digest]
        .iter()
        .all(|v| valid_hash(v))
    {
        return Err(StoreError::Invalid);
    }
    Ok(IndependentInvariants {
        started_at,
        finished_at,
        iam_digest,
        network_digest,
        database,
    })
}

impl GcloudProvider {
    /// Produce the only external entry for a C3-D comparison readback. All
    /// three collectors are independent authenticated reads. The final GCE
    /// and SQL reads guard against a changed registration, attachment or
    /// target settings during acquisition.
    pub fn collect_c3_readback(
        &mut self,
        ledger: &mut EvidenceStore,
        request: ReadbackRequest<'_>,
        clock: &SystemEvidenceClock,
    ) -> Result<Readback, StoreError> {
        self.collect_c3_readback_profiled(
            ledger,
            request,
            clock,
            ReadbackAuth::Scoped,
            &ReadbackProfile::default(),
        )
    }

    pub fn collect_c3_readback_profiled(
        &mut self,
        ledger: &mut EvidenceStore,
        request: ReadbackRequest<'_>,
        clock: &SystemEvidenceClock,
        auth: ReadbackAuth,
        profile: &ReadbackProfile,
    ) -> Result<Readback, StoreError> {
        let window = ReadWindow {
            started_at: clock.now(),
            clock,
        };
        window.check()?;
        let (result, transport) = self.with_readback_transport_profile(|provider| match auth {
            ReadbackAuth::PerRequest => {
                provider.collect_c3_readback_inner(ledger, request, clock, window, profile)
            }
            ReadbackAuth::Scoped => {
                let started = Instant::now();
                let mut acquired = false;
                let result = provider.with_scoped_read_credential(
                    Duration::from_secs(MAX_CAPTURE_SECONDS),
                    |provider| {
                        acquired = true;
                        profile.record("read_credential", started, true);
                        provider.collect_c3_readback_inner(ledger, request, clock, window, profile)
                    },
                );
                if !acquired {
                    profile.record("read_credential", started, false);
                }
                result
            }
        });
        *profile.transport.lock().expect("transport timing mutex") = transport;
        result
    }

    fn collect_c3_readback_inner(
        &mut self,
        ledger: &mut EvidenceStore,
        request: ReadbackRequest<'_>,
        clock: &SystemEvidenceClock,
        window: ReadWindow<'_>,
        profile: &ReadbackProfile,
    ) -> Result<Readback, StoreError> {
        window.check()?;
        let observe_app = |ledger: &mut EvidenceStore| {
            window.check()?;
            self.read_registered_c3_gce_source(
                ledger,
                request.app_registration,
                request.app_instance_name,
                request.app_pinned_config,
                clock,
            )
        };
        let observe_scope = |ledger: &mut EvidenceStore, reader_phase, source_phase| {
            std::thread::scope(|scope| {
                let identity = scope.spawn(|| {
                    profile.measure(reader_phase, || {
                        window.check()?;
                        self.readback_provider()
                            .execution_identity()
                            .map_err(|_| StoreError::Unresolved)
                    })
                });
                let source = profile.measure(source_phase, || observe_app(ledger));
                Ok::<_, StoreError>((
                    identity.join().map_err(|_| StoreError::Unresolved)??,
                    source?,
                ))
            })
        };
        // Both authenticated reads finish before the independent inventories
        // begin. Repeat both afterward before the final SQL/operations check.
        let (reader_identity, source) =
            observe_scope(ledger, "reader_identity_before", "app_source_before")?;
        let recovery = ledger
            .source_snapshot(request.recovery_registration)
            .map_err(|_| StoreError::Unresolved)?;
        let recovery_gce = recovery
            .gce()
            .filter(|r| r.gce_host.is_some())
            .ok_or(StoreError::Unresolved)?;
        if recovery_gce.registration_id == source.registration
            || recovery_gce.native_identity.instance_id == source.native_identity.instance_id
            || recovery_gce.native_identity.service_account_id
                == source.native_identity.service_account_id
        {
            return Err(StoreError::Conflict);
        }
        let collected = profile.measure("parallel_invariants", || {
            collect_independent(
                clock,
                || profile.measure("iam", || iam::collect(self, &source, recovery_gce, window)),
                || profile.measure("vpc", || network::collect(self, &source, window)),
                || {
                    profile.measure("database", || {
                        database::collect(self, &source, recovery_gce, window)
                    })
                },
            )
        })?;
        let (latest_identity, latest) =
            observe_scope(ledger, "reader_identity_after", "app_source_after")?;
        if latest_identity != reader_identity
            || source.revision != latest.revision
            || source.attachment_digest != latest.attachment_digest
            || source.binding != latest.binding
            || ledger
                .source_snapshot(request.recovery_registration)
                .map_err(|_| StoreError::Unresolved)?
                != recovery
        {
            return Err(StoreError::Conflict);
        }
        profile.measure("final_sql_and_operations", || {
            readback(
                self,
                &latest,
                recovery_gce,
                &collected,
                window.started_at,
                &reader_identity,
                clock,
            )
        })
    }
}

/// Normalized management evidence may be serialized for the trial record.
/// Deserialization is deliberately unavailable. Only the authenticated
/// collector can create a value for use by the controller.
#[derive(Clone, serde::Serialize)]
pub struct Readback {
    started_at: u64,
    finished_at: u64,
    snapshot: Snapshot,
    binding: Binding,
    source_registration: String,
    source_revision: String,
    recovery_registration: String,
    recovery_revision: String,
    invariant_digest: String,
    scope: String,
    operations: BTreeSet<String>,
}
impl Readback {
    pub fn scope(&self) -> &str {
        &self.scope
    }
}

fn readback(
    api: &mut impl Api,
    source: &GceSourceObservation,
    recovery: &SourceRegistrationSnapshot,
    independent: &IndependentInvariants,
    started_at: u64,
    reader_identity: &str,
    clock: &impl EvidenceClock,
) -> Result<Readback, StoreError> {
    let binding = source.binding();
    let (project, instance) = target_parts(&binding.native_id)?;
    let sql_started_at = clock.now();
    check_read_window(started_at, sql_started_at)?;
    if source.finished_at > sql_started_at
        || sql_started_at - source.finished_at > MAX_CLOCK_SKEW_SECONDS
        || source.started_at < independent.finished_at
        || independent.finished_at > sql_started_at
        || independent.started_at < started_at
        || started_at > sql_started_at
        || sql_started_at - started_at > MAX_CAPTURE_SECONDS
    {
        return Err(StoreError::Stale);
    }
    let value = api.get(&format!("/v1/{}", binding.native_id))?;
    let snapshot = parse_snapshot(&binding.native_id, &value)?;
    let config = &value["settings"]["ipConfiguration"];
    let expected_cidr = format!("{}/32", binding.source_public_ip);
    let expected_ip = binding.target_public_ip.to_string();
    let authorized = config["authorizedNetworks"]
        .as_array()
        .ok_or(StoreError::Invalid)?;
    let public_ips: Vec<_> = value["ipAddresses"]
        .as_array()
        .ok_or(StoreError::Invalid)?
        .iter()
        .filter(|ip| ip["type"] == "PRIMARY")
        .collect();
    if snapshot != independent.database.snapshot
        || snapshot.generation != binding.generation
        || snapshot.required.is_none()
        || value["region"] != binding.region
        || value["connectionName"] != format!("{project}:{}:{instance}", binding.region)
        || value["databaseVersion"] != "POSTGRES_16"
        || !dedicated_instance(&value, binding.source_public_ip)
        || !matches!(public_ips.as_slice(), [ip] if ip["ipAddress"] == expected_ip)
        || !matches!(authorized.as_slice(), [entry] if entry["value"] == expected_cidr && entry.get("expirationTime").is_none())
    {
        return Err(StoreError::Conflict);
    }
    check_read_window(started_at, clock.now())?;
    let operations = idle_operations(api, &binding.native_id)?;
    let finished_at = clock.now();
    if finished_at < sql_started_at || finished_at - started_at > MAX_CAPTURE_SECONDS {
        return Err(StoreError::Stale);
    }
    let recovery_revision = recovery
        .revision_digest()
        .map_err(|_| StoreError::Invalid)?;
    let invariant_digest = hash_bytes(
        &serde_json::to_vec(&(
            "veil-db-guard/c3-gcp-invariants/v3",
            reader_identity,
            &snapshot.invariant_digest,
            &source.attachment_digest,
            &recovery.registration_id,
            &recovery_revision,
            &independent.iam_digest,
            &independent.network_digest,
            &independent.database.digest,
        ))
        .map_err(|_| StoreError::Invalid)?,
    );
    let scope = binding
        .scope_digest(source.source_revision(), &invariant_digest)
        .map_err(|_| StoreError::Invalid)?;
    Ok(Readback {
        started_at,
        finished_at,
        snapshot,
        binding: binding.clone(),
        source_registration: source.registration.clone(),
        source_revision: source.revision.clone(),
        recovery_registration: recovery.registration_id.clone(),
        recovery_revision,
        invariant_digest,
        scope,
        operations,
    })
}

pub struct ChangeEvidence {
    operation_id: String,
    parent_operation: String,
    approval: String,
    change_before: Snapshot,
    original_close_id: Option<String>,
    binding: Binding,
    sent_at: u64,
    finished_at: u64,
    required: bool,
}

pub enum PhaseChange<'a> {
    Close(&'a str),
    Restore(&'a str),
}

/// Re-read the exact native operation acknowledged by the local ledger. API
/// operation history and settings equality cannot stand in for that ID.
pub fn operation(
    api: &mut impl Api,
    store: &OperationStore,
    binding: &Binding,
    change: PhaseChange<'_>,
    clock: &impl EvidenceClock,
) -> Result<ChangeEvidence, StoreError> {
    let (local, parent_operation, approval, native_id, sent_at, required) = match change {
        PhaseChange::Close(id) => {
            let r = store.connector_comparison_record(id)?;
            let native = match r.state {
                State::Accepted { operation_id }
                | State::Unattributed { operation_id }
                | State::Applied { operation_id, .. } => operation_id,
                _ => return Err(StoreError::Unresolved),
            };
            if r.change.action != Action::Close {
                return Err(StoreError::Conflict);
            }
            (
                r.change,
                store.connector_comparison_parent(id)?,
                r.approval,
                native,
                r.sent_at,
                true,
            )
        }
        PhaseChange::Restore(id) => {
            let r = store.observed_recovery_comparison_record(id)?;
            let RecoveryState::Observed { operation_id, .. } = r.state else {
                return Err(StoreError::Unresolved);
            };
            (
                r.plan.change,
                r.parent_operation,
                r.approval,
                operation_id,
                r.sent_at,
                false,
            )
        }
    };
    let sent_at = sent_at.ok_or(StoreError::Unresolved)?;
    let parent = store.get(&parent_operation)?;
    let grant = store.load_approval(&approval)?;
    if local.target != binding.native_id
        || local.before.generation != binding.generation
        || local.before.required != Some(!required)
        || parent.approval_id != approval
        || parent.change_hash != grant.change_hash
        || sent_at < parent.created_at
        || sent_at < grant.issued_at
        || sent_at
            >= if required {
                grant.forward_valid_until
            } else {
                grant.recovery_valid_until
            }
        || !valid_id(&native_id)
    {
        return Err(StoreError::Conflict);
    }
    let (project, instance) = target_parts(&local.target)?;
    let value = api.get(&format!("/v1/projects/{project}/operations/{native_id}"))?;
    if !operation_matches(&value, project, instance)
        || value["name"] != native_id
        || value["status"] != "DONE"
        || value.get("error").is_some()
        || value.get("apiWarning").is_some()
    {
        return Err(StoreError::Unresolved);
    }
    let timestamp = |name: &str| {
        crate::adapters::source::denial::timestamp(value[name].as_str().ok_or(StoreError::Invalid)?)
            .map_err(|_| StoreError::Invalid)
    };
    let accepted_at = timestamp("insertTime")?;
    let finished_at = timestamp("endTime")?;
    if accepted_at.saturating_add(MAX_CLOCK_SKEW_SECONDS) < sent_at
        || finished_at < accepted_at
        || finished_at.saturating_add(MAX_CLOCK_SKEW_SECONDS) > clock.now()
    {
        return Err(StoreError::Stale);
    }
    Ok(ChangeEvidence {
        operation_id: native_id,
        parent_operation,
        approval,
        original_close_id: match local.action {
            Action::Restore { close_id } => Some(close_id),
            Action::Close => None,
        },
        change_before: local.before,
        binding: binding.clone(),
        sent_at,
        finished_at,
        required,
    })
}

/// Before/after are authenticated reads bracketing the original archived
/// source request. The previous readback is the preceding phase's after read.
pub struct PhaseEvidence<'a> {
    pub previous: Option<&'a Readback>,
    pub before: &'a Readback,
    pub after: &'a Readback,
    pub change: Option<&'a ChangeEvidence>,
    pub direct: &'a AdmittedPhase,
    pub app: Option<Control>,
    pub recovery: Option<Control>,
}

pub fn phase(plan: &Plan, index: usize, evidence: PhaseEvidence<'_>) -> Result<Phase, StoreError> {
    let PhaseEvidence {
        previous,
        before,
        after,
        change,
        direct,
        app,
        recovery,
    } = evidence;
    let planned = plan.phases.get(index).ok_or(StoreError::Invalid)?;
    let closed = index % 2 == 1;
    let request_id = direct.request_id();
    if before.scope != plan.scope
        || after.scope != plan.scope
        || before.binding != *direct.binding()
        || after.binding != *direct.binding()
        || before.source_registration != direct.source_registration()
        || after.source_registration != direct.source_registration()
        || before.source_revision != direct.source_revision()
        || after.source_revision != direct.source_revision()
        || direct.source_id() != plan.app_source
        || before.snapshot != after.snapshot
        || before.snapshot.required != Some(closed)
        || before.operations != after.operations
        || before.finished_at > direct.issued_at()
        || direct
            .capture_finished_at()
            .saturating_add(MAX_CLOCK_SKEW_SECONDS)
            > after.started_at
        || planned.attempts != attempt_ids(request_id)
    {
        return Err(StoreError::Conflict);
    }
    let plan_digest = plan.digest();
    let operation = match (index, change, previous, planned.approval.as_deref()) {
        (0, None, None, None) => None,
        (1..=3, Some(change), Some(previous), Some(approval))
            if change.binding == before.binding
                && previous.scope == plan.scope
                && previous.snapshot == change.change_before
                && previous.finished_at < change.sent_at
                && change.required == closed
                && change.approval == approval
                && change.parent_operation == direct.operation_id()
                && !previous.operations.contains(&change.operation_id)
                && before.operations.contains(&change.operation_id)
                && previous.operations.is_subset(&before.operations)
                && before.operations.len() == previous.operations.len() + 1
                && change.finished_at.saturating_add(MAX_CLOCK_SKEW_SECONDS)
                    <= before.started_at =>
        {
            Some(Operation {
                id: change.operation_id.clone(),
                approval: change.approval.clone(),
                plan_digest: plan_digest.clone(),
                scope: plan.scope.clone(),
                sent_at: change.sent_at,
                finished_at: change.finished_at,
                succeeded: true,
            })
        }
        _ => return Err(StoreError::Conflict),
    };
    let attempts = direct
        .attempts(&before.invariant_digest)
        .map_err(|_| StoreError::Invalid)?;
    Ok(Phase {
        plan_digest,
        scope_before: before.scope.clone(),
        scope_after: after.scope.clone(),
        request_id: request_id.into(),
        issued_at: direct.issued_at(),
        read_before_at: before.finished_at,
        read_after_at: after.finished_at,
        enforcement_required: before.snapshot.required,
        settings_version: before.snapshot.version,
        operation,
        attempts,
        app,
        recovery,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapters::deployment::gcp::{connector_change::PatchError, generation_fingerprint};
    use serde_json::{Value, json};

    struct Clock;
    impl EvidenceClock for Clock {
        fn now(&self) -> u64 {
            100
        }
    }

    struct ReadApi {
        instance: Value,
        operations: Value,
    }
    impl Api for ReadApi {
        fn get(&mut self, path: &str) -> Result<Value, StoreError> {
            match path {
                "/v1/projects/fixture/instances/postgres" => Ok(self.instance.clone()),
                "/v1/projects/fixture/operations?instance=postgres&maxResults=100" => {
                    Ok(self.operations.clone())
                }
                _ => panic!("unexpected API path {path}"),
            }
        }
        fn patch(&mut self, _: &str, _: &Value) -> Result<Value, PatchError> {
            panic!("comparison is read-only")
        }
    }

    #[test]
    fn readback_requires_exact_owned_route_and_complete_operation_history() {
        let created = "2026-10-30T03:00:00Z";
        let binding = Binding {
            target_id: "fixture".into(),
            native_id: "projects/fixture/instances/postgres".into(),
            generation: generation_fingerprint("fixture", "postgres", created),
            region: "asia-northeast1".into(),
            route_id: "direct".into(),
            subject_id: "app".into(),
            database: "fixture".into(),
            role: "veil_probe".into(),
            local_ip: "10.1.0.2".parse().unwrap(),
            source_public_ip: "34.84.12.1".parse().unwrap(),
            target_public_ip: "34.84.12.2".parse().unwrap(),
            tls_hostname: "fixture.example.invalid".into(),
            ca_sha256: "a".repeat(64),
            fixture_marker: "b".repeat(64),
        };
        let (mut recovery, _, _) = gce_source::tests::fixture();
        let source = GceSourceObservation {
            registration: "fixture-source".into(),
            revision: "c".repeat(64),
            binding: binding.clone(),
            started_at: 100,
            finished_at: 100,
            attachment_digest: "a".repeat(64),
            native_identity: recovery.native_identity.clone(),
            instance_self_link: "fixture-instance".into(),
            network_self_link: "fixture-network".into(),
            subnetwork_self_link: "fixture-subnetwork".into(),
        };
        recovery.registration_id = "fixture-recovery".into();
        let mut api = ReadApi {
            instance: json!({
                "project": "fixture", "name": "postgres", "region": binding.region,
                "connectionName": "fixture:asia-northeast1:postgres",
                "createTime": created, "state": "RUNNABLE",
                "databaseVersion": "POSTGRES_16",
                "databaseInstalledVersion": "POSTGRES_16_15",
                "instanceType": "CLOUD_SQL_INSTANCE",
                "ipAddresses": [{"type": "PRIMARY", "ipAddress": binding.target_public_ip.to_string()}],
                "settings": {
                    "settingsVersion": "1", "connectorEnforcement": "NOT_REQUIRED",
                    "edition": "ENTERPRISE", "availabilityType": "ZONAL",
                    "ipConfiguration": {
                        "ipv4Enabled": true,
                        "authorizedNetworks": [{"value": format!("{}/32", binding.source_public_ip)}],
                    }
                }
            }),
            operations: json!({"items": [{"name": "create", "targetProject": "fixture",
                "targetId": "postgres", "status": "DONE"}]}),
        };
        let mut independent = collect_independent(
            &Clock,
            || Ok("d".repeat(64)),
            || Ok("e".repeat(64)),
            || {
                Ok(database::Observation {
                    digest: "f".repeat(64),
                    snapshot: parse_snapshot(&binding.native_id, &api.instance)?,
                })
            },
        )
        .unwrap();
        let open = readback(
            &mut api,
            &source,
            &recovery,
            &independent,
            97,
            "fixture-reader",
            &Clock,
        )
        .unwrap();
        assert_eq!(open.started_at, 97);
        assert_eq!(open.source_registration, source.source_registration());
        assert_eq!(open.recovery_registration, recovery.registration_id);
        api.instance["settings"]["settingsVersion"] = json!("2");
        api.instance["settings"]["connectorEnforcement"] = json!("REQUIRED");
        assert_eq!(
            readback(
                &mut api,
                &source,
                &recovery,
                &independent,
                97,
                "fixture-reader",
                &Clock
            )
            .err(),
            Some(StoreError::Conflict)
        );
        independent.database.snapshot = parse_snapshot(&binding.native_id, &api.instance).unwrap();
        let closed = readback(
            &mut api,
            &source,
            &recovery,
            &independent,
            97,
            "fixture-reader",
            &Clock,
        )
        .unwrap();
        assert_eq!(open.scope(), closed.scope());
        assert_ne!(open.snapshot, closed.snapshot);
        independent.iam_digest = "1".repeat(64);
        let changed = readback(
            &mut api,
            &source,
            &recovery,
            &independent,
            97,
            "fixture-reader",
            &Clock,
        )
        .unwrap();
        assert_ne!(changed.scope(), closed.scope());
        api.operations["nextPageToken"] = json!("more");
        assert_eq!(
            readback(
                &mut api,
                &source,
                &recovery,
                &independent,
                97,
                "fixture-reader",
                &Clock
            )
            .err(),
            Some(StoreError::Unresolved)
        );
        api.operations = json!({"items": []});
        api.instance["settings"]["ipConfiguration"]["authorizedNetworks"][0]["value"] =
            json!("0.0.0.0/0");
        assert_eq!(
            readback(
                &mut api,
                &source,
                &recovery,
                &independent,
                97,
                "fixture-reader",
                &Clock
            )
            .err(),
            Some(StoreError::Conflict)
        );
    }
    #[test]
    fn read_window_excludes_expired_or_reversed_clock() {
        assert_eq!(check_read_window(100, 144), Ok(()));
        for at in [99, 145, 150] {
            assert_eq!(check_read_window(100, at), Err(StoreError::Stale));
        }
    }

    #[test]
    fn incomplete_collectors_never_release_a_partial_invariant() {
        let result = collect_independent(
            &Clock,
            || Ok("d".repeat(64)),
            || Err(StoreError::Unresolved),
            || {
                Ok(database::Observation {
                    digest: "f".repeat(64),
                    snapshot: Snapshot {
                        generation: "a".repeat(64),
                        invariant_digest: "b".repeat(64),
                        version: 1,
                        required: Some(false),
                    },
                })
            },
        );
        assert_eq!(result.err(), Some(StoreError::Unresolved));
    }
}

#[cfg(unix)]
pub mod acceptance;
