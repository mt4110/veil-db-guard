//! Exact IPv4 assignment for the C3-direct collector's current registration.
//! This read covers the VM attachment only. VPC policy and effective egress
//! belong to the comparison's independent network observation.
use super::Binding;
use crate::{
    adapters::{
        deployment::gcp::GcloudProvider,
        source::{denial::timestamp, gce_host::CollectorConfig},
    },
    core::{
        evidence::MAX_CLOCK_SKEW_SECONDS,
        hash_bytes,
        operation::StoreError,
        ports::EvidenceClock,
        source::{GceVmIdentity, SourceRegistrationSnapshot},
    },
    evidence_store::EvidenceStore,
};
use serde::Deserialize;
use std::net::Ipv4Addr;

/// The only production constructor performs the authenticated Compute read
/// against the current ledger registration and its pinned collector config.
pub struct GceSourceObservation {
    pub(super) registration: String,
    pub(super) revision: String,
    pub(super) binding: Binding,
    pub(super) started_at: u64,
    pub(super) finished_at: u64,
    pub(super) attachment_digest: String,
    pub(super) native_identity: GceVmIdentity,
    pub(super) instance_self_link: String,
    pub(super) network_self_link: String,
    pub(super) subnetwork_self_link: String,
}

impl GceSourceObservation {
    pub fn source_registration(&self) -> &str {
        &self.registration
    }

    pub fn source_revision(&self) -> &str {
        &self.revision
    }

    pub fn binding(&self) -> &Binding {
        &self.binding
    }
}

impl GcloudProvider {
    /// `instance_name` is a lookup hint. The provider response must match the
    /// registered immutable instance ID and creation timestamp as well as the
    /// route's pinned local and public IPv4 addresses on a single interface.
    pub fn read_registered_c3_gce_source(
        &self,
        ledger: &mut EvidenceStore,
        registration: &str,
        instance_name: &str,
        pinned_config: &[u8],
        clock: &impl EvidenceClock,
    ) -> Result<GceSourceObservation, StoreError> {
        read_registered(
            ledger,
            registration,
            instance_name,
            pinned_config,
            clock,
            |path| {
                self.rest_bytes("compute.googleapis.com", "GET", path, None, false)
                    .map_err(|_| StoreError::Unresolved)
            },
        )
    }
}

fn read_registered(
    ledger: &mut EvidenceStore,
    registration: &str,
    instance_name: &str,
    pinned_config: &[u8],
    clock: &impl EvidenceClock,
    get: impl FnOnce(&str) -> Result<Vec<u8>, StoreError>,
) -> Result<GceSourceObservation, StoreError> {
    let started_at = clock.now();
    let snapshot = ledger
        .source_snapshot(registration)
        .map_err(|_| StoreError::Unresolved)?;
    let source = snapshot.gce().ok_or(StoreError::Unresolved)?;
    let binding = pinned_binding(source, pinned_config)?;
    let path = instance_path(source, instance_name)?;
    let response = get(&path)?;
    let attachment = attachment(&response, source, instance_name, &binding)?;
    let current = ledger
        .source_snapshot(registration)
        .map_err(|_| StoreError::Unresolved)?;
    if current != snapshot {
        return Err(StoreError::Conflict);
    }
    let finished_at = clock.now();
    if started_at == 0
        || finished_at < started_at
        || finished_at - started_at > MAX_CLOCK_SKEW_SECONDS
    {
        return Err(StoreError::Stale);
    }
    Ok(GceSourceObservation {
        registration: registration.into(),
        revision: source.revision_digest().map_err(|_| StoreError::Invalid)?,
        binding,
        started_at,
        finished_at,
        attachment_digest: attachment.digest,
        native_identity: source.native_identity.clone(),
        instance_self_link: attachment.instance,
        network_self_link: attachment.network,
        subnetwork_self_link: attachment.subnetwork,
    })
}

fn pinned_binding(
    source: &SourceRegistrationSnapshot,
    bytes: &[u8],
) -> Result<Binding, StoreError> {
    let profile = source.gce_host.as_ref().ok_or(StoreError::Unresolved)?;
    if bytes.len() > 65_536 || hash_bytes(bytes) != source.collector_config_digest {
        return Err(StoreError::Conflict);
    }
    let config: CollectorConfig = serde_json::from_slice(bytes).map_err(|_| StoreError::Invalid)?;
    let binding = config.c3_direct.ok_or(StoreError::Unresolved)?;
    binding.validate().map_err(|_| StoreError::Invalid)?;
    if config.registration_id != source.registration_id
        || config.context.uid != profile.execution_uid
        || config.context.digest().map_err(|_| StoreError::Invalid)?
            != source.network_context_digest
        || config
            .endpoints
            .iter()
            .filter(|endpoint| binding.matches_endpoint(endpoint))
            .count()
            != 1
    {
        return Err(StoreError::Conflict);
    }
    Ok(binding)
}

fn gce_name(name: &str) -> bool {
    (1..=63).contains(&name.len())
        && name.as_bytes()[0].is_ascii_lowercase()
        && !name.ends_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn instance_path(source: &SourceRegistrationSnapshot, name: &str) -> Result<String, StoreError> {
    let vm = &source.native_identity;
    if ![&vm.project_id, &vm.zone, name].into_iter().all(gce_name) {
        return Err(StoreError::Invalid);
    }
    // Select only the provider fields used by the verifier. Instance metadata
    // and other unrelated resources may contain secrets.
    Ok(format!(
        "/compute/v1/projects/{}/zones/{}/instances/{name}?fields=kind,id,name,zone,creationTimestamp,selfLink,status,serviceAccounts(email),networkInterfaces(name,network,subnetwork,networkIP,accessConfigs(type,natIP))",
        vm.project_id, vm.zone
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Instance {
    kind: String,
    id: String,
    name: String,
    zone: String,
    creation_timestamp: String,
    self_link: String,
    status: String,
    service_accounts: Vec<ServiceAccount>,
    network_interfaces: Vec<Interface>,
}

#[derive(Deserialize)]
struct ServiceAccount {
    email: String,
}

#[derive(Deserialize)]
struct Interface {
    name: String,
    network: String,
    subnetwork: String,
    #[serde(rename = "networkIP")]
    local_ip: Ipv4Addr,
    #[serde(rename = "accessConfigs")]
    access_configs: Vec<AccessConfig>,
}

#[derive(Deserialize)]
struct AccessConfig {
    #[serde(rename = "type")]
    kind: String,
    #[serde(rename = "natIP")]
    public_ip: Ipv4Addr,
}

struct Attachment {
    digest: String,
    instance: String,
    network: String,
    subnetwork: String,
}

fn attachment(
    bytes: &[u8],
    source: &SourceRegistrationSnapshot,
    name: &str,
    binding: &Binding,
) -> Result<Attachment, StoreError> {
    let vm = &source.native_identity;
    let instance: Instance = serde_json::from_slice(bytes).map_err(|_| StoreError::Invalid)?;
    let zone = format!(
        "https://www.googleapis.com/compute/v1/projects/{}/zones/{}",
        vm.project_id, vm.zone
    );
    let [nic] = instance.network_interfaces.as_slice() else {
        return Err(StoreError::Conflict);
    };
    let [access] = nic.access_configs.as_slice() else {
        return Err(StoreError::Conflict);
    };
    if instance.kind != "compute#instance"
        || instance.id != vm.instance_id
        || instance.name != name
        || instance.zone != zone
        || instance.self_link != format!("{zone}/instances/{name}")
        || instance.status != "RUNNING"
        || compute_timestamp(&instance.creation_timestamp)? != vm.created_at_unix
        || !matches!(instance.service_accounts.as_slice(), [account] if account.email == vm.service_account)
        || nic.name != "nic0"
        || nic.local_ip != binding.local_ip
        || access.kind != "ONE_TO_ONE_NAT"
        || access.public_ip != binding.source_public_ip
        || nic.network.is_empty()
        || nic.subnetwork.is_empty()
    {
        return Err(StoreError::Conflict);
    }
    let digest = hash_bytes(
        &serde_json::to_vec(&(
            "veil-db-guard/c3-gce-source-attachment/v1",
            &instance.self_link,
            &instance.id,
            &nic.name,
            &nic.network,
            &nic.subnetwork,
            nic.local_ip,
            access.public_ip,
        ))
        .map_err(|_| StoreError::Invalid)?,
    );
    Ok(Attachment {
        digest,
        instance: instance.self_link,
        network: nic.network.clone(),
        subnetwork: nic.subnetwork.clone(),
    })
}

// Compute returns RFC3339 timestamps with a numeric offset as well as UTC Z.
// Compare at the registration's second precision and reuse calendar checking.
fn compute_timestamp(value: &str) -> Result<u64, StoreError> {
    if value.ends_with('Z') {
        return timestamp(value).map_err(|_| StoreError::Invalid);
    }
    let offset_start = value.len().checked_sub(6).ok_or(StoreError::Invalid)?;
    let local = value.get(..offset_start).ok_or(StoreError::Invalid)?;
    let [sign @ (b'+' | b'-'), h1, h2, b':', m1, m2] = &value.as_bytes()[offset_start..] else {
        return Err(StoreError::Invalid);
    };
    let pair = |a: &u8, b: &u8| {
        if a.is_ascii_digit() && b.is_ascii_digit() {
            Some(u64::from((a - b'0') * 10 + (b - b'0')))
        } else {
            None
        }
    };
    let hours = pair(h1, h2)
        .filter(|h| *h < 24)
        .ok_or(StoreError::Invalid)?;
    let minutes = pair(m1, m2)
        .filter(|m| *m < 60)
        .ok_or(StoreError::Invalid)?;
    let offset = hours * 3600 + minutes * 60;
    let unix = timestamp(&format!("{local}Z")).map_err(|_| StoreError::Invalid)?;
    if *sign == b'+' {
        unix.checked_sub(offset)
    } else {
        unix.checked_add(offset)
    }
    .ok_or(StoreError::Invalid)
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::{
        adapters::source::gce_host::{CollectorEndpoint, LinuxHostContext},
        core::source::{GceHostProfile, GceVmIdentity, SourceCredentialKind},
    };
    use serde_json::json;

    struct Clock;
    impl EvidenceClock for Clock {
        fn now(&self) -> u64 {
            1_701_000_000
        }
    }

    pub(in crate::adapters::deployment::gcp::c3_comparison) fn fixture()
    -> (SourceRegistrationSnapshot, Vec<u8>, Binding) {
        let binding = Binding {
            target_id: "fixture".into(),
            native_id: "projects/fixture/instances/postgres".into(),
            generation: "a".repeat(64),
            region: "asia-northeast1".into(),
            route_id: "direct".into(),
            subject_id: "app".into(),
            database: "fixture".into(),
            role: "veil_probe".into(),
            local_ip: "10.1.0.2".parse().unwrap(),
            source_public_ip: "34.84.12.1".parse().unwrap(),
            target_public_ip: "34.84.12.2".parse().unwrap(),
            tls_hostname: "fixture.example.invalid".into(),
            ca_sha256: "b".repeat(64),
            fixture_marker: "c".repeat(64),
        };
        let config = CollectorConfig {
            schema_version: 1,
            registration_id: "registered-fixture".into(),
            context: LinuxHostContext {
                uid: 0,
                effective_uid: 0,
                network_namespace: "net:[1]".into(),
                mount_namespace: "mnt:[2]".into(),
                user_namespace: "user:[3]".into(),
                boot_id_digest: "a".repeat(64),
                cgroup_class: "0::/".into(),
                route_v4_digest: "b".repeat(64),
                route_v6_digest: "c".repeat(64),
                interfaces_digest: "d".repeat(64),
                rules_v4_digest: "e".repeat(64),
                rules_v6_digest: "f".repeat(64),
            },
            endpoints: vec![CollectorEndpoint {
                target_id: binding.target_id.clone(),
                native_id: binding.native_id.clone(),
                generation_digest: binding.generation.clone(),
                database: binding.database.clone(),
                endpoint: binding.tls_hostname.clone(),
                ip: binding.target_public_ip.into(),
                port: 5432,
            }],
            postgres: None,
            c3_direct: Some(binding.clone()),
            route_denial: None,
            kernel_origin: None,
            runtime: None,
            runtime_unix: vec![],
        };
        let config_bytes = serde_json::to_vec(&config).unwrap();
        let snapshot = SourceRegistrationSnapshot {
            schema_version: 2,
            registration_id: config.registration_id.clone(),
            trust_epoch: 1,
            native_identity: GceVmIdentity {
                project_id: "fixture".into(),
                project_number: "1234567890".into(),
                zone: "asia-northeast1-a".into(),
                instance_id: "12345678901234567890".into(),
                created_at_unix: 1_700_000_000,
                jwt_created_at_unix: None,
                service_account: "app@fixture.iam.gserviceaccount.com".into(),
                service_account_id: "123456789012345678901".into(),
            },
            ssh_host_key_digest: "a".repeat(64),
            collector_build_id: "b".repeat(64),
            collector_config_digest: hash_bytes(&config_bytes),
            network_context_digest: config.context.digest().unwrap(),
            execution_user: "root".into(),
            credential_kind: SourceCredentialKind::GceMetadata,
            credential_reference: "fixture-app".into(),
            gce_host: Some(GceHostProfile {
                ssh_ip: binding.source_public_ip.into(),
                ssh_port: 22,
                host_key_ed25519_base64: "AAAA".into(),
                collector_binary_digest: "f".repeat(64),
                execution_uid: 0,
            }),
        };
        (snapshot, config_bytes, binding)
    }

    #[test]
    fn exact_registered_get_seals_only_matching_vm_attachment() {
        let (snapshot, pinned, binding) = fixture();
        let id = &snapshot.registration_id;
        let dir = tempfile::tempdir().unwrap();
        let mut ledger = EvidenceStore::open(&dir.path().join("evidence.sqlite")).unwrap();
        ledger.register_source(&snapshot, None).unwrap();
        let zone = "https://www.googleapis.com/compute/v1/projects/fixture/zones/asia-northeast1-a";
        let response = json!({
            "kind": "compute#instance",
            "id": snapshot.native_identity.instance_id,
            "name": "app-vm",
            "zone": zone,
            "selfLink": format!("{zone}/instances/app-vm"),
            "status": "RUNNING",
            "creationTimestamp": "2023-11-14T14:13:20.123-08:00",
            "serviceAccounts": [{"email": snapshot.native_identity.service_account}],
            "networkInterfaces": [{
                "name": "nic0",
                "network": "https://www.googleapis.com/compute/v1/projects/fixture/global/networks/app",
                "subnetwork": "https://www.googleapis.com/compute/v1/projects/fixture/regions/asia-northeast1/subnetworks/app",
                "networkIP": binding.local_ip,
                "accessConfigs": [{"type": "ONE_TO_ONE_NAT", "natIP": binding.source_public_ip}],
            }],
        });
        let mut read = |response: &serde_json::Value| {
            read_registered(&mut ledger, id, "app-vm", &pinned, &Clock, |path| {
                let (resource, fields) = path.split_once("?fields=").unwrap();
                assert_eq!(
                    resource,
                    "/compute/v1/projects/fixture/zones/asia-northeast1-a/instances/app-vm"
                );
                assert!(fields.contains("accessConfigs(type,natIP)"));
                assert!(!fields.contains("metadata"));
                Ok(serde_json::to_vec(response).unwrap())
            })
        };
        let observed = read(&response).unwrap();
        assert_eq!(observed.source_registration(), id);
        assert_eq!(
            observed.source_revision(),
            snapshot.revision_digest().unwrap()
        );
        assert_eq!(observed.binding(), &binding);
        assert_eq!(observed.native_identity, snapshot.native_identity);
        assert_eq!(
            observed.instance_self_link,
            format!("{zone}/instances/app-vm")
        );
        for (field, bad_value) in [
            ("/id", json!("9876543210")),
            ("/creationTimestamp", json!("2023-11-14T14:13:21-08:00")),
            ("/networkInterfaces/0/networkIP", json!("10.1.0.3")),
            (
                "/networkInterfaces/0/accessConfigs/0/natIP",
                json!("34.84.12.3"),
            ),
            ("/networkInterfaces/0/accessConfigs", json!([])),
        ] {
            let mut bad = response.clone();
            *bad.pointer_mut(field).unwrap() = bad_value;
            assert_eq!(read(&bad).err(), Some(StoreError::Conflict));
        }
        assert_eq!(
            read_registered(&mut ledger, id, "app-vm", b"{}", &Clock, |_| panic!(
                "unpinned config"
            ))
            .err(),
            Some(StoreError::Conflict)
        );
        assert_eq!(
            read_registered(
                &mut ledger,
                id,
                "app-vm?extra",
                &pinned,
                &Clock,
                |_| panic!("malformed name")
            )
            .err(),
            Some(StoreError::Invalid)
        );
    }
}
