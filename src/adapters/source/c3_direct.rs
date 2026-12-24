//! C3-A-only direct route captures from the pinned GCE collector.
//! A matching outbound SYN and elapsed deadline qualify a comparison sample;
//! the individual timed-out connection has no attributed provider decision.
use super::gce_host::{CollectorEndpoint, SourceError};
use crate::core::{
    admission::{AdmissionError, IssuedObservation, read_admitted_history},
    closure_comparison::{Attempt, AttemptOutcome},
    evidence::{AddressFamily, EffectKindV2, FixedObservationCase, RequestedCase},
    policy::{EngineFamily, PlacementKind, RouteKind, valid_hash, valid_id},
    ports::{EvidenceArchive, EvidenceLedger},
    source::SourcePurpose,
};
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;

pub const CASE_ID: &str = "c3-direct";
pub const ATTEMPTS_PER_PHASE: usize = 3;
const TCP_MILLIS: u64 = 3_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub target_id: String,
    pub native_id: String,
    pub generation: String,
    pub region: String,
    pub route_id: String,
    pub subject_id: String,
    pub database: String,
    pub role: String,
    pub local_ip: Ipv4Addr,
    pub source_public_ip: Ipv4Addr,
    pub target_public_ip: Ipv4Addr,
    pub tls_hostname: String,
    pub ca_sha256: String,
    pub fixture_marker: String,
}

pub(super) fn public_ip(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !matches!(
        (a, b, c),
        (0, _, _) | (100, 64..=127, _) | (192, 0, 0) | (198, 18..=19, _) | (240..=255, _, _)
    ) && !ip.is_private()
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_multicast()
        && !ip.is_documentation()
}

impl Binding {
    pub(crate) fn validate(&self) -> Result<(), SourceError> {
        if ![
            &self.target_id,
            &self.route_id,
            &self.subject_id,
            &self.database,
            &self.role,
        ]
        .iter()
        .all(|s| valid_id(s))
            || self.native_id.len() > 240
            || !self.local_ip.is_private()
            || !public_ip(self.source_public_ip)
            || !public_ip(self.target_public_ip)
            || self.source_public_ip == self.target_public_ip
            || !valid_hash(&self.generation)
            || !valid_hash(&self.ca_sha256)
            || !valid_hash(&self.fixture_marker)
            || !matches!(
                rustls::pki_types::ServerName::try_from(self.tls_hostname.as_str()),
                Ok(rustls::pki_types::ServerName::DnsName(_))
            )
        {
            return Err(SourceError::Invalid);
        }
        Ok(())
    }

    pub(super) fn matches(&self, c: &RequestedCase) -> bool {
        c.id == CASE_ID
            && c.kind == FixedObservationCase::DirectPath
            && c.purpose == SourcePurpose::Application
            && c.address.effect == EffectKindV2::NewConnections
            && c.address.route.kind == RouteKind::Direct
            && c.address.route.id == self.route_id
            && c.address.target_id == self.target_id
            && c.address.subject_id == self.subject_id
            && c.address.db_identity == self.role
            && c.address.target.placement.kind == PlacementKind::GcpCloudSql
            && c.address.target.placement.region == self.region
            && c.address.target.engine_binding.family == EngineFamily::PostgreSql
            && c.address.target.engine_binding.version == "16.15"
            && c.address.target.engine_binding.database == self.database
            && c.address.target.native_ref.native_id == self.native_id
            && c.address.target.native_ref.generation_fingerprint.as_ref() == Some(&self.generation)
            && c.address_family == AddressFamily::Ipv4
            && c.endpoint == self.tls_hostname
            && c.port == 5432
    }

    pub(crate) fn matches_endpoint(&self, e: &CollectorEndpoint) -> bool {
        self.target_id == e.target_id
            && self.native_id == e.native_id
            && self.database == e.database
            && self.generation == e.generation_digest
            && self.tls_hostname == e.endpoint
            && std::net::IpAddr::V4(self.target_public_ip) == e.ip
            && e.port == 5432
    }

    /// The approved scope binds the route registration and the independent
    /// management read's settings/IAM/network/database invariant digest.
    pub fn scope_digest(
        &self,
        source_revision: &str,
        invariant_digest: &str,
    ) -> Result<String, SourceError> {
        self.validate()?;
        if !valid_hash(source_revision) || !valid_hash(invariant_digest) {
            return Err(SourceError::Invalid);
        }
        Ok(crate::core::hash_bytes(
            &serde_json::to_vec(&(
                "veil-db-guard/c3-direct-scope/v1",
                self,
                source_revision,
                invariant_digest,
            ))
            .map_err(|_| SourceError::Invalid)?,
        ))
    }
}

/// Each phase authorizes the three original request-specific attempts. The
/// ordinal is assigned by the collector and cannot be recycled across phases.
pub fn attempt_ids(request_id: &str) -> Vec<String> {
    (0..ATTEMPTS_PER_PHASE)
        .map(|ordinal| {
            crate::core::hash_bytes(
                format!("veil-db-guard/c3-direct-attempt/v1\0{request_id}\0{ordinal}").as_bytes(),
            )
        })
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Outcome {
    Unknown,
    DeadlineElapsed,
    TcpEstablished,
    SqlVerified,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Sample {
    ordinal: usize,
    started_at: u64,
    ended_at: u64,
    local_port: Option<u16>,
    syn_elapsed_millis: Option<u64>,
    elapsed_millis: u64,
    outcome: Outcome,
}
impl Sample {
    fn comparison_outcome(&self) -> AttemptOutcome {
        match self.outcome {
            Outcome::SqlVerified => AttemptOutcome::SqlVerified,
            Outcome::TcpEstablished => AttemptOutcome::TcpEstablished,
            Outcome::DeadlineElapsed if self.syn_elapsed_millis.is_some() => {
                AttemptOutcome::SentTimeout
            }
            _ => AttemptOutcome::Unconfirmed,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Record {
    binding: Binding,
    samples: Vec<Sample>,
}
impl Record {
    pub(super) fn validate(
        &self,
        i: &IssuedObservation,
        start: u64,
        end: u64,
    ) -> Result<(), SourceError> {
        self.binding.validate()?;
        if i.snapshot.gce().is_none()
            || i.request.cases.len() != 1
            || !self.binding.matches(&i.request.cases[0])
            || self.samples.len() > ATTEMPTS_PER_PHASE
        {
            return Err(SourceError::Invalid);
        }
        let mut ports = std::collections::BTreeSet::new();
        let mut after = start;
        for (index, s) in self.samples.iter().enumerate() {
            if s.ordinal != index
                || s.started_at < after
                || s.ended_at < s.started_at
                || s.ended_at > end
                || s.elapsed_millis > 6_000
                || (s.ended_at - s.started_at)
                    .saturating_mul(1000)
                    .abs_diff(s.elapsed_millis)
                    > 1000
                || s.local_port.is_some_and(|p| {
                    p == 0 || (!ports.insert(p) && s.outcome == Outcome::DeadlineElapsed)
                })
                || (s.local_port.is_none()
                    && (s.syn_elapsed_millis.is_some() || s.outcome != Outcome::Unknown))
                || s.syn_elapsed_millis
                    .is_some_and(|v| v > TCP_MILLIS || v > s.elapsed_millis)
                || (s.outcome == Outcome::DeadlineElapsed && s.elapsed_millis < TCP_MILLIS)
            {
                return Err(SourceError::Invalid);
            }
            after = s.ended_at;
        }
        Ok(())
    }
}

/// Historical only. Constructed by re-reading the original admitted archive;
/// it carries no current protection state and cannot produce a native denial.
pub struct AdmittedPhase {
    issued: IssuedObservation,
    admission_id: String,
    capture_finished_at: u64,
    record: Record,
}
impl AdmittedPhase {
    pub fn request_id(&self) -> &str {
        &self.issued.request.request_id
    }
    pub fn admission_id(&self) -> &str {
        &self.admission_id
    }
    pub fn capture_finished_at(&self) -> u64 {
        self.capture_finished_at
    }
    pub(crate) fn latest_attempt_finished_at(&self) -> Option<u64> {
        self.record
            .samples
            .iter()
            .map(|sample| sample.ended_at)
            .max()
    }
    pub fn binding(&self) -> &Binding {
        &self.record.binding
    }
    pub fn source_revision(&self) -> &str {
        &self.issued.request.source.revision_digest
    }
    pub fn source_id(&self) -> &str {
        &self.issued.request.source.source_id
    }
    pub fn source_registration(&self) -> &str {
        &self.issued.request.source.registration_id
    }
    pub fn issued_at(&self) -> u64 {
        self.issued.request.issued_at
    }
    pub fn operation_id(&self) -> &str {
        &self.issued.request.operation_id
    }
    pub fn attempts(&self, invariant_digest: &str) -> Result<Vec<Attempt>, SourceError> {
        let scope = self
            .binding()
            .scope_digest(self.source_revision(), invariant_digest)?;
        let ids = attempt_ids(self.request_id());
        Ok(self
            .record
            .samples
            .iter()
            .map(|s| Attempt {
                id: ids[s.ordinal].clone(),
                scope: scope.clone(),
                started_at: s.started_at,
                ended_at: s.ended_at,
                outcome: s.comparison_outcome(),
            })
            .collect())
    }
}

pub fn read_phase<L: EvidenceLedger, A: EvidenceArchive>(
    ledger: &mut L,
    archive: &A,
    request_id: &str,
) -> Result<AdmittedPhase, AdmissionError> {
    let stored = read_admitted_history(ledger, archive, request_id)?;
    let issued = ledger.issued(request_id)?;
    let admission = stored.admission;
    if admission.verification_recipe != "gce-host-network-root-v1"
        || admission.source_evidence_refs.as_slice() != ["gce-source-context"]
    {
        return Err(AdmissionError::VerifierUnavailable);
    }
    let (_, payloads) = archive.read(&issued, &admission.archive)?;
    let payload = payloads
        .iter()
        .find(|p| p.id == "gce-source-context")
        .ok_or(AdmissionError::Integrity)?;
    #[derive(Deserialize)]
    struct Selected {
        request_digest: String,
        c3_direct: Record,
    }
    let selected: Selected =
        serde_json::from_slice(&payload.bytes).map_err(|_| AdmissionError::Invalid)?;
    if selected.request_digest != admission.request_digest {
        return Err(AdmissionError::Integrity);
    }
    selected
        .c3_direct
        .validate(
            &issued,
            admission.capture_started_at,
            admission.capture_finished_at,
        )
        .map_err(|_| AdmissionError::Integrity)?;
    Ok(AdmittedPhase {
        issued,
        admission_id: admission.id,
        capture_finished_at: admission.capture_finished_at,
        record: selected.c3_direct,
    })
}

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub(super) use linux::collect;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        adapters::{
            evidence::RunEvidenceArchive,
            source::gce_host::{self, DiagnosticOutcome},
        },
        core::{
            admission::{CaptureWindow, EvidenceAdmission, VerifiedCandidate},
            evidence::ObservationBundleWire,
            state::StateValue,
        },
    };

    fn fixture() -> (IssuedObservation, gce_host::CollectorConfig, Binding) {
        let (mut issued, mut config) = super::super::testsupport::fixture();
        let c = &mut issued.request.cases[0];
        c.id = CASE_ID.into();
        c.address.db_identity = "veil_probe".into();
        let binding = Binding {
            target_id: c.address.target_id.clone(),
            native_id: c.address.target.native_ref.native_id.clone(),
            generation: c
                .address
                .target
                .native_ref
                .generation_fingerprint
                .clone()
                .unwrap(),
            region: c.address.target.placement.region.clone(),
            route_id: c.address.route.id.clone(),
            subject_id: c.address.subject_id.clone(),
            database: c.address.target.engine_binding.database.clone(),
            role: c.address.db_identity.clone(),
            local_ip: "10.1.0.2".parse().unwrap(),
            source_public_ip: "34.84.12.1".parse().unwrap(),
            target_public_ip: "34.84.12.2".parse().unwrap(),
            tls_hostname: c.endpoint.clone(),
            ca_sha256: "a".repeat(64),
            fixture_marker: "b".repeat(64),
        };
        config.endpoints[0].ip = binding.target_public_ip.into();
        config.c3_direct = Some(binding.clone());
        let crate::core::source::RegisteredSourceSnapshot::Gce(snapshot) = &mut issued.snapshot
        else {
            unreachable!()
        };
        snapshot.collector_config_digest =
            crate::core::hash_bytes(&serde_json::to_vec(&config).unwrap());
        issued.request.source.revision_digest =
            issued.snapshot.gce().unwrap().revision_digest().unwrap();
        issued.request.cases[0].address.source = issued.request.source.snapshot_ref();
        (issued, config, binding)
    }

    #[test]
    fn selection_rejects_wrong_target_or_unregistered_case() {
        let (mut issued, mut config, _) = fixture();
        assert!(config.validate_request(&issued).is_ok());
        config.endpoints[0].ip = "34.84.12.3".parse().unwrap();
        assert_eq!(config.validate_request(&issued), Err(SourceError::Invalid));
        config.endpoints[0].ip = "34.84.12.2".parse().unwrap();
        issued.request.cases[0].address.db_identity = "foreign-role".into();
        assert_eq!(config.validate_request(&issued), Err(SourceError::Invalid));
        config.c3_direct = None;
        assert_eq!(config.validate_request(&issued), Err(SourceError::Invalid));
    }

    #[test]
    fn admitted_capture_reloads_for_comparison_and_keeps_individual_state_unknown() {
        struct Ledger(IssuedObservation, Option<EvidenceAdmission>);
        impl EvidenceLedger for Ledger {
            fn issued(&mut self, _: &str) -> Result<IssuedObservation, AdmissionError> {
                Ok(self.0.clone())
            }
            fn ensure_current(
                &mut self,
                _: &IssuedObservation,
                _: u64,
            ) -> Result<(), AdmissionError> {
                Ok(())
            }
            fn admit(
                &mut self,
                candidate: &VerifiedCandidate,
                _: u64,
            ) -> Result<EvidenceAdmission, AdmissionError> {
                self.1 = Some(candidate.admission().clone());
                Ok(candidate.admission().clone())
            }
            fn admission(&mut self, _: &str) -> Result<EvidenceAdmission, AdmissionError> {
                self.1.clone().ok_or(AdmissionError::NotFound)
            }
        }
        let (issued, config, binding) = fixture();
        let (keys, mut reply) =
            gce_host::tests::reply(&issued, &config, DiagnosticOutcome::UnsupportedCase);
        reply.diagnostics[0].case_id = CASE_ID.into();
        let sample = Sample {
            ordinal: 0,
            started_at: 111,
            ended_at: 114,
            local_port: Some(28432),
            syn_elapsed_millis: Some(1),
            elapsed_millis: TCP_MILLIS,
            outcome: Outcome::DeadlineElapsed,
        };
        let mut record = Record {
            binding,
            samples: vec![sample],
        };
        record.samples[0].elapsed_millis = TCP_MILLIS - 1;
        assert_eq!(
            record.validate(&issued, 110, 115),
            Err(SourceError::Invalid)
        );
        record.samples[0].elapsed_millis = TCP_MILLIS;
        record.samples[0].syn_elapsed_millis = None;
        assert!(record.samples[0].comparison_outcome() == AttemptOutcome::Unconfirmed);
        record.samples[0].syn_elapsed_millis = Some(1);
        reply.c3_direct = Some(record);
        let capture = gce_host::verify_reply(
            &issued,
            reply,
            CaptureWindow {
                sent_at: 110,
                received_at: 115,
                elapsed_millis: 5000,
            },
            &keys,
            116,
        )
        .unwrap();
        let bundle = ObservationBundleWire::parse_untrusted(&capture.bundle).unwrap();
        assert_eq!(bundle.claims.len(), 1);
        assert_eq!(bundle.claims[0].observed, StateValue::Unknown);
        assert!(bundle.claims[0].denial_cause.is_none());
        let mut ledger = Ledger(issued.clone(), None);
        let root = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let mut archive = RunEvidenceArchive::open(root.path()).unwrap();
        let admitted =
            gce_host::test_admit_capture(&mut ledger, &mut archive, &issued, capture, 116);
        let restored = read_phase(&mut ledger, &archive, &issued.request.request_id).unwrap();
        assert_eq!(restored.admission_id(), admitted.id);
        let attempts = restored.attempts(&"c".repeat(64)).unwrap();
        assert_eq!(attempts.len(), 1);
        assert!(attempts[0].outcome == AttemptOutcome::SentTimeout);
        assert_eq!(attempts[0].id, attempt_ids(restored.request_id())[0]);
    }
}
