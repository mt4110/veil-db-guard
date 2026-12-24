//! RS256 verification delegates cryptography to ring. Google trust keys can
//! only be fetched from the fixed TLS endpoint; no runtime key/issuer override.
use super::{
    gce_host::{SourceError, trusted_program},
    process,
};
use crate::core::{admission::IssuedObservation, source::GceVmIdentity};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::Deserialize;
use std::{collections::BTreeMap, path::Path};
use tokio_util::sync::CancellationToken;

pub(super) const MAX_TOKEN_BYTES: usize = 16 * 1024;

/// Fixed diagnostic labels only. Keep untrusted token content and claim
/// values out of reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum IdentityVerificationFailure {
    KeyFreshness,
    TokenFormat,
    Header,
    SigningKey,
    Signature,
    Claims,
    Issuer,
    Audience,
    ServiceAccount,
    TokenTime,
    VmIdentity,
    VmCreationTime,
    VmClaimLimits,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    alg: String,
    kid: String,
    #[serde(default)]
    typ: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Jwk {
    kid: String,
    kty: String,
    alg: String,
    r#use: String,
    n: String,
    e: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Jwks {
    keys: Vec<Jwk>,
}
pub(super) struct GoogleSigningKeys {
    keys: BTreeMap<String, (Vec<u8>, Vec<u8>)>,
    fetched_at: u64,
}
#[derive(Debug)]
pub(super) struct VmTokenFacts {
    pub identity: GceVmIdentity,
    pub issued_at: u64,
    pub expires_at: u64,
    pub signing_key_id: String,
}

impl GoogleSigningKeys {
    pub(super) async fn fetch(cancel: &CancellationToken) -> Result<Self, SourceError> {
        trusted_program(Path::new("/usr/bin/curl"))?;
        let args = [
            "-q",
            "--silent",
            "--show-error",
            "--fail",
            "--noproxy",
            "*",
            "--proto",
            "=https",
            "--max-time",
            "10",
            "--connect-timeout",
            "5",
            "--max-filesize",
            "65536",
            "--",
            "https://www.googleapis.com/oauth2/v3/certs",
        ]
        .map(str::to_owned);
        let bytes = process::run(Path::new("/usr/bin/curl"), &args, &[], 65536, 12, cancel).await?;
        Self::parse(&bytes, crate::domain::now())
    }
    fn parse(bytes: &[u8], now: u64) -> Result<Self, SourceError> {
        if bytes.len() > 65536 {
            return Err(SourceError::Limit);
        }
        let jwks: Jwks =
            serde_json::from_slice(bytes).map_err(|_| SourceError::IdentityUnverified)?;
        if jwks.keys.is_empty() || jwks.keys.len() > 16 {
            return Err(SourceError::IdentityUnverified);
        }
        let mut keys = BTreeMap::new();
        for key in jwks.keys {
            if !crate::core::policy::valid_id(&key.kid)
                || key.kty != "RSA"
                || key.alg != "RS256"
                || key.r#use != "sig"
                || key.n.len() > 1400
                || key.e.len() > 12
            {
                return Err(SourceError::IdentityUnverified);
            }
            let n = URL_SAFE_NO_PAD
                .decode(&key.n)
                .map_err(|_| SourceError::IdentityUnverified)?;
            let e = URL_SAFE_NO_PAD
                .decode(&key.e)
                .map_err(|_| SourceError::IdentityUnverified)?;
            if !(256..=1024).contains(&n.len())
                || n.first() == Some(&0)
                || e != [1, 0, 1]
                || keys.insert(key.kid, (n, e)).is_some()
            {
                return Err(SourceError::IdentityUnverified);
            }
        }
        Ok(Self {
            keys,
            fetched_at: now,
        })
    }
    pub(super) fn verify_traced(
        &self,
        token: &str,
        issued: &IssuedObservation,
        now: u64,
        mut failure: impl FnMut(IdentityVerificationFailure),
    ) -> Result<VmTokenFacts, SourceError> {
        let expected = &issued
            .snapshot
            .gce()
            .ok_or(SourceError::Unsupported)?
            .native_identity;
        let (claims, signing_key_id) = self.verify_identity(
            token,
            expected,
            &audience(issued)?,
            issued.request.issued_at,
            now,
            &mut failure,
        )?;
        if claims.google.compute_engine.instance_creation_timestamp
            != expected
                .jwt_created_at_unix
                .unwrap_or(expected.created_at_unix)
        {
            failure(IdentityVerificationFailure::VmCreationTime);
            return Err(SourceError::IdentityUnverified);
        }
        Ok(VmTokenFacts {
            identity: expected.clone(),
            issued_at: claims.iat,
            expires_at: claims.exp,
            signing_key_id,
        })
    }

    #[cfg(unix)]
    pub(super) fn verify_enrollment(
        &self,
        token: &str,
        expected: &GceVmIdentity,
        audience: &str,
        requested_at: u64,
        now: u64,
    ) -> Result<u64, SourceError> {
        let (claims, _) =
            self.verify_identity(token, expected, audience, requested_at, now, |_| {})?;
        let created_at = claims.google.compute_engine.instance_creation_timestamp;
        if created_at == 0 || created_at > claims.iat {
            return Err(SourceError::IdentityUnverified);
        }
        Ok(created_at)
    }

    fn verify_identity(
        &self,
        token: &str,
        expected: &GceVmIdentity,
        audience: &str,
        requested_at: u64,
        now: u64,
        mut failure: impl FnMut(IdentityVerificationFailure),
    ) -> Result<(Claims, String), SourceError> {
        use IdentityVerificationFailure as Check;
        let mut reject = |check| {
            failure(check);
            SourceError::IdentityUnverified
        };
        if now < self.fetched_at || now - self.fetched_at > 300 {
            return Err(reject(Check::KeyFreshness));
        }
        if token.len() > MAX_TOKEN_BYTES {
            return Err(reject(Check::TokenFormat));
        }
        let parts: Vec<_> = token.split('.').collect();
        if parts.len() != 3 || parts.iter().any(|p| p.is_empty()) {
            return Err(reject(Check::TokenFormat));
        }
        let header: Header = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(parts[0])
                .map_err(|_| reject(Check::Header))?,
        )
        .map_err(|_| reject(Check::Header))?;
        if header.alg != "RS256" || header.typ.as_deref().is_some_and(|s| s != "JWT") {
            return Err(reject(Check::Header));
        }
        let (n, e) = self
            .keys
            .get(&header.kid)
            .ok_or_else(|| reject(Check::SigningKey))?;
        let signature = URL_SAFE_NO_PAD
            .decode(parts[2])
            .map_err(|_| reject(Check::Signature))?;
        ring::signature::RsaPublicKeyComponents { n, e }
            .verify(
                &ring::signature::RSA_PKCS1_2048_8192_SHA256,
                format!("{}.{}", parts[0], parts[1]).as_bytes(),
                &signature,
            )
            .map_err(|_| reject(Check::Signature))?;
        let claims: Claims = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(parts[1])
                .map_err(|_| reject(Check::Claims))?,
        )
        .map_err(|_| reject(Check::Claims))?;
        let vm = &claims.google.compute_engine;
        if claims.iss != "https://accounts.google.com" {
            return Err(reject(Check::Issuer));
        }
        if claims.aud != audience {
            return Err(reject(Check::Audience));
        }
        if claims.sub != expected.service_account_id
            || claims.azp != expected.service_account_id
            || claims.email != expected.service_account
            || !claims.email_verified
        {
            return Err(reject(Check::ServiceAccount));
        }
        if claims.exp <= now
            || claims.iat > now.saturating_add(5)
            || claims.iat.saturating_add(5) < requested_at
            || claims.exp <= claims.iat
            || claims.exp - claims.iat > 3600
        {
            return Err(reject(Check::TokenTime));
        }
        if vm.project_id != expected.project_id
            || vm.project_number.to_string() != expected.project_number
            || vm.zone != expected.zone
            || vm.instance_id != expected.instance_id
        {
            return Err(reject(Check::VmIdentity));
        }
        if vm.instance_name.len() > 128 || vm.license_id.len() > 32 {
            return Err(reject(Check::VmClaimLimits));
        }
        Ok((claims, header.kid))
    }
}
pub(super) fn audience(i: &IssuedObservation) -> Result<String, SourceError> {
    let digest = i.request.digest().map_err(|_| SourceError::Invalid)?;
    Ok(format!(
        "urn:veil-db-guard:source:v1:{}:{digest}",
        i.request.nonce
    ))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Claims {
    iss: String,
    aud: String,
    sub: String,
    azp: String,
    email: String,
    email_verified: bool,
    iat: u64,
    exp: u64,
    google: GoogleClaims,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GoogleClaims {
    compute_engine: ComputeClaims,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ComputeClaims {
    project_id: String,
    project_number: u64,
    zone: String,
    instance_id: String,
    instance_name: String,
    instance_creation_timestamp: u64,
    #[serde(default, rename = "instance_confidentiality")]
    _instance_confidentiality: Option<u8>,
    #[serde(default)]
    license_id: Vec<String>,
}

#[cfg(test)]
pub(super) fn test_identity(
    i: &IssuedObservation,
    mutate: impl FnOnce(&mut serde_json::Value),
) -> (GoogleSigningKeys, String) {
    test_identity_at(i, 100, 110, mutate)
}

#[cfg(test)]
pub(super) fn test_identity_at(
    i: &IssuedObservation,
    key_fetched_at: u64,
    token_issued_at: u64,
    mutate: impl FnOnce(&mut serde_json::Value),
) -> (GoogleSigningKeys, String) {
    use ring::signature::{RsaKeyPair, RsaPublicKeyComponents};
    static PAIR: std::sync::OnceLock<RsaKeyPair> = std::sync::OnceLock::new();
    let pair = PAIR.get_or_init(|| {
        // Ephemeral test key only, generated in memory. Never a user key or
        // persisted fixture, and this helper is absent in production builds.
        let output = std::process::Command::new("/usr/bin/openssl")
            .args([
                "genpkey",
                "-algorithm",
                "RSA",
                "-pkeyopt",
                "rsa_keygen_bits:2048",
                "-outform",
                "DER",
            ])
            .env_clear()
            .output()
            .unwrap();
        assert!(output.status.success());
        RsaKeyPair::from_pkcs8(&output.stdout)
            .or_else(|_| RsaKeyPair::from_der(&output.stdout))
            .unwrap()
    });
    let public: RsaPublicKeyComponents<Vec<u8>> = pair.public().into();
    let jwks = serde_json::json!({"keys":[{"kid":"unit-test-only","alg":"RS256","use":"sig","kty":"RSA","n":URL_SAFE_NO_PAD.encode(public.n),"e":URL_SAFE_NO_PAD.encode(public.e)}]});
    let keys =
        GoogleSigningKeys::parse(&serde_json::to_vec(&jwks).unwrap(), key_fetched_at).unwrap();
    let vm = &i.snapshot.gce().unwrap().native_identity;
    let mut claims = serde_json::json!({"iss":"https://accounts.google.com","iat":token_issued_at,"exp":token_issued_at.saturating_add(3600),"aud":audience(i).unwrap(),"sub":vm.service_account_id,"azp":vm.service_account_id,
        "email":vm.service_account,"email_verified":true,"google":{"compute_engine":{"project_id":vm.project_id,"project_number":vm.project_number.parse::<u64>().unwrap(),
        "zone":vm.zone,"instance_id":vm.instance_id,"instance_name":"test-vm","instance_creation_timestamp":vm.created_at_unix}}});
    mutate(&mut claims);
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","kid":"unit-test-only","typ":"JWT"}"#);
    let message = format!(
        "{header}.{}",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap())
    );
    let mut sig = vec![0; pair.public().modulus_len()];
    pair.sign(
        &ring::signature::RSA_PKCS1_SHA256,
        &ring::rand::SystemRandom::new(),
        message.as_bytes(),
        &mut sig,
    )
    .unwrap();
    (keys, format!("{message}.{}", URL_SAFE_NO_PAD.encode(sig)))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn signed_full_vm_identity_is_request_bound_and_matches_every_registered_identity_field() {
        let (i, _) = super::super::testsupport::fixture();
        let (keys, token) = test_identity(&i, |_| {});
        assert_eq!(
            keys.verify_traced(&token, &i, 116, |_| unreachable!())
                .unwrap()
                .identity,
            i.snapshot.gce().unwrap().native_identity
        );
        let mut next = i.clone();
        next.request.nonce = "d".repeat(64);
        assert_rejected(
            &keys,
            &token,
            &next,
            116,
            IdentityVerificationFailure::Audience,
        );
        assert_rejected(
            &keys,
            &token,
            &i,
            401,
            IdentityVerificationFailure::KeyFreshness,
        );
    }

    #[test]
    fn runtime_uses_the_exact_enrolled_timestamp_and_preserves_the_legacy_check() {
        let (mut issued, _) = super::super::testsupport::fixture();
        let legacy = issued.snapshot.gce().unwrap().clone();
        let legacy_bytes = serde_json::to_vec(&legacy).unwrap();
        let legacy_digest = legacy.revision_digest().unwrap();
        assert!(!String::from_utf8_lossy(&legacy_bytes).contains("jwt_created_at_unix"));
        let decoded: crate::core::source::SourceRegistrationSnapshot =
            serde_json::from_slice(&legacy_bytes).unwrap();
        assert_eq!(decoded.revision_digest().unwrap(), legacy_digest);

        let legacy_time = legacy.native_identity.created_at_unix;
        let attested_time = legacy_time + 1;
        let (keys, attested_token) = test_identity(&issued, |claims| {
            claims["google"]["compute_engine"]["instance_creation_timestamp"] =
                serde_json::json!(attested_time);
        });
        let (_, legacy_token) = test_identity(&issued, |_| {});
        assert!(
            keys.verify_traced(&legacy_token, &issued, 116, |_| unreachable!())
                .is_ok()
        );
        assert_rejected(
            &keys,
            &attested_token,
            &issued,
            116,
            IdentityVerificationFailure::VmCreationTime,
        );

        let enrolled = issued.snapshot.gce_mut().unwrap();
        enrolled.native_identity.jwt_created_at_unix = Some(attested_time);
        assert_ne!(enrolled.revision_digest().unwrap(), legacy_digest);
        assert_eq!(enrolled.native_identity.created_at_unix, legacy_time);
        assert!(
            keys.verify_traced(&attested_token, &issued, 116, |_| unreachable!())
                .is_ok()
        );
        assert_rejected(
            &keys,
            &legacy_token,
            &issued,
            116,
            IdentityVerificationFailure::VmCreationTime,
        );
    }

    #[cfg(unix)]
    #[test]
    fn enrollment_reads_only_the_creation_time_signed_for_the_exact_vm_and_challenge() {
        let (issued, _) = super::super::testsupport::fixture();
        let expected = &issued.snapshot.gce().unwrap().native_identity;
        let challenge = "urn:veil-db-guard:source-enrollment:v1:fixture-only";
        let attested_time = expected.created_at_unix + 17;
        let (keys, token) = test_identity(&issued, |claims| {
            claims["aud"] = serde_json::json!(challenge);
            claims["google"]["compute_engine"]["instance_creation_timestamp"] =
                serde_json::json!(attested_time);
        });
        assert_eq!(
            keys.verify_enrollment(&token, expected, challenge, 109, 116),
            Ok(attested_time)
        );
        let mut wrong = expected.clone();
        wrong.instance_id.push('1');
        for (identity, audience, started_at) in [
            (expected, "wrong-challenge", 109),
            (&wrong, challenge, 109),
            (expected, challenge, 116),
        ] {
            assert_eq!(
                keys.verify_enrollment(&token, identity, audience, started_at, 116),
                Err(SourceError::IdentityUnverified)
            );
        }
        for invalid_time in [0, 111] {
            let (_, token) = test_identity(&issued, |claims| {
                claims["aud"] = serde_json::json!(challenge);
                claims["google"]["compute_engine"]["instance_creation_timestamp"] =
                    serde_json::json!(invalid_time);
            });
            assert_eq!(
                keys.verify_enrollment(&token, expected, challenge, 109, 116),
                Err(SourceError::IdentityUnverified)
            );
        }
    }

    #[test]
    fn signed_wrong_issuer_subject_audience_generation_and_time_are_rejected() {
        let (i, _) = super::super::testsupport::fixture();
        use IdentityVerificationFailure as Check;
        let expected = [
            Check::Issuer,
            Check::Audience,
            Check::ServiceAccount,
            Check::ServiceAccount,
            Check::ServiceAccount,
            Check::TokenTime,
            Check::TokenTime,
            Check::VmIdentity,
            Check::VmIdentity,
            Check::VmIdentity,
            Check::VmCreationTime,
            Check::VmIdentity,
            Check::ServiceAccount,
            Check::Claims,
        ];
        for (case, check) in expected.into_iter().enumerate() {
            let (keys, token) = test_identity(&i, |c| match case {
                0 => c["iss"] = serde_json::json!("https://attacker.invalid"),
                1 => c["aud"] = serde_json::json!("other-audience"),
                2 => c["sub"] = serde_json::json!("other-sa"),
                3 => c["azp"] = serde_json::json!("other-sa"),
                4 => c["email_verified"] = serde_json::json!(false),
                5 => c["exp"] = serde_json::json!(115),
                6 => c["iat"] = serde_json::json!(200),
                7 => c["google"]["compute_engine"]["instance_id"] = serde_json::json!("other-vm"),
                8 => c["google"]["compute_engine"]["zone"] = serde_json::json!("other-zone"),
                9 => c["google"]["compute_engine"]["project_number"] = serde_json::json!(42),
                10 => {
                    c["google"]["compute_engine"]["instance_creation_timestamp"] =
                        serde_json::json!(2)
                }
                11 => {
                    c["google"]["compute_engine"]["project_id"] = serde_json::json!("other-project")
                }
                12 => {
                    c["email"] =
                        serde_json::json!("other@vdg-example-000000.iam.gserviceaccount.com")
                }
                _ => {
                    c.as_object_mut().unwrap().remove("google");
                }
            });
            assert_rejected(&keys, &token, &i, 116, check);
        }
    }
    #[test]
    fn tampering_alg_confusion_remote_key_headers_and_unbounded_tokens_are_rejected_without_echo() {
        let (i, _) = super::super::testsupport::fixture();
        let (keys, token) = test_identity(&i, |_| {});
        use IdentityVerificationFailure as Check;
        for (header, check) in [
            (
                serde_json::json!({"alg":"none","kid":"unit-test-only"}),
                Check::Header,
            ),
            (
                serde_json::json!({"alg":"HS256","kid":"unit-test-only"}),
                Check::Header,
            ),
            (
                serde_json::json!({"alg":"RS256","kid":"unit-test-only","jku":"https://attacker.invalid"}),
                Check::Header,
            ),
            (
                serde_json::json!({"alg":"RS256","kid":"unknown"}),
                Check::SigningKey,
            ),
        ] {
            let rest = token.split_once('.').unwrap().1;
            let forged = format!(
                "{}.{}",
                URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap()),
                rest
            );
            assert_rejected(&keys, &forged, &i, 116, check);
        }
        let (message, signature) = token.rsplit_once('.').unwrap();
        let mut signature = URL_SAFE_NO_PAD.decode(signature).unwrap();
        signature[0] ^= 1;
        let forged = format!("{message}.{}", URL_SAFE_NO_PAD.encode(signature));
        assert_rejected(&keys, &forged, &i, 116, Check::Signature);
        assert_rejected(
            &keys,
            &"SENSITIVE".repeat(MAX_TOKEN_BYTES),
            &i,
            116,
            Check::TokenFormat,
        );
    }

    fn assert_rejected(
        keys: &GoogleSigningKeys,
        token: &str,
        issued: &IssuedObservation,
        now: u64,
        expected: IdentityVerificationFailure,
    ) {
        let mut failures = Vec::new();
        assert_eq!(
            keys.verify_traced(token, issued, now, |failure| failures.push(failure))
                .unwrap_err(),
            SourceError::IdentityUnverified
        );
        assert_eq!(failures, vec![expected]);
    }
    #[test]
    fn key_sets_reject_duplicate_kids_and_non_rsa_key_material() {
        for value in [
            serde_json::json!({"keys":[]}),
            serde_json::json!({"keys":[{"kid":"a","kty":"oct","alg":"HS256","use":"sig","n":"a","e":"a"}]}),
            serde_json::json!({"keys":[],"url":"https://attacker.invalid"}),
        ] {
            assert!(GoogleSigningKeys::parse(&serde_json::to_vec(&value).unwrap(), 100).is_err());
        }
        let (i, _) = super::super::testsupport::fixture();
        let (keys, _) = test_identity(&i, |_| {});
        let (n, e) = keys.keys.get("unit-test-only").unwrap();
        let key = serde_json::json!({"kid":"same","kty":"RSA","alg":"RS256","use":"sig","n":URL_SAFE_NO_PAD.encode(n),"e":URL_SAFE_NO_PAD.encode(e)});
        assert!(
            GoogleSigningKeys::parse(
                &serde_json::to_vec(&serde_json::json!({"keys":[key.clone(),key]})).unwrap(),
                100
            )
            .is_err()
        );
    }
}
