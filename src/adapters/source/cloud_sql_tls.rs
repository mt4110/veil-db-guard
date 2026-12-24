//! Certificate validation for the Cloud SQL instance DNS names issued by Google.
use rustls::{
    CertificateError, ClientConfig, ConfigBuilder, DigitallySignedStruct, Error, RootCertStore,
    SignatureScheme, WantsVerifier,
    client::{
        WantsClientCert,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        verify_server_cert_signed_by_trust_anchor, verify_server_name,
    },
    crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature},
    pki_types::{CertificateDer, ServerName, UnixTime},
    server::ParsedCertificate,
};
use std::sync::Arc;
use x509_cert::{
    Certificate,
    der::Decode,
    ext::pkix::{SubjectAltName, name::GeneralName},
};

pub(crate) fn with_instance_roots(
    builder: ConfigBuilder<ClientConfig, WantsVerifier>,
    roots: RootCertStore,
    hostname: &str,
) -> ConfigBuilder<ClientConfig, WantsClientCert> {
    let Ok(ServerName::DnsName(name)) = ServerName::try_from(hostname) else {
        return builder.with_root_certificates(roots);
    };
    let expected = name.as_ref().strip_suffix('.').unwrap_or(name.as_ref());
    if !expected.to_ascii_lowercase().ends_with(".sql.goog") {
        return builder.with_root_certificates(roots);
    }
    let verifier = InstanceVerifier {
        expected: expected.to_owned(),
        roots,
        algorithms: builder.crypto_provider().signature_verification_algorithms,
    };
    builder
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
}

#[derive(Debug)]
struct InstanceVerifier {
    expected: String,
    roots: RootCertStore,
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for InstanceVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let ServerName::DnsName(name) = server_name else {
            return Err(Error::InvalidCertificate(CertificateError::NotValidForName));
        };
        let name = name.as_ref().strip_suffix('.').unwrap_or(name.as_ref());
        if !name.eq_ignore_ascii_case(&self.expected) {
            return Err(Error::InvalidCertificate(CertificateError::NotValidForName));
        }
        let cert = ParsedCertificate::try_from(end_entity)?;
        verify_server_cert_signed_by_trust_anchor(
            &cert,
            &self.roots,
            intermediates,
            now,
            self.algorithms.all,
        )?;
        match verify_server_name(&cert, server_name) {
            Ok(()) => Ok(ServerCertVerified::assertion()),
            Err(Error::InvalidCertificate(
                CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. },
            )) if has_absolute_dns_san(end_entity, &self.expected) => {
                // Cloud SQL may include the DNS root label in a dNSName SAN.
                // WebPKI rejects it in a presented name. Compare the registered
                // instance name exactly after removing that one label.
                Ok(ServerCertVerified::assertion())
            }
            Err(error) => Err(error),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(message, cert, signature, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, cert, signature, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

fn has_absolute_dns_san(cert: &CertificateDer<'_>, expected: &str) -> bool {
    let Ok(cert) = Certificate::from_der(cert.as_ref()) else {
        return false;
    };
    let Ok(Some((_, san))) = cert.tbs_certificate.get::<SubjectAltName>() else {
        return false;
    };
    san.0.iter().any(|entry| {
        matches!(entry, GeneralName::DnsName(name) if name.as_str().strip_suffix('.')
            .is_some_and(|name| name.eq_ignore_ascii_case(expected)))
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use rustls::{client::WebPkiServerVerifier, pki_types::pem::PemObject};
    use std::time::Duration;

    pub(crate) const ABSOLUTE_SAN_CERT: &str = "-----BEGIN CERTIFICATE-----
MIIB3DCCAYOgAwIBAgIBATAKBggqhkjOPQQDAjAqMSgwJgYDVQQDDB91bnVzZWQu
YXNpYS1ub3J0aGVhc3QxLnNxbC5nb29nMB4XDTI2MTExMTIzMzczNVoXDTM2MTEw
ODIzMzczNVowKjEoMCYGA1UEAwwfdW51c2VkLmFzaWEtbm9ydGhlYXN0MS5zcWwu
Z29vZzBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABAmkU6ZN1JyvTmKVVvhwR2rI
0K9yRRZ/6lEgUkKjIWd/P3aMVR+px2cWza1n5ntVoRKKglm4xsJxwgeKg4flxd2j
gZkwgZYwdQYDVR0RBG4wbIIcYTEuYXNpYS1ub3J0aGVhc3QxLnNxbC5nb29nLoIb
Ki5hc2lhLW5vcnRoZWFzdDEuc3FsLmdvb2cugg5leHRlcm5hbC50ZXN0LoIfbm9y
bWFsLmFzaWEtbm9ydGhlYXN0MS5zcWwuZ29vZzAdBgNVHQ4EFgQUUsZP4lgfWSB4
7m+5vVA3EKjyNhowCgYIKoZIzj0EAwIDRwAwRAIgeCsX77nYhIIRuU2QgO4Kjske
LvUXb4DCdEI0RZ8HKhYCIEJuC9Ng4M48cLdxtMFLvTNvf32I47k0vzzJDGsuR5NB
-----END CERTIFICATE-----
";

    #[test]
    fn absolute_san_requires_the_pinned_host_and_valid_chain() {
        let cert = CertificateDer::from_pem_slice(ABSOLUTE_SAN_CERT.as_bytes()).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut roots = RootCertStore::empty();
        roots.add(cert.clone()).unwrap();
        let now = UnixTime::since_unix_epoch(Duration::from_secs(1_798_761_600)); // 2027-01-01
        let expected = "a1.asia-northeast1.sql.goog";
        let standard =
            WebPkiServerVerifier::builder_with_provider(Arc::new(roots.clone()), provider.clone())
                .build()
                .unwrap();
        assert!(matches!(
            standard.verify_server_cert(
                &cert,
                &[],
                &ServerName::try_from(expected).unwrap(),
                &[],
                now
            ),
            Err(Error::InvalidCertificate(
                CertificateError::NotValidForNameContext { .. }
            ))
        ));

        let mut verifier = InstanceVerifier {
            expected: expected.into(),
            roots,
            algorithms: provider.signature_verification_algorithms,
        };
        let verify = |verifier: &InstanceVerifier, name: &str, at| {
            verifier.verify_server_cert(&cert, &[], &ServerName::try_from(name).unwrap(), &[], at)
        };
        assert!(verify(&verifier, "A1.asia-northeast1.sql.goog.", now).is_ok());
        assert!(verify(&verifier, "normal.asia-northeast1.sql.goog", now).is_err());
        for host in [
            "unused.asia-northeast1.sql.goog",
            "foreign.asia-northeast1.sql.goog",
        ] {
            verifier.expected = host.into();
            assert!(verify(&verifier, host, now).is_err());
        }
        verifier.expected = "normal.asia-northeast1.sql.goog".into();
        assert!(verify(&verifier, &verifier.expected, now).is_ok());
        verifier.expected = expected.into();
        assert!(
            verify(
                &verifier,
                expected,
                UnixTime::since_unix_epoch(Duration::from_secs(0))
            )
            .is_err()
        );
        verifier.roots = RootCertStore::empty();
        assert!(matches!(
            verify(&verifier, expected, now),
            Err(Error::InvalidCertificate(CertificateError::UnknownIssuer))
        ));
    }
}
