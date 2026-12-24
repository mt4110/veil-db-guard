//! Attribution for a new, direct connection to a Cloud SQL PostgreSQL public
//! endpoint. Google documents the enforcement setting and its intended effect,
//! but the reviewed public contracts do not identify an authenticated,
//! attempt-specific rejection from that gate.
//!
//! https://docs.cloud.google.com/sql/docs/postgres/language-connectors#enforce-the-use-of-cloud-sql-language-connectors
//! https://docs.cloud.google.com/sql/docs/postgres/audit-logging
//! https://docs.cloud.google.com/logging/docs/api/platform-logs#cloud-sql
//! https://docs.cloud.google.com/network-intelligence-center/docs/reference/networkmanagement/rest/v1/projects.locations.global.connectivityTests

use super::DirectTransportOutcome;
use crate::core::closure_comparison::AttemptOutcome;
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Rejection {
    DirectConnectionEstablished,
    Unknown,
    Unsupported,
}

/// Capability of this adapter, independent of any individual trial result.
pub const PROVIDER_CONTRACT: Rejection = Rejection::Unsupported;

/// Interpret an individual attempt after the caller has verified admission,
/// scope and time. A confirmed TCP establishment is evidence against closing
/// that route, even if the attempt subsequently failed TLS or database login.
pub fn verify_attempt(attempt: AttemptOutcome) -> Rejection {
    match attempt {
        AttemptOutcome::SqlVerified | AttemptOutcome::TcpEstablished => {
            Rejection::DirectConnectionEstablished
        }
        AttemptOutcome::SentTimeout | AttemptOutcome::Unconfirmed => Rejection::Unknown,
    }
}

/// Diagnostic source types carry no provider-authored rejection contract.
/// Their fields are outside this verifier's inputs, including any claimed
/// reason, log text or status supplied by a candidate record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiagnosticSource {
    Transport(DirectTransportOutcome),
    VpcFlowLog,
    VpcFirewallLog,
    /// Includes the modeled `CLOUD_SQL_CONNECTOR_REQUIRED` drop cause.
    ConnectivityTestTrace,
    /// Google-generated probes, separate from the application's TCP attempt.
    ConnectivityTestProbe,
    CloudSqlAdminApi,
    CloudSqlAuditLog,
    PostgresError,
}

/// Assess the diagnostic independently of an admitted attempt. An OS result
/// has no authenticated provider origin, a VPC record concerns its network
/// rule or path, and an Admin API or audit record concerns an API operation.
/// Connectivity Tests traces model the configured path. Their separate probe
/// results summarize service-generated probe packets.
/// A PostgreSQL error has no documented connector enforcement reason.
pub fn verify_candidate(source: DiagnosticSource) -> Rejection {
    match source {
        DiagnosticSource::Transport(_)
        | DiagnosticSource::VpcFlowLog
        | DiagnosticSource::VpcFirewallLog
        | DiagnosticSource::ConnectivityTestTrace
        | DiagnosticSource::ConnectivityTestProbe
        | DiagnosticSource::CloudSqlAdminApi
        | DiagnosticSource::CloudSqlAuditLog
        | DiagnosticSource::PostgresError => Rejection::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matched_syn_and_elapsed_deadline_do_not_attribute_rejection() {
        assert_eq!(
            verify_attempt(AttemptOutcome::SentTimeout),
            Rejection::Unknown
        );
        assert_eq!(
            verify_attempt(AttemptOutcome::Unconfirmed),
            Rejection::Unknown
        );
    }

    #[test]
    fn admitted_tcp_connection_contradicts_closure_before_login() {
        for attempt in [AttemptOutcome::TcpEstablished, AttemptOutcome::SqlVerified] {
            assert_eq!(
                verify_attempt(attempt),
                Rejection::DirectConnectionEstablished
            );
        }
    }

    #[test]
    fn socket_failures_and_unadmitted_connections_remain_unknown() {
        for outcome in [
            DirectTransportOutcome::Timeout,
            DirectTransportOutcome::ExplicitRefusal,
            DirectTransportOutcome::OtherFailure,
            DirectTransportOutcome::Cancelled,
            DirectTransportOutcome::Connected,
        ] {
            assert_eq!(
                verify_candidate(DiagnosticSource::Transport(outcome)),
                Rejection::Unknown
            );
        }
    }

    #[test]
    fn adjacent_provider_records_do_not_attribute_rejection() {
        for source in [
            DiagnosticSource::VpcFlowLog,
            DiagnosticSource::VpcFirewallLog,
            DiagnosticSource::ConnectivityTestTrace,
            DiagnosticSource::ConnectivityTestProbe,
            DiagnosticSource::CloudSqlAdminApi,
            DiagnosticSource::CloudSqlAuditLog,
            DiagnosticSource::PostgresError,
        ] {
            assert_eq!(verify_candidate(source), Rejection::Unknown);
        }
        assert_eq!(PROVIDER_CONTRACT, Rejection::Unsupported);
    }
}
