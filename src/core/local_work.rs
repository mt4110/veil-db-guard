//! Local-controller work classification. Callers must verify archive provenance
//! and time scope first. This contract does not mint source-bound cloud evidence.
use super::c3_work::{WorkOutcome, WorkVerdict};
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalWorkReason {
    ConfirmedSqlFailure,
    DataIntegrityMismatch,
    TimedOut,
    Cancelled,
    UnclassifiedError,
    MissingEvidence,
    ObservationGap,
    SessionChanged,
    InvalidObservation,
    ErrorOutsideCapture,
}
#[derive(Debug, Clone, Serialize)]
pub struct LocalWorkReport {
    pub verdict: WorkVerdict,
    pub reasons: Vec<LocalWorkReason>,
}
impl Default for LocalWorkReport {
    fn default() -> Self {
        Self {
            verdict: WorkVerdict::Pass,
            reasons: vec![],
        }
    }
}
impl LocalWorkReport {
    pub fn record(&mut self, outcome: WorkOutcome, reason: LocalWorkReason) {
        if outcome == WorkOutcome::Succeeded {
            return;
        }
        if !self.reasons.contains(&reason) {
            self.reasons.push(reason);
            self.reasons.sort();
        }
        if outcome == WorkOutcome::Failed {
            self.verdict = WorkVerdict::Fail;
        } else if self.verdict != WorkVerdict::Fail {
            self.verdict = WorkVerdict::Unknown;
        }
    }
}
/// A server SQL error is distinct from a lost transport response. Cancellation
/// and connection exceptions do not establish a failed/rolled-back operation.
pub fn sql_outcome(sqlstate: Option<&str>) -> WorkOutcome {
    match sqlstate {
        Some(code)
            if code.len() == 5
                && code
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
                && !code.starts_with("00")
                && !code.starts_with("01")
                && !code.starts_with("02")
                && !code.starts_with("08")
                && !code.starts_with("57") =>
        {
            WorkOutcome::Failed
        }
        _ => WorkOutcome::TimedOut,
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn known_failure_dominates_missing_data_but_transport_and_cancel_stay_unknown() {
        let mut r = LocalWorkReport::default();
        r.record(WorkOutcome::TimedOut, LocalWorkReason::TimedOut);
        assert_eq!(r.verdict, WorkVerdict::Unknown);
        r.record(
            sql_outcome(Some("23505")),
            LocalWorkReason::ConfirmedSqlFailure,
        );
        r.record(WorkOutcome::Cancelled, LocalWorkReason::Cancelled);
        assert_eq!(r.verdict, WorkVerdict::Fail);
        for state in [
            None,
            Some("08006"),
            Some("57014"),
            Some("57P01"),
            Some("00000"),
            Some("bad"),
        ] {
            assert_ne!(sql_outcome(state), WorkOutcome::Failed);
        }
        assert_eq!(sql_outcome(Some("40001")), WorkOutcome::Failed);
    }
}
