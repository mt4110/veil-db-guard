//! Local C3-C reporting from registered-source admissions. No native reads.
use crate::{
    adapters::{
        evidence::RunEvidenceArchive,
        source::{c3_work, gce_host::CollectorConfig},
    },
    config::GuardError,
    core::c3_work::{WorkPlan, WorkVerdict},
    evidence_store::EvidenceStore,
};
use clap::Args;
use std::{collections::BTreeMap, path::PathBuf};
#[derive(Debug, Args)]
pub struct C3WorkArgs {
    #[arg(long)]
    pub ledger: PathBuf,
    #[arg(long)]
    pub archive: PathBuf,
    #[arg(
        long,
        required_unless_present = "local_hba_trust",
        conflicts_with = "local_hba_trust"
    )]
    pub plan: Option<PathBuf>,
    #[arg(
        long,
        required_unless_present = "local_hba_trust",
        conflicts_with = "local_hba_trust"
    )]
    pub collector_config: Vec<PathBuf>,
    /// Explicit trust pins for a local controller HBA archive (not GCE/AWS evidence).
    #[arg(long, requires = "product")]
    pub local_hba_trust: Option<PathBuf>,
    /// Include the complete current protection state and direct-path denial.
    #[arg(long)]
    pub product: bool,
}
pub fn execute(args: C3WorkArgs) -> Result<i32, GuardError> {
    if let Some(trust) = &args.local_hba_trust {
        return match crate::adapters::source::local_hba::report(
            &args.archive,
            &args.ledger,
            trust,
            crate::domain::now(),
        ) {
            Ok(report) => {
                let code = match report.verdict {
                    "Pass" => 0,
                    "Fail" => 2,
                    _ => 3,
                };
                println!(
                    "{}",
                    serde_json::json!({"verdict":report.verdict,"report":report,"native_dispatch_available":false})
                );
                Ok(code)
            }
            Err(reason) => {
                println!(
                    "{}",
                    serde_json::json!({"verdict":"Unknown","reason":reason,"native_dispatch_available":false})
                );
                Ok(3)
            }
        };
    }
    let plan: WorkPlan = crate::config::read_json(
        args.plan.as_ref().ok_or(GuardError::ConfigInvalid)?,
        32 * 1024,
    )?;
    if args.collector_config.len() > 8 {
        return Err(GuardError::LimitExceeded);
    }
    let mut configs = BTreeMap::new();
    for path in &args.collector_config {
        let raw = crate::config::read_bounded(path, 65536)?;
        let config: CollectorConfig =
            serde_json::from_slice(&raw).map_err(|_| GuardError::ConfigInvalid)?;
        if configs.insert(config.registration_id, raw).is_some() {
            return Err(GuardError::ConfigInvalid);
        }
    }
    let result: Result<(WorkVerdict, serde_json::Value), crate::core::admission::AdmissionError> =
        (|| {
            let mut ledger = EvidenceStore::open_existing(&args.ledger)?;
            let archive = RunEvidenceArchive::open(&args.archive)?;
            let change = ledger
                .operation_store()
                .load_change(&plan.change_hash)
                .map_err(|_| crate::core::admission::AdmissionError::NotFound)?;
            if args.product {
                let report = c3_work::evaluate_product(
                    &mut ledger,
                    &archive,
                    &change,
                    &plan,
                    &configs,
                    crate::domain::now(),
                )?;
                return Ok((
                    report.verdict,
                    serde_json::to_value(report)
                        .map_err(|_| crate::core::admission::AdmissionError::Invalid)?,
                ));
            }
            let report = c3_work::evaluate(
                &mut ledger,
                &archive,
                &change,
                &plan,
                &configs,
                crate::domain::now(),
            )?;
            Ok((
                report.verdict,
                serde_json::to_value(report)
                    .map_err(|_| crate::core::admission::AdmissionError::Invalid)?,
            ))
        })();
    match result {
        Ok((verdict, report)) => {
            let code = match verdict {
                WorkVerdict::Pass => 0,
                WorkVerdict::Fail => 2,
                WorkVerdict::Unknown => 3,
            };
            println!(
                "{}",
                serde_json::json!({"verdict":verdict,"report":report,"native_dispatch_available":false})
            );
            Ok(code)
        }
        Err(error) => {
            println!(
                "{}",
                serde_json::json!({"verdict":"Unknown","reason":error.to_string(),"native_dispatch_available":false})
            );
            Ok(3)
        }
    }
}
