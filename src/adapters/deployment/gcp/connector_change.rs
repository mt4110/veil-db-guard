//! C3-B Cloud SQL wire adapter. Public operation responses do not attest
//! the settings revision that a given operation produced.
use super::{CloudSqlProvider, GcloudProvider, ProviderError, generation_fingerprint, json};
use crate::{
    config::hash_bytes,
    core::{operation::StoreError, policy::valid_hash},
    operation_store::{OperationStore, connector_change::*},
};
use observed_recovery::{ConnectionObserver, RecoveryPlan, RecoveryRecord};
use serde_json::Value;
use std::collections::BTreeSet;
use std::net::Ipv4Addr;

pub enum PatchError {
    Conflict,
    Unknown,
}

/// A transport enabled for PATCH must enforce the expected settingsVersion.
/// Ordinary Gcloud transport leaves C3-B writes disabled.
pub trait Api {
    fn get(&mut self, path: &str) -> Result<Value, StoreError>;
    fn patch(&mut self, path: &str, body: &Value) -> Result<Value, PatchError>;
    fn patch_checked(
        &mut self,
        path: &str,
        body: &Value,
        before_send: &mut dyn FnMut() -> Result<(), StoreError>,
    ) -> Result<Value, PatchError> {
        before_send().map_err(|_| PatchError::Conflict)?;
        self.patch(path, body)
    }
}

pub struct Adapter<A> {
    pub api: A,
}

pub(super) fn target_parts(target: &str) -> Result<(&str, &str), StoreError> {
    let (project, instance) = target
        .strip_prefix("projects/")
        .and_then(|s| s.split_once("/instances/"))
        .ok_or(StoreError::Invalid)?;
    if [project, instance].iter().any(|s| {
        s.is_empty()
            || s.len() > 128
            || !s
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
    }) {
        return Err(StoreError::Invalid);
    }
    Ok((project, instance))
}

pub(super) fn operation_matches(value: &Value, project: &str, instance: &str) -> bool {
    value["targetProject"] == project
        && value["targetId"] == instance
        && value["operationType"] == "UPDATE"
}

fn read_snapshot(api: &mut impl Api, target: &str) -> Result<Snapshot, StoreError> {
    target_parts(target)?;
    let value = api.get(&format!("/v1/{target}"))?;
    parse_snapshot(target, &value)
}

pub(super) fn parse_snapshot(target: &str, value: &Value) -> Result<Snapshot, StoreError> {
    let (project, instance) = target_parts(target)?;
    if value["project"] != project || value["name"] != instance {
        return Err(StoreError::Conflict);
    }
    let created = value["createTime"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or(StoreError::Invalid)?;
    let mut settings = value["settings"]
        .as_object()
        .cloned()
        .ok_or(StoreError::Invalid)?;
    let version = settings
        .remove("settingsVersion")
        .and_then(|v| v.as_str()?.parse::<u64>().ok())
        .filter(|v| *v > 0)
        .ok_or(StoreError::Invalid)?;
    let required = match settings
        .remove("connectorEnforcement")
        .as_ref()
        .and_then(Value::as_str)
    {
        Some("REQUIRED") => Some(true),
        Some("NOT_REQUIRED") => Some(false),
        _ => None,
    };
    Ok(Snapshot {
        generation: generation_fingerprint(project, instance, created),
        invariant_digest: hash_bytes(
            &serde_json::to_vec(&settings).map_err(|_| StoreError::Invalid)?,
        ),
        version,
        required,
    })
}

pub(super) fn idle_operations(
    api: &mut impl Api,
    target: &str,
) -> Result<BTreeSet<String>, StoreError> {
    let (project, instance) = target_parts(target)?;
    let value = api.get(&format!(
        "/v1/projects/{project}/operations?instance={instance}&maxResults=100"
    ))?;
    if value.get("nextPageToken").is_some() {
        return Err(StoreError::Unresolved);
    }
    let items = value
        .get("items")
        .and_then(Value::as_array)
        .ok_or(StoreError::Unresolved)?;
    let mut ids = BTreeSet::new();
    for item in items {
        let id = item["name"]
            .as_str()
            .filter(|v| crate::core::policy::valid_id(v))
            .ok_or(StoreError::Unresolved)?;
        if item["targetProject"] != project
            || item["targetId"] != instance
            || !ids.insert(id.to_owned())
        {
            return Err(StoreError::Unresolved);
        }
        match item["status"].as_str() {
            Some("DONE") => {}
            Some("PENDING" | "RUNNING") => return Err(StoreError::Conflict),
            _ => return Err(StoreError::Unresolved),
        }
    }
    Ok(ids)
}

impl<A: Api> Provider for Adapter<A> {
    fn read(&mut self, target: &str) -> Result<Snapshot, StoreError> {
        read_snapshot(&mut self.api, target)
    }

    fn compare_and_set(
        &mut self,
        target: &str,
        expected: &Snapshot,
        required: bool,
    ) -> WriteResult {
        self.compare_and_set_checked(target, expected, required, &mut || Ok(()))
    }

    fn compare_and_set_checked(
        &mut self,
        target: &str,
        expected: &Snapshot,
        required: bool,
        before_send: &mut dyn FnMut() -> Result<(), StoreError>,
    ) -> WriteResult {
        let Ok((project, instance)) = target_parts(target) else {
            return WriteResult::Conflict;
        };
        let body = json!({"settings":{"settingsVersion":expected.version.to_string(),
            "connectorEnforcement": if required {"REQUIRED"} else {"NOT_REQUIRED"}}});
        match self
            .api
            .patch_checked(&format!("/v1/{target}"), &body, before_send)
        {
            Ok(value) if operation_matches(&value, project, instance) => value["name"]
                .as_str()
                .filter(|id| crate::core::policy::valid_id(id))
                .map_or(WriteResult::Unknown, |id| WriteResult::Accepted {
                    operation_id: id.into(),
                }),
            Err(PatchError::Conflict) => WriteResult::Conflict,
            _ => WriteResult::Unknown,
        }
    }

    fn terminal_status(
        &mut self,
        target: &str,
        operation_id: &str,
    ) -> Result<TerminalStatus, StoreError> {
        let (project, instance) = target_parts(target)?;
        if !crate::core::policy::valid_id(operation_id) {
            return Err(StoreError::Invalid);
        }
        let value = self
            .api
            .get(&format!("/v1/projects/{project}/operations/{operation_id}"))?;
        if !operation_matches(&value, project, instance) || value["name"] != operation_id {
            return Err(StoreError::Conflict);
        }
        match value["status"].as_str() {
            Some("PENDING" | "RUNNING") => Ok(TerminalStatus::Pending),
            Some("DONE") => {
                // Any error or warning object must be reviewed rather than guessed away.
                if value.get("error").is_some() || value.get("apiWarning").is_some() {
                    Ok(TerminalStatus::Failed)
                } else {
                    Ok(TerminalStatus::Succeeded)
                }
            }
            _ => Err(StoreError::Unresolved),
        }
    }

    fn ensure_idle(&mut self, target: &str) -> Result<(), StoreError> {
        idle_operations(&mut self.api, target).map(|_| ())
    }

    fn query(&mut self, target: &str, operation_id: &str) -> Result<ProviderResult, StoreError> {
        let (project, instance) = target_parts(target)?;
        if !crate::core::policy::valid_id(operation_id) {
            return Err(StoreError::Invalid);
        }
        let value = self
            .api
            .get(&format!("/v1/projects/{project}/operations/{operation_id}"))?;
        if !operation_matches(&value, project, instance) || value["name"] != operation_id {
            return Err(StoreError::Conflict);
        }
        Ok(match value["status"].as_str() {
            Some("PENDING" | "RUNNING") => ProviderResult::Pending,
            _ => ProviderResult::Unattributed,
        })
    }
}

impl Api for GcloudProvider {
    fn get(&mut self, path: &str) -> Result<Value, StoreError> {
        self.rest("sqladmin.googleapis.com", "GET", path, None, false)
            .map_err(|_| StoreError::Unresolved)
    }
    fn patch(&mut self, _: &str, _: &Value) -> Result<Value, PatchError> {
        Err(PatchError::Unknown)
    }
}

/// The trusted controller's explicit, bounded non-production work window.
/// The ledger independently authorizes the exact change and target generation.
pub struct DedicatedConnectorScope<'a> {
    pub target: &'a str,
    pub generation: &'a str,
    pub direct_probe_source: Ipv4Addr,
    pub non_production: bool,
    pub exclusive_window_until: u64,
}

impl DedicatedConnectorScope<'_> {
    fn validate(&self, change: &Change, at: u64) -> Result<(), StoreError> {
        target_parts(self.target)?;
        if !self.non_production
            || self.target != change.target
            || !valid_hash(self.generation)
            || self.generation != change.before.generation
            || at >= self.exclusive_window_until
        {
            return Err(StoreError::Approval);
        }
        Ok(())
    }
}

impl GcloudProvider {
    /// Internal C3-D transport. Only the acceptance controller exposes B1 and B2.
    pub(super) fn dispatch_dedicated_connector_close(
        &mut self,
        scope: &DedicatedConnectorScope<'_>,
        store: &mut OperationStore,
        change: &Change,
        grant: &Approval,
        fence: &CliFence<'_>,
        baseline: CloseFence<'_>,
    ) -> Result<Record, StoreError> {
        scope.validate(change, self.now())?;
        if change.action != Action::Close || self.identity != fence.execution_identity {
            return Err(StoreError::Approval);
        }
        let digest = baseline.digest;
        store.dispatch_c3d_connector_close(
            change,
            grant,
            fence,
            &mut crate::domain::now,
            &mut Adapter {
                api: DedicatedApi {
                    gcloud: self,
                    scope,
                    expected: &change.before,
                    baseline: Some(baseline),
                },
            },
            digest,
        )
    }

    /// Explicit C3-D restoration from an independently approved observation.
    pub fn dispatch_dedicated_connector_recovery(
        &mut self,
        scope: &DedicatedConnectorScope<'_>,
        store: &mut OperationStore,
        plan: &RecoveryPlan,
        grant: &Approval,
        fence: &CliFence<'_>,
        observer: &mut impl ConnectionObserver,
    ) -> Result<RecoveryRecord, StoreError> {
        scope.validate(&plan.change, self.now())?;
        if !plan.scope.non_production
            || scope.exclusive_window_until > plan.scope.exclusive_window_until
            || self.identity != fence.execution_identity
        {
            return Err(StoreError::Approval);
        }
        store.dispatch_observed_recovery(
            plan,
            grant,
            fence,
            &mut crate::domain::now,
            &mut Adapter {
                api: DedicatedApi {
                    gcloud: self,
                    scope,
                    expected: &plan.change.before,
                    baseline: None,
                },
            },
            observer,
        )
    }
}

pub(super) struct CloseFence<'a> {
    pub digest: &'a str,
    pub operations: &'a BTreeSet<String>,
    pub evidence_current: &'a mut dyn FnMut(u64) -> bool,
}

struct DedicatedApi<'a, 'b> {
    gcloud: &'a mut GcloudProvider,
    scope: &'a DedicatedConnectorScope<'a>,
    expected: &'a Snapshot,
    baseline: Option<CloseFence<'b>>,
}

pub(super) fn dedicated_instance(value: &Value, direct_probe_source: Ipv4Addr) -> bool {
    let ip = &value["settings"]["ipConfiguration"];
    value["region"] == "asia-northeast1"
        && value["databaseInstalledVersion"] == "POSTGRES_16_15"
        && value["instanceType"] == "CLOUD_SQL_INSTANCE"
        && value["state"] == "RUNNABLE"
        && value["settings"]["edition"] == "ENTERPRISE"
        && value["settings"]["availabilityType"] == "ZONAL"
        && value.get("masterInstanceName").is_none()
        && value.get("failoverReplica").is_none()
        && value.get("pscServiceAttachmentLink").is_none()
        && value
            .get("replicaNames")
            .is_none_or(|v| v.as_array().is_some_and(Vec::is_empty))
        && ip["ipv4Enabled"] == true
        && ip.get("privateNetwork").is_none()
        && ip
            .get("pscConfig")
            .is_none_or(|psc| psc["pscEnabled"] == false)
        && ip["authorizedNetworks"].as_array().is_some_and(|nets| {
            nets.len() == 1 && nets[0]["value"] == format!("{direct_probe_source}/32")
        })
}

impl Api for DedicatedApi<'_, '_> {
    fn get(&mut self, path: &str) -> Result<Value, StoreError> {
        let value = Api::get(self.gcloud, path)?;
        if path == format!("/v1/{}", self.scope.target)
            && !dedicated_instance(&value, self.scope.direct_probe_source)
        {
            return Err(StoreError::Conflict);
        }
        Ok(value)
    }

    fn patch(&mut self, _: &str, _: &Value) -> Result<Value, PatchError> {
        Err(PatchError::Unknown)
    }

    fn patch_checked(
        &mut self,
        path: &str,
        body: &Value,
        before_send: &mut dyn FnMut() -> Result<(), StoreError>,
    ) -> Result<Value, PatchError> {
        if path != format!("/v1/{}", self.scope.target) {
            return Err(PatchError::Conflict);
        }
        let baseline_required = self.baseline.is_some();
        let missing = |error| {
            if baseline_required && error != StoreError::Conflict {
                PatchError::Unknown
            } else {
                PatchError::Conflict
            }
        };
        self.gcloud.execution_identity().map_err(|error| {
            missing(if matches!(error, ProviderError::Conflict) {
                StoreError::Conflict
            } else {
                StoreError::Unresolved
            })
        })?;
        let operations = idle_operations(self.gcloud, self.scope.target).map_err(missing)?;
        if self
            .baseline
            .as_ref()
            .is_some_and(|b| *b.operations != operations)
        {
            return Err(PatchError::Conflict);
        }
        let checked_at = self.gcloud.now();
        if &read_snapshot(self, self.scope.target).map_err(missing)? != self.expected {
            return Err(PatchError::Conflict);
        }
        let mut evidence_missing = false;
        let output = self.gcloud.rest_bytes_checked(
            "sqladmin.googleapis.com",
            "PATCH",
            path,
            Some(body),
            true,
            &mut |clock| {
                let at = clock();
                if at >= self.scope.exclusive_window_until
                    || at < checked_at
                    || at - checked_at > 30
                {
                    return Err(ProviderError::Conflict);
                }
                if let Some(baseline) = self.baseline.as_mut()
                    && !(baseline.evidence_current)(at)
                {
                    evidence_missing = true;
                    return Err(ProviderError::Conflict);
                }
                before_send().map_err(|_| ProviderError::Conflict)
            },
        );
        match output {
            _ if evidence_missing => Err(PatchError::Unknown),
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|_| PatchError::Unknown),
            Err(ProviderError::Conflict) => Err(PatchError::Conflict),
            Err(_) => Err(PatchError::Unknown),
        }
    }
}

#[cfg(all(test, unix))]
mod tests;
