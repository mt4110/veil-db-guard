//! IAM snapshot for the two registered, same-project metadata identities.
//! Only direct, literal allow bindings with static Cloud SQL conditions are
//! modeled. Missing inventory or unsupported authorization fails closed.

use super::{GceSourceObservation, ReadWindow, target_parts};
use crate::{
    adapters::deployment::gcp::{GcloudProvider, service_email},
    core::{
        hash_bytes,
        operation::StoreError,
        owned_iam::{numeric_id, valid_etag},
        source::{GceVmIdentity, SourceRegistrationSnapshot},
    },
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    thread::{self, ScopedJoinHandle},
};

const CRM: &str = "cloudresourcemanager.googleapis.com";
const IAM: &str = "iam.googleapis.com";
const MAX_ANCESTRY: usize = 12;
const MAX_ROLES: usize = 16;
const MAX_PARALLEL_ROLE_READS: usize = 4;

struct ResourcePolicies {
    policies: Vec<(String, Value)>,
    direct_roles: [BTreeSet<String>; 2],
}

type AccountPolicy<'a> = (&'a str, &'a str, Value);

pub(super) fn collect(
    provider: &GcloudProvider,
    source: &GceSourceObservation,
    recovery: &SourceRegistrationSnapshot,
    window: ReadWindow<'_>,
) -> Result<String, StoreError> {
    recovery.validate().map_err(|_| StoreError::Invalid)?;
    let app = &source.native_identity;
    let recovery_identity = &recovery.native_identity;
    if [app, recovery_identity].into_iter().any(|account| {
        account.service_account == provider.email
            || account.service_account_id == provider.unique_id
    }) {
        return Err(StoreError::Conflict);
    }
    let recovery_revision = recovery
        .revision_digest()
        .map_err(|_| StoreError::Invalid)?;
    collect_with(
        source.binding().native_id.as_str(),
        source.source_revision(),
        &recovery_revision,
        [app, recovery_identity],
        |host, method, path, body| {
            window.check()?;
            let response = provider
                .rest(host, method, path, body, false)
                .map_err(|_| StoreError::Unresolved)?;
            window.check()?;
            Ok(response)
        },
    )
}

fn collect_with(
    target: &str,
    app_revision: &str,
    recovery_revision: &str,
    identities: [&GceVmIdentity; 2],
    read: impl Fn(&str, &str, &str, Option<&Value>) -> Result<Value, StoreError> + Sync,
) -> Result<String, StoreError> {
    let (project, _) = target_parts(target)?;
    let [app, recovery] = identities;
    if identities.iter().any(|vm| {
        vm.project_id != project
            || vm.project_number != app.project_number
            || !numeric_id(&vm.project_number)
            || !numeric_id(&vm.service_account_id)
            || !service_email(&vm.service_account)
    }) || app.instance_id == recovery.instance_id
        || app.service_account == recovery.service_account
        || app.service_account_id == recovery.service_account_id
    {
        return Err(StoreError::Conflict);
    }

    // The numeric account IDs are already pinned. Their four reads can
    // overlap the four reads for each ancestry node (eight in flight at
    // most). Join both branches before using either result or fetching roles.
    let (resources, account_policies) = thread::scope(|scope| {
        let accounts = scope.spawn(|| collect_account_policies(project, identities, &read));
        let resources = collect_resource_policies(target, project, identities, &read);
        (resources, join_read(accounts))
    });
    let ResourcePolicies {
        policies,
        direct_roles,
    } = resources?;
    let account_policies = account_policies?;

    let mut roles = BTreeMap::new();
    let role_names: Vec<_> = direct_roles
        .iter()
        .flatten()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if role_names.len() > MAX_ROLES {
        return Err(StoreError::Limit);
    }
    for batch in role_names.chunks(MAX_PARALLEL_ROLE_READS) {
        let reads = thread::scope(|scope| {
            let read = &read;
            let pending: Vec<_> = batch
                .iter()
                .map(|role| scope.spawn(move || read(IAM, "GET", &format!("/v1/{role}"), None)))
                .collect();
            pending.into_iter().map(join_read).collect::<Vec<_>>()
        });
        for (role, raw) in batch.iter().zip(reads) {
            roles.insert((*role).clone(), role_permissions(raw?, role)?);
        }
    }
    for direct in &direct_roles {
        let permissions: BTreeSet<_> = direct
            .iter()
            .flat_map(|role| &roles[role])
            .map(String::as_str)
            .collect();
        if permissions.contains("cloudsql.instances.update")
            || ![
                "cloudsql.instances.get",
                "cloudsql.instances.connect",
                "cloudsql.instances.login",
            ]
            .iter()
            .all(|needed| permissions.contains(needed))
        {
            return Err(StoreError::Conflict);
        }
    }
    let bytes = serde_json::to_vec(&(
        "veil-db-guard/c3-gcp-iam-literal/v1",
        target,
        app_revision,
        recovery_revision,
        policies,
        account_policies,
        roles,
    ))
    .map_err(|_| StoreError::Invalid)?;
    Ok(hash_bytes(&bytes))
}

fn collect_resource_policies(
    target: &str,
    project: &str,
    identities: [&GceVmIdentity; 2],
    read: &(impl Fn(&str, &str, &str, Option<&Value>) -> Result<Value, StoreError> + Sync),
) -> Result<ResourcePolicies, StoreError> {
    let options = json!({"options": {"requestedPolicyVersion": 3}});
    let project_name = format!("projects/{}", identities[0].project_number);
    let mut resource = project_name.clone();
    let mut resource_policies = Vec::new();
    let mut direct_roles = [BTreeSet::new(), BTreeSet::new()];
    let members = identities.map(|vm| format!("serviceAccount:{}", vm.service_account));
    let sql_condition = format!(
        "resource.name == '{target}' && resource.type == 'sqladmin.googleapis.com/Instance'"
    );

    loop {
        if resource_policies.len() == MAX_ANCESTRY
            || resource_policies.iter().any(|(name, _)| name == &resource)
        {
            return Err(StoreError::Unresolved);
        }
        let node_path = format!("/v3/{resource}");
        let allow_path = format!("{node_path}:getIamPolicy");
        let (kind, id) = resource.split_once('/').ok_or(StoreError::Invalid)?;
        let deny_path = format!("/v2/policies/{CRM}%2F{kind}%2F{id}/denypolicies");
        let binding_path = format!("{node_path}/locations/global/policyBindings");
        // The four reads target the same already-known resource. Join the
        // entire wave before validating it in order or following its parent.
        let [node, allow, deny, bindings] = thread::scope(|scope| {
            [
                scope.spawn(|| read(CRM, "GET", &node_path, None)),
                scope.spawn(|| read(CRM, "POST", &allow_path, Some(&options))),
                scope.spawn(|| read(IAM, "GET", &deny_path, None)),
                scope.spawn(|| read(IAM, "GET", &binding_path, None)),
            ]
            .map(join_read)
        });
        let node = node?;
        let parent = resource_parent(&node, &resource, &project_name, project)?;
        let allow = allow?;
        for binding in allow_bindings(&allow, Some(&sql_condition))? {
            for (index, member) in members.iter().enumerate() {
                if binding
                    .members
                    .iter()
                    .any(|value| value.eq_ignore_ascii_case(member))
                {
                    direct_roles[index].insert(binding.role.clone());
                }
            }
        }
        require_empty_list(&deny?, "policies")?;
        require_empty_list(&bindings?, "policyBindings")?;
        resource_policies.push((resource, canonical_policy(allow)));
        let Some(parent) = parent else {
            break;
        };
        resource = parent.into();
    }
    Ok(ResourcePolicies {
        policies: resource_policies,
        direct_roles,
    })
}

fn collect_account_policies<'a>(
    project: &str,
    identities: [&'a GceVmIdentity; 2],
    read: &(impl Fn(&str, &str, &str, Option<&Value>) -> Result<Value, StoreError> + Sync),
) -> Result<Vec<AccountPolicy<'a>>, StoreError> {
    let account_paths = identities.map(|account| {
        format!(
            "/v1/projects/{project}/serviceAccounts/{}",
            account.service_account_id
        )
    });
    // Both lookups address the same pinned numeric ID. Join all four reads,
    // then verify the account before accepting its policy.
    let account_reads = thread::scope(|scope| {
        account_paths
            .each_ref()
            .map(|path| {
                let identity = scope.spawn(move || read(IAM, "GET", path, None));
                let policy = scope.spawn(move || {
                    read(
                        IAM,
                        "POST",
                        &format!("{path}:getIamPolicy?options.requestedPolicyVersion=3"),
                        None,
                    )
                });
                (identity, policy)
            })
            .map(|(identity, policy)| (join_read(identity), join_read(policy)))
    });
    identities
        .into_iter()
        .zip(account_paths)
        .zip(account_reads)
        .map(|((account, path), (identity, policy))| {
            verify_account(&identity?, account, &path)?;
            let policy = policy?;
            allow_bindings(&policy, None)?;
            Ok((
                account.service_account.as_str(),
                account.service_account_id.as_str(),
                canonical_policy(policy),
            ))
        })
        .collect()
}

fn join_read<T>(task: ScopedJoinHandle<'_, Result<T, StoreError>>) -> Result<T, StoreError> {
    task.join().map_err(|_| StoreError::Unresolved)?
}

fn resource_parent<'a>(
    value: &'a Value,
    name: &str,
    project_name: &str,
    project: &str,
) -> Result<Option<&'a str>, StoreError> {
    if value["name"] != name
        || value["state"] != "ACTIVE"
        || (name == project_name && value["projectId"] != project)
    {
        return Err(StoreError::Conflict);
    }
    match value.get("parent") {
        None if name == project_name || name.starts_with("organizations/") => Ok(None),
        Some(Value::String(parent)) if !name.starts_with("organizations/") => {
            let (kind, id) = parent.split_once('/').ok_or(StoreError::Unresolved)?;
            if !matches!(kind, "folders" | "organizations") || !numeric_id(id) {
                return Err(StoreError::Unresolved);
            }
            Ok(Some(parent))
        }
        _ => Err(StoreError::Unresolved),
    }
}

fn verify_account(raw: &Value, account: &GceVmIdentity, path: &str) -> Result<(), StoreError> {
    let name = path.strip_prefix("/v1/").ok_or(StoreError::Invalid)?;
    let by_email = format!(
        "projects/{}/serviceAccounts/{}",
        account.project_id, account.service_account
    );
    if (raw["name"] != name && raw["name"] != by_email)
        || raw["projectId"] != account.project_id
        || raw["uniqueId"] != account.service_account_id
        || raw["email"] != account.service_account
        || !matches!(raw.get("disabled"), None | Some(Value::Bool(false)))
    {
        return Err(StoreError::Conflict);
    }
    Ok(())
}

fn require_empty_list(value: &Value, key: &str) -> Result<(), StoreError> {
    let object = value.as_object().ok_or(StoreError::Unresolved)?;
    if object.keys().any(|k| k != key && k != "nextPageToken")
        || !object
            .get(key)
            .is_none_or(|v| v.as_array().is_some_and(Vec::is_empty))
        || !object
            .get("nextPageToken")
            .is_none_or(|v| v.as_str() == Some(""))
    {
        return Err(StoreError::Unresolved);
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct AllowPolicy {
    #[serde(default)]
    version: u32,
    #[serde(default)]
    bindings: Vec<AllowBinding>,
    #[serde(default, rename = "auditConfigs")]
    _audit_configs: Vec<Value>,
    #[serde(default)]
    etag: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AllowBinding {
    role: String,
    members: BTreeSet<String>,
    condition: Option<Condition>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Condition {
    expression: String,
    #[serde(default, rename = "title")]
    _title: String,
    #[serde(default, rename = "description")]
    _description: String,
    #[serde(default, rename = "location")]
    _location: String,
}

fn allow_bindings(
    raw: &Value,
    static_condition: Option<&str>,
) -> Result<Vec<AllowBinding>, StoreError> {
    let policy: AllowPolicy =
        serde_json::from_value(raw.clone()).map_err(|_| StoreError::Unresolved)?;
    if !matches!(policy.version, 0 | 1 | 3)
        || (!policy.etag.is_empty() && !valid_etag(&policy.etag))
        || (!policy.bindings.is_empty() && policy.etag.is_empty())
    {
        return Err(StoreError::Unresolved);
    }
    for binding in &policy.bindings {
        if !binding.role.strip_prefix("roles/").is_some_and(identifier)
            || binding.role.contains("_withcond_")
            || binding.members.is_empty()
            || !binding.members.iter().all(|member| literal_member(member))
            || binding.condition.as_ref().is_some_and(|condition| {
                policy.version != 3 || static_condition != Some(condition.expression.as_str())
            })
        {
            return Err(StoreError::Unresolved);
        }
    }
    Ok(policy.bindings)
}

fn literal_member(member: &str) -> bool {
    member
        .strip_prefix("user:")
        .or_else(|| member.strip_prefix("serviceAccount:"))
        .is_some_and(|email| {
            email.split_once('@').is_some_and(|(name, domain)| {
                !name.is_empty()
                    && !domain.is_empty()
                    && !domain.contains('@')
                    && email
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b".-_+@".contains(&b))
            })
        })
}

fn identifier(value: &str) -> bool {
    value.len() <= 256
        && value
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && !value.contains("..")
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._".contains(&b))
}

fn role_permissions(raw: Value, role: &str) -> Result<BTreeSet<String>, StoreError> {
    if raw["name"] != role
        || !matches!(raw.get("deleted"), None | Some(Value::Bool(false)))
        || !raw.get("stage").is_none_or(|value| {
            matches!(
                value.as_str(),
                Some("ALPHA" | "BETA" | "GA" | "DEPRECATED" | "EAP")
            )
        })
    {
        return Err(StoreError::Unresolved);
    }
    let values = raw["includedPermissions"]
        .as_array()
        .ok_or(StoreError::Unresolved)?;
    if values.is_empty() {
        return Err(StoreError::Unresolved);
    }
    values
        .iter()
        .map(|value| {
            value
                .as_str()
                .filter(|v| identifier(v))
                .map(str::to_owned)
                .ok_or(StoreError::Unresolved)
        })
        .collect()
}

fn canonical_policy(raw: Value) -> Value {
    match raw {
        Value::Object(object) => Value::Object(
            object
                .into_iter()
                .map(|(key, value)| (key, canonical_policy(value)))
                .collect(),
        ),
        Value::Array(values) => {
            let mut values: Vec<_> = values.into_iter().map(canonical_policy).collect();
            values.sort_by_cached_key(Value::to_string);
            Value::Array(values)
        }
        value => value,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TARGET: &str = "projects/fixture/instances/postgres";
    const PROJECT_POLICY: &str = "/v3/projects/111:getIamPolicy";
    const FOLDER_POLICY: &str = "/v3/folders/222:getIamPolicy";
    const ORGANIZATION_POLICY: &str = "/v3/organizations/333:getIamPolicy";
    const RECOVERY_ACCOUNT: &str = "/v1/projects/fixture/serviceAccounts/555";
    const RECOVERY_ACCOUNT_POLICY: &str =
        "/v1/projects/fixture/serviceAccounts/555:getIamPolicy?options.requestedPolicyVersion=3";
    const DENY: &str =
        "/v2/policies/cloudresourcemanager.googleapis.com%2Forganizations%2F333/denypolicies";
    const PAB: &str = "/v3/folders/222/locations/global/policyBindings";

    fn identities() -> [GceVmIdentity; 2] {
        [("app", "444", "666"), ("recovery", "555", "777")].map(|(name, account, instance)| {
            GceVmIdentity {
                project_id: "fixture".into(),
                project_number: "111".into(),
                zone: "asia-northeast1-a".into(),
                instance_id: instance.into(),
                created_at_unix: 1,
                jwt_created_at_unix: None,
                service_account: format!("{name}@fixture.iam.gserviceaccount.com"),
                service_account_id: account.into(),
            }
        })
    }

    fn reply(host: &str, method: &str, path: &str, body: Option<&Value>) -> Value {
        let v3 = json!({"options": {"requestedPolicyVersion": 3}});
        let accounts = identities();
        let members = accounts.map(|v| format!("serviceAccount:{}", v.service_account));
        let condition = format!(
            "resource.name == '{TARGET}' && resource.type == 'sqladmin.googleapis.com/Instance'"
        );
        match (host, method, path, body) {
            (CRM, "GET", "/v3/projects/111", None) => json!({
                "name": "projects/111", "projectId": "fixture", "state": "ACTIVE", "parent": "folders/222",
            }),
            (CRM, "GET", "/v3/folders/222", None) => json!({
                "name": "folders/222", "state": "ACTIVE", "parent": "organizations/333",
            }),
            (CRM, "GET", "/v3/organizations/333", None) => {
                json!({"name": "organizations/333", "state": "ACTIVE"})
            }
            (CRM, "POST", PROJECT_POLICY, Some(body)) if body == &v3 => json!({
                "version": 3,
                "etag": "project",
                "bindings": [
                    {"role": "roles/cloudsql.client", "members": members, "condition": {"expression": condition}},
                    {"role": "roles/logging.logWriter", "members": [members[0]]},
                ],
            }),
            (CRM, "POST", FOLDER_POLICY, Some(body)) if body == &v3 => json!({
                "version": 1,
                "etag": "folder",
                "bindings": [{"role": "roles/cloudsql.instanceUser", "members": members}],
            }),
            (CRM, "POST", ORGANIZATION_POLICY, Some(body)) if body == &v3 => {
                json!({"etag": "org"})
            }
            (IAM, "GET", path, None)
                if path.starts_with("/v2/policies/cloudresourcemanager.googleapis.com%2F")
                    && path.ends_with("/denypolicies") =>
            {
                json!({"policies": []})
            }
            (IAM, "GET", path, None)
                if path.starts_with("/v3/")
                    && path.ends_with("/locations/global/policyBindings") =>
            {
                json!({})
            }
            (IAM, "GET", path, None)
                if path.starts_with("/v1/projects/fixture/serviceAccounts/") =>
            {
                let id = path.rsplit_once('/').unwrap().1;
                let account = identities()
                    .into_iter()
                    .find(|vm| vm.service_account_id == id)
                    .unwrap();
                json!({
                    "name": format!("projects/fixture/serviceAccounts/{}", account.service_account),
                    "projectId": "fixture",
                    "email": account.service_account,
                    "uniqueId": id,
                })
            }
            (
                IAM,
                "POST",
                "/v1/projects/fixture/serviceAccounts/444:getIamPolicy?options.requestedPolicyVersion=3",
                None,
            )
            | (
                IAM,
                "POST",
                "/v1/projects/fixture/serviceAccounts/555:getIamPolicy?options.requestedPolicyVersion=3",
                None,
            ) => {
                json!({})
            }
            (IAM, "GET", "/v1/roles/cloudsql.client", None) => json!({
                "name": "roles/cloudsql.client",
                "includedPermissions": ["cloudsql.instances.connect", "cloudsql.instances.get"],
            }),
            (IAM, "GET", "/v1/roles/cloudsql.instanceUser", None) => json!({
                "name": "roles/cloudsql.instanceUser", "includedPermissions": ["cloudsql.instances.login"],
            }),
            (IAM, "GET", "/v1/roles/logging.logWriter", None) => json!({
                "name": "roles/logging.logWriter", "includedPermissions": ["logging.logEntries.create"],
            }),
            _ => panic!("unexpected fixture request {host} {method} {path}"),
        }
    }

    fn observed(
        update: impl Fn(&str, &mut Value) -> Result<(), StoreError> + Sync,
    ) -> Result<String, StoreError> {
        let [app, recovery] = identities();
        collect_with(
            TARGET,
            "app-revision",
            "recovery-revision",
            [&app, &recovery],
            |host, method, path, body| {
                let mut value = reply(host, method, path, body);
                update(path, &mut value)?;
                Ok(value)
            },
        )
    }

    #[test]
    fn digests_two_principals_and_ancestry_and_ignores_list_order() {
        let digest = observed(|_, _| Ok(())).unwrap();
        let reordered = observed(|path, value| {
            if path == PROJECT_POLICY {
                value["bindings"][0]["members"]
                    .as_array_mut()
                    .unwrap()
                    .reverse();
                value["bindings"].as_array_mut().unwrap().reverse();
            }
            Ok(())
        })
        .unwrap();
        assert_eq!(digest, reordered);
        for path in [FOLDER_POLICY, ORGANIZATION_POLICY, RECOVERY_ACCOUNT_POLICY] {
            assert_ne!(
                digest,
                observed(|candidate, value| {
                    if candidate == path {
                        value["etag"] = json!("changed");
                    }
                    Ok(())
                })
                .unwrap()
            );
        }
        let changed_role = observed(|path, value| {
            if path == "/v1/roles/cloudsql.client" {
                value["includedPermissions"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!("cloudsql.instances.list"));
            }
            Ok(())
        })
        .unwrap();
        assert_ne!(digest, changed_role);
    }

    #[test]
    fn sibling_reads_overlap_and_preserve_validation_order() {
        use std::{
            sync::{Condvar, Mutex},
            time::Duration,
        };

        let started = (Mutex::new(false), Condvar::new());
        let result = observed(|path, value| {
            if path == "/v3/projects/111" {
                let (lock, signal) = &started;
                let (_ready, timeout) = signal
                    .wait_timeout_while(lock.lock().unwrap(), Duration::from_secs(2), |ready| {
                        !*ready
                    })
                    .unwrap();
                if timeout.timed_out() {
                    return Err(StoreError::Unresolved);
                }
                value["projectId"] = json!("other");
            } else if path == "/v3/projects/111/locations/global/policyBindings" {
                let (lock, signal) = &started;
                *lock.lock().unwrap() = true;
                signal.notify_one();
                return Err(StoreError::Invalid);
            }
            Ok(())
        });
        assert_eq!(result, Err(StoreError::Conflict));
    }

    #[test]
    fn account_reads_overlap_project_reads_and_each_request_runs_once() {
        use std::{
            sync::{Condvar, Mutex},
            time::Duration,
        };

        let seen = (Mutex::new(BTreeSet::new()), Condvar::new());
        observed(|path, _| {
            let (lock, changed) = &seen;
            let mut paths = lock.lock().unwrap();
            assert!(paths.insert(path.to_owned()), "duplicate request {path}");
            let project_or_account = path.starts_with("/v1/projects/fixture/serviceAccounts/")
                || matches!(
                    path,
                    "/v3/projects/111"
                        | PROJECT_POLICY
                        | "/v2/policies/cloudresourcemanager.googleapis.com%2Fprojects%2F111/denypolicies"
                        | "/v3/projects/111/locations/global/policyBindings"
                );
            if project_or_account {
                changed.notify_all();
                let (_paths, timeout) = changed
                    .wait_timeout_while(paths, Duration::from_secs(2), |paths| paths.len() < 8)
                    .unwrap();
                assert!(!timeout.timed_out(), "initial IAM reads were serialized");
            }
            Ok(())
        })
        .unwrap();
        // Three ancestry nodes, two accounts, and three referenced roles.
        assert_eq!(seen.0.into_inner().unwrap().len(), 3 * 4 + 2 * 2 + 3);
    }

    #[test]
    fn refuses_missing_or_unsupported_iam_coverage() {
        for (fault_path, pointer, replacement, error) in [
            (
                "/v3/folders/222",
                "/parent",
                json!("folders/222"),
                StoreError::Unresolved,
            ),
            (
                "/v3/folders/222",
                "/parent",
                json!("organizations/333?invalid"),
                StoreError::Unresolved,
            ),
            (
                DENY,
                "",
                json!({"policies": [{"name": "deny"}]}),
                StoreError::Unresolved,
            ),
            (
                DENY,
                "",
                json!({"nextPageToken": "unread"}),
                StoreError::Unresolved,
            ),
            (
                PAB,
                "",
                json!({"policyBindings": [{"name": "boundary"}]}),
                StoreError::Unresolved,
            ),
            (PAB, "", json!({"unrecognized": []}), StoreError::Unresolved),
            (
                RECOVERY_ACCOUNT,
                "/uniqueId",
                json!("999"),
                StoreError::Conflict,
            ),
            (
                PROJECT_POLICY,
                "/bindings/0/members/1",
                json!("group:test@example.org"),
                StoreError::Unresolved,
            ),
            (
                PROJECT_POLICY,
                "/bindings/0/condition/expression",
                json!("request.time > timestamp('2026-01-01T00:00:00Z')"),
                StoreError::Unresolved,
            ),
            (
                PROJECT_POLICY,
                "/bindings/0/role",
                json!("projects/fixture/roles/custom"),
                StoreError::Unresolved,
            ),
            (
                PROJECT_POLICY,
                "/bindings/0/role",
                json!("roles/cloudsql.client_withcond_hidden"),
                StoreError::Unresolved,
            ),
            (
                FOLDER_POLICY,
                "/bindings/0/members/1",
                json!("user:someone@example.org"),
                StoreError::Conflict,
            ),
            (
                "/v1/roles/cloudsql.instanceUser",
                "/includedPermissions",
                json!(["cloudsql.instances.login", "cloudsql.instances.update"]),
                StoreError::Conflict,
            ),
        ] {
            assert_eq!(
                observed(|path, value| {
                    if path == fault_path {
                        *value.pointer_mut(pointer).unwrap() = replacement.clone();
                    }
                    Ok(())
                }),
                Err(error),
                "{fault_path} {pointer}"
            );
        }
        assert_eq!(
            observed(|path, _| {
                if path == ORGANIZATION_POLICY {
                    Err(StoreError::Unresolved)
                } else {
                    Ok(())
                }
            }),
            Err(StoreError::Unresolved)
        );
        let [app, mut recovery] = identities();
        recovery.project_id = "foreign".into();
        assert_eq!(
            collect_with(
                TARGET,
                "app",
                "recovery",
                [&app, &recovery],
                |_, _, _, _| panic!("wrong scope")
            ),
            Err(StoreError::Conflict)
        );
    }
}
