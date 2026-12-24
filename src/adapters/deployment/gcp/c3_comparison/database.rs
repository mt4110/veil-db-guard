//! Cloud SQL Admin API inventory for the dedicated comparison. SQL-side
//! roles, effective grants and catalog settings require separate evidence.
use super::{Binding, GceSourceObservation, ReadWindow};
use crate::{
    adapters::{
        deployment::gcp::{
            GcloudProvider,
            connector_change::{parse_snapshot, target_parts},
            service_email,
        },
        source::denial::timestamp,
    },
    core::{hash_bytes, operation::StoreError, source::SourceRegistrationSnapshot},
    operation_store::connector_change::Snapshot,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

const INSTANCE_FIELDS: &str = "kind,project,name,region,connectionName,createTime,state,instanceType,databaseVersion,databaseInstalledVersion,maintenanceVersion,settings";
const DATABASE_FIELDS: &str = "kind,items(kind,project,instance,name,charset,collation)";
const USER_FIELDS: &str = "kind,nextPageToken,items(kind,project,instance,name,host,type,databaseRoles,iamStatus,dualPasswordType,passwordPolicy(allowedFailedAttempts,passwordExpirationDuration,enableFailedAttemptsCheck,enablePasswordVerification,status(locked,passwordExpirationTime)))";

pub(super) struct Observation {
    pub(super) digest: String,
    pub(super) snapshot: Snapshot,
}

pub(super) fn collect(
    provider: &GcloudProvider,
    source: &GceSourceObservation,
    recovery: &SourceRegistrationSnapshot,
    window: ReadWindow<'_>,
) -> Result<Observation, StoreError> {
    let binding = source.binding();
    let (project, _) = target_parts(&binding.native_id)?;
    let app = &source.native_identity;
    let recovery = &recovery.native_identity;
    if app.project_id != project || recovery.project_id != project {
        return Err(StoreError::Conflict);
    }
    let app_role = service_account_role(&app.service_account, project)?;
    let recovery_role = service_account_role(&recovery.service_account, project)?;
    if app_role == recovery_role {
        return Err(StoreError::Conflict);
    }
    collect_with(binding, [app_role, recovery_role], |path| {
        window.check()?;
        provider
            .rest_bytes("sqladmin.googleapis.com", "GET", path, None, false)
            .map_err(|_| StoreError::Unresolved)
    })
}

fn service_account_role<'a>(email: &'a str, project: &str) -> Result<&'a str, StoreError> {
    email
        .strip_suffix(".gserviceaccount.com")
        .filter(|role| {
            service_email(email)
                && !email.bytes().any(|byte| byte.is_ascii_uppercase())
                && role.len() <= 63
                && role.split_once('@').is_some_and(|(name, domain)| {
                    !name.is_empty() && domain.strip_suffix(".iam") == Some(project)
                })
        })
        .ok_or(StoreError::Invalid)
}

fn collect_with(
    binding: &Binding,
    service_account_roles: [&str; 2],
    mut get: impl FnMut(&str) -> Result<Vec<u8>, StoreError>,
) -> Result<Observation, StoreError> {
    let (project, instance) = target_parts(&binding.native_id)?;
    let base = format!("/v1/{}", binding.native_id);
    let instance_path = format!("{base}?fields={INSTANCE_FIELDS}");
    let before = instance_read(&get(&instance_path)?, binding, project, instance)?;
    let databases = inventory::<Database>(
        &get(&format!("{base}/databases?fields={DATABASE_FIELDS}"))?,
        "sql#databasesList",
        project,
        instance,
    )?;
    let users = inventory::<User>(
        &get(&format!("{base}/users?fields={USER_FIELDS}"))?,
        "sql#usersList",
        project,
        instance,
    )?;
    if !databases.contains_key(&binding.database)
        || !users
            .get(&binding.role)
            .is_some_and(|user| user.user_type == UserType::BuiltIn)
        || service_account_roles.into_iter().any(|role| {
            users
                .get(role)
                .is_none_or(|user| user.user_type != UserType::CloudIamServiceAccount)
        })
        || users.values().any(|user| {
            matches!(
                user.user_type,
                UserType::CloudIamGroup
                    | UserType::CloudIamGroupUser
                    | UserType::CloudIamGroupServiceAccount
            )
        })
    {
        return Err(StoreError::Unresolved);
    }
    let after = instance_read(&get(&instance_path)?, binding, project, instance)?;
    if before != after {
        return Err(StoreError::Conflict);
    }
    let (snapshot, maintenance) = before;
    let digest = hash_bytes(
        &serde_json::to_vec(&(
            "veil-db-guard/c3-gcp-cloud-sql-admin-inventory/v1",
            &binding.native_id,
            &binding.region,
            &snapshot.generation,
            &snapshot.invariant_digest,
            "POSTGRES_16_15",
            maintenance,
            databases,
            users,
        ))
        .map_err(|_| StoreError::Invalid)?,
    );
    Ok(Observation { digest, snapshot })
}

fn instance_read(
    bytes: &[u8],
    binding: &Binding,
    project: &str,
    instance: &str,
) -> Result<(Snapshot, String), StoreError> {
    let value: Value = serde_json::from_slice(bytes).map_err(|_| StoreError::Invalid)?;
    timestamp(value["createTime"].as_str().ok_or(StoreError::Invalid)?)
        .map_err(|_| StoreError::Invalid)?;
    let snapshot = parse_snapshot(&binding.native_id, &value)?;
    if snapshot.generation != binding.generation
        || value["kind"] != "sql#instance"
        || value["region"] != binding.region
        || value["connectionName"] != format!("{project}:{}:{instance}", binding.region)
        || value["state"] != "RUNNABLE"
        || value["instanceType"] != "CLOUD_SQL_INSTANCE"
        || value["databaseVersion"] != "POSTGRES_16"
        || value["databaseInstalledVersion"] != "POSTGRES_16_15"
        || value["settings"]["activationPolicy"] != "ALWAYS"
        || snapshot.required.is_none()
    {
        return Err(StoreError::Conflict);
    }
    let maintenance = value["maintenanceVersion"]
        .as_str()
        .filter(|version| valid_text(version))
        .ok_or(StoreError::Unresolved)?;
    if value["settings"]
        .get("dataApiAccess")
        .is_some_and(|access| {
            !matches!(
                access.as_str(),
                Some("DATA_API_ACCESS_UNSPECIFIED" | "DISALLOW_DATA_API")
            )
        })
    {
        return Err(StoreError::Unresolved);
    }
    let flags = value["settings"]["databaseFlags"]
        .as_array()
        .ok_or(StoreError::Unresolved)?;
    let mut by_name = BTreeMap::new();
    for flag in flags {
        let name = flag["name"]
            .as_str()
            .filter(|name| valid_text(name))
            .ok_or(StoreError::Invalid)?;
        let value = flag["value"].as_str().ok_or(StoreError::Invalid)?;
        if by_name.insert(name, value).is_some() {
            return Err(StoreError::Unresolved);
        }
    }
    if by_name.get("cloudsql.iam_authentication") != Some(&"on") {
        return Err(StoreError::Unresolved);
    }
    Ok((snapshot, maintenance.to_owned()))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct List<T> {
    kind: String,
    items: Vec<T>,
    #[serde(default, rename = "nextPageToken", deserialize_with = "present")]
    has_page_token: bool,
}

fn present<'de, D: serde::Deserializer<'de>>(d: D) -> Result<bool, D::Error> {
    serde::de::IgnoredAny::deserialize(d).map(|_| true)
}

#[derive(Deserialize, Serialize)]
struct Resource {
    kind: String,
    project: String,
    instance: String,
    name: String,
}

trait InventoryItem {
    const KIND: &str;
    fn resource(&self) -> &Resource;
    fn normalize(&mut self) -> Result<(), StoreError>;
}

fn inventory<T: InventoryItem + for<'de> Deserialize<'de>>(
    bytes: &[u8],
    kind: &str,
    project: &str,
    instance: &str,
) -> Result<BTreeMap<String, T>, StoreError> {
    let list: List<T> = serde_json::from_slice(bytes).map_err(|_| StoreError::Unresolved)?;
    if list.kind != kind || list.has_page_token || list.items.is_empty() {
        return Err(StoreError::Unresolved);
    }
    let mut items = BTreeMap::new();
    for mut item in list.items {
        let row = item.resource();
        if row.kind != T::KIND || row.project != project || row.instance != instance {
            return Err(StoreError::Conflict);
        }
        let name = row.name.clone();
        if !valid_text(&name) {
            return Err(StoreError::Invalid);
        }
        item.normalize()?;
        if items.insert(name, item).is_some() {
            return Err(StoreError::Unresolved);
        }
    }
    Ok(items)
}

fn valid_text(value: &str) -> bool {
    !value.trim().is_empty() && value.len() <= 128 && !value.chars().any(char::is_control)
}

#[derive(Deserialize, Serialize)]
struct Database {
    #[serde(flatten)]
    resource: Resource,
    charset: String,
    collation: String,
}

impl InventoryItem for Database {
    const KIND: &str = "sql#database";

    fn resource(&self) -> &Resource {
        &self.resource
    }

    fn normalize(&mut self) -> Result<(), StoreError> {
        if !valid_text(&self.charset) || !valid_text(&self.collation) {
            return Err(StoreError::Invalid);
        }
        Ok(())
    }
}

#[derive(Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum UserType {
    #[default]
    BuiltIn,
    CloudIamUser,
    CloudIamServiceAccount,
    CloudIamGroup,
    CloudIamGroupUser,
    CloudIamGroupServiceAccount,
    CloudIamWorkforceIdentity,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct User {
    #[serde(flatten)]
    resource: Resource,
    #[serde(default)]
    host: String,
    #[serde(rename = "type", default)]
    user_type: UserType,
    database_roles: Option<Vec<String>>,
    iam_status: Option<IamStatus>,
    dual_password_type: Option<DualPasswordType>,
    password_policy: Option<PasswordPolicy>,
}

impl InventoryItem for User {
    const KIND: &str = "sql#user";

    fn resource(&self) -> &Resource {
        &self.resource
    }

    fn normalize(&mut self) -> Result<(), StoreError> {
        if !self.host.is_empty()
            || (self.user_type == UserType::CloudIamGroup)
                != matches!(
                    self.iam_status,
                    Some(IamStatus::Active | IamStatus::Inactive)
                )
        {
            return Err(StoreError::Unresolved);
        }
        if let Some(roles) = &mut self.database_roles {
            roles.sort_unstable();
            if roles.iter().any(|role| !valid_text(role))
                || roles.windows(2).any(|pair| pair[0] == pair[1])
            {
                return Err(StoreError::Unresolved);
            }
        }
        Ok(())
    }
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum IamStatus {
    #[serde(rename = "IAM_STATUS_UNSPECIFIED")]
    Unspecified,
    Active,
    Inactive,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum DualPasswordType {
    #[serde(rename = "DUAL_PASSWORD_TYPE_UNSPECIFIED")]
    Unspecified,
    #[serde(rename = "NO_MODIFY_DUAL_PASSWORD")]
    Keep,
    #[serde(rename = "NO_DUAL_PASSWORD")]
    Single,
    #[serde(rename = "DUAL_PASSWORD")]
    Dual,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PasswordPolicy {
    allowed_failed_attempts: Option<u32>,
    password_expiration_duration: Option<String>,
    enable_failed_attempts_check: Option<bool>,
    enable_password_verification: Option<bool>,
    status: Option<PasswordStatus>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PasswordStatus {
    locked: Option<bool>,
    password_expiration_time: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapters::deployment::gcp::generation_fingerprint;
    use serde_json::json;

    const CREATED: &str = "2026-10-30T03:00:00Z";

    struct Fixture {
        binding: Binding,
        instance: Value,
        databases: Value,
        users: Value,
        after: Option<Value>,
    }

    impl Fixture {
        fn new() -> Self {
            Self {
                binding: Binding {
                    target_id: "fixture".into(),
                    native_id: "projects/fixture/instances/postgres".into(),
                    generation: generation_fingerprint("fixture", "postgres", CREATED),
                    region: "asia-northeast1".into(),
                    route_id: "direct".into(),
                    subject_id: "app".into(),
                    database: "trial".into(),
                    role: "veil_probe".into(),
                    local_ip: "10.1.0.2".parse().unwrap(),
                    source_public_ip: "34.84.12.1".parse().unwrap(),
                    target_public_ip: "34.84.12.2".parse().unwrap(),
                    tls_hostname: "fixture.example.invalid".into(),
                    ca_sha256: "a".repeat(64),
                    fixture_marker: "b".repeat(64),
                },
                instance: json!({
                    "kind": "sql#instance", "project": "fixture", "name": "postgres",
                    "region": "asia-northeast1", "connectionName": "fixture:asia-northeast1:postgres",
                    "createTime": CREATED, "state": "RUNNABLE", "instanceType": "CLOUD_SQL_INSTANCE",
                    "databaseVersion": "POSTGRES_16", "databaseInstalledVersion": "POSTGRES_16_15",
                    "maintenanceVersion": "POSTGRES_16_15.R20261001.00_01",
                    "settings": {"settingsVersion": "41", "connectorEnforcement": "NOT_REQUIRED",
                        "activationPolicy": "ALWAYS", "databaseFlags": [
                            {"name": "cloudsql.iam_authentication", "value": "on"},
                            {"name": "log_connections", "value": "on"}
                        ]}
                }),
                databases: json!({"kind": "sql#databasesList", "items": [
                    {"kind": "sql#database", "project": "fixture", "instance": "postgres",
                     "name": "postgres", "charset": "UTF8", "collation": "en_US.UTF8"},
                    {"kind": "sql#database", "project": "fixture", "instance": "postgres",
                     "name": "trial", "charset": "UTF8", "collation": "en_US.UTF8"}
                ]}),
                users: json!({"kind": "sql#usersList", "items": [
                    {"kind": "sql#user", "project": "fixture", "instance": "postgres",
                     "name": "veil_probe", "type": "BUILT_IN", "databaseRoles": ["b", "a"]},
                    {"kind": "sql#user", "project": "fixture", "instance": "postgres",
                     "name": "app@fixture.iam", "type": "CLOUD_IAM_SERVICE_ACCOUNT"},
                    {"kind": "sql#user", "project": "fixture", "instance": "postgres",
                     "name": "recovery@fixture.iam", "type": "CLOUD_IAM_SERVICE_ACCOUNT"}
                ]}),
                after: None,
            }
        }

        fn collect(&self) -> Result<Observation, StoreError> {
            let mut responses = [
                ("?fields=", INSTANCE_FIELDS, &self.instance),
                ("/databases?fields=", DATABASE_FIELDS, &self.databases),
                ("/users?fields=", USER_FIELDS, &self.users),
                (
                    "?fields=",
                    INSTANCE_FIELDS,
                    self.after.as_ref().unwrap_or(&self.instance),
                ),
            ]
            .into_iter();
            collect_with(
                &self.binding,
                ["app@fixture.iam", "recovery@fixture.iam"],
                |path| {
                    let (suffix, fields, response) = responses.next().unwrap();
                    assert_eq!(
                        path,
                        format!("/v1/{}{suffix}{fields}", self.binding.native_id)
                    );
                    assert!(!fields.contains("rootPassword"));
                    assert!(!fields.contains(",password,"));
                    Ok(serde_json::to_vec(response).unwrap())
                },
            )
        }
    }

    #[test]
    fn digest_excludes_planned_transition_and_normalizes_inventory_order() {
        let mut fixture = Fixture::new();
        let baseline = fixture.collect().unwrap();
        fixture.instance["settings"]["settingsVersion"] = json!("42");
        fixture.instance["settings"]["connectorEnforcement"] = json!("REQUIRED");
        fixture.users["items"][0]["databaseRoles"] = json!(["a", "b"]);
        fixture.users["items"].as_array_mut().unwrap().reverse();
        fixture.databases["items"].as_array_mut().unwrap().reverse();
        let closed = fixture.collect().unwrap();
        assert_eq!(baseline.digest, closed.digest);
        assert_eq!(closed.snapshot.version, 42);
        assert_eq!(closed.snapshot.required, Some(true));
        fixture.users["items"][2]["databaseRoles"] = json!(["a"]);
        assert_ne!(fixture.collect().unwrap().digest, closed.digest);
        fixture.users["items"][2]["databaseRoles"] = json!(["a", "b"]);
        fixture.instance["settings"]["databaseFlags"][1]["value"] = json!("off");
        assert_ne!(fixture.collect().unwrap().digest, closed.digest);
    }

    #[test]
    fn torn_revision_or_wrong_target_fails_closed() {
        let mut fixture = Fixture::new();
        let mut after = fixture.instance.clone();
        after["settings"]["settingsVersion"] = json!("42");
        fixture.after = Some(after);
        assert!(matches!(fixture.collect(), Err(StoreError::Conflict)));
        fixture.after = None;
        fixture.databases["items"][0]["instance"] = json!("foreign");
        assert!(matches!(fixture.collect(), Err(StoreError::Conflict)));
        fixture.databases["items"][0]["instance"] = json!("postgres");
        fixture.instance["createTime"] = json!("2026-10-30T03:01:00Z");
        assert!(matches!(fixture.collect(), Err(StoreError::Conflict)));
    }

    #[test]
    fn incomplete_or_ambiguous_inventory_fails_closed() {
        let mut fixture = Fixture::new();
        fixture.users["nextPageToken"] = json!("another-page");
        assert!(matches!(fixture.collect(), Err(StoreError::Unresolved)));
        fixture.users["nextPageToken"] = Value::Null;
        assert!(matches!(fixture.collect(), Err(StoreError::Unresolved)));
        fixture
            .users
            .as_object_mut()
            .unwrap()
            .remove("nextPageToken");
        fixture.users["items"][0]["name"] = json!("other");
        assert!(matches!(fixture.collect(), Err(StoreError::Unresolved)));
        fixture.users["items"][0]["name"] = fixture.users["items"][1]["name"].clone();
        assert!(matches!(fixture.collect(), Err(StoreError::Unresolved)));
        fixture.users["items"][0]["name"] = json!("veil_probe");
        fixture.databases["items"][0]
            .as_object_mut()
            .unwrap()
            .remove("collation");
        assert!(matches!(fixture.collect(), Err(StoreError::Unresolved)));
    }

    #[test]
    fn enabled_data_api_or_missing_iam_flag_fails_closed() {
        let mut fixture = Fixture::new();
        fixture.instance["settings"]["dataApiAccess"] = json!("ALLOW_DATA_API");
        assert!(matches!(fixture.collect(), Err(StoreError::Unresolved)));
        fixture.instance["settings"]["dataApiAccess"] = json!("DISALLOW_DATA_API");
        fixture.instance["settings"]["databaseFlags"][0]["value"] = json!("off");
        assert!(matches!(fixture.collect(), Err(StoreError::Unresolved)));
    }

    #[test]
    fn service_account_roles_must_match_without_group_routes() {
        assert_eq!(
            service_account_role("app@fixture.iam.gserviceaccount.com", "fixture").unwrap(),
            "app@fixture.iam"
        );
        assert!(service_account_role("app@foreign.iam.gserviceaccount.com", "fixture").is_err());
        let mut fixture = Fixture::new();
        fixture.users["items"][2]["name"] = json!("other@fixture.iam");
        assert!(matches!(fixture.collect(), Err(StoreError::Unresolved)));
        fixture.users["items"][2]["name"] = json!("recovery@fixture.iam");
        fixture.users["items"].as_array_mut().unwrap().push(json!({
            "kind": "sql#user", "project": "fixture", "instance": "postgres",
            "name": "group@example.com", "type": "CLOUD_IAM_GROUP", "iamStatus": "ACTIVE"
        }));
        assert!(matches!(fixture.collect(), Err(StoreError::Unresolved)));
    }
}
