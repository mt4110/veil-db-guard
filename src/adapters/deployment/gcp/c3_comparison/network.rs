//! Authenticated control-plane observations for the trial source's IPv4 NIC.
//! The supported topology excludes route sources that Compute routes.list
//! cannot enumerate. The digest neither tests connectivity nor covers a
//! separate recovery VM's NIC.
use super::{GceSourceObservation, ReadWindow};
use crate::{
    adapters::deployment::gcp::GcloudProvider,
    core::{hash_bytes, operation::StoreError},
};
use ipnet::Ipv4Net;
use serde_json::Value;
use std::thread;

const COMPUTE: &str = "compute.googleapis.com";
const CONNECTIVITY: &str = "networkconnectivity.googleapis.com";
const SELF_LINK: &str = "https://www.googleapis.com";

pub(super) fn collect(
    provider: &GcloudProvider,
    source: &GceSourceObservation,
    window: ReadWindow<'_>,
) -> Result<String, StoreError> {
    collect_with(source, |host, path| {
        window.check()?;
        let response = provider
            .rest(host, "GET", path, None, false)
            .map_err(|_| StoreError::Unresolved)?;
        window.check()?;
        Ok(response)
    })
}

fn read_batch<const N: usize>(
    get: &(impl Fn(&str, &str) -> Result<Value, StoreError> + Sync),
    requests: [(&str, String); N],
) -> [Result<Value, StoreError>; N] {
    // Drain each bounded batch before consuming its results in request order.
    thread::scope(|scope| {
        requests
            .map(|(host, path)| scope.spawn(move || get(host, &path)))
            .map(|task| task.join().map_err(|_| StoreError::Unresolved)?)
    })
}

fn collect_with(
    source: &GceSourceObservation,
    get: impl Fn(&str, &str) -> Result<Value, StoreError> + Sync,
) -> Result<String, StoreError> {
    let identity = &source.native_identity;
    let project = &identity.project_id;
    let project_path = format!("/compute/v1/projects/{project}");
    let instance_path = path(&source.instance_self_link)?;
    let network_path = path(&source.network_self_link)?;
    let subnet_path = path(&source.subnetwork_self_link)?;
    let network = &source.network_self_link;
    let subnet = &source.subnetwork_self_link;
    let (region, _) = identity
        .zone
        .rsplit_once('-')
        .ok_or(StoreError::Unresolved)?;
    let network_prefix = format!("{project_path}/global/networks/");
    if !instance_path.starts_with(&format!(
        "{project_path}/zones/{}/instances/",
        identity.zone
    )) || !network_path.starts_with(&network_prefix)
        || !subnet_path.starts_with(&format!("{project_path}/regions/{region}/subnetworks/"))
    {
        return Err(StoreError::Unresolved);
    }

    let [project_state, vpc, subnet_state, vm] = read_batch(
        &get,
        [
            (
                COMPUTE,
                format!("{project_path}?fields=kind,id,name,selfLink,xpnProjectStatus"),
            ),
            (
                COMPUTE,
                format!(
                    "{network_path}?fields=kind,id,selfLink,autoCreateSubnetworks,subnetworks,peerings,firewallPolicy,networkFirewallPolicyEnforcementOrder,routingConfig,mtu,enableUlaInternalIpv6,internalIpv6Range,networkProfile"
                ),
            ),
            (
                COMPUTE,
                format!(
                    "{subnet_path}?fields=kind,id,selfLink,network,ipCidrRange,gatewayAddress,stackType,purpose,state,secondaryIpRanges,allowSubnetCidrRoutesOverlap,privateIpGoogleAccess,internalIpv6Prefix,externalIpv6Prefix"
                ),
            ),
            (
                COMPUTE,
                format!(
                    "{instance_path}?fields=kind,id,selfLink,canIpForward,tags(items),networkInterfaces(name,network,subnetwork,networkIP,stackType,aliasIpRanges,ipv6AccessConfigs,accessConfigs(type,natIP,networkTier))"
                ),
            ),
        ],
    );
    let project_state = project_state?;
    if project_state["kind"] != "compute#project"
        || project_state["name"] != *project
        || project_state["selfLink"] != format!("{SELF_LINK}{project_path}")
        || !resource_id(&project_state)
        || project_state
            .get("xpnProjectStatus")
            .is_some_and(|status| status != "UNSPECIFIED_XPN_PROJECT_STATUS")
    {
        return Err(StoreError::Unresolved);
    }

    let vpc = vpc?;
    if vpc["kind"] != "compute#network"
        || vpc["selfLink"] != *network
        || !resource_id(&vpc)
        || vpc["autoCreateSubnetworks"] != false
        || !matches!(vpc["subnetworks"].as_array().map(Vec::as_slice), Some([one]) if one == subnet)
        || !array(&vpc, "peerings")?.is_empty()
        || vpc.get("firewallPolicy").is_some()
        || vpc.get("networkProfile").is_some()
        || !absent_or_false(&vpc, "enableUlaInternalIpv6")
        || vpc.get("internalIpv6Range").is_some()
    {
        return Err(StoreError::Unresolved);
    }
    let subnet_state = subnet_state?;
    let cidr = subnet_state["ipCidrRange"]
        .as_str()
        .and_then(|s| s.parse::<Ipv4Net>().ok())
        .ok_or(StoreError::Unresolved)?;
    if subnet_state["kind"] != "compute#subnetwork"
        || subnet_state["selfLink"] != *subnet
        || subnet_state["network"] != *network
        || !resource_id(&subnet_state)
        || subnet_state["stackType"] != "IPV4_ONLY"
        || subnet_state["purpose"] != "PRIVATE"
        || subnet_state
            .get("state")
            .is_some_and(|state| state != "READY")
        || !array(&subnet_state, "secondaryIpRanges")?.is_empty()
        || !absent_or_false(&subnet_state, "allowSubnetCidrRoutesOverlap")
        || subnet_state.get("internalIpv6Prefix").is_some()
        || subnet_state.get("externalIpv6Prefix").is_some()
        || !cidr.contains(&source.binding().local_ip)
        || cidr.contains(&source.binding().target_public_ip)
    {
        return Err(StoreError::Unresolved);
    }

    let mut vm = vm?;
    let [nic] = array(&vm, "networkInterfaces")? else {
        return Err(StoreError::Unresolved);
    };
    let [access] = array(nic, "accessConfigs")? else {
        return Err(StoreError::Unresolved);
    };
    if vm["kind"] != "compute#instance"
        || vm["id"] != identity.instance_id
        || vm["selfLink"] != source.instance_self_link
        || !absent_or_false(&vm, "canIpForward")
        || nic["name"] != "nic0"
        || nic["network"] != *network
        || nic["subnetwork"] != *subnet
        || nic["networkIP"] != source.binding().local_ip.to_string()
        || nic["stackType"] != "IPV4_ONLY"
        || !array(nic, "aliasIpRanges")?.is_empty()
        || !array(nic, "ipv6AccessConfigs")?.is_empty()
        || access["type"] != "ONE_TO_ONE_NAT"
        || access["natIP"] != source.binding().source_public_ip.to_string()
        || !matches!(access["networkTier"].as_str(), Some("PREMIUM" | "STANDARD"))
        || vm.get("tags").is_some_and(|tags| !tags.is_object())
        || !array(&vm["tags"], "items")?
            .iter()
            .all(|tag| tag.as_str().is_some_and(segment))
    {
        return Err(StoreError::Unresolved);
    }

    let connectivity_path = |field| {
        format!(
            "/v1/projects/{project}/locations/global/{field}?fields={field}(name),nextPageToken,unreachable"
        )
    };
    let [routers, policy_routes, spokes, forwarding] = read_batch(
        &get,
        [
            (
                COMPUTE,
                format!(
                    "{project_path}/aggregated/routers?returnPartialSuccess=false&includeAllScopes=true"
                ),
            ),
            (CONNECTIVITY, connectivity_path("policyBasedRoutes")),
            (CONNECTIVITY, connectivity_path("spokes")),
            (
                COMPUTE,
                format!(
                    "{project_path}/global/forwardingRules?fields=kind,nextPageToken,warning(code),items(network,target)"
                ),
            ),
        ],
    );
    let routers = routers?;
    if routers["kind"] != "compute#routerAggregatedList" {
        return Err(StoreError::Unresolved);
    }
    complete(&routers)?;
    let scopes = routers["items"].as_object().ok_or(StoreError::Unresolved)?;
    if !scopes.contains_key(&format!("regions/{region}")) {
        return Err(StoreError::Unresolved);
    }
    for scope in scopes.values() {
        complete(scope)?;
        if scope.get("routers").is_none() && scope.get("warning").is_none() {
            return Err(StoreError::Unresolved);
        }
        for router in array(scope, "routers")? {
            if network_link(router, &network_prefix)? == network {
                return Err(StoreError::Unresolved);
            }
        }
    }

    // NCC VPC spokes and policy-based routes have their own inventory. A
    // dedicated project must return complete, empty lists for both.
    for (field, response) in [("policyBasedRoutes", policy_routes), ("spokes", spokes)] {
        let response = response?;
        complete(&response)?;
        if !array(&response, field)?.is_empty() {
            return Err(StoreError::Unresolved);
        }
    }

    // A global PSC forwarding rule may use a non-RFC1918 address outside
    // all local subnet ranges. routes.list does not enumerate this path.
    let forwarding = forwarding?;
    if forwarding["kind"] != "compute#forwardingRuleList" {
        return Err(StoreError::Unresolved);
    }
    complete(&forwarding)?;
    for rule in array(&forwarding, "items")? {
        if matches!(rule["target"].as_str(), Some("vpc-sc" | "all-apis"))
            || (rule.get("network").is_some() && network_link(rule, &network_prefix)? == network)
        {
            return Err(StoreError::Unresolved);
        }
    }

    let [inventory, firewall] = read_batch(
        &get,
        [
            (COMPUTE, format!("{project_path}/global/routes")),
            (
                COMPUTE,
                format!("{instance_path}/getEffectiveFirewalls?networkInterface=nic0"),
            ),
        ],
    );
    let inventory = inventory?;
    if inventory["kind"] != "compute#routeList" {
        return Err(StoreError::Unresolved);
    }
    complete(&inventory)?;
    let mut routes = Vec::new();
    for route in array(&inventory, "items")? {
        if network_link(route, &network_prefix)? == network {
            routes.push(route.clone());
        }
    }
    let gateway = format!("{SELF_LINK}{project_path}/global/gateways/default-internet-gateway");
    let mut default = 0;
    let mut local = 0;
    for route in &routes {
        let hops: Vec<_> = route
            .as_object()
            .ok_or(StoreError::Unresolved)?
            .keys()
            .filter(|key| key.starts_with("nextHop"))
            .map(String::as_str)
            .collect();
        if route["kind"] != "compute#route"
            || !resource_id(route)
            || !route["priority"].as_u64().is_some_and(|n| n <= 65_535)
            || !array(route, "warnings")?.is_empty()
            || !array(route, "tags")?.is_empty()
            || !array(route, "asPaths")?.is_empty()
            || route.get("routeStatus").is_some()
        {
            return Err(StoreError::Unresolved);
        }
        match hops.as_slice() {
            ["nextHopGateway"]
                if route["destRange"] == "0.0.0.0/0"
                    && route["nextHopGateway"] == gateway
                    && route.get("routeType").is_none_or(|kind| kind == "STATIC") =>
            {
                default += 1;
            }
            ["nextHopNetwork"]
                if route["destRange"] == cidr.to_string()
                    && route["nextHopNetwork"] == *network
                    && route.get("routeType").is_none_or(|kind| kind == "SUBNET") =>
            {
                local += 1;
            }
            _ => return Err(StoreError::Unresolved),
        }
    }
    if (default, local) != (1, 1) || routes[0]["id"] == routes[1]["id"] {
        return Err(StoreError::Unresolved);
    }

    let mut firewall = firewall?;
    complete(&firewall)?;
    // Policy rules may reference mutable address groups, DNS, geographic
    // matching, or inspection profiles outside this observation.
    if !array(&firewall, "firewallPolicys")?.is_empty()
        || !firewall["firewalls"].is_array()
        || firewall.as_object().is_some_and(|fields| {
            fields
                .keys()
                .any(|k| !matches!(k.as_str(), "firewalls" | "firewallPolicys"))
        })
    {
        return Err(StoreError::Unresolved);
    }
    for rule in array(&firewall, "firewalls")? {
        if rule["kind"] != "compute#firewall"
            || rule["network"] != *network
            || !resource_id(rule)
            || !matches!(rule["direction"].as_str(), Some("INGRESS" | "EGRESS"))
            || !rule["priority"].as_u64().is_some_and(|n| n <= 65_535)
            || array(rule, "allowed")?.is_empty() == array(rule, "denied")?.is_empty()
        {
            return Err(StoreError::Unresolved);
        }
    }

    // All arrays left in these records are unordered sets. Policy rule
    // ordering is deliberately unsupported above.
    sort_sets(&mut vm);
    sort_sets(&mut firewall);
    routes.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
    Ok(hash_bytes(
        &serde_json::to_vec(&(
            "veil-db-guard/c3-gcp-source-vpc/v1",
            &source.attachment_digest,
            project_state,
            vpc,
            subnet_state,
            vm,
            routes,
            firewall,
        ))
        .map_err(|_| StoreError::Invalid)?,
    ))
}

fn path(link: &str) -> Result<&str, StoreError> {
    let path = link.strip_prefix(SELF_LINK).ok_or(StoreError::Unresolved)?;
    let resource = path
        .strip_prefix("/compute/v1/projects/")
        .ok_or(StoreError::Unresolved)?;
    if !resource.split('/').all(segment) {
        return Err(StoreError::Unresolved);
    }
    Ok(path)
}

fn segment(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn network_link<'a>(value: &'a Value, prefix: &str) -> Result<&'a str, StoreError> {
    let link = value["network"].as_str().ok_or(StoreError::Unresolved)?;
    if !path(link)?.strip_prefix(prefix).is_some_and(segment) {
        return Err(StoreError::Unresolved);
    }
    Ok(link)
}

fn resource_id(value: &Value) -> bool {
    value["id"]
        .as_str()
        .and_then(|id| id.parse::<u64>().ok())
        .is_some_and(|id| id > 0)
}

fn absent_or_false(value: &Value, key: &str) -> bool {
    value.get(key).is_none_or(|v| v == false)
}

fn array<'a>(value: &'a Value, field: &str) -> Result<&'a [Value], StoreError> {
    value.get(field).map_or(Ok(&[]), |value| {
        value
            .as_array()
            .map(Vec::as_slice)
            .ok_or(StoreError::Unresolved)
    })
}

fn complete(value: &Value) -> Result<(), StoreError> {
    if !value.is_object()
        || value.get("nextPageToken").is_some_and(|token| token != "")
        || !array(value, "unreachable")?.is_empty()
        || !array(value, "unreachables")?.is_empty()
        || value
            .get("warning")
            .is_some_and(|warning| warning["code"] != "NO_RESULTS_ON_PAGE")
        || value.get("error").is_some()
    {
        return Err(StoreError::Unresolved);
    }
    Ok(())
}

fn sort_sets(value: &mut Value) {
    match value {
        Value::Array(values) => {
            values.iter_mut().for_each(sort_sets);
            values.sort_by_cached_key(Value::to_string);
        }
        Value::Object(fields) => fields.values_mut().for_each(sort_sets),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{adapters::source::c3_direct::Binding, core::source::GceVmIdentity};
    use serde_json::json;

    type Read = (&'static str, String, Value);

    fn fixture() -> (GceSourceObservation, Vec<Read>) {
        let project = "/compute/v1/projects/fixture";
        let network = format!("{project}/global/networks/app");
        let subnet = format!("{project}/regions/asia-northeast1/subnetworks/app");
        let instance = format!("{project}/zones/asia-northeast1-a/instances/app-vm");
        let source = GceSourceObservation {
            registration: "fixture".into(),
            revision: "a".repeat(64),
            binding: Binding {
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
            },
            started_at: 1_700_000_000,
            finished_at: 1_700_000_001,
            attachment_digest: "d".repeat(64),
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
            instance_self_link: format!("{SELF_LINK}{instance}"),
            network_self_link: format!("{SELF_LINK}{network}"),
            subnetwork_self_link: format!("{SELF_LINK}{subnet}"),
        };
        let net = &source.network_self_link;
        let sub = &source.subnetwork_self_link;
        let vm = &source.instance_self_link;
        let reads = vec![
            (
                COMPUTE,
                project.into(),
                json!({
                    "kind": "compute#project", "id": "100", "name": "fixture", "selfLink": format!("{SELF_LINK}{project}")
                }),
            ),
            (
                COMPUTE,
                network,
                json!({
                    "kind": "compute#network", "id": "101", "selfLink": net,
                    "autoCreateSubnetworks": false, "subnetworks": [sub]
                }),
            ),
            (
                COMPUTE,
                subnet,
                json!({
                    "kind": "compute#subnetwork", "id": "102", "selfLink": sub, "network": net,
                    "ipCidrRange": "10.1.0.0/24", "stackType": "IPV4_ONLY", "purpose": "PRIVATE"
                }),
            ),
            (
                COMPUTE,
                instance.clone(),
                json!({
                    "kind": "compute#instance", "id": source.native_identity.instance_id,
                    "selfLink": vm, "tags": {"items": ["app", "ssh"]},
                    "networkInterfaces": [{
                        "name": "nic0", "network": net, "subnetwork": sub, "networkIP": "10.1.0.2",
                        "stackType": "IPV4_ONLY", "accessConfigs": [
                            {"type": "ONE_TO_ONE_NAT", "natIP": "34.84.12.1", "networkTier": "PREMIUM"}
                        ]
                    }]
                }),
            ),
            (
                COMPUTE,
                format!("{project}/aggregated/routers"),
                json!({
                    "kind": "compute#routerAggregatedList",
                    "items": {"regions/asia-northeast1": {"warning": {"code": "NO_RESULTS_ON_PAGE"}}}
                }),
            ),
            (
                CONNECTIVITY,
                "/v1/projects/fixture/locations/global/policyBasedRoutes".into(),
                json!({}),
            ),
            (
                CONNECTIVITY,
                "/v1/projects/fixture/locations/global/spokes".into(),
                json!({}),
            ),
            (
                COMPUTE,
                format!("{project}/global/forwardingRules"),
                json!({"kind": "compute#forwardingRuleList"}),
            ),
            (
                COMPUTE,
                format!("{project}/global/routes"),
                json!({
                    "kind": "compute#routeList",
                    "items": [
                        {"kind": "compute#route", "id": "103", "network": net, "destRange": "0.0.0.0/0",
                         "priority": 1000, "nextHopGateway": format!("{SELF_LINK}{project}/global/gateways/default-internet-gateway")},
                        {"kind": "compute#route", "id": "104", "network": net, "destRange": "10.1.0.0/24",
                         "priority": 0, "nextHopNetwork": net}
                    ]
                }),
            ),
            (
                COMPUTE,
                format!("{instance}/getEffectiveFirewalls"),
                json!({
                    "firewalls": [
                        {"kind": "compute#firewall", "id": "105", "network": net, "priority": 1000,
                         "direction": "INGRESS", "sourceRanges": ["10.0.0.0/8", "192.0.2.0/24"],
                         "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}]},
                        {"kind": "compute#firewall", "id": "106", "network": net, "priority": 1000,
                         "direction": "EGRESS", "destinationRanges": ["0.0.0.0/0"],
                         "allowed": [{"IPProtocol": "tcp", "ports": ["5432", "3307"]}]}
                    ]
                }),
            ),
        ];
        (source, reads)
    }

    fn read(source: &GceSourceObservation, reads: &[Read]) -> Result<String, StoreError> {
        collect_with(source, |host, path| {
            let base = path.split('?').next().unwrap();
            if base.ends_with("/getEffectiveFirewalls") {
                assert_eq!(path.split('?').nth(1), Some("networkInterface=nic0"));
            }
            let (_, _, response) = reads
                .iter()
                .find(|(expected_host, expected_path, _)| {
                    *expected_host == host && expected_path == base
                })
                .expect("unexpected provider read");
            Ok(response.clone())
        })
    }

    #[test]
    fn topology_reads_overlap_and_preserve_validation_order() {
        use std::{
            sync::{Mutex, mpsc},
            time::Duration,
        };

        let (source, reads) = fixture();
        let (started, observed) = mpsc::sync_channel(1);
        let observed = Mutex::new(observed);
        let result = collect_with(&source, |host, path| {
            let base = path.split('?').next().unwrap();
            if base == reads[0].1 {
                observed
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(2))
                    .map_err(|_| StoreError::Unresolved)?;
                return Err(StoreError::Invalid);
            }
            if base == reads[2].1 {
                started.send(()).unwrap();
                return Err(StoreError::Conflict);
            }
            reads
                .iter()
                .find(|(expected_host, expected_path, _)| {
                    *expected_host == host && expected_path == base
                })
                .map(|(_, _, response)| response.clone())
                .ok_or(StoreError::Unresolved)
        });
        assert_eq!(result, Err(StoreError::Invalid));
    }

    #[test]
    fn complete_trial_network_digest_is_stable_and_tracks_firewall_drift() {
        let (source, mut reads) = fixture();
        let original = read(&source, &reads).unwrap();
        reads[3].2["tags"]["items"]
            .as_array_mut()
            .unwrap()
            .reverse();
        reads[8].2["items"].as_array_mut().unwrap().reverse();
        reads[9].2["firewalls"].as_array_mut().unwrap().reverse();
        assert_eq!(read(&source, &reads).unwrap(), original);
        reads[9].2["firewalls"][0]["priority"] = json!(1001);
        assert_ne!(read(&source, &reads).unwrap(), original);
    }

    #[test]
    fn incomplete_or_unsupported_route_and_firewall_sources_are_unknown() {
        let (source, original) = fixture();
        for (response, field, value) in [
            (0, "xpnProjectStatus", json!("HOST")),
            (1, "peerings", json!([{"name": "other-network"}])),
            (2, "allowSubnetCidrRoutesOverlap", json!(true)),
            (3, "id", json!("88")),
            (4, "unreachables", json!(["regions/asia-northeast1"])),
            (4, "items", json!({})),
            (
                4,
                "items",
                json!({"regions/asia-northeast1":{"routers":[{"network":source.network_self_link}]}}),
            ),
            (5, "nextPageToken", json!("more-routes")),
            (5, "policyBasedRoutes", json!([{"name":"policy-route"}])),
            (6, "spokes", json!([{"name":"vpc-spoke"}])),
            (7, "items", json!([{"target":"vpc-sc"}])),
            (8, "warning", json!({"code": "PARTIAL_SUCCESS"})),
            (8, "items", json!([])),
            (9, "firewallPolicys", json!([{"type": "HIERARCHY"}])),
            (9, "firewalls", json!(null)),
        ] {
            let mut reads = original.clone();
            reads[response].2[field] = value;
            assert_eq!(
                read(&source, &reads),
                Err(StoreError::Unresolved),
                "{field}"
            );
        }
    }
}
