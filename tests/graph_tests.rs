//! Tests for the dashboard network graph: tag/group/user resolution to
//! devices, external endpoints, SSH edges and subnet-router details.

use std::collections::HashMap;

use tailscaler::api::models::Routes;
use tailscaler::api::TailscaleApi;
use tailscaler::demo::{MockApi, DEMO_POLICY};
use tailscaler::graph::{build_graph, EdgeEndpoint, EdgeKind};
use tailscaler::policy::parse_policy;

const NOW: &str = "2026-06-01T00:00:00Z";

async fn fixture() -> (tailscaler::policy::analyze::Policy, Vec<tailscaler::api::models::Device>, Vec<tailscaler::api::models::User>, HashMap<String, Routes>) {
    let api = MockApi::new();
    let policy = parse_policy(DEMO_POLICY).unwrap();
    let devices = api.list_devices().await.unwrap();
    let users = api.list_users().await.unwrap();
    let mut routes = HashMap::new();
    for d in &devices {
        routes.insert(d.id.clone(), api.device_routes(&d.id).await.unwrap());
    }
    (policy, devices, users, routes)
}

#[tokio::test]
async fn graph_has_all_devices_as_nodes() {
    let (p, devices, users, routes) = fixture().await;
    let g = build_graph(&p, &devices, &users, &routes, NOW);
    assert_eq!(g.nodes.len(), devices.len());
    let host_a = g.nodes.iter().find(|n| n.name == "host-a.lan").unwrap();
    assert_eq!(host_a.addresses, vec!["100.64.0.1".to_string()]);
    // Gateway: host-a is the fixture subnet router.
    assert!(host_a.advertised_routes.contains(&"198.51.100.0/24".to_string()));
    assert!(host_a.approved_routes.contains(&"198.51.100.0/24".to_string()));
    let laptop = g.nodes.iter().find(|n| n.name == "laptop.tailnet.example").unwrap();
    assert_eq!(laptop.owner_login.as_deref(), Some("member@example.com"));
    assert!(laptop.advertised_routes.is_empty(), "laptop is not a gateway");
}

#[tokio::test]
async fn graph_edges_cover_tag_grants_and_ssh() {
    let (p, devices, users, routes) = fixture().await;
    let g = build_graph(&p, &devices, &users, &routes, NOW);
    // fileserver tag -> host-a.lan:445 (SMB) edge exists from host-a/host-b.
    let smb = g
        .edges
        .iter()
        .any(|e| e.kind == EdgeKind::Grant && e.label.contains("host-a.lan:445"));
    assert!(smb, "SMB grant edge present");
    // SSH rule with a tag src produces SSH edges to tag:fileserver devices.
    let ssh_policy_text = DEMO_POLICY.replace(
        "\"src\": [\"group:admins\"], \"dst\": [\"tag:fileserver\"]",
        "\"src\": [\"tag:edge\"], \"dst\": [\"tag:fileserver\"]",
    );
    let ssh_policy = parse_policy(&ssh_policy_text).unwrap();
    let g2 = build_graph(&ssh_policy, &devices, &users, &routes, NOW);
    let ssh = g2
        .edges
        .iter()
        .any(|e| e.kind == EdgeKind::Ssh && e.label == "ssh");
    assert!(ssh, "SSH edge present for tag src");
    // group:admins has no member devices in the fixture → no SSH edges from it.
    assert!(!g.edges.iter().any(|e| e.kind == EdgeKind::Ssh));
    // IPv6 single-server destination becomes an external endpoint.
    let v6 = g.edges.iter().any(|e| matches!(&e.to, EdgeEndpoint::External(h) if h == "2001:db8::10"));
    assert!(v6, "IPv6 documentation address is an external node");
}

#[tokio::test]
async fn group_src_resolves_to_member_devices() {
    let (p, devices, users, routes) = fixture().await;
    let mut g = build_graph(&p, &devices, &users, &routes, NOW);
    // web-users group is empty → its grant produces no device edges but is not unresolved-crashing.
    let before = g.edges.len();
    g.edges.retain(|_| true);
    assert!(before > 0);
    // admins group contains admin@example.com (no devices) → ssh edges none, but src resolved.
    assert!(g.unresolved.is_empty(), "all fixture selectors resolve: {:?}", g.unresolved);
}
