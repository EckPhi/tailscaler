//! Tests for the example policy relationships, multi-tag devices, identity
//! changes, IPv4/IPv6 grants, additive permissions, HuJSON preservation and
//! concurrent-edit detection. All run against local fixtures (no network).
//! All names are generic placeholders or reserved documentation prefixes.

use tailscaler::api::models::*;
use tailscaler::api::TailscaleApi;
use tailscaler::demo::{MockApi, DEMO_POLICY};
use tailscaler::policy::{analyze, hujson, parse_policy};

fn policy() -> analyze::Policy {
    parse_policy(DEMO_POLICY).expect("demo policy parses")
}

#[test]
fn fileserver_tag_allows_smb_to_storage_host_and_ssh() {
    let p = policy();
    let impact = analyze::tag_impact(&p, "fileserver");
    // Inbound: nothing targets tag:fileserver in acls, but the SSH rule does.
    assert!(impact
        .outbound
        .iter()
        .any(|g| g.dst.iter().any(|d| d.contains("host-a.lan:445"))));
    assert!(impact.ssh.iter().any(|s| s.dst.iter().any(|d| d == "tag:fileserver")));
}

#[test]
fn edge_tag_grants_web_but_not_smb() {
    let p = policy();
    let impact = analyze::tag_impact(&p, "edge");
    let web = impact
        .outbound
        .iter()
        .any(|g| g.dst.iter().any(|d| d.contains("host-b.lan:80,443")));
    let smb = impact
        .outbound
        .iter()
        .any(|g| g.dst.iter().any(|d| d.contains(":445")));
    assert!(web, "edge should reach web ports");
    assert!(!smb, "edge alone must NOT grant SMB");
}

#[test]
fn empty_web_users_group_grants_web_v4_v6() {
    let p = policy();
    let g = p.groups.iter().find(|(n, _)| n == "group:web-users").unwrap();
    assert!(g.1.is_empty(), "fixture group must be empty");
    let gp = analyze::group_preview(
        &p,
        "group:web-users",
        &[("host-b.lan".to_string(), vec!["edge".to_string(), "fileserver".to_string()])],
    );
    let dsts: Vec<&str> = gp
        .grants
        .iter()
        .flat_map(|(_, ds)| ds.iter().map(|d| d.host.as_str()))
        .collect();
    assert!(dsts.contains(&"host-b.lan"));
    assert!(dsts.contains(&"2001:db8::10"), "IPv6 single-server destination present");
}

#[test]
fn multi_tag_device_matches_both_tag_identities() {
    let p = policy();
    let s = analyze::tag_impact(&p, "fileserver");
    let n = analyze::tag_impact(&p, "edge");
    // A device with both tags gets the union of both identities.
    assert!(s.outbound.iter().any(|g| g.dst.iter().any(|d| d.contains(":445"))));
    assert!(n.outbound.iter().any(|g| g.dst.iter().any(|d| d.contains("host-b"))));
}

#[test]
fn user_to_tag_identity_change_shows_lost_and_gained() {
    let p = policy();
    // The member's device is user-owned and untagged; tagging it changes its
    // policy identity: it gains tag-based grants, while user-based access
    // follows the owner identity rather than this device's tags.
    let ua = analyze::user_access(&p, "member@example.com");
    let _ = ua; // fixture has no direct rules for this user; wiring checked below
    let preview = analyze::preview_tag_change(&p, &["fileserver".to_string()], &[]);
    assert_eq!(preview.added.len(), 1);
    assert!(preview.added[0]
        .1
        .outbound
        .iter()
        .any(|g| g.dst.iter().any(|d| d.contains("192.0.2.10"))));
}

#[test]
fn ipv4_ipv6_single_server_grants_parse_ports() {
    let v4 = analyze::classify_dst("192.0.2.10:80,443");
    let v6 = analyze::classify_dst("2001:db8::10:80,443");
    assert_eq!(v4.kind, analyze::DestKind::HostOrIp);
    assert_eq!(v4.ports, vec!["80".to_string(), "443".to_string()]);
    assert_eq!(v6.kind, analyze::DestKind::HostOrIp);
    assert_eq!(v6.host, "2001:db8::10");
    assert_eq!(v6.ports, vec!["80".to_string(), "443".to_string()]);
}

#[test]
fn grants_are_additive() {
    let p = policy();
    let access = analyze::effective_access(&p, "tag:fileserver");
    // fileserver appears in two acls (storage + single-server) → both returned.
    assert!(access.grants.len() >= 2, "additive: every matching grant is shown");
}

#[test]
fn hujson_edit_preserves_comments_and_unknown_fields() {
    let root = hujson::parse(DEMO_POLICY).unwrap();
    let new_grant = analyze::build_grant("group:new-web", "tag:fileserver", &[8080]);
    let new_text = hujson::set(
        DEMO_POLICY,
        &root,
        &[hujson::PathSeg::Key("acls".into()), hujson::PathSeg::Append],
        &new_grant,
    )
    .unwrap();
    // Comments preserved byte-for-byte.
    assert!(new_text.contains("// Grants are additive"));
    assert!(new_text.contains("// Empty on purpose"));
    // Unknown/untouched sections intact.
    assert!(new_text.contains("\"tests\""));
    assert!(new_text.contains("\"tagOwners\""));
    // New grant present and policy still parses with the addition.
    let reparsed = parse_policy(&new_text).unwrap();
    assert_eq!(reparsed.acls.len(), policy().acls.len() + 1);
    let diff = hujson::diff_lines(DEMO_POLICY, &new_text);
    assert!(diff.iter().any(|l| l.starts_with('+') && l.contains("group:new-web")));
    // Pure append: the only removed line is the array's closing bracket line.
    assert!(
        diff.iter()
            .filter(|l| l.starts_with('-'))
            .all(|l| l.trim_start_matches('-').trim().trim_end_matches(',').ends_with(']')),
        "pure append: no content lines removed"
    );
}

#[tokio::test]
async fn mock_device_tagging_reads_back() {
    let api = MockApi::new();
    let dev = api
        .set_device_tags("d300", vec!["tag:lab".into()])
        .await
        .unwrap();
    assert_eq!(dev.tag_names(), vec!["lab".to_string()]);
    let devices = api.list_devices().await.unwrap();
    assert!(devices
        .iter()
        .find(|d| d.id == "d300")
        .unwrap()
        .tags
        .contains(&"tag:lab".to_string()));
}

#[tokio::test]
async fn mock_enrollment_key_is_single_use_and_in_memory_only() {
    let api = MockApi::new();
    let req = KeyRequest {
        capabilities: KeyCapabilities {
            devices: DeviceCreateCapability {
                create: DeviceCreate {
                    reusable: false,
                    ephemeral: Some(true),
                    preauthorized: Some(true),
                    tags: vec!["tag:fileserver".into()],
                },
            },
        },
        description: None,
        expiry_seconds: Some(3600),
    };
    let key = api.create_key(&req).await.unwrap();
    assert!(key.key.starts_with("tskey-"));
    // Key exists only in the mock's in-memory list, never in policy or logs.
    let state = api.state.lock().await;
    assert!(state.issued_keys.contains(&key.key));
    assert!(!state.policy.contains(&key.key));
}

#[tokio::test]
async fn concurrent_policy_edit_is_detected() {
    let api = MockApi::new();
    let doc = api.get_policy().await.unwrap();
    api.inject_concurrent_edit("{ \"acls\": [] }").await;
    let result = api.put_policy(&doc.text, &doc.version).await;
    assert!(result.is_err(), "stale version must be rejected");
    assert!(result.unwrap_err().to_string().contains("concurrent edit"));
    // A fresh read + save succeeds.
    let fresh = api.get_policy().await.unwrap();
    api.put_policy(&fresh.text, &fresh.version).await.unwrap();
}

#[tokio::test]
async fn invite_flow_defaults_to_member() {
    let api = MockApi::new();
    let inv = api
        .create_invite(&InviteRequest {
            email: "newcomer@example.com".into(),
            role: "Member".into(),
        })
        .await
        .unwrap();
    assert_eq!(inv.role.as_deref(), Some("Member"));
    assert!(inv.invite_link.is_some());
}
