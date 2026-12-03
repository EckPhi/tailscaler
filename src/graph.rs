//! Network graph model for the dashboard: devices as nodes, policy grants and
//! SSH rules as edges. UI-independent and unit-tested; the egui view only
//! renders this structure.

use std::collections::HashMap;

use crate::api::models::{Device, Routes, User};
use crate::policy::analyze::{self, Policy};

#[derive(Debug, Clone)]
pub struct GraphNode {
    pub device_id: String,
    pub name: String,
    pub addresses: Vec<String>,
    pub tags: Vec<String>,
    pub owner_login: Option<String>,
    /// Subnet-router role: advertised / approved routes (LAN behind it).
    pub advertised_routes: Vec<String>,
    pub approved_routes: Vec<String>,
    pub expired: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EdgeEndpoint {
    Device(String),
    /// Destination not matching any known device (host/IP/CIDR/subnet).
    External(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EdgeKind {
    Grant,
    Ssh,
}

#[derive(Debug, Clone)]
pub struct GraphEdge {
    pub from: EdgeEndpoint,
    pub to: EdgeEndpoint,
    pub label: String,
    pub kind: EdgeKind,
}

#[derive(Debug, Clone, Default)]
pub struct Graph {
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
    /// Selectors we could not resolve to devices — surfaced for manual review.
    pub unresolved: Vec<String>,
}

/// Resolve a src selector (tag / group / user login / autogroup) to devices.
fn selector_devices(
    sel: &str,
    devices: &[Device],
    users: &[User],
    policy: &Policy,
) -> Option<Vec<String>> {
    if let Some(tag) = sel.strip_prefix("tag:") {
        return Some(
            devices
                .iter()
                .filter(|d| d.tag_names().iter().any(|t| t == tag))
                .map(|d| d.id.clone())
                .collect(),
        );
    }
    if sel == "autogroup:member" {
        return Some(
            devices
                .iter()
                .filter(|d| d.user_id.is_some())
                .map(|d| d.id.clone())
                .collect(),
        );
    }
    if let Some(group) = sel.strip_prefix("group:") {
        let members: Vec<&str> = policy
            .groups
            .iter()
            .find(|(g, _)| g == sel || g == &format!("group:{group}"))
            .map(|(_, m)| m.iter().map(|s| s.as_str()).collect())
            .unwrap_or_default();
        let ids: Vec<String> = users
            .iter()
            .filter(|u| members.contains(&u.login_name.as_str()))
            .map(|u| u.id.clone())
            .collect();
        return Some(
            devices
                .iter()
                .filter(|d| d.user_id.as_ref().map(|u| ids.contains(u)).unwrap_or(false))
                .map(|d| d.id.clone())
                .collect(),
        );
    }
    // Bare login name.
    let user = users.iter().find(|u| u.login_name == sel)?;
    Some(
        devices
            .iter()
            .filter(|d| d.user_id.as_deref() == Some(user.id.as_str()))
            .map(|d| d.id.clone())
            .collect(),
    )
}

/// Resolve a dst entry to an endpoint: a known device (by tag, address or
/// name) or an external node (IP/CIDR/subnet host).
fn dst_endpoint(dst: &str, devices: &[Device]) -> (EdgeEndpoint, String) {
    let (host, ports, _) = analyze::parse_dst(dst);
    let port_label = if ports.is_empty() {
        "all ports".to_string()
    } else {
        ports.join(",")
    };
    if let Some(tag) = host.strip_prefix("tag:") {
        if tag != "*" {
            // Point at the first device carrying the tag; the label carries the tag.
            if let Some(d) = devices.iter().find(|d| d.tag_names().iter().any(|t| t == tag)) {
                return (EdgeEndpoint::Device(d.id.clone()), format!("tag:{tag}:{port_label}"));
            }
            return (EdgeEndpoint::External(format!("tag:{tag}")), format!("tag:{tag}:{port_label}"));
        }
    }
    // Match by address or name.
    if let Some(d) = devices.iter().find(|d| {
        d.addresses.iter().any(|a| a == &host)
            || d.name == host
            || d.hostname == host
            || host.ends_with(&d.hostname)
    }) {
        return (EdgeEndpoint::Device(d.id.clone()), format!("{host}:{port_label}"));
    }
    (EdgeEndpoint::External(host.clone()), format!("{host}:{port_label}"))
}

pub fn build_graph(
    policy: &Policy,
    devices: &[Device],
    users: &[User],
    routes: &HashMap<String, Routes>,
    now_iso: &str,
) -> Graph {
    let mut g = Graph::default();
    let user_login = |id: &str| users.iter().find(|u| u.id == id).map(|u| u.login_name.clone());
    for d in devices {
        let r = routes.get(&d.id).cloned().unwrap_or_default();
        g.nodes.push(GraphNode {
            device_id: d.id.clone(),
            name: d.name.clone(),
            addresses: d.addresses.clone(),
            tags: d.tag_names(),
            owner_login: d.user_id.as_ref().and_then(|u| user_login(u)),
            advertised_routes: r.advertised_routes,
            approved_routes: r.enabled_routes,
            expired: d.is_expired(now_iso),
        });
    }

    for acl in &policy.acls {
        for src in &acl.src {
            let Some(from_ids) = selector_devices(src, devices, users, policy) else {
                g.unresolved.push(format!("src {} ({})", src, acl.location));
                continue;
            };
            for dst in &acl.dst {
                let (to, label) = dst_endpoint(dst, devices);
                for from in &from_ids {
                    g.edges.push(GraphEdge {
                        from: EdgeEndpoint::Device(from.clone()),
                        to: to.clone(),
                        label: label.clone(),
                        kind: EdgeKind::Grant,
                    });
                }
            }
        }
    }
    for ssh in &policy.ssh {
        for src in &ssh.src {
            let Some(from_ids) = selector_devices(src, devices, users, policy) else {
                g.unresolved.push(format!("ssh src {} ({})", src, ssh.location));
                continue;
            };
            for dst in &ssh.dst {
                let (to, _) = dst_endpoint(dst, devices);
                for from in &from_ids {
                    g.edges.push(GraphEdge {
                        from: EdgeEndpoint::Device(from.clone()),
                        to: to.clone(),
                        label: "ssh".to_string(),
                        kind: EdgeKind::Ssh,
                    });
                }
            }
        }
    }
    g
}
