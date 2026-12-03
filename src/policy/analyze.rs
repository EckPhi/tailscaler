//! Policy analysis: interpret `groups`, `acls` (grants) and `ssh` sections of
//! a Tailscale policy and answer "who can connect to what, on which ports?".
//!
//! Grants are additive: every matching rule contributes. Selectors the app
//! cannot resolve (autogroups beyond membership, `*` wildcards, conditions)
//! are reported as `unresolved` rather than silently dropped.

use anyhow::Result;
use serde_json::Value;

use super::hujson;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantRef {
    /// e.g. "acls[2]"
    pub location: String,
    pub src: Vec<String>,
    pub dst: Vec<String>,
    pub action: String,
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshRef {
    pub location: String,
    pub src: Vec<String>,
    pub dst: Vec<String>,
    pub users: Vec<String>,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct Policy {
    pub groups: Vec<(String, Vec<String>)>,
    pub acls: Vec<GrantRef>,
    pub ssh: Vec<SshRef>,
    /// Top-level keys we did not interpret, surfaced for manual review.
    pub unknown_sections: Vec<String>,
}

pub fn parse_policy(text: &str) -> Result<Policy> {
    let root = hujson::parse(text)?;
    let v = root.value()?;
    Ok(from_value(&v))
}

pub fn from_value(v: &Value) -> Policy {
    let mut p = Policy::default();
    let obj = match v.as_object() {
        Some(o) => o,
        None => return p,
    };
    for (k, val) in obj {
        match k.as_str() {
            "groups" => {
                if let Some(g) = val.as_object() {
                    for (name, members) in g {
                        let list = members
                            .as_array()
                            .map(|a| {
                                a.iter()
                                    .filter_map(|m| m.as_str().map(String::from))
                                    .collect()
                            })
                            .unwrap_or_default();
                        p.groups.push((name.clone(), list));
                    }
                }
            }
            "acls" | "grants" => {
                if let Some(arr) = val.as_array() {
                    for (i, entry) in arr.iter().enumerate() {
                        p.acls.push(GrantRef {
                            location: format!("{k}[{i}]"),
                            src: str_list(entry.get("src")),
                            dst: str_list(entry.get("dst")),
                            action: entry
                                .get("action")
                                .and_then(|a| a.as_str())
                                .unwrap_or("accept")
                                .to_string(),
                            note: entry
                                .get("description")
                                .and_then(|d| d.as_str())
                                .map(String::from),
                        });
                    }
                }
            }
            "ssh" => {
                if let Some(arr) = val.as_array() {
                    for (i, entry) in arr.iter().enumerate() {
                        p.ssh.push(SshRef {
                            location: format!("ssh[{i}]"),
                            src: str_list(entry.get("src")),
                            dst: str_list(entry.get("dst")),
                            users: entry
                                .get("users")
                                .and_then(|u| u.as_array())
                                .map(|a| {
                                    a.iter()
                                        .filter_map(|m| m.as_str().map(String::from))
                                        .collect()
                                })
                                .unwrap_or_default(),
                            note: entry
                                .get("action")
                                .and_then(|d| d.as_str())
                                .map(String::from),
                        });
                    }
                }
            }
            "tagOwners" | "autoApprovers" | "tests" | "hosts" => {
                // Known but not interpreted for access previews.
                p.unknown_sections.push(k.clone());
            }
            other => p.unknown_sections.push(other.to_string()),
        }
    }
    p
}

fn str_list(v: Option<&Value>) -> Vec<String> {
    v.and_then(|x| x.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|s| s.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

/// All policy references to a given tag (`tag:fileserver` or bare `fileserver`).
#[derive(Debug, Clone, Default)]
pub struct TagImpact {
    /// Grants where the tag is a destination (inbound access TO the device).
    pub inbound: Vec<GrantRef>,
    /// Grants where the tag is a source (the device initiates OUT).
    pub outbound: Vec<GrantRef>,
    /// SSH rules mentioning the tag on either side.
    pub ssh: Vec<SshRef>,
    /// Other references (tagOwners etc.) — always flagged for manual review.
    pub other_refs: Vec<String>,
}

fn mentions(haystack: &[String], tag: &str) -> bool {
    let full = format!("tag:{tag}");
    haystack.iter().any(|s| s == &full || s == tag)
}

/// Split a dst like `tag:fileserver:445` or `192.0.2.5:80,443` into host part and
/// port list. Returns (host, ports, unresolved_flag).
pub fn parse_dst(dst: &str) -> (String, Vec<String>, bool) {
    // The port list is the suffix after the last ':' provided that suffix is
    // non-empty and consists only of digits and commas (works for IPv6 too,
    // e.g. `2001:db8::10:80,443` -> host `2001:db8::10`, ports 80,443).
    if let Some(i) = dst.rfind(':') {
        let suffix = &dst[i + 1..];
        if !suffix.is_empty()
            && suffix
                .chars()
                .all(|c| c.is_ascii_digit() || c == ',')
            && !dst[..i].is_empty()
        {
            let host = dst[..i].to_string();
            let ports = suffix
                .split(',')
                .map(|p| p.trim().to_string())
                .filter(|p| !p.is_empty())
                .collect();
            return (host, ports, false);
        }
    }
    (dst.to_string(), Vec::new(), false)
}

pub fn tag_impact(policy: &Policy, tag: &str) -> TagImpact {
    let mut impact = TagImpact::default();
    for g in &policy.acls {
        let dst_tags: Vec<String> = g
            .dst
            .iter()
            .filter(|d| {
                let (host, _, _) = parse_dst(d);
                host == format!("tag:{tag}") || host == tag
            })
            .cloned()
            .collect();
        if !dst_tags.is_empty() {
            impact.inbound.push(g.clone());
        }
        if mentions(&g.src, tag) {
            impact.outbound.push(g.clone());
        }
    }
    for s in &policy.ssh {
        if mentions(&s.src, tag) || s.dst.iter().any(|d| mentions(&[d.clone()], tag)) {
            impact.ssh.push(s.clone());
        }
    }
    impact
}

/// What a tag change means for a device: grants gained/lost per changed tag.
#[derive(Debug, Clone, Default)]
pub struct TagChangePreview {
    pub added: Vec<(String, TagImpact)>,
    pub removed: Vec<(String, TagImpact)>,
}

pub fn preview_tag_change(policy: &Policy, added: &[String], removed: &[String]) -> TagChangePreview {
    TagChangePreview {
        added: added.iter().map(|t| (t.clone(), tag_impact(policy, t))).collect(),
        removed: removed
            .iter()
            .map(|t| (t.clone(), tag_impact(policy, t)))
            .collect(),
    }
}

/// Access that depends on a user's identity (login name) rather than a device
/// tag: rules whose src is the user, or a group containing them, or
/// `autogroup:member` (which covers all user-owned devices).
#[derive(Debug, Clone, Default)]
pub struct UserAccess {
    pub direct: Vec<GrantRef>,
    pub via_groups: Vec<(String, GrantRef)>,
    pub autogroup_member: Vec<GrantRef>,
}

pub fn user_access(policy: &Policy, login: &str) -> UserAccess {
    let mut ua = UserAccess::default();
    let groups_of: Vec<&String> = policy
        .groups
        .iter()
        .filter(|(_, members)| members.iter().any(|m| m == login))
        .map(|(g, _)| g)
        .collect();
    for g in &policy.acls {
        if g.src.iter().any(|s| s == login) {
            ua.direct.push(g.clone());
        }
        for grp in &groups_of {
            if g.src.iter().any(|s| s == *grp) {
                ua.via_groups.push(((*grp).clone(), g.clone()));
            }
        }
        if g.src.iter().any(|s| s == "autogroup:member") {
            ua.autogroup_member.push(g.clone());
        }
    }
    ua
}

/// A resolved destination for preview display.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dest {
    pub host: String,
    pub kind: DestKind,
    pub ports: Vec<String>,
    pub unresolved: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DestKind {
    Tag,
    HostOrIp,
    Autogroup,
    Wildcard,
}

pub fn classify_dst(dst: &str) -> Dest {
    let (host, ports, _) = parse_dst(dst);
    let (kind, unresolved) = if let Some(t) = host.strip_prefix("tag:") {
        (DestKind::Tag, t == "*")
    } else if host.starts_with("autogroup:") {
        (DestKind::Autogroup, true)
    } else if host == "*" {
        (DestKind::Wildcard, true)
    } else {
        (DestKind::HostOrIp, false)
    };
    Dest {
        host,
        kind,
        ports,
        unresolved,
    }
}

/// Effective access preview for a source selector (user login, group name,
/// or tag). Returns every matching grant — grants are additive.
#[derive(Debug, Clone)]
pub struct AccessPreview {
    pub grants: Vec<(GrantRef, Vec<Dest>)>,
    pub unresolved: Vec<String>,
}

pub fn effective_access(policy: &Policy, src_selector: &str) -> AccessPreview {
    let mut out = AccessPreview {
        grants: Vec::new(),
        unresolved: Vec::new(),
    };
    for g in &policy.acls {
        let matches = g.src.iter().any(|s| {
            s == src_selector
                || s == &format!("tag:{src_selector}")
                || (src_selector.starts_with("group:")
                    && s == src_selector)
        });
        if matches {
            let dests: Vec<Dest> = g.dst.iter().map(|d| classify_dst(d)).collect();
            for d in &dests {
                if d.unresolved {
                    out.unresolved
                        .push(format!("{} -> {} (selector needs manual review)", g.location, d.host));
                }
            }
            out.grants.push((g.clone(), dests));
        }
    }
    out
}

/// Preview what members of a group can reach, plus which known devices match
/// tag-based destinations at preview time.
#[derive(Debug, Clone)]
pub struct GroupPreview {
    pub group: String,
    pub members: Vec<String>,
    pub grants: Vec<(GrantRef, Vec<Dest>)>,
    /// (device name, tag) pairs currently carrying a referenced tag.
    pub matching_devices: Vec<(String, String)>,
    pub unresolved: Vec<String>,
}

pub fn group_preview(
    policy: &Policy,
    group: &str,
    devices: &[(String, Vec<String>)], // (device name, tag names)
) -> GroupPreview {
    let members = policy
        .groups
        .iter()
        .find(|(g, _)| g == group)
        .map(|(_, m)| m.clone())
        .unwrap_or_default();
    let access = effective_access(policy, group);
    let mut matching = Vec::new();
    for (_, dests) in &access.grants {
        for d in dests {
            if d.kind == DestKind::Tag {
                let tag = d.host.strip_prefix("tag:").unwrap_or(&d.host);
                for (name, tags) in devices {
                    if tags.iter().any(|t| t == tag) {
                        matching.push((name.clone(), tag.to_string()));
                    }
                }
            }
        }
    }
    GroupPreview {
        group: group.to_string(),
        members,
        grants: access.grants,
        matching_devices: matching,
        unresolved: access.unresolved,
    }
}

/// Build a new grant object (as JSON text) for the guided group-creation
/// flow: group -> tag or specific addresses on explicit ports.
pub fn build_grant(src_group: &str, dst_host: &str, ports: &[u16]) -> String {
    let dst = if ports.is_empty() {
        format!("\"{dst_host}\"")
    } else {
        let p: Vec<String> = ports.iter().map(|p| p.to_string()).collect();
        format!("\"{dst_host}:{}\"", p.join(","))
    };
    format!(
        "{{ \"action\": \"accept\", \"src\": [\"{src_group}\"], \"dst\": [{dst}] }}"
    )
}
