//! Demo mode: local fixtures and an in-memory mock of the Tailscale API so
//! the app can be evaluated without credentials or live writes.
//!
//! The names below are *test fixtures* for the example relationships, not
//! live deployment data.

use std::sync::Arc;

use anyhow::{anyhow, Result};
use tokio::sync::Mutex;

use crate::api::models::*;
use crate::api::{ReqwestClient, TailscaleApi};

/// Example policy (HuJSON, with comments that must survive edits).
pub const DEMO_POLICY: &str = r#"{
  // Tailnet policy — demo fixture.
  // Grants are additive: every matching rule applies.
  "groups": {
    // Empty on purpose: adding a person here gives their devices web access.
    "group:web-users": [],
    "group:admins": ["admin@example.com"],
  },

  "tagOwners": {
    "tag:fileserver": ["group:admins"],
    "tag:edge": ["group:admins"],
  },

  "acls": [
    // SMB from any fileserver-tagged device to the storage host.
    { "action": "accept", "src": ["tag:fileserver"], "dst": ["host-a.lan:445"] },
    // Web access: group members and edge-tagged devices reach the web host on 80/443 (v4+v6).
    { "action": "accept", "src": ["group:web-users"], "dst": ["host-b.lan:80,443", "2001:db8::10:80,443"] },
    { "action": "accept", "src": ["tag:edge"], "dst": ["host-b.lan:80,443", "2001:db8::10:80,443"] },
    // Single-server grant on explicit ports, IPv4 and IPv6 (documentation prefixes).
    { "action": "accept", "src": ["tag:fileserver"], "dst": ["192.0.2.10:80,443", "2001:db8::10:80,443"] },
  ],

  "ssh": [
    // SSH to fileserver-tagged devices; needs network + device-side prerequisites.
    { "action": "accept", "src": ["group:admins"], "dst": ["tag:fileserver"], "users": ["autogroup:nonroot"] },
  ],

  "tests": [
    { "src": "tag:fileserver", "accept": ["host-a.lan:445"] },
  ],
}
"#;

pub fn demo_devices() -> Vec<Device> {
    vec![
        Device {
            id: "d100".into(),
            name: "host-a.lan".into(),
            hostname: "host-a".into(),
            user_id: None,
            addresses: vec!["100.64.0.1".into()],
            tags: vec!["tag:fileserver".into()],
            os: "linux".into(),
            last_seen: Some("2026-01-01T00:00:00Z".into()),
            expires: None,
            key_expiry_disabled: true,
            online: Some(true),
        },
        Device {
            id: "d200".into(),
            name: "host-b.lan".into(),
            hostname: "host-b".into(),
            user_id: None,
            addresses: vec!["100.64.0.2".into(), "fd7a:115c:a1e0::2".into()],
            tags: vec!["tag:edge".into(), "tag:fileserver".into()], // multi-tag device
            os: "linux".into(),
            last_seen: Some("2026-01-01T00:00:00Z".into()),
            expires: None,
            key_expiry_disabled: true,
            online: Some(true),
        },
        Device {
            id: "d300".into(),
            name: "laptop.tailnet.example".into(),
            hostname: "laptop".into(),
            user_id: Some("u2".into()),
            addresses: vec!["100.64.0.3".into()],
            tags: vec![],
            os: "macOS".into(),
            last_seen: Some("2026-01-01T00:00:00Z".into()),
            expires: Some("2027-01-01T00:00:00Z".into()),
            key_expiry_disabled: false,
            online: Some(false),
        },
    ]
}

pub fn demo_users() -> Vec<User> {
    vec![
        User {
            id: "u1".into(),
            login_name: "admin@example.com".into(),
            display_name: "Admin".into(),
            role: "admin".into(),
            user_type: "user".into(),
        },
        User {
            id: "u2".into(),
            login_name: "member@example.com".into(),
            display_name: "Member".into(),
            role: "user".into(),
            user_type: "user".into(),
        },
    ]
}

pub struct DemoState {
    pub devices: Vec<Device>,
    pub users: Vec<User>,
    pub policy: String,
    /// Bumped on every policy write; used to detect concurrent edits.
    pub version: u64,
    pub issued_keys: Vec<String>, // in-memory only, never persisted
    pub invites: Vec<Invite>,
}

#[derive(Clone)]
pub struct MockApi {
    pub state: Arc<Mutex<DemoState>>,
    tailnet: String,
}

impl MockApi {
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(DemoState {
                devices: demo_devices(),
                users: demo_users(),
                policy: DEMO_POLICY.to_string(),
                version: 1,
                issued_keys: Vec::new(),
                invites: Vec::new(),
            })),
            tailnet: "demo.tailnet.example".into(),
        }
    }

    /// Simulate a concurrent edit by someone else (tests + demo).
    pub async fn inject_concurrent_edit(&self, new_text: &str) {
        let mut s = self.state.lock().await;
        s.policy = new_text.to_string();
        s.version += 1;
    }

    fn fingerprint(text: &str) -> String {
        ReqwestClient::fingerprint(text)
    }
}

#[async_trait::async_trait]
impl TailscaleApi for MockApi {
    fn tailnet(&self) -> &str {
        &self.tailnet
    }

    async fn list_devices(&self) -> Result<Vec<Device>> {
        Ok(self.state.lock().await.devices.clone())
    }

    async fn device_routes(&self, device_id: &str) -> Result<Routes> {
        let s = self.state.lock().await;
        let dev = s
            .devices
            .iter()
            .find(|d| d.id == device_id)
            .ok_or_else(|| anyhow!("no such device"))?;
        // Fixture: the NAS advertises a LAN route; the tag selects the
        // router's own Tailscale endpoint, LAN destinations ride approved routes.
        if dev.tag_names().iter().any(|t| t == "fileserver") {
            Ok(Routes {
                advertised_routes: vec!["198.51.100.0/24".into()],
                enabled_routes: vec!["198.51.100.0/24".into()],
            })
        } else {
            Ok(Routes::default())
        }
    }

    async fn set_device_tags(&self, device_id: &str, tags: Vec<String>) -> Result<Device> {
        let mut s = self.state.lock().await;
        let dev = s
            .devices
            .iter_mut()
            .find(|d| d.id == device_id)
            .ok_or_else(|| anyhow!("no such device"))?;
        dev.tags = tags;
        Ok(dev.clone())
    }

    async fn create_key(&self, _req: &KeyRequest) -> Result<Key> {
        let mut s = self.state.lock().await;
        let id = format!("key-demo-{}", s.issued_keys.len() + 1);
        // Single-use, short-lived key; kept in memory only.
        let key = format!("tskey-auth-demo-{}", id);
        s.issued_keys.push(key.clone());
        Ok(Key {
            id,
            key,
            created: Some("2026-01-01T00:00:00Z".into()),
            expires: Some("2026-01-01T01:00:00Z".into()),
        })
    }

    async fn list_users(&self) -> Result<Vec<User>> {
        Ok(self.state.lock().await.users.clone())
    }

    async fn create_invite(&self, req: &InviteRequest) -> Result<Invite> {
        let mut s = self.state.lock().await;
        let id = format!("inv-{}", s.invites.len() + 1);
        let invite = Invite {
            id: id.clone(),
            email: req.email.clone(),
            invite_link: Some(format!("https://login.tailscale.com/invite/demo/{id}")),
            status: Some("pending".into()),
            role: Some(req.role.clone()),
        };
        s.invites.push(invite.clone());
        Ok(invite)
    }

    async fn get_policy(&self) -> Result<PolicyDoc> {
        let s = self.state.lock().await;
        Ok(PolicyDoc {
            text: s.policy.clone(),
            version: Self::fingerprint(&s.policy),
        })
    }

    async fn validate_policy(&self, text: &str) -> Result<Vec<String>> {
        // Mock validation: must parse as HuJSON and have a groups/acls shape.
        match hujson_parse(text) {
            Ok(_) => Ok(Vec::new()),
            Err(e) => Ok(vec![format!("invalid HuJSON: {e}")]),
        }
    }

    async fn put_policy(&self, text: &str, expected_version: &str) -> Result<()> {
        let mut s = self.state.lock().await;
        let current = Self::fingerprint(&s.policy);
        if current != expected_version {
            return Err(anyhow!(
                "policy changed on the server since it was read (concurrent edit detected)"
            ));
        }
        hujson_parse(text)?;
        s.policy = text.to_string();
        s.version += 1;
        Ok(())
    }
}

fn hujson_parse(text: &str) -> Result<()> {
    crate::policy::hujson::parse(text).map(|_| ())
}
