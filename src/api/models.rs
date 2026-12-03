//! Data models mirroring the Tailscale API v2 shapes used by this app.
//! Only the fields the app actually consumes are modeled; unknown fields are
//! ignored on deserialize and never re-serialized (the app never round-trips
//! API objects back to the API except where documented).

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Device {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub user_id: Option<String>,
    #[serde(default)]
    pub addresses: Vec<String>,
    /// Tags in API form, e.g. `tag:fileserver`.
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub os: String,
    #[serde(default)]
    pub last_seen: Option<String>,
    #[serde(default)]
    pub expires: Option<String>,
    #[serde(default)]
    pub key_expiry_disabled: bool,
    #[serde(default)]
    pub online: Option<bool>,
}

impl Device {
    /// Tag names without the `tag:` prefix.
    pub fn tag_names(&self) -> Vec<String> {
        self.tags
            .iter()
            .map(|t| t.strip_prefix("tag:").unwrap_or(t).to_string())
            .collect()
    }

    pub fn is_expired(&self, now_iso: &str) -> bool {
        match &self.expires {
            Some(e) if !self.key_expiry_disabled => e.as_str() < now_iso,
            _ => false,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DevicesResponse {
    #[serde(default)]
    pub devices: Vec<Device>,
}

/// Subnet-router routing roles as exposed by the device routes endpoint.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Routes {
    #[serde(default)]
    pub advertised_routes: Vec<String>,
    #[serde(default)]
    pub enabled_routes: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct User {
    pub id: String,
    #[serde(default)]
    pub login_name: String,
    #[serde(default)]
    pub display_name: String,
    /// `user`, `admin`, `owner`, ...
    #[serde(default)]
    pub role: String,
    /// `user` or `service`.
    #[serde(rename = "type", default)]
    pub user_type: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UsersResponse {
    #[serde(default)]
    pub users: Vec<User>,
}

/// Request body for POST /tailnet/{tailnet}/keys.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyRequest {
    pub capabilities: KeyCapabilities,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Short-lived keys for unattended enrollment, e.g. 3600 seconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expiry_seconds: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct KeyCapabilities {
    pub devices: DeviceCreateCapability,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceCreateCapability {
    pub create: DeviceCreate,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceCreate {
    /// false => single-use key, as required for one-shot enrollment.
    pub reusable: bool,
    /// true => ephemeral device (unattended servers).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ephemeral: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preauthorized: Option<bool>,
    pub tags: Vec<String>,
}

/// Response of POST /tailnet/{tailnet}/keys. `key` is a secret: never log it.
#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Key {
    pub id: String,
    pub key: String,
    #[serde(default)]
    pub created: Option<String>,
    #[serde(default)]
    pub expires: Option<String>,
}

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Key")
            .field("id", &self.id)
            .field("key", &"<redacted>")
            .finish()
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InviteRequest {
    /// Invitee email/login. The documented flow invites by email.
    pub email: String,
    /// Ordinary `Member` by default; administrative roles are kept out of
    /// the normal access flow by the UI.
    #[serde(default = "default_member_role")]
    pub role: String,
}

#[allow(dead_code)] // referenced by serde's `default = "..."` attribute
fn default_member_role() -> String {
    "Member".to_string()
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Invite {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub email: String,
    /// Invite link is a secret: never log it.
    #[serde(default)]
    pub invite_link: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub role: Option<String>,
}

impl std::fmt::Debug for Invite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Invite")
            .field("id", &self.id)
            .field("email", &self.email)
            .field("invite_link", &self.invite_link.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// Raw policy document plus its version marker.
///
/// The Tailscale ACL endpoint does not document an optimistic-concurrency
/// token, so the client re-fetches before saving and aborts on change.
/// `version` here is the client-side fingerprint (hash) of the last text
/// seen, used for that comparison.
#[derive(Debug, Clone)]
pub struct PolicyDoc {
    pub text: String,
    pub version: String,
}
