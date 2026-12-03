//! Tailscale API client. UI-independent: everything here works on plain data
//! and can be driven by the reqwest implementation or the demo mock.

pub mod models;

use anyhow::{anyhow, Context, Result};
use models::*;

pub use models as api_models;

/// Operations the app needs. All secret-bearing results (keys, invite links)
/// are redacted in their `Debug` impls and must never be logged.
#[async_trait::async_trait]
pub trait TailscaleApi: Send + Sync {
    fn tailnet(&self) -> &str;

    async fn list_devices(&self) -> Result<Vec<Device>>;
    async fn device_routes(&self, device_id: &str) -> Result<Routes>;
    /// Replace the full tag set of a device (POST /devices/{id}/tags).
    async fn set_device_tags(&self, device_id: &str, tags: Vec<String>) -> Result<Device>;

    async fn create_key(&self, req: &KeyRequest) -> Result<Key>;

    async fn list_users(&self) -> Result<Vec<User>>;
    async fn create_invite(&self, req: &InviteRequest) -> Result<Invite>;

    /// Fetch the HuJSON policy text exactly as served.
    async fn get_policy(&self) -> Result<PolicyDoc>;
    /// POST .../acl/validate; returns human-readable messages (empty = valid).
    async fn validate_policy(&self, text: &str) -> Result<Vec<String>>;
    /// PUT the full policy text. `expected_version` is the fingerprint from
    /// the last `get_policy`; implementations must re-check and fail if the
    /// server state changed since (no documented If-Match support).
    async fn put_policy(&self, text: &str, expected_version: &str) -> Result<()>;
}

/// reqwest-backed client against https://api.tailscale.com/api/v2.
pub struct ReqwestClient {
    http: reqwest::Client,
    base: String,
    token: String,
    tailnet: String,
}

impl ReqwestClient {
    pub fn new(token: &str, tailnet: &str) -> Result<Self> {
        let http = reqwest::Client::builder()
            .user_agent(format!(
                "tailscaler/{}",
                option_env!("TAILSCALER_VERSION").unwrap_or(env!("CARGO_PKG_VERSION"))
            ))
            .build()
            .context("building HTTP client")?;
        Ok(Self {
            http,
            base: "https://api.tailscale.com/api/v2".to_string(),
            token: token.to_string(),
            tailnet: tailnet.to_string(),
        })
    }

    /// Test constructor with a different base URL (used by mock servers).
    pub fn with_base(base: &str, token: &str, tailnet: &str) -> Result<Self> {
        let http = reqwest::Client::builder().build()?;
        Ok(Self {
            http,
            base: base.trim_end_matches('/').to_string(),
            token: token.to_string(),
            tailnet: tailnet.to_string(),
        })
    }

    fn url(&self, path: &str) -> String {
        format!("{}/tailnet/{}{}", self.base, self.tailnet, path)
    }

    fn authed(&self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        req.bearer_auth(&self.token)
    }

    /// Stable fingerprint used as the "version" for concurrent-edit checks.
    pub fn fingerprint(text: &str) -> String {
        // FNV-1a 64-bit: no extra dependency, stable across runs.
        let mut hash: u64 = 0xcbf29ce484222325;
        for b in text.as_bytes() {
            hash ^= *b as u64;
            hash = hash.wrapping_mul(0x100000001b3);
        }
        format!("fnv1a-{hash:016x}")
    }
}

impl std::fmt::Debug for ReqwestClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReqwestClient")
            .field("base", &self.base)
            .field("tailnet", &self.tailnet)
            .field("token", &"<redacted>")
            .finish()
    }
}

#[async_trait::async_trait]
impl TailscaleApi for ReqwestClient {
    fn tailnet(&self) -> &str {
        &self.tailnet
    }

    async fn list_devices(&self) -> Result<Vec<Device>> {
        let resp = self
            .authed(self.http.get(self.url("/devices")))
            .send()
            .await
            .context("GET /devices")?
            .error_for_status()
            .context("GET /devices status")?;
        let body: DevicesResponse = resp.json().await.context("parsing devices")?;
        Ok(body.devices)
    }

    async fn device_routes(&self, device_id: &str) -> Result<Routes> {
        let url = format!("{}/devices/{}/routes", self.base, device_id);
        let resp = self
            .authed(self.http.get(url))
            .send()
            .await
            .context("GET routes")?
            .error_for_status()?;
        Ok(resp.json().await.context("parsing routes")?)
    }

    async fn set_device_tags(&self, device_id: &str, tags: Vec<String>) -> Result<Device> {
        let url = format!("{}/devices/{}/tags", self.base, device_id);
        let resp = self
            .authed(self.http.post(url).json(&serde_json::json!({ "tags": tags })))
            .send()
            .await
            .context("POST tags")?
            .error_for_status()
            .context("POST tags status")?;
        Ok(resp.json().await.context("parsing device after tagging")?)
    }

    async fn create_key(&self, req: &KeyRequest) -> Result<Key> {
        let resp = self
            .authed(self.http.post(self.url("/keys")).json(req))
            .send()
            .await
            .context("POST /keys")?
            .error_for_status()
            .context("POST /keys status")?;
        Ok(resp.json().await.context("parsing key")?)
    }

    async fn list_users(&self) -> Result<Vec<User>> {
        let resp = self
            .authed(self.http.get(self.url("/users")))
            .send()
            .await
            .context("GET /users")?
            .error_for_status()?;
        let body: UsersResponse = resp.json().await.context("parsing users")?;
        Ok(body.users)
    }

    async fn create_invite(&self, req: &InviteRequest) -> Result<Invite> {
        let resp = self
            .authed(self.http.post(self.url("/invites")).json(req))
            .send()
            .await
            .context("POST /invites")?
            .error_for_status()
            .context("POST /invites status")?;
        Ok(resp.json().await.context("parsing invite")?)
    }

    async fn get_policy(&self) -> Result<PolicyDoc> {
        let resp = self
            .authed(self.http.get(self.url("/acl")))
            .send()
            .await
            .context("GET /acl")?
            .error_for_status()?;
        let text = resp.text().await.context("reading policy text")?;
        let version = Self::fingerprint(&text);
        Ok(PolicyDoc { text, version })
    }

    async fn validate_policy(&self, text: &str) -> Result<Vec<String>> {
        let resp = self
            .authed(
                self.http
                    .post(self.url("/acl/validate"))
                    .header("Content-Type", "application/hujson")
                    .body(text.to_string()),
            )
            .send()
            .await
            .context("POST /acl/validate")?;
        if resp.status().is_success() {
            return Ok(Vec::new());
        }
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        Ok(vec![format!("validation failed ({status}): {body}")])
    }

    async fn put_policy(&self, text: &str, expected_version: &str) -> Result<()> {
        // No documented optimistic-concurrency token on this endpoint:
        // re-fetch and abort if the policy changed since we read it.
        let current = self.get_policy().await?;
        if current.version != expected_version {
            return Err(anyhow!(
                "policy changed on the server since it was read (concurrent edit detected); \
                 re-fetch and review the diff before saving"
            ));
        }
        let resp = self
            .authed(
                self.http
                    .put(self.url("/acl"))
                    .header("Content-Type", "application/hujson")
                    .body(text.to_string()),
            )
            .send()
            .await
            .context("PUT /acl")?
            .error_for_status()
            .context("PUT /acl status")?;
        let _ = resp;
        // Verify the write by reading back.
        let after = self.get_policy().await?;
        if Self::fingerprint(&after.text) != Self::fingerprint(text) {
            return Err(anyhow!("policy write did not persist; read-back mismatch"));
        }
        Ok(())
    }
}
