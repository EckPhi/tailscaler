//! OS keychain storage for the Tailscale API credential.
//! macOS: login keychain via the `keyring` crate. The token is never logged;
//! `redact` is provided for any string that might embed it.

use anyhow::{Context, Result};
use keyring::Entry;

const SERVICE: &str = "tailscaler";
const ACCOUNT: &str = "tailscale-api-token";

pub fn save_token(token: &str) -> Result<()> {
    Entry::new(SERVICE, ACCOUNT)
        .context("opening keychain entry")?
        .set_password(token)
        .context("writing token to keychain")
}

pub fn load_token() -> Result<String> {
    Entry::new(SERVICE, ACCOUNT)
        .context("opening keychain entry")?
        .get_password()
        .context("reading token from keychain (not configured?)")
}

pub fn clear_token() -> Result<()> {
    match Entry::new(SERVICE, ACCOUNT)?.delete_credential() {
        Ok(()) => Ok(()),
        Err(keyring::Error::NoEntry) => Ok(()),
        Err(e) => Err(e).context("deleting token"),
    }
}

/// Replace anything that looks like a bearer token / auth key / invite link
/// when rendering logs or UI diagnostics.
pub fn redact(s: &str) -> String {
    let mut out = s.to_string();
    for pat in ["tskey-", "Bearer ", "authkey="] {
        if let Some(idx) = out.find(pat) {
            let end = out[idx..]
                .find(|c: char| c.is_whitespace())
                .map(|e| idx + e)
                .unwrap_or(out.len());
            out.replace_range(idx..end, &format!("{}<redacted>", &pat[..pat.len().min(6)]));
        }
    }
    out
}
