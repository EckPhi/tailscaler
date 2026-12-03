//! Derive the app version from the git tag at build time.
//! A tag like `v1.2.3` becomes the app version; on untagged commits the
//! output is `vX.Y.Z-N-g<hash>` (or `-dirty`), falling back to the crate
//! version when git is unavailable (e.g. building from a source archive).

use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if let Ok(head) = std::fs::read_to_string(".git/HEAD") {
        println!("cargo:rerun-if-changed=.git/HEAD");
        let _ = head;
    }

    let described = Command::new("git")
        .args(["describe", "--tags", "--match", "v[0-9]*", "--always", "--dirty"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let version = match described {
        Some(v) => v,
        None => env!("CARGO_PKG_VERSION").to_string(),
    };
    println!("cargo:rustc-env=TAILSCALER_VERSION={version}");
}
