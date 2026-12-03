# TailScaler

A native Rust (macOS-first) desktop app that makes two Tailscale admin tasks
easier, with an access preview beside every proposed change:

1. **Devices** — enroll a new unattended server (single-use, short-lived auth
   key) or retag an existing device, with a per-tag preview of inbound grants,
   outbound grants and SSH rules gained/lost.
2. **Users** — invite a user (default role: **Member**) into existing policy
   groups, with a per-group preview of destinations, ports and matching
   devices, plus a guided flow to create a new group + grant.

The Tailscale API client and all policy logic live in `src/api` and
`src/policy` and are completely independent of the egui UI (`src/views`).

## Run

```sh
# Demo mode: local fixtures + in-memory mock API, no credentials, no writes
cargo run -- --demo          # or TAILSCALER_DEMO=1

# Live mode (read-only unless you explicitly apply a change in the UI)
TAILSCALE_TAILNET=your-tailnet.example.com cargo run --release
```

## Views

- **Dashboard** — graphical network of all devices and the connections the
  policy allows (grants in blue, SSH rules in orange). Click a node for its
  details: Tailscale IPs, name, identity (owner or tags), gateway/subnet
  role (advertised + approved routes, white ring) and its allowed
  connections. External hosts/subnets render as gray squares.
- **Devices** — list with search/filters, tag editor with per-tag access
  preview, unattended-server enrollment key flow, personal-device guidance.
- **Users** — invite flow (default role Member) with per-group access
  preview, and a guided group+grant creation with exact policy diff.

## Credential setup

1. Tailscale admin console → **Settings → Keys** (or OAuth client). Create an
   API key / OAuth token. Prefer a **read-only** key for browsing; the app
   only needs write scopes when you apply a change.
2. Store it in the macOS login keychain (done once, e.g. via a tiny helper or
   `security add-generic-password -s tailscaler -a tailscale-api-token -w <token>`;
   the app reads service `tailscaler`, account `tailscale-api-token` via the
   `keyring` crate). The token is never logged; keys, invite links and auth
   headers are redacted from all output.
3. Set `TAILSCALE_TAILNET` to your tailnet name.

## Supported permissions (scopes) per operation

| Operation | API | Scope needed |
|---|---|---|
| List devices / routes / users / read policy | `GET /api/v2/tailnet/{t}/devices`, `/devices/{id}/routes`, `/users`, `/acl` | `devices:read`, `users:read` (core read) |
| Set device tags | `POST /devices/{id}/tags` | `devices:write` (tag auth: `devices:tag`) |
| Create auth key | `POST /keys` | `keys:write`; tags on the key must be owned per `tagOwners` |
| Invite user | `POST /invites` | `invites:write` (role `Member` by default) |
| Validate policy | `POST /acl/validate` | read scope suffices |
| Save policy | `PUT /acl` | `policy:write` (admin console "Edit policy") |

## API capabilities and console fallbacks

| Capability | In-app | Console fallback |
|---|---|---|
| Browse devices, tags, users, groups, policy | yes | admin console |
| Preview tag-change impact, group access | yes (local analysis; unresolved selectors are labelled) | — |
| Apply tag set to a device | yes, after explicit confirm, verified by read-back | Devices → device → Tags |
| Create single-use enrollment key + CLI command | yes, key shown once, in-memory only | Settings → Keys |
| Invite user as Member | yes via `POST /invites`; if the API rejects (permissions/flow), the app tells you to use the console and keeps a local checklist | Users → Invite |
| Add member to group / create group + grant | yes: targeted HuJSON edit, exact diff, validate, save with concurrent-edit guard | Settings → Policy (HuJSON editor) |

### Policy-write safety

- Policy edits are **targeted HuJSON splices**, not JSON round-trips:
  comments, existing ACLs/grants, SSH rules, tests and unknown fields are
  preserved byte-for-byte; the exact line diff is shown before saving.
- The ACL endpoint has **no documented optimistic-concurrency token**, so the
  app re-fetches before `PUT /acl` and **aborts on any detected change**, then
  verifies the write by reading back. Multi-step flows report partial success.
- Grants are **additive**; previews show every matching rule and label
  selectors the app cannot resolve (autogroups, wildcards, conditions) as
  "needs manual review".

## macOS build instructions

```sh
xcode-select --install                 # Apple Silicon or Intel
brew install rust                      # or rustup
cd tailscaler
cargo build --release                  # binary: target/release/tailscaler
cargo run -- --demo                    # try demo mode first
cargo test                             # fixture/policy/concurrency tests
```

The window icon is embedded from `assets/icon_32x32.png` (sources:
`assets/icon.png`, `assets/icon.icns`, `assets/icon.iconset/`). Run the
`.app`-less binary directly; for a bundled `.app` wrap
`target/release/tailscaler` with `cargo-bundle` or a hand-written
`Info.plist` referencing `assets/icon.icns`.

## Versioning and releases

The app version is **derived from the git tag** at build time (`build.rs`
runs `git describe --tags --match 'v[0-9]*'`). Create a release with:

```sh
git tag v1.2.3 && git push origin v1.2.3
```

`.github/workflows/release.yml` (GitHub Actions) then runs the tests, builds
macOS / Linux / Windows binaries and creates a GitHub Release with them
attached (`permissions: contents: write` on tag pushes). Untagged builds
report `vX.Y.Z-N-g<hash>`.

## Layout

```
src/api/       Tailscale API trait + reqwest client (models, no UI)
src/policy/    HuJSON span-preserving parser/editor, diff, grant analysis
src/graph.rs   dashboard network model (devices + allowed connections)
src/demo.rs    demo fixtures + in-memory mock API
src/creds.rs   macOS keychain storage + redaction
src/views/     egui Dashboard / Devices / Users views
tests/         policy + graph fixture tests (no network)
```

Live tailnet stays read-only unless you explicitly confirm a write in the UI.
