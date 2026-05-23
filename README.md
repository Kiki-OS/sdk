# sdk

Developer SDK for building Kiki OS apps — capability declarations, artifact manifests, device provisioning, and the registry client.

The entry point for developers is `use kiki::prelude::*`.

---

## Crates

| Crate | Role |
|---|---|
| `kiki-sdk` | Re-exports the full developer API — `prelude`, `CapabilitySet`, `ArtifactManifest` |
| `kiki-schema` | Core types — `ArtifactManifest`, `ArtifactKind`, `CapabilitySet`, `PermissionSet`, `SchemaRef` |
| `kiki-macros` | Proc-macro attributes — `#[kiki::app]`, `#[kiki::tool]`, `#[kiki::skill]`, `#[kiki::schema]` |
| `kiki-registry-client` | HTTP client for the Kiki artifact registry (apps, models, schemas) |

---

## App model

A Kiki app is a **capability-gated artifact** — a `.kiki` bundle (tar.zst) containing code, a `kiki.toml` manifest, and optional schema and skill definitions.

```toml
# kiki.toml — artifact manifest
[package]
name        = "notes"
version     = "1.0.0"
kind        = "app"
license     = "MIT"

[capabilities]
required    = ["storage.app-scoped", "agent.tool-call"]
optional    = ["vault.read", "network.outbound"]
```

The capability gate is **deny-by-default** — apps receive only what they declare and the user grants.

---

## Macros

```rust
use kiki::prelude::*;

#[kiki::app]
struct NotesApp;   // generates kiki.toml metadata + wires MCP client

#[kiki::tool]
async fn create_note(title: String, body: String) -> Note { ... }
// registers this function as an MCP tool available to agentd

#[kiki::skill(path = "skills/create-note.md")]
struct CreateNoteSkill;   // embeds a Markdown skill doc for the agent

#[kiki::schema]
struct Note { title: String, body: String }   // exports JSON Schema
```

---

## Device Flow (OAuth2 RFC 8628)

`DeviceFlow` handles OS provisioning authentication against the Kiki Cloud backend:

```rust
let flow = DeviceFlow::start(&config).await?;
println!("Visit {} and enter code: {}", flow.verification_uri, flow.user_code);
let tokens = flow.poll().await?;
```

---

## Artifact kinds

| Kind | Description |
|---|---|
| `App` | User-facing application |
| `Model` | GGUF/GGML model bundle for on-device inference |
| `Component` | Reusable logic component (no UI) |
| `Schema` | JSON Schema definition, shareable across apps |
| `Skill` | Markdown skill doc consumed by `agentd` |

---

## Building

Requires Rust 1.86+.

```sh
cargo build
cargo test
```

---

## Related repos

| Repo | Description |
|---|---|
| [agent](https://github.com/Kiki-OS/agent) | `agentd` — consumes app manifests, enforces capability gate |
| [os](https://github.com/Kiki-OS/os) | OS images |
| [cloud](https://github.com/Kiki-OS/cloud) | Registry backend |

---

## License

MIT License. See [LICENSE](LICENSE).
