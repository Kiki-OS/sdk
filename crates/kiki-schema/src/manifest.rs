//! `kiki.toml` manifest — every Kiki artifact ships one.
//!
//! The manifest declares the artifact's identity, required capabilities,
//! schema dependencies, and entrypoint. The OS validates this at install time
//! and enforces capability grants at runtime.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Top-level `kiki.toml` manifest.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactManifest {
    pub artifact:     ArtifactMeta,
    #[serde(default)]
    pub capabilities: CapabilitySet,
    #[serde(default)]
    pub schemas:      Vec<SchemaRef>,
    #[serde(default)]
    pub permissions:  PermissionSet,
    #[serde(default)]
    pub env:          BTreeMap<String, String>,
    /// `ArtifactKind::Model` artifacts MUST set this; other kinds MUST omit it.
    /// Declares hardware floor + weights location for runtime install gating.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model:        Option<ModelManifest>,
    /// Intent schemas this artifact can send/receive. Optional.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intents:      Option<IntentManifest>,
    /// How agentd launches the artifact process. Absent means an external
    /// supervisor (systemd) starts it and it connects to the MCP socket itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exec:         Option<ExecSpec>,
    /// Tools the artifact declares it serves. Informational at the manifest
    /// level — the authoritative tool list is sent in the MCP register handshake.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tools:        Vec<ToolDecl>,
    /// State persistence tier (`[state]`). Mirrors the `Persistence` ladder used
    /// at runtime; absent means ephemeral. Modeled here so it survives
    /// parse → sign → serialize instead of being silently dropped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state:        Option<StateSpec>,
    /// L2 install profile (`[profile]`): which surface the app presents and
    /// which device groups preinstall it. See spec/APPS.md §2.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile:      Option<ProfileSpec>,
    /// L2 secret requirements (`[secrets]`): credential keys the egress broker
    /// provisions for the app. Bound into the signed manifest (was dropped).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secrets:      Option<SecretsSpec>,
}

/// State persistence tier — the `[state]` block. Mirrors `@kiki/types`
/// `Persistence` and kiki-core's runtime ladder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Persistence {
    /// Wiped on process exit.
    Ephemeral,
    /// Survives within a session.
    Session,
    /// Persisted across reboots.
    Durable,
    /// Never garbage-collected.
    Eternal,
}

/// The `[state]` block.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateSpec {
    pub persistence: Persistence,
}

/// The `[profile]` block (L2 install profile).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileSpec {
    /// "desktop" (own surface) or "headless" (tool/service, no surface).
    pub surface:    String,
    /// Device groups that preinstall this app (e.g. ["desktop"]).
    #[serde(default)]
    pub preinstall: Vec<String>,
}

/// The `[secrets]` block (L2 credential requirements).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretsSpec {
    /// Vault credential keys the app needs (provisioned by the egress broker).
    #[serde(default)]
    pub requires: Vec<String>,
}

/// How to launch an artifact's process (the `[exec]` block).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecSpec {
    /// Binary to run. Relative paths resolve against the artifact directory.
    pub command: String,
    #[serde(default)]
    pub args:    Vec<String>,
}

/// A tool declaration (`[[tools]]`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolDecl {
    pub name:        String,
    pub description: String,
}

impl ArtifactManifest {
    pub fn from_toml(src: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(src)
    }

    pub fn to_toml(&self) -> Result<String, toml::ser::Error> {
        toml::to_string_pretty(self)
    }

    /// Derive the storefront artifact type from the signed manifest's `kind`
    /// (coarse) plus the L2 `[profile].surface`. Lets the registry bind the
    /// storefront category to the signed manifest instead of trusting a
    /// separately-asserted `type`. Mirrors `@kiki/types` `storeTypeForKind`.
    pub fn store_type(&self) -> &'static str {
        match self.artifact.kind {
            ArtifactKind::Model => "model",
            ArtifactKind::Component => "component",
            ArtifactKind::Agent => "agent",
            ArtifactKind::Durable => "system-service",
            ArtifactKind::App => match self.profile.as_ref().map(|p| p.surface.as_str()) {
                Some("headless") => "headless-app",
                _ => "desktop-app",
            },
        }
    }

    /// Structural validation. Returns the first invariant violation found.
    /// Callers MUST run this before trusting a manifest from the registry.
    pub fn validate(&self) -> Result<(), ManifestValidationError> {
        match (self.artifact.kind, self.model.is_some()) {
            (ArtifactKind::Model, false) => {
                return Err(ManifestValidationError::ModelKindMissingSection);
            }
            (kind, true) if kind != ArtifactKind::Model => {
                return Err(ManifestValidationError::ModelSectionOnNonModelKind(kind));
            }
            _ => {}
        }
        if let Some(model) = &self.model {
            if model.requirements.ram_bytes == 0 {
                return Err(ManifestValidationError::ZeroRequirement("ram_bytes"));
            }
            if model.requirements.disk_bytes == 0 {
                return Err(ManifestValidationError::ZeroRequirement("disk_bytes"));
            }
            if model.requirements.gpu_required && model.requirements.vram_bytes == 0 {
                return Err(ManifestValidationError::GpuRequiredWithoutVram);
            }
        }
        Ok(())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ManifestValidationError {
    #[error("kind = `model` requires a [model] section")]
    ModelKindMissingSection,
    #[error("[model] section is only valid when kind = `model`, got `{0:?}`")]
    ModelSectionOnNonModelKind(ArtifactKind),
    #[error("model.requirements.{0} must be > 0")]
    ZeroRequirement(&'static str),
    #[error("model.requirements.gpu_required implies vram_bytes > 0")]
    GpuRequiredWithoutVram,
}

/// Artifact identity + kind metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactMeta {
    /// Registry URI, e.g. `kiki://registry.kiki-os.com/components/waveform@1.0.0`
    pub id:          String,
    pub name:        String,
    pub version:     String,
    pub kind:        ArtifactKind,
    pub description: Option<String>,
    pub author:      Option<String>,
    pub license:     Option<String>,
}

/// The artifact kinds in the Kiki ecosystem.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactKind {
    /// UI widget rendered inside the DE surface grid.
    Component,
    /// Agent-tool plugin — exposes MCP tools to agentd.
    Agent,
    /// Full application with its own top-level surface.
    App,
    /// Durable background service (no UI surface).
    Durable,
    /// Model weights consumed by local inference providers. Weights blobs are
    /// distributed via the registry's content-addressed blob store (R2-backed)
    /// rather than OSTree, because they are monolithic and don't benefit from
    /// delta updates.
    Model,
}

/// Per-model installation manifest. Required when
/// [`ArtifactMeta::kind`] is [`ArtifactKind::Model`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelManifest {
    /// Inference runtime this model targets. Currently `llama.cpp` is the only
    /// supported local runtime; cloud-only models declare `vllm`.
    pub runtime:      ModelRuntime,
    /// Quantization scheme of the weights blob, informational.
    pub quantization: String,
    /// Model family (e.g. `llama-3`, `qwen-2.5`, `mistral`).
    pub family:       String,
    /// Total parameter count, informational.
    pub parameters:   u64,
    /// Context window size this build supports.
    pub context_size: u32,
    /// Hardware floor — install MUST fail if any field is unmet.
    pub requirements: ModelRequirements,
    /// Default sampling params; UIs may surface as preset.
    #[serde(default)]
    pub defaults:     ModelDefaults,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelRuntime {
    /// Local llama.cpp runtime via `kiki-provider` (FFI or `llama-server`).
    LlamaCpp,
    /// Cloud vLLM endpoint (no local install).
    Vllm,
}

/// Hardware requirements expressed as floors. All fields are minimums.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelRequirements {
    /// Minimum RAM in bytes the model needs when loaded fully on CPU.
    pub ram_bytes:           u64,
    /// Minimum VRAM in bytes if `gpu_required = true`.
    #[serde(default)]
    pub vram_bytes:          u64,
    /// Disk space the weights blob occupies after extraction.
    pub disk_bytes:          u64,
    /// Architectures this build is valid for. Empty = any.
    #[serde(default)]
    pub arch:                Vec<ModelArch>,
    /// If true, the model cannot run CPU-only; install fails without GPU.
    #[serde(default)]
    pub gpu_required:        bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelArch {
    X86_64,
    Aarch64,
    Riscv64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ModelDefaults {
    #[serde(default)]
    pub temperature: Option<f32>,
    #[serde(default)]
    pub top_p:       Option<f32>,
    #[serde(default)]
    pub top_k:       Option<u32>,
    #[serde(default)]
    pub stop:        Vec<String>,
}

/// Intent declarations — schema-typed payloads this artifact emits/accepts.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IntentManifest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receive: Option<IntentDirection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub send:    Option<IntentDirection>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntentDirection {
    /// Schema URIs with `@<version>` (`*` allowed in family or version positions).
    pub schemas: Vec<String>,
}

/// Capability declarations — what the artifact needs access to.
///
/// Mirrors `kiki_core::CapabilitySet` but lives here so SDK consumers don't
/// depend on the agent workspace.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CapabilitySet {
    /// Filesystem paths the artifact may read.
    #[serde(default)]
    pub fs_read:  Vec<String>,
    /// Filesystem paths the artifact may write.
    #[serde(default)]
    pub fs_write: Vec<String>,
    /// Outbound network access (`*` for unrestricted, or `"host:port"`).
    #[serde(default)]
    pub network:  Vec<String>,
    /// Shell commands the artifact may execute.
    #[serde(default)]
    pub exec:     Vec<String>,
    /// Whether the artifact may spawn child MCP servers.
    #[serde(default)]
    pub mcp_spawn: bool,
    /// Whether the artifact may access the Wayland display.
    #[serde(default)]
    pub display:  bool,
    /// Whether the artifact may read audio input (microphone).
    #[serde(default)]
    pub audio_in: bool,
    /// Vault paths the artifact may read and/or write.
    /// Paths are `vault://personal|fleet|share/<scope>/...` with `*` wildcard.
    #[serde(default)]
    pub vault:    VaultCapabilities,
    /// Custom capability tokens (extensible by registry schemas).
    #[serde(default)]
    pub custom:   Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VaultCapabilities {
    #[serde(default)]
    pub read:  Vec<String>,
    #[serde(default)]
    pub write: Vec<String>,
    #[serde(default)]
    pub watch: Vec<String>,
}

/// A reference to a schema from the Kiki registry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SchemaRef {
    pub id:      String,
    pub version: String,
}

/// OS-level permissions (separate from capability sandbox).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PermissionSet {
    /// May run as a privileged system service.
    #[serde(default)]
    pub system_service: bool,
    /// May access hardware sensors (GPS, accelerometer, etc.).
    #[serde(default)]
    pub sensors: bool,
    /// May pair with BLE/WiFi devices.
    #[serde(default)]
    pub pairing: bool,
}
