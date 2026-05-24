//! Schema registry types and kiki.toml manifest definitions.

pub mod hw;
pub mod manifest;
pub mod schema;

pub use hw::{HwProfile, RequirementsUnmet};

pub use manifest::{
    ArtifactKind, ArtifactManifest, ArtifactMeta, CapabilitySet, ExecSpec, IntentDirection,
    IntentManifest, ManifestValidationError, ModelArch, ModelDefaults, ModelManifest,
    ModelRequirements, ModelRuntime, PermissionSet, SchemaRef, ToolDecl, VaultCapabilities,
};
pub use schema::Schema;

pub use thiserror::Error;

#[derive(Debug, Error)]
pub enum SchemaError {
    #[error("manifest parse error: {0}")]
    Parse(#[from] toml::de::Error),
    #[error("manifest validation error: {0}")]
    Validation(String),
}
