//! The opinionated Kiki developer SDK.
//!
//! Provides everything a developer needs to build Kiki-native artifacts without
//! boilerplate. Re-exports kiki-macros, registry client, schema + manifest types,
//! and the OAuth2 device flow provisioning helper.
//!
//! Usage:
//!   use kiki::prelude::*;

pub mod app;
pub mod device_flow;

pub use app::{AppCtx, AppError, FetchRequest, FetchResponse, McpApp, ToolDef, ToolFuture, ToolKind};
pub use kiki_macros::{agent_tools, app, component, durable};
pub use kiki_registry_client::RegistryClient;
pub use kiki_schema::{
    ArtifactManifest, ArtifactKind, CapabilitySet, Schema, SchemaError,
};

pub mod prelude {
    pub use crate::app::{AppCtx, FetchRequest, FetchResponse, McpApp, ToolDef, ToolKind};
    pub use crate::{agent_tools, component, durable};
    pub use crate::{ArtifactManifest, ArtifactKind, CapabilitySet, Schema};
    pub use crate::device_flow::DeviceFlow;
    pub use kiki_schema::{PermissionSet, SchemaRef};
}
