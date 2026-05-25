use proc_macro::TokenStream;

/// Marks a struct as a Kiki app. Generates kiki.toml-compatible manifest
/// metadata, wires up the MCP client connection, and validates capabilities
/// at compile time.
///
/// ```text
/// #[kiki::app(id = "io.kiki.my-app", type = DesktopApp)]
/// #[kiki::requires(Capability::AudioOutput)]
/// struct MyApp { /* ... */ }
/// ```
#[proc_macro_attribute]
pub fn app(_attr: TokenStream, item: TokenStream) -> TokenStream {
    item // TODO: generate manifest + MCP boilerplate
}

/// Exposes impl methods as agent-callable tools.
/// Each method becomes a MCP tool with auto-generated JSON schema from its
/// argument types (via schemars).
///
/// ```text
/// #[kiki::agent_tools]
/// impl MyApp {
///     async fn play(&mut self, track: TrackRef) -> Result<()> { /* ... */ }
/// }
/// ```
#[proc_macro_attribute]
pub fn agent_tools(_attr: TokenStream, item: TokenStream) -> TokenStream {
    item // TODO: generate Tool impl + schema registration
}

/// Marks an async fn as durable: each await point is an OSTree commit.
/// If the agent is migrated or restarted, execution resumes from the last
/// committed step on the new host.
#[proc_macro_attribute]
pub fn durable(_attr: TokenStream, item: TokenStream) -> TokenStream {
    item // TODO: wrap with step checkpointing
}

/// Marks a struct as a native UI component for the DE registry.
/// Published to the component registry; deduplicated across all apps by the OS.
#[proc_macro_attribute]
pub fn component(_attr: TokenStream, item: TokenStream) -> TokenStream {
    item // TODO: generate KikiComponent impl + registry metadata
}
