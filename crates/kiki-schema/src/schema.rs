//! Schema registry types.
//!
//! Schemas are first-class artifacts in the Kiki registry — analogous to
//! ATProtocol Lexicons. A schema defines a data type once; all artifacts that
//! use it reference the registry URL. The OS generates Rust/Python/Go/TS code
//! from the schema at install time.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Schema {
    /// Registry URI, e.g. `kiki://registry.kiki-os.com/schemas/audio-track@2.0.0`
    pub id:      String,
    pub version: String,
    pub json:    serde_json::Value,
}
