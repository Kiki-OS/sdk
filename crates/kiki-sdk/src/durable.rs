//! Durable-state utilities for Kiki apps.
//!
//! # Usage
//!
//! ```ignore
//! use kiki::prelude::*;
//!
//! #[kiki::durable]
//! #[derive(serde::Serialize, serde::Deserialize, Default)]
//! struct NotesState { notes: Vec<String> }
//!
//! // In the app constructor:
//! let state = Manager::<NotesState>::load();
//! let app = McpApp::new("io.kiki.notes", "1.0.0")
//!     .with_durable_state(
//!         { let s = state.clone(); move || Some(s.snapshot()) },
//!         { let s = state.clone(); move |v| s.restore(v) },
//!     );
//! ```

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use serde::{de::DeserializeOwned, Serialize};
use serde_json::Value;

/// A type that can be snapshotted to JSON and restored from it.
///
/// Implement this manually, or derive it with `#[kiki::durable]` (which
/// requires `#[derive(Serialize, Deserialize, Default)]`).
pub trait DurableState: Default + Serialize + DeserializeOwned {
    fn snapshot(&self) -> Value {
        serde_json::to_value(self).unwrap_or(Value::Null)
    }
    fn restore_from(blob: Value) -> Self {
        serde_json::from_value(blob).unwrap_or_default()
    }
}

/// Wraps a `DurableState` T and auto-saves to disk on every mutation.
///
/// On construction, reads `KIKI_APP_DATA_DIR/state.json` (or an explicit path)
/// and deserializes the saved state; falls back to `T::default()` if absent or
/// unreadable. Every `update()` call serializes the state back to the same file
/// after the closure runs.
///
/// `Manager<T>` is cheap to clone (`Arc<Mutex<T>>` inside) and thread-safe.
pub struct Manager<T: DurableState> {
    state: Arc<Mutex<T>>,
    path:  Option<PathBuf>,
}

impl<T: DurableState> Clone for Manager<T> {
    fn clone(&self) -> Self {
        Self { state: Arc::clone(&self.state), path: self.path.clone() }
    }
}

impl<T: DurableState + Send + 'static> Manager<T> {
    /// Load from `$KIKI_APP_DATA_DIR/state.json`. Falls back to `T::default()`
    /// if the env var is unset or the file is absent / corrupt.
    pub fn load() -> Self {
        let path = std::env::var("KIKI_APP_DATA_DIR")
            .ok()
            .map(|d| PathBuf::from(d).join("state.json"));
        let state = path
            .as_ref()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
            .map(T::restore_from)
            .unwrap_or_default();
        Self { state: Arc::new(Mutex::new(state)), path }
    }

    /// Load from an explicit path instead of the env-var default.
    pub fn load_from(path: PathBuf) -> Self {
        let state = std::fs::read_to_string(&path)
            .ok()
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
            .map(T::restore_from)
            .unwrap_or_default();
        Self { state: Arc::new(Mutex::new(state)), path: Some(path) }
    }

    /// In-memory only — no persistence. Useful in tests.
    pub fn ephemeral() -> Self {
        Self { state: Arc::new(Mutex::new(T::default())), path: None }
    }

    /// Read the current state (blocking lock).
    pub fn get<R>(&self, f: impl FnOnce(&T) -> R) -> R {
        f(&self.state.lock().unwrap())
    }

    /// Mutate the state and persist to disk.
    pub fn update(&self, f: impl FnOnce(&mut T)) {
        let mut guard = self.state.lock().unwrap();
        f(&mut *guard);
        if let Some(path) = &self.path {
            if let Ok(json) = serde_json::to_string_pretty(&*guard) {
                if let Some(parent) = path.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                let _ = std::fs::write(path, json);
            }
        }
    }

    /// Snapshot the current state for the session bundle (called at park/migrate).
    pub fn snapshot(&self) -> Value {
        self.state.lock().unwrap().snapshot()
    }

    /// Restore state from a blob (called at session resume).
    pub fn restore(&self, blob: Value) {
        let restored = T::restore_from(blob);
        *self.state.lock().unwrap() = restored;
        // Persist the restored state immediately.
        if let Some(path) = &self.path {
            if let Ok(json) = serde_json::to_string_pretty(&*self.state.lock().unwrap()) {
                if let Some(parent) = path.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                let _ = std::fs::write(path, json);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::{Deserialize, Serialize};
    use tempfile::TempDir;

    #[derive(Serialize, Deserialize, Default, PartialEq, Debug)]
    struct Counter { count: u32, label: String }
    impl DurableState for Counter {}

    #[test]
    fn durable_state_roundtrip() {
        let c = Counter { count: 42, label: "hello".into() };
        let blob = c.snapshot();
        let restored = Counter::restore_from(blob);
        assert_eq!(c, restored);
    }

    #[test]
    fn manager_ephemeral_update_and_get() {
        let m = Manager::<Counter>::ephemeral();
        m.update(|c| { c.count = 10; c.label = "test".into(); });
        let v = m.get(|c| c.count);
        assert_eq!(v, 10);
    }

    #[test]
    fn manager_persists_and_restores_on_load() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("state.json");
        {
            let m = Manager::<Counter>::load_from(path.clone());
            assert_eq!(m.get(|c| c.count), 0); // default
            m.update(|c| { c.count = 99; c.label = "persist".into(); });
        }
        // Fresh manager loads from the file.
        let m2 = Manager::<Counter>::load_from(path);
        assert_eq!(m2.get(|c| c.count), 99);
        assert_eq!(m2.get(|c| c.label.clone()), "persist");
    }

    #[test]
    fn manager_snapshot_and_restore() {
        let m = Manager::<Counter>::ephemeral();
        m.update(|c| c.count = 5);
        let blob = m.snapshot();
        m.update(|c| c.count = 100);
        assert_eq!(m.get(|c| c.count), 100);
        m.restore(blob);
        assert_eq!(m.get(|c| c.count), 5);
    }

    #[test]
    fn manager_clone_shares_state() {
        let m1 = Manager::<Counter>::ephemeral();
        let m2 = m1.clone();
        m1.update(|c| c.count = 7);
        assert_eq!(m2.get(|c| c.count), 7);
    }

    #[test]
    fn restore_from_corrupt_blob_yields_default() {
        let bad = serde_json::json!({"this": "is", "wrong": true});
        // Counter has no field "this" — from_value with strict deserialization
        // on unknown fields will succeed (serde ignores unknown by default),
        // but count and label will be their defaults.
        let c = Counter::restore_from(bad);
        assert_eq!(c.count, 0);
    }
}
