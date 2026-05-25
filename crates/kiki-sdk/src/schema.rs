//! Schema helpers — derive JSON Schemas from Rust types (via `schemars`) instead
//! of hand-writing them for tool inputs and view state. An app declares a typed
//! arg/state struct with `#[derive(JsonSchema)]` and passes `schema_for::<T>()`.

pub use schemars::JsonSchema;

/// The JSON Schema for `T` as a `serde_json::Value`, suitable as a tool
/// `input_schema` or a view `state_schema`. `T` must `#[derive(JsonSchema)]`.
pub fn schema_for<T: JsonSchema>() -> serde_json::Value {
    serde_json::to_value(schemars::schema_for!(T))
        .unwrap_or_else(|_| serde_json::json!({ "type": "object" }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use schemars::JsonSchema;
    use serde::Deserialize;

    #[derive(Deserialize, JsonSchema)]
    #[allow(dead_code)] // fields are exercised via the JsonSchema derive, not read directly
    struct AddArgs {
        /// The note text.
        text: String,
        pinned: bool,
    }

    #[kiki_macros::app(id = "io.kiki.demo", version = "2.3.0")]
    struct Demo;

    #[test]
    fn app_macro_binds_artifact_identity() {
        assert_eq!(Demo::ARTIFACT_ID, "io.kiki.demo");
        assert_eq!(Demo::VERSION, "2.3.0");
    }

    // ── #[kiki::agent_tools]: methods → MCP tools ─────────────────────────────
    #[derive(Deserialize, JsonSchema)]
    struct NoteArgs {
        text: String,
    }

    struct Notes {
        count: std::sync::Mutex<u32>,
    }

    #[crate::agent_tools]
    impl Notes {
        /// Add a note and return the new count.
        async fn add(&self, args: NoteArgs) -> Result<serde_json::Value, crate::ToolError> {
            let mut c = self.count.lock().unwrap();
            *c += 1;
            Ok(serde_json::json!({ "added": args.text, "count": *c }))
        }
        /// Clear all notes.
        async fn clear(&self) -> Result<serde_json::Value, crate::ToolError> {
            *self.count.lock().unwrap() = 0;
            Ok(serde_json::json!({ "ok": true }))
        }
    }

    #[tokio::test]
    async fn agent_tools_macro_registers_methods_as_tools() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;

        let notes = std::sync::Arc::new(Notes { count: std::sync::Mutex::new(0) });
        let app = notes.register_agent_tools(crate::McpApp::new("io.kiki.notes", "1.0.0"));

        let sock = std::env::temp_dir().join(format!("kiki-agenttools-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).unwrap();
        let sp = sock.to_string_lossy().to_string();
        let task = tokio::spawn(async move { app.serve(&sp).await });

        let (stream, _) = listener.accept().await.unwrap();
        let (r, mut w) = tokio::io::split(stream);
        let mut lines = BufReader::new(r).lines();
        let init: serde_json::Value =
            serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        let tools = init["params"]["tools"].as_array().unwrap();
        assert!(tools.iter().any(|t| t["name"] == "add"), "add tool: {init}");
        assert!(tools.iter().any(|t| t["name"] == "clear"));
        // `add` has a derived schema with the `text` property.
        let add = tools.iter().find(|t| t["name"] == "add").unwrap();
        assert!(add["input_schema"]["properties"].get("text").is_some());

        w.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"0.1.0\"}}\n").await.unwrap();
        w.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":\"a\",\"method\":\"tools/call\",\"params\":{\"name\":\"add\",\"arguments\":{\"text\":\"milk\"}}}\n").await.unwrap();
        let res: serde_json::Value =
            serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        assert_eq!(res["result"]["added"], "milk");
        assert_eq!(res["result"]["count"], 1);

        w.shutdown().await.unwrap();
        let _ = task.await.unwrap();
        let _ = std::fs::remove_file(&sock);
    }

    #[test]
    fn schema_for_derives_object_with_fields() {
        let s = schema_for::<AddArgs>();
        assert_eq!(s["type"], "object");
        let props = &s["properties"];
        assert!(props.get("text").is_some(), "text field in schema: {s}");
        assert!(props.get("pinned").is_some());
        // `text` is required (no default); schemars lists it in `required`.
        let required = s["required"].as_array().unwrap();
        assert!(required.iter().any(|v| v == "text"));
    }
}
