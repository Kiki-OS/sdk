//! MCP app runtime — the on-device side of a Kiki artifact.
//!
//! A Kiki app exposes its functionality as MCP tools. This module is the
//! runtime an app uses to connect to `agentd`'s MCP host (a Unix domain socket)
//! and serve those tools. It speaks the exact newline-delimited JSON-RPC 2.0
//! protocol that `kiki-agent`'s `McpServer` expects:
//!
//! ```text
//! app → host : {"jsonrpc":"2.0","id":1,"method":"initialize",
//!               "params":{"artifactId":..,"version":..,"tools":[{name,description,input_schema}]}}
//! host → app : {"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"0.1.0"}}
//! host → app : {"jsonrpc":"2.0","id":"N","method":"tools/call","params":{"name":..,"arguments":{..}}}
//! app → host : {"jsonrpc":"2.0","id":"N","result":<value>}        // success
//!              {"jsonrpc":"2.0","id":"N","error":{"code":-32000,"message":..}} // failure
//! ```
//!
//! Apps register tools with [`McpApp::tool`] and run with [`McpApp::serve`].
//! The `#[kiki::agent_tools]` macro is sugar that generates these registrations
//! from an `impl` block; this runtime is what it targets.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use serde_json::{json, Value};
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

const PROTOCOL_VERSION: &str = "0.1.0";

pub type ToolFuture = Pin<Box<dyn Future<Output = Result<Value, String>> + Send>>;
type Handler = Arc<dyn Fn(Value) -> ToolFuture + Send + Sync>;

/// One tool the app exposes.
pub struct ToolDef {
    pub name:         String,
    pub description:  String,
    pub input_schema: Value,
    handler:          Handler,
}

#[derive(Debug, Error)]
pub enum AppError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("handshake failed: {0}")]
    Handshake(String),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
}

/// An MCP app: an artifact id/version plus a set of tools.
pub struct McpApp {
    artifact_id: String,
    version:     String,
    tools:       Vec<ToolDef>,
}

impl McpApp {
    pub fn new(artifact_id: impl Into<String>, version: impl Into<String>) -> Self {
        Self { artifact_id: artifact_id.into(), version: version.into(), tools: Vec::new() }
    }

    /// Register a tool. `handler` receives the call arguments (`arguments` object)
    /// and returns the result value or an error string.
    pub fn tool<F, Fut>(
        mut self,
        name:         impl Into<String>,
        description:  impl Into<String>,
        input_schema: Value,
        handler:      F,
    ) -> Self
    where
        F:   Fn(Value) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Value, String>> + Send + 'static,
    {
        let h: Handler = Arc::new(move |args| Box::pin(handler(args)));
        self.tools.push(ToolDef {
            name: name.into(),
            description: description.into(),
            input_schema,
            handler: h,
        });
        self
    }

    /// The tool specs as sent in the `initialize` handshake.
    fn tool_specs(&self) -> Value {
        Value::Array(self.tools.iter().map(|t| json!({
            "name":         t.name,
            "description":  t.description,
            "input_schema": t.input_schema,
        })).collect())
    }

    fn find(&self, name: &str) -> Option<&ToolDef> {
        self.tools.iter().find(|t| t.name == name)
    }

    /// Connect to `socket_path` and serve until the host closes the connection.
    pub async fn serve(self, socket_path: &str) -> Result<(), AppError> {
        let stream = UnixStream::connect(socket_path).await?;
        self.serve_stream(stream).await
    }

    /// Serve over an already-connected stream (used by tests and embedders).
    pub async fn serve_stream(self, stream: UnixStream) -> Result<(), AppError> {
        let (read_half, mut write_half) = tokio::io::split(stream);
        let mut lines = BufReader::new(read_half).lines();

        // ── Handshake: send initialize, await result. ─────────────────────────
        let init = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "artifactId": self.artifact_id,
                "version":    self.version,
                "tools":      self.tool_specs(),
            }
        });
        send_line(&mut write_half, &init).await?;

        let reply_line = lines.next_line().await?
            .ok_or_else(|| AppError::Handshake("host closed before initialize reply".into()))?;
        let reply: Value = serde_json::from_str(&reply_line)?;
        let proto = reply["result"]["protocolVersion"].as_str().unwrap_or("");
        if proto != PROTOCOL_VERSION {
            return Err(AppError::Handshake(format!(
                "protocol mismatch: host={proto} app={PROTOCOL_VERSION}"
            )));
        }

        // ── Dispatch loop: handle tools/call requests. ────────────────────────
        while let Some(line) = lines.next_line().await? {
            let msg: Value = match serde_json::from_str(&line) {
                Ok(v) => v,
                Err(_) => continue,
            };
            if msg["method"].as_str() != Some("tools/call") {
                continue;
            }
            let id   = msg["id"].clone();
            let name = msg["params"]["name"].as_str().unwrap_or("").to_string();
            let args = msg["params"]["arguments"].clone();

            let response = match self.find(&name) {
                Some(tool) => match (tool.handler)(args).await {
                    Ok(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }),
                    Err(e)     => json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32000, "message": e } }),
                },
                None => json!({
                    "jsonrpc": "2.0", "id": id,
                    "error": { "code": -32601, "message": format!("unknown tool: {name}") }
                }),
            };
            send_line(&mut write_half, &response).await?;
        }
        Ok(())
    }
}

async fn send_line<W: AsyncWriteExt + Unpin>(w: &mut W, msg: &Value) -> std::io::Result<()> {
    let mut s = msg.to_string();
    s.push('\n');
    w.write_all(s.as_bytes()).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixListener;

    /// Spin up a minimal MCP *host* (mirroring kiki-agent's McpServer protocol),
    /// run an McpApp against it, and drive a tools/call end to end.
    #[tokio::test]
    async fn app_handshake_and_tool_call() {
        let dir = std::env::temp_dir();
        let sock = dir.join(format!("kiki-app-test-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).unwrap();

        // App: a single echo tool.
        let app = McpApp::new("io.kiki.test", "1.0.0").tool(
            "echo",
            "Echo the input back",
            json!({ "type": "object", "properties": { "msg": { "type": "string" } } }),
            |args: Value| async move {
                Ok(json!({ "echoed": args["msg"] }))
            },
        );

        let sock_path = sock.to_string_lossy().to_string();
        let app_task = tokio::spawn(async move { app.serve(&sock_path).await });

        // Host side: accept, read initialize, reply, send tools/call, read result.
        let (stream, _) = listener.accept().await.unwrap();
        let (r, mut w) = tokio::io::split(stream);
        let mut lines = BufReader::new(r).lines();

        let init: Value = serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        assert_eq!(init["method"], "initialize");
        assert_eq!(init["params"]["artifactId"], "io.kiki.test");
        assert_eq!(init["params"]["tools"][0]["name"], "echo");

        w.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"0.1.0\"}}\n").await.unwrap();

        w.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":\"7\",\"method\":\"tools/call\",\"params\":{\"name\":\"echo\",\"arguments\":{\"msg\":\"hi\"}}}\n").await.unwrap();

        let result: Value = serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        assert_eq!(result["id"], "7");
        assert_eq!(result["result"]["echoed"], "hi");

        // Unknown tool → JSON-RPC error.
        w.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":\"8\",\"method\":\"tools/call\",\"params\":{\"name\":\"nope\",\"arguments\":{}}}\n").await.unwrap();
        let err: Value = serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        assert_eq!(err["id"], "8");
        assert_eq!(err["error"]["code"], -32601);

        // Send FIN so the app's read loop sees EOF and serve() returns. A plain
        // `drop(w)` is NOT enough: tokio::io::split keeps the socket open until
        // *both* halves drop, and we still hold the read half in `lines`.
        w.shutdown().await.unwrap();
        let served = app_task.await.unwrap();
        assert!(served.is_ok(), "serve() returned error: {served:?}");
        let _ = std::fs::remove_file(&sock);
    }
}
