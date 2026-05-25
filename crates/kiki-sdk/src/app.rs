//! MCP app runtime — the on-device side of a Kiki artifact.
//!
//! A Kiki app exposes its functionality as MCP tools and connects to `agentd`'s
//! MCP host (a Unix domain socket), speaking newline-delimited JSON-RPC 2.0:
//!
//! ```text
//! app → host : {"jsonrpc":"2.0","id":1,"method":"initialize",
//!               "params":{"artifactId":..,"version":..,"tools":[{name,description,input_schema}]}}
//! host → app : {"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"0.1.0"}}
//! host → app : {"jsonrpc":"2.0","id":"N","method":"tools/call","params":{"name":..,"arguments":{..}}}
//! app → host : {"jsonrpc":"2.0","id":"N","result":<value>}                       // tool result
//! app → host : {"jsonrpc":"2.0","id":"cM","method":"net.fetch","params":{..}}    // brokered egress
//! host → app : {"jsonrpc":"2.0","id":"cM","result":{status,headers,body}}        // fetch response
//! ```
//!
//! Apps never open sockets directly — they reach the network through the
//! brokered `net.fetch` exposed on [`AppCtx`], which agentd routes through its
//! egress broker (host allowlist + credential injection + audit). Register tools
//! with [`McpApp::tool`] (no network) or [`McpApp::tool_ctx`] (gets an
//! [`AppCtx`]), and run with [`McpApp::serve`].

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::sync::{mpsc, oneshot};

const PROTOCOL_VERSION: &str = "0.1.0";
const CHANNEL_CAP: usize = 64;

pub type ToolFuture = Pin<Box<dyn Future<Output = Result<Value, String>> + Send>>;
type Handler = Arc<dyn Fn(AppCtx, Value) -> ToolFuture + Send + Sync>;

/// A brokered HTTP request an app issues via [`AppCtx::fetch`].
#[derive(Debug, Clone, Serialize)]
pub struct FetchRequest {
    pub method:  String,
    pub url:     String,
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body:    Option<String>,
}

impl FetchRequest {
    pub fn get(url: impl Into<String>) -> Self {
        Self { method: "GET".into(), url: url.into(), headers: vec![], body: None }
    }
}

/// The brokered response handed back to the app.
#[derive(Debug, Clone, Deserialize)]
pub struct FetchResponse {
    pub status:  u16,
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    #[serde(default)]
    pub body:    String,
}

/// Per-call context handed to `tool_ctx` handlers: the app's gateway to brokered
/// services (today, `net.fetch`). Cheap to clone.
#[derive(Clone)]
pub struct AppCtx {
    out_tx:  mpsc::Sender<Value>,
    pending: Arc<Mutex<HashMap<String, oneshot::Sender<Value>>>>,
    next_id: Arc<AtomicU64>,
}

impl AppCtx {
    /// Issue a brokered HTTP request through agentd's egress broker. The host
    /// authorizes it against this app's egress allowlist and injects any
    /// configured credentials — the app never handles them.
    pub async fn fetch(&self, req: FetchRequest) -> Result<FetchResponse, String> {
        let id = format!("c{}", self.next_id.fetch_add(1, Ordering::Relaxed));
        let (tx, rx) = oneshot::channel();
        self.pending.lock().unwrap().insert(id.clone(), tx);
        let params = serde_json::to_value(&req).map_err(|e| e.to_string())?;
        let msg = json!({ "jsonrpc": "2.0", "id": id, "method": "net.fetch", "params": params });
        self.out_tx.send(msg).await.map_err(|_| "agentd connection closed".to_string())?;
        let reply = rx.await.map_err(|_| "no response from agentd".to_string())?;
        if !reply["error"].is_null() {
            return Err(reply["error"]["message"].as_str().unwrap_or("net.fetch failed").to_string());
        }
        serde_json::from_value(reply["result"].clone()).map_err(|e| e.to_string())
    }
}

/// Whether a registered capability mutates/performs work or is a read-only view
/// of the app's state. The agent-first perception model: a `View` is how an app
/// exposes its structured STATE (view-model) to the agent — the agent reads it to
/// perceive the app's internals, distinct from `Action`s that change things.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ToolKind {
    /// Mutates state or performs work (the default).
    #[default]
    Action,
    /// Read-only view of the app's current structured state.
    View,
}

/// One tool (or view) the app exposes.
pub struct ToolDef {
    pub name:         String,
    pub description:  String,
    pub input_schema: Value,
    pub kind:         ToolKind,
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

    /// Register a tool whose handler needs no network. `handler` receives the
    /// call arguments and returns the result value or an error string.
    pub fn tool<F, Fut>(
        self,
        name:         impl Into<String>,
        description:  impl Into<String>,
        input_schema: Value,
        handler:      F,
    ) -> Self
    where
        F:   Fn(Value) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Value, String>> + Send + 'static,
    {
        // Adapt to the ctx-taking handler, ignoring the context.
        self.tool_ctx(name, description, input_schema, move |_ctx, args| handler(args))
    }

    /// Register a tool whose handler gets an [`AppCtx`] (for brokered `net.fetch`).
    pub fn tool_ctx<F, Fut>(
        self,
        name:         impl Into<String>,
        description:  impl Into<String>,
        input_schema: Value,
        handler:      F,
    ) -> Self
    where
        F:   Fn(AppCtx, Value) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Value, String>> + Send + 'static,
    {
        self.register(ToolKind::Action, name, description, input_schema, handler)
    }

    /// Register a read-only **view** of the app's structured state — the
    /// agent-first perception channel. The agent calls it (like a tool) to read
    /// the app's current state/view-model as data, without mutating anything.
    /// `state_schema` describes the shape of the returned state.
    pub fn view<F, Fut>(
        self,
        name:         impl Into<String>,
        description:  impl Into<String>,
        state_schema: Value,
        handler:      F,
    ) -> Self
    where
        F:   Fn(Value) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Value, String>> + Send + 'static,
    {
        self.register(ToolKind::View, name, description, state_schema, move |_ctx, args| handler(args))
    }

    fn register<F, Fut>(
        mut self,
        kind:         ToolKind,
        name:         impl Into<String>,
        description:  impl Into<String>,
        input_schema: Value,
        handler:      F,
    ) -> Self
    where
        F:   Fn(AppCtx, Value) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Value, String>> + Send + 'static,
    {
        let h: Handler = Arc::new(move |ctx, args| Box::pin(handler(ctx, args)));
        self.tools.push(ToolDef {
            name: name.into(),
            description: description.into(),
            input_schema,
            kind,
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
            "kind":         t.kind,
        })).collect())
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

        // ── Writer task: owns write_half; serializes all outbound messages
        // (tool results + app-initiated net.fetch requests). ──────────────────
        let (out_tx, mut out_rx) = mpsc::channel::<Value>(CHANNEL_CAP);
        let writer = tokio::spawn(async move {
            while let Some(msg) = out_rx.recv().await {
                if send_line(&mut write_half, &msg).await.is_err() {
                    break;
                }
            }
        });

        let handlers: Arc<HashMap<String, Handler>> = Arc::new(
            self.tools.into_iter().map(|t| (t.name, t.handler)).collect(),
        );
        let pending: Arc<Mutex<HashMap<String, oneshot::Sender<Value>>>> = Arc::default();
        let next_id = Arc::new(AtomicU64::new(1));

        // ── Dispatch loop ─────────────────────────────────────────────────────
        while let Some(line) = lines.next_line().await? {
            let msg: Value = match serde_json::from_str(&line) {
                Ok(v) => v,
                Err(_) => continue,
            };

            // A response to an app-initiated request (net.fetch) — no `method`.
            if msg["method"].is_null() {
                if let Some(id) = msg["id"].as_str() {
                    if let Some(tx) = pending.lock().unwrap().remove(id) {
                        let _ = tx.send(msg);
                    }
                }
                continue;
            }

            if msg["method"].as_str() != Some("tools/call") {
                continue;
            }
            let id   = msg["id"].clone();
            let name = msg["params"]["name"].as_str().unwrap_or("").to_string();
            let args = msg["params"]["arguments"].clone();

            let Some(handler) = handlers.get(&name).cloned() else {
                let resp = json!({
                    "jsonrpc": "2.0", "id": id,
                    "error": { "code": -32601, "message": format!("unknown tool: {name}") }
                });
                let _ = out_tx.send(resp).await;
                continue;
            };

            // Run the handler concurrently so a handler awaiting net.fetch doesn't
            // block the read loop from delivering that fetch's response.
            let ctx = AppCtx { out_tx: out_tx.clone(), pending: pending.clone(), next_id: next_id.clone() };
            let out_tx2 = out_tx.clone();
            tokio::spawn(async move {
                let resp = match handler(ctx, args).await {
                    Ok(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }),
                    Err(e)     => json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32000, "message": e } }),
                };
                let _ = out_tx2.send(resp).await;
            });
        }

        drop(out_tx);
        let _ = writer.await;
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

        let app = McpApp::new("io.kiki.test", "1.0.0").tool(
            "echo",
            "Echo the input back",
            json!({ "type": "object", "properties": { "msg": { "type": "string" } } }),
            |args: Value| async move { Ok(json!({ "echoed": args["msg"] })) },
        );

        let sock_path = sock.to_string_lossy().to_string();
        let app_task = tokio::spawn(async move { app.serve(&sock_path).await });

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

        w.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":\"8\",\"method\":\"tools/call\",\"params\":{\"name\":\"nope\",\"arguments\":{}}}\n").await.unwrap();
        let err: Value = serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        assert_eq!(err["id"], "8");
        assert_eq!(err["error"]["code"], -32601);

        w.shutdown().await.unwrap();
        let served = app_task.await.unwrap();
        assert!(served.is_ok(), "serve() returned error: {served:?}");
        let _ = std::fs::remove_file(&sock);
    }

    /// A `view` is advertised with `kind:"view"` in the handshake and, when
    /// called, returns the app's current structured state (the agent-first
    /// perception channel). An `action` tool defaults to `kind:"action"`.
    #[tokio::test]
    async fn view_exposes_structured_state() {
        let dir = std::env::temp_dir();
        let sock = dir.join(format!("kiki-app-view-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).unwrap();

        let app = McpApp::new("io.kiki.notes", "1.0.0")
            .tool(
                "notes.add",
                "Add a note",
                json!({ "type": "object", "properties": { "text": { "type": "string" } } }),
                |_args: Value| async move { Ok(json!({ "ok": true })) },
            )
            .view(
                "notes.state",
                "The current notes view-model",
                json!({ "type": "object", "properties": { "notes": { "type": "array" } } }),
                |_args: Value| async move {
                    Ok(json!({ "notes": ["buy milk", "ship F3"], "selected": 1 }))
                },
            );

        let sock_path = sock.to_string_lossy().to_string();
        let app_task = tokio::spawn(async move { app.serve(&sock_path).await });

        let (stream, _) = listener.accept().await.unwrap();
        let (r, mut w) = tokio::io::split(stream);
        let mut lines = BufReader::new(r).lines();

        let init: Value = serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        let tools = init["params"]["tools"].as_array().unwrap();
        let action = tools.iter().find(|t| t["name"] == "notes.add").unwrap();
        let view = tools.iter().find(|t| t["name"] == "notes.state").unwrap();
        assert_eq!(action["kind"], "action", "tools default to action");
        assert_eq!(view["kind"], "view", "views are tagged kind=view");

        w.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"0.1.0\"}}\n").await.unwrap();
        // The agent reads the app's state by calling the view like any tool.
        w.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":\"5\",\"method\":\"tools/call\",\"params\":{\"name\":\"notes.state\",\"arguments\":{}}}\n").await.unwrap();

        let result: Value = serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        assert_eq!(result["id"], "5");
        assert_eq!(result["result"]["selected"], 1);
        assert_eq!(result["result"]["notes"][1], "ship F3");

        w.shutdown().await.unwrap();
        assert!(app_task.await.unwrap().is_ok());
        let _ = std::fs::remove_file(&sock);
    }

    /// A `tool_ctx` handler issues a `net.fetch`; the host replies; the handler
    /// returns the brokered body. Exercises the outbound-request path.
    #[tokio::test]
    async fn tool_ctx_can_net_fetch() {
        let dir = std::env::temp_dir();
        let sock = dir.join(format!("kiki-app-netfetch-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).unwrap();

        let app = McpApp::new("io.kiki.test", "1.0.0").tool_ctx(
            "grab",
            "Fetch a URL via the broker",
            json!({ "type": "object" }),
            |ctx: AppCtx, _args: Value| async move {
                let resp = ctx.fetch(FetchRequest::get("https://api.test/v")).await?;
                Ok(json!({ "status": resp.status, "body": resp.body }))
            },
        );

        let sock_path = sock.to_string_lossy().to_string();
        let app_task = tokio::spawn(async move { app.serve(&sock_path).await });

        let (stream, _) = listener.accept().await.unwrap();
        let (r, mut w) = tokio::io::split(stream);
        let mut lines = BufReader::new(r).lines();

        // initialize
        let _init = lines.next_line().await.unwrap().unwrap();
        w.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"0.1.0\"}}\n").await.unwrap();

        // Call the tool; the app should emit a net.fetch request.
        w.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":\"9\",\"method\":\"tools/call\",\"params\":{\"name\":\"grab\",\"arguments\":{}}}\n").await.unwrap();

        // Expect the app's net.fetch request, reply with a result.
        let fetch_req: Value = serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        assert_eq!(fetch_req["method"], "net.fetch");
        assert_eq!(fetch_req["params"]["url"], "https://api.test/v");
        let fetch_id = fetch_req["id"].as_str().unwrap();
        let reply = json!({
            "jsonrpc": "2.0", "id": fetch_id,
            "result": { "status": 200, "headers": [], "body": "pong" }
        });
        w.write_all(format!("{reply}\n").as_bytes()).await.unwrap();

        // Now the tool result should arrive.
        let tool_result: Value = serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        assert_eq!(tool_result["id"], "9");
        assert_eq!(tool_result["result"]["status"], 200);
        assert_eq!(tool_result["result"]["body"], "pong");

        w.shutdown().await.unwrap();
        let _ = app_task.await.unwrap();
        let _ = std::fs::remove_file(&sock);
    }
}
