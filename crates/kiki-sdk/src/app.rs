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
/// Protocol features this SDK build supports, advertised in the handshake so the
/// host can gate optional behavior (views = kind=view tools; activity = the
/// activity pointer). Grows additively.
const PROTOCOL_CAPABILITIES: &[&str] = &["tools", "views", "activity"];

/// Two protocol versions are compatible when they share a major version — and,
/// for 0.x (pre-1.0), also a minor, since semver treats the minor as the
/// breaking axis before 1.0. Falls back to exact-equality for unparseable input.
pub fn protocol_compatible(a: &str, b: &str) -> bool {
    fn parse(v: &str) -> Option<(u64, u64)> {
        let mut it = v.split('.');
        Some((it.next()?.parse().ok()?, it.next()?.parse().ok()?))
    }
    match (parse(a), parse(b)) {
        (Some((amaj, amin)), Some((bmaj, bmin))) => amaj == bmaj && (amaj > 0 || amin == bmin),
        _ => a == b,
    }
}

pub type ToolFuture = Pin<Box<dyn Future<Output = Result<Value, ToolError>> + Send>>;
type Handler = Arc<dyn Fn(AppCtx, Value) -> ToolFuture + Send + Sync>;

/// A structured tool error. Maps to a JSON-RPC error with a code the agent can
/// react to — distinguishing a bad request from a permission denial, a transient
/// failure (retryable), or a fatal one. The string-based handler APIs map their
/// `Err(String)` to [`ToolError::fatal`] for back-compat.
#[derive(Debug, Clone)]
pub struct ToolError {
    pub code:    i32,
    pub message: String,
}

impl ToolError {
    /// Invalid arguments / bad request (JSON-RPC invalid params).
    pub fn invalid_input(msg: impl Into<String>) -> Self {
        Self { code: -32602, message: msg.into() }
    }
    /// The app refused for a permission/capability reason.
    pub fn permission_denied(msg: impl Into<String>) -> Self {
        Self { code: -32001, message: msg.into() }
    }
    /// Temporary failure — the agent may retry.
    pub fn transient(msg: impl Into<String>) -> Self {
        Self { code: -32002, message: msg.into() }
    }
    /// Unrecoverable failure (the default for bare strings).
    pub fn fatal(msg: impl Into<String>) -> Self {
        Self { code: -32000, message: msg.into() }
    }
}

impl From<String> for ToolError {
    fn from(m: String) -> Self { Self::fatal(m) }
}
impl From<&str> for ToolError {
    fn from(m: &str) -> Self { Self::fatal(m.to_string()) }
}
impl std::fmt::Display for ToolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[{}] {}", self.code, self.message)
    }
}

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

    /// Push a one-way NOTIFICATION to the host (no reply expected). This is how an
    /// app tells the agentic OS "something changed" — a new message arrived, the
    /// active view changed, a long task finished — so the agent observes it
    /// without polling. `event` is a short name (e.g. "state_changed",
    /// "view_changed"); the host routes `notifications/<event>` to the agent.
    pub async fn notify(&self, event: &str, payload: Value) -> Result<(), String> {
        let msg = json!({
            "jsonrpc": "2.0",
            "method":  format!("notifications/{event}"),
            "params":  payload
        });
        self.out_tx.send(msg).await.map_err(|_| "agentd connection closed".to_string())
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

type StateGetter = Arc<dyn Fn() -> Option<Value> + Send + Sync>;
type StateSetter = Arc<dyn Fn(Value) + Send + Sync>;

/// An MCP app: an artifact id/version plus a set of tools.
pub struct McpApp {
    artifact_id:  String,
    version:      String,
    tools:        Vec<ToolDef>,
    /// Durable-state hooks: the host calls `state/snapshot` (get) at park/migrate
    /// and `state/restore` (set) on resume. `None` ⇒ the app has no durable state.
    durable_get:  Option<StateGetter>,
    durable_set:  Option<StateSetter>,
}

impl McpApp {
    pub fn new(artifact_id: impl Into<String>, version: impl Into<String>) -> Self {
        Self {
            artifact_id: artifact_id.into(),
            version: version.into(),
            tools: Vec::new(),
            durable_get: None,
            durable_set: None,
        }
    }

    /// Declare durable state: `get` is captured by the host at park/migrate and
    /// `set` is replayed on resume. This makes the app first-class in the session
    /// lifecycle (its state survives restart/migration with the session bundle).
    pub fn with_durable_state<G, S>(mut self, get: G, set: S) -> Self
    where
        G: Fn() -> Option<Value> + Send + Sync + 'static,
        S: Fn(Value) + Send + Sync + 'static,
    {
        self.durable_get = Some(Arc::new(get));
        self.durable_set = Some(Arc::new(set));
        self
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

    /// Register an action tool whose handler returns a structured [`ToolError`]
    /// (so the agent gets an error CODE — invalid input / permission / transient /
    /// fatal — not just a message).
    pub fn tool_fallible<F, Fut>(
        self,
        name:         impl Into<String>,
        description:  impl Into<String>,
        input_schema: Value,
        handler:      F,
    ) -> Self
    where
        F:   Fn(Value) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Value, ToolError>> + Send + 'static,
    {
        self.register_typed(ToolKind::Action, name, description, input_schema, move |_ctx, args| {
            handler(args)
        })
    }

    /// Register a tool whose handler returns `Result<Value, String>` — adapted to
    /// the canonical [`ToolError`] (fatal) internally.
    fn register<F, Fut>(
        self,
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
        self.register_typed(kind, name, description, input_schema, move |ctx, args| {
            let fut = handler(ctx, args);
            async move { fut.await.map_err(ToolError::from) }
        })
    }

    /// The canonical registration: handler returns the structured [`ToolError`].
    fn register_typed<F, Fut>(
        mut self,
        kind:         ToolKind,
        name:         impl Into<String>,
        description:  impl Into<String>,
        input_schema: Value,
        handler:      F,
    ) -> Self
    where
        F:   Fn(AppCtx, Value) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Value, ToolError>> + Send + 'static,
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

        // ── Handshake: send initialize (advertising our protocol version +
        // capabilities), await result, negotiate compatibility. ───────────────
        let init = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "artifactId":      self.artifact_id,
                "version":         self.version,
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities":    PROTOCOL_CAPABILITIES,
                "tools":           self.tool_specs(),
            }
        });
        send_line(&mut write_half, &init).await?;

        let reply_line = lines.next_line().await?
            .ok_or_else(|| AppError::Handshake("host closed before initialize reply".into()))?;
        let reply: Value = serde_json::from_str(&reply_line)?;
        if let Some(err) = reply.get("error") {
            return Err(AppError::Handshake(format!(
                "host rejected initialize: {}",
                err["message"].as_str().unwrap_or("unknown")
            )));
        }
        // Default to 0.1.0 for hosts that don't echo a protocolVersion (legacy).
        let proto = reply["result"]["protocolVersion"].as_str().unwrap_or("0.1.0");
        if !protocol_compatible(proto, PROTOCOL_VERSION) {
            return Err(AppError::Handshake(format!(
                "protocol incompatible: host={proto} app={PROTOCOL_VERSION}"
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

        let durable_get = self.durable_get.clone();
        let durable_set = self.durable_set.clone();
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

            // Durable-state lifecycle requests from the host (park/resume).
            match msg["method"].as_str() {
                Some("state/snapshot") => {
                    let state = durable_get.as_ref().and_then(|g| g()).unwrap_or(Value::Null);
                    let resp = json!({ "jsonrpc": "2.0", "id": msg["id"], "result": state });
                    let _ = out_tx.send(resp).await;
                    continue;
                }
                Some("state/restore") => {
                    if let Some(set) = &durable_set {
                        set(msg["params"].clone());
                    }
                    let resp = json!({ "jsonrpc": "2.0", "id": msg["id"], "result": { "ok": true } });
                    let _ = out_tx.send(resp).await;
                    continue;
                }
                Some("tools/call") => {}
                _ => continue,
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
                    Err(e)     => json!({ "jsonrpc": "2.0", "id": id, "error": { "code": e.code, "message": e.message } }),
                };
                let _ = out_tx2.send(resp).await;
            });
        }

        drop(out_tx);
        let _ = writer.await;
        Ok(())
    }
}

// ─── Trait-based app contract (the opinionated path) ──────────────────────────
//
// The builder above is the low-level escape hatch. The traits below IMPOSE the
// app↔agentic-OS contract: identity + capabilities + per-activity VIEWS. An app
// exposes one named view per activity (inbox/compose/settings) rather than one
// monolithic state snapshot, and reports which activity is current — so the agent
// reads the slice it cares about, or follows focus.

use kiki_schema::CapabilitySet;

/// A read-only VIEW of an app's state — the agent-first perception unit. Each
/// view is a named activity with a typed state shape; the agent reads the view
/// it needs. Implementations hold a handle (e.g. `Arc<Mutex<_>>`) to live state
/// so [`View::state`] reflects the current value on every call.
pub trait View: Send + Sync {
    /// Stable, namespaced id, e.g. `"notes.inbox"`.
    fn id(&self) -> String;
    /// What this view shows (surfaced to the agent).
    fn description(&self) -> String {
        String::new()
    }
    /// JSON schema of the value [`View::state`] returns.
    fn schema(&self) -> Value {
        json!({ "type": "object" })
    }
    /// The view's current state, as data.
    fn state(&self) -> Value;
}

/// The app↔agentic-OS contract: identity, capabilities, the current activity,
/// and the per-activity views the agent can perceive. Implement this for the
/// opinionated path, or use [`McpApp`]'s builder methods directly.
pub trait App: Send + Sync {
    fn id(&self) -> String;
    fn version(&self) -> String {
        "0.1.0".to_string()
    }
    /// Capabilities the app needs (declared; enforced by host policy).
    fn capabilities(&self) -> CapabilitySet {
        CapabilitySet::default()
    }
    /// The id of the view the user/agent is currently focused on, if any.
    fn current_view(&self) -> Option<String> {
        None
    }
    /// The views this app exposes (one per activity).
    fn views(&self) -> Vec<Arc<dyn View>> {
        Vec::new()
    }

    /// Capture the app's DURABLE state as a serializable blob, for the host to
    /// persist with the session bundle (park/migrate). `None` = no durable state.
    /// Uses interior mutability (the app holds e.g. `Arc<Mutex<State>>`).
    fn snapshot_state(&self) -> Option<Value> {
        None
    }

    /// Restore durable state previously captured by [`App::snapshot_state`], on
    /// session resume. Default: no-op.
    fn restore_state(&self, _state: Value) {}
}

impl McpApp {
    /// Register a [`View`] as a read-only `kind=view` tool.
    pub fn add_view(self, view: Arc<dyn View>) -> Self {
        let (id, desc, schema) = (view.id(), view.description(), view.schema());
        let v = view.clone();
        self.register(ToolKind::View, id, desc, schema, move |_ctx, _args| {
            let v = v.clone();
            async move { Ok(v.state()) }
        })
    }

    /// Build an [`McpApp`] from an [`App`]: registers each view as a `kind=view`
    /// tool plus an `<id>.activity` view reporting the CURRENT activity + the
    /// available views (so the agent can follow focus instead of reading a
    /// monolithic snapshot). The builder methods remain available to add actions.
    pub fn from_app(app: Arc<dyn App>) -> Self {
        let mut m = McpApp::new(app.id(), app.version());
        let views = app.views();
        let view_ids: Vec<String> = views.iter().map(|v| v.id()).collect();
        for view in views {
            m = m.add_view(view);
        }
        // Wire durable state so the host can park/restore this app with the session.
        {
            let getter = app.clone();
            let setter = app.clone();
            m = m.with_durable_state(
                move || getter.snapshot_state(),
                move |v| setter.restore_state(v),
            );
        }
        let activity_id = format!("{}.activity", app.id());
        let app2 = app.clone();
        let ids = view_ids;
        m.register(
            ToolKind::View,
            activity_id,
            "The app's current activity + the list of available views".to_string(),
            json!({
                "type": "object",
                "properties": {
                    "current": { "type": ["string", "null"] },
                    "views":   { "type": "array", "items": { "type": "string" } }
                }
            }),
            move |_ctx, _args| {
                let (app2, ids) = (app2.clone(), ids.clone());
                async move { Ok(json!({ "current": app2.current_view(), "views": ids })) }
            },
        )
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

    /// A `tool_fallible` handler returns a structured ToolError → the JSON-RPC
    /// error carries the matching code (here invalid_input = -32602).
    #[tokio::test]
    async fn typed_tool_error_carries_code() {
        let dir = std::env::temp_dir();
        let sock = dir.join(format!("kiki-app-err-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).unwrap();

        let app = McpApp::new("io.kiki.test", "1.0.0").tool_fallible(
            "validate",
            "Rejects bad input with a typed error",
            json!({ "type": "object" }),
            |_args: Value| async move { Err(ToolError::invalid_input("missing field `x`")) },
        );
        let sock_path = sock.to_string_lossy().to_string();
        let task = tokio::spawn(async move { app.serve(&sock_path).await });

        let (stream, _) = listener.accept().await.unwrap();
        let (r, mut w) = tokio::io::split(stream);
        let mut lines = BufReader::new(r).lines();
        let _init = lines.next_line().await.unwrap().unwrap();
        w.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"0.1.0\"}}\n").await.unwrap();
        w.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":\"e\",\"method\":\"tools/call\",\"params\":{\"name\":\"validate\",\"arguments\":{}}}\n").await.unwrap();
        let resp: Value = serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        assert_eq!(resp["error"]["code"], -32602);
        assert!(resp["error"]["message"].as_str().unwrap().contains("missing field"));

        w.shutdown().await.unwrap();
        let _ = task.await.unwrap();
        let _ = std::fs::remove_file(&sock);
    }

    #[test]
    fn protocol_compatible_is_semver_aware() {
        // Same 0.x minor = compatible; differing minor = breaking pre-1.0.
        assert!(protocol_compatible("0.1.0", "0.1.0"));
        assert!(protocol_compatible("0.1.5", "0.1.0")); // patch differs, OK
        assert!(!protocol_compatible("0.2.0", "0.1.0")); // minor breaks pre-1.0
        // Post-1.0: same major compatible regardless of minor.
        assert!(protocol_compatible("1.3.0", "1.1.0"));
        assert!(!protocol_compatible("2.0.0", "1.0.0"));
    }

    /// The trait-based contract: an `App` with two activity views + a current
    /// activity. `McpApp::from_app` exposes each view (kind=view) plus an
    /// `<id>.activity` pointer — per-activity state, not a monolithic snapshot.
    #[tokio::test]
    async fn app_trait_exposes_per_activity_views() {
        use std::sync::Mutex;

        struct Inbox(Arc<Mutex<Vec<String>>>);
        impl View for Inbox {
            fn id(&self) -> String { "mail.inbox".into() }
            fn state(&self) -> Value { json!({ "unread": self.0.lock().unwrap().len() }) }
        }
        struct Compose(Arc<Mutex<String>>);
        impl View for Compose {
            fn id(&self) -> String { "mail.compose".into() }
            fn state(&self) -> Value { json!({ "draft": *self.0.lock().unwrap() }) }
        }
        struct Mail {
            inbox:   Arc<Mutex<Vec<String>>>,
            draft:   Arc<Mutex<String>>,
            current: String,
        }
        impl App for Mail {
            fn id(&self) -> String { "io.kiki.mail".into() }
            fn current_view(&self) -> Option<String> { Some(self.current.clone()) }
            fn views(&self) -> Vec<Arc<dyn View>> {
                vec![
                    Arc::new(Inbox(self.inbox.clone())),
                    Arc::new(Compose(self.draft.clone())),
                ]
            }
        }

        let app = Arc::new(Mail {
            inbox:   Arc::new(Mutex::new(vec!["a".into(), "b".into()])),
            draft:   Arc::new(Mutex::new("hi".into())),
            current: "mail.compose".into(),
        });
        let mcp = McpApp::from_app(app);

        let dir = std::env::temp_dir();
        let sock = dir.join(format!("kiki-app-trait-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).unwrap();
        let sock_path = sock.to_string_lossy().to_string();
        let task = tokio::spawn(async move { mcp.serve(&sock_path).await });

        let (stream, _) = listener.accept().await.unwrap();
        let (r, mut w) = tokio::io::split(stream);
        let mut lines = BufReader::new(r).lines();

        let init: Value = serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        let tools = init["params"]["tools"].as_array().unwrap();
        // Two activity views + the activity pointer, all kind=view.
        assert!(tools.iter().any(|t| t["name"] == "mail.inbox" && t["kind"] == "view"));
        assert!(tools.iter().any(|t| t["name"] == "mail.compose" && t["kind"] == "view"));
        assert!(tools.iter().any(|t| t["name"] == "io.kiki.mail.activity" && t["kind"] == "view"));

        w.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"0.1.0\"}}\n").await.unwrap();
        // Read one view's state.
        w.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":\"a\",\"method\":\"tools/call\",\"params\":{\"name\":\"mail.inbox\",\"arguments\":{}}}\n").await.unwrap();
        let r1: Value = serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        assert_eq!(r1["result"]["unread"], 2);
        // Read the current activity pointer.
        w.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":\"b\",\"method\":\"tools/call\",\"params\":{\"name\":\"io.kiki.mail.activity\",\"arguments\":{}}}\n").await.unwrap();
        let r2: Value = serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        assert_eq!(r2["result"]["current"], "mail.compose");
        assert_eq!(r2["result"]["views"].as_array().unwrap().len(), 2);

        w.shutdown().await.unwrap();
        assert!(task.await.unwrap().is_ok());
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

    /// Durable state: the host requests `state/snapshot`, gets the app's blob;
    /// later `state/restore` replays it. This is how an app survives park/resume.
    #[tokio::test]
    async fn durable_state_snapshot_and_restore() {
        use std::sync::Mutex;

        let dir = std::env::temp_dir();
        let sock = dir.join(format!("kiki-app-durable-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).unwrap();

        let store = Arc::new(Mutex::new(json!({ "count": 7 })));
        let g = store.clone();
        let s = store.clone();
        let app = McpApp::new("io.kiki.counter", "1.0.0")
            .with_durable_state(move || Some(g.lock().unwrap().clone()), move |v| *s.lock().unwrap() = v);
        let sock_path = sock.to_string_lossy().to_string();
        let task = tokio::spawn(async move { app.serve(&sock_path).await });

        let (stream, _) = listener.accept().await.unwrap();
        let (r, mut w) = tokio::io::split(stream);
        let mut lines = BufReader::new(r).lines();
        let _init = lines.next_line().await.unwrap().unwrap();
        w.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"0.1.0\"}}\n").await.unwrap();

        // Park: snapshot the app's durable state.
        w.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":\"s\",\"method\":\"state/snapshot\"}\n").await.unwrap();
        let snap: Value = serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        assert_eq!(snap["result"]["count"], 7);

        // Resume: restore a different state.
        w.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":\"r\",\"method\":\"state/restore\",\"params\":{\"count\":42}}\n").await.unwrap();
        let restored: Value = serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        assert_eq!(restored["result"]["ok"], true);
        assert_eq!(store.lock().unwrap()["count"], 42);

        w.shutdown().await.unwrap();
        let _ = task.await.unwrap();
        let _ = std::fs::remove_file(&sock);
    }

    /// An app pushes a one-way `notifications/<event>` (no id) via AppCtx::notify;
    /// the host receives it without replying. This is the 24/7-observer channel.
    #[tokio::test]
    async fn app_pushes_notification() {
        let dir = std::env::temp_dir();
        let sock = dir.join(format!("kiki-app-notify-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).unwrap();

        let app = McpApp::new("io.kiki.mail", "1.0.0").tool_ctx(
            "watch",
            "Emit a notification",
            json!({ "type": "object" }),
            |ctx: AppCtx, _args: Value| async move {
                ctx.notify("state_changed", json!({ "unread": 3 })).await?;
                Ok(json!({ "ok": true }))
            },
        );
        let sock_path = sock.to_string_lossy().to_string();
        let task = tokio::spawn(async move { app.serve(&sock_path).await });

        let (stream, _) = listener.accept().await.unwrap();
        let (r, mut w) = tokio::io::split(stream);
        let mut lines = BufReader::new(r).lines();
        let _init = lines.next_line().await.unwrap().unwrap();
        w.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"0.1.0\"}}\n").await.unwrap();
        w.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":\"w\",\"method\":\"tools/call\",\"params\":{\"name\":\"watch\",\"arguments\":{}}}\n").await.unwrap();

        // The notification (no id) arrives; order vs the tool result isn't
        // guaranteed, so scan the next two lines for it.
        let mut saw_notification = false;
        for _ in 0..2 {
            let v: Value = serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
            if v["method"] == "notifications/state_changed" {
                assert_eq!(v["params"]["unread"], 3);
                assert!(v["id"].is_null(), "notifications carry no id");
                saw_notification = true;
            }
        }
        assert!(saw_notification, "expected a notifications/state_changed message");

        w.shutdown().await.unwrap();
        let _ = task.await.unwrap();
        let _ = std::fs::remove_file(&sock);
    }
}
