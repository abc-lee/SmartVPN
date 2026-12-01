use axum::extract::rejection::JsonRejection;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Request, State};
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, HOST, ORIGIN};
use axum::http::{Method, StatusCode, Uri};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::Value;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[allow(dead_code)] // referenced by the generated table only when ui-dist is absent
const PLACEHOLDER_HTML: &str = "<!doctype html><html><body style=\"font:14px system-ui;padding:24px\">\
<div id=\"root\"></div>\
<p>UI 尚未构建：在 <code>ui/</code> 下执行 <code>npm install &amp;&amp; npm run build</code> 后重新编译。</p>\
</body></html>";

include!(concat!(env!("OUT_DIR"), "/assets.rs"));

fn asset(path: &str) -> Option<&'static [u8]> {
    ASSETS
        .iter()
        .find(|(p, _)| *p == path)
        .map(|(_, bytes)| *bytes)
}

pub trait Dashboard: Send + Sync {
    /// Each method takes its own snapshot; they are NOT atomic with respect to
    /// one another. Consumers must not assume `state_json().nodes` matches
    /// `nodes_json()` at the same instant.
    fn state_json(&self) -> Value;
    fn nodes_json(&self) -> Value;

    /// Counters and the recent judged connections.
    fn runtime_json(&self) -> Value {
        Value::Null
    }

    /// Read-only smart-routing card: whether the feature is on, which group a
    /// tunnel decision names, the domains and their states, and hit buckets.
    fn smart_json(&self) -> Value {
        Value::Null
    }

    /// The one exit-bar view: a ranked snapshot per group. The panel renders
    /// `rows` verbatim and highlights `selected`; it never sorts or guesses.
    fn selection_json(&self) -> Value {
        Value::Null
    }

    /// Resolves a probe request's `group` (index or id) to the group's current
    /// members. `None` means the group does not exist.
    fn resolve_group(&self, _group: &Value) -> Option<Vec<String>> {
        None
    }

    /// Measures the nodes right now. Blocking work: the caller runs it off the
    /// async reactor. Returns `{rows, stale, revision, selection}`.
    /// `names` wins when non-empty (explicit measurement may include parked
    /// nodes), otherwise `only` filters the routine round, which skips parked.
    fn probe_filtered(&self, _names: &[String], _only: &[String], _force: bool) -> Value {
        sv_net::select::probe_result(false)
    }

    /// The panel saved `nodegroups.json`; reload it now instead of waiting for
    /// the file watcher.
    fn nodegroups_changed(&self) {}
    /// Asks the host to shut down cleanly (remove routes/adapter, then exit).
    fn request_quit(&self) -> Value {
        serde_json::json!({ "ok": false, "error": "quit not supported by this host" })
    }

    /// Asks the host to fetch the subscription. The host owns the throttle and
    /// the network call; nothing is fetched unless this is called.
    fn request_refresh_json(&self) -> Value {
        serde_json::json!({ "ok": false, "error": "refresh not supported by this host" })
    }

    /// What the panel shows next to the button. Returns a masked address: the
    /// raw one holds the account token.
    fn subscription_json(&self) -> Value {
        Value::Null
    }

    /// Stores a new subscription address (validated by the host).
    fn set_subscription_url(&self, _text: &str) -> Value {
        serde_json::json!({ "ok": false, "error": "not supported by this host" })
    }

    fn connections_json(&self) -> Value;

    /// Applies a policy: optionally writes `text` first, then loads the file and
    /// hands the pipeline to the forwarder. This is the one call an agent needs
    /// after it edits the config, and what the panel's 启动 button sends.
    fn reload_json(&self, _text: Option<&str>) -> Value {
        serde_json::json!({ "ok": false, "error": "reload not supported by this host" })
    }
}

pub struct ControlConfig {
    pub token: String,
    /// 0 lets the OS pick a free port.
    pub port: u16,
    pub idle: Duration,
}

pub struct ControlHandle {
    pub addr: SocketAddr,
    pub join: std::thread::JoinHandle<()>,
    stop: tokio::sync::oneshot::Sender<()>,
    done: std::sync::mpsc::Receiver<()>,
}

impl ControlHandle {
    /// Ask the control host to shut down; the thread exits and its memory is
    /// returned to the OS.
    pub fn shutdown(self) {
        let _ = self.stop.send(());
        let _ = self.join.join();
    }

    /// Non-blocking: has the host already stopped on its own? A disconnected
    /// channel means the thread is gone (normally or by panic), which counts as
    /// stopped — otherwise a panic would leave the caller polling forever.
    pub fn try_done(&self) -> bool {
        !matches!(
            self.done.try_recv(),
            Err(std::sync::mpsc::TryRecvError::Empty)
        )
    }

    /// Blocks until the host stops on its own (idle timeout or internal stop),
    /// then joins. Used so the process exits when nobody is looking.
    pub fn wait_stopped(self) {
        let _ = self.done.recv();
        let _ = self.join.join();
    }
}

pub struct ControlHost;

impl ControlHost {
    pub fn start(cfg: ControlConfig, dash: Arc<dyn Dashboard>) -> std::io::Result<ControlHandle> {
        let listener = std::net::TcpListener::bind(("127.0.0.1", cfg.port))?;
        let addr = listener.local_addr()?;
        listener.set_nonblocking(true)?;

        let ctx = Arc::new(Ctx {
            token: cfg.token,
            host: format!("127.0.0.1:{}", addr.port()),
            origin: format!("http://127.0.0.1:{}", addr.port()),
            idle: cfg.idle,
            start: Instant::now(),
            last: AtomicU64::new(0),
            dash,
        });

        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        let thread_ctx = ctx.clone();

        let join = std::thread::Builder::new()
            .name("sv-control".into())
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(_) => return,
                };
                rt.block_on(async move {
                    let listener = match tokio::net::TcpListener::from_std(listener) {
                        Ok(l) => l,
                        Err(_) => return,
                    };
                    let app = Router::new()
                        .route("/api/state", get(state))
                        .route("/api/nodes", get(nodes))
                        .route("/api/selection", get(selection))
                        .route("/api/connections", get(connections))
                        .route("/api/events", get(ws_events))
                        .route("/api/policy", get(policy_get).put(policy_put))
                        .route("/api/activate", axum::routing::post(activate))
                        .route(
                            "/api/groups",
                            axum::routing::post(group_create).delete(group_delete),
                        )
                        .route(
                            "/api/policy/activate",
                            axum::routing::post(policy_activate_retired),
                        )
                        .route("/api/reload", axum::routing::post(reload))
                        .route("/api/nodegroups", get(nodegroups_get).put(nodegroups_put))
                        .route("/api/probe", axum::routing::post(probe_now))
                        .route("/api/quit", axum::routing::post(quit))
                        .route(
                            "/api/subscription",
                            get(subscription).put(subscription_put),
                        )
                        .route(
                            "/api/subscription/refresh",
                            axum::routing::post(subscription_refresh),
                        )
                        .route(
                            "/api/tick",
                            get(tick_list).post(tick_post).delete(tick_delete),
                        )
                        .route("/api/runtime", get(runtime))
                        .route("/api/smart", get(smart).put(smart_put))
                        .route("/api/smart/test", axum::routing::post(smart_test))
                        .route(
                            "/api/smart/packet-test",
                            axum::routing::post(smart_packet_test),
                        )
                        .fallback(static_asset)
                        .layer(middleware::from_fn_with_state(
                            thread_ctx.clone(),
                            guard,
                        ))
                        .with_state(thread_ctx.clone());

                    let idle_ctx = thread_ctx.clone();
                    let shutdown = async move {
                        tokio::select! {
                            _ = stop_rx => {}
                            _ = idle_watch(idle_ctx) => {}
                        }
                    };

                    let _ = axum::serve(listener, app)
                        .with_graceful_shutdown(shutdown)
                        .await;
                });
                // Dropping the runtime here ends the thread and releases its heap.
                let _ = done_tx.send(());
            })?;

        Ok(ControlHandle { addr, join, stop: stop_tx, done: done_rx })
    }
}

struct Ctx {
    token: String,
    host: String,
    origin: String,
    idle: Duration,
    start: Instant,
    last: AtomicU64,
    dash: Arc<dyn Dashboard>,
}

enum Check {
    Ok,
    Unauthorized,
    Forbidden,
}

impl Ctx {
    fn touch(&self) {
        self.last
            .store(self.start.elapsed().as_millis() as u64, Ordering::Relaxed);
    }

    fn idle_for(&self) -> Duration {
        let last = self.last.load(Ordering::Relaxed);
        let now = self.start.elapsed().as_millis() as u64;
        Duration::from_millis(now.saturating_sub(last))
    }

    fn check(&self, req: &Request) -> Check {
        let headers = req.headers();
        let bearer_ok = headers
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .map(|t| t == self.token)
            .unwrap_or(false);
        // Browsers cannot set Authorization on `new WebSocket()`, so the token
        // also travels as a subprotocol: `Sec-WebSocket-Protocol: smtv.<token>`.
        let subprotocol_ok = headers
            .get("sec-websocket-protocol")
            .and_then(|v| v.to_str().ok())
            .map(|v| {
                v.split(',')
                    .any(|p| p.trim().strip_prefix("smtv.") == Some(self.token.as_str()))
            })
            .unwrap_or(false);
        if !bearer_ok && !subprotocol_ok {
            return Check::Unauthorized;
        }
        if let Some(origin) = headers.get(ORIGIN).and_then(|v| v.to_str().ok()) {
            if origin != self.origin {
                return Check::Forbidden;
            }
        }
        if let Some(host) = headers.get(HOST).and_then(|v| v.to_str().ok()) {
            if host != self.host {
                return Check::Forbidden;
            }
        }
        Check::Ok
    }
}

/// Everything here is live state: a heuristic-cached JSON answer froze the
/// panel's counters and its node order until a hard reload.
fn no_store(mut res: Response) -> Response {
    res.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    res
}

async fn guard(State(ctx): State<Arc<Ctx>>, req: Request, next: Next) -> Response {
    let path = req.uri().path().to_string();
    // The static shell carries no data, so it is served without a token; the
    // page picks it up from the URL fragment and uses it for every API call.
    let is_shell = req.method() == Method::GET && (path == "/" || path == "/policy.html");
    if is_shell {
        // The static shell holds no data; the token is required for every API
        // call the page makes.
        if let Some(host) = req.headers().get(HOST).and_then(|v| v.to_str().ok()) {
            if host != ctx.host {
                return StatusCode::FORBIDDEN.into_response();
            }
        }
        return no_store(next.run(req).await);
    }
    match ctx.check(&req) {
        Check::Ok => {
            ctx.touch();
            no_store(next.run(req).await)
        }
        Check::Unauthorized => {
            let code = if path.starts_with("/api/") {
                StatusCode::UNAUTHORIZED
            } else {
                StatusCode::NOT_FOUND
            };
            code.into_response()
        }
        Check::Forbidden => StatusCode::FORBIDDEN.into_response(),
    }
}

async fn static_asset(uri: Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    // The product page is the single-file policy console; the React bundle in
    // ui-dist is a leftover. Opening the panel URL must land on the console,
    // not on a blank shell.
    let path = if path.is_empty() { "policy.html" } else { path };
    match asset(path) {
        Some(bytes) => {
            // The panel is one self-contained HTML file; nothing else is
            // embedded, so every other media type is a stale build artifact.
            let mime = match path.rsplit('.').next().unwrap_or_default() {
                "html" => "text/html; charset=utf-8",
                _ => "application/octet-stream",
            };
            ([(CONTENT_TYPE, mime)], bytes).into_response()
        }
        None => (StatusCode::NOT_FOUND, "not found").into_response(),
    }
}

async fn idle_watch(ctx: Arc<Ctx>) {
    // `idle 0` means "stay up until told otherwise": the tray owns the lifetime.
    if ctx.idle.is_zero() {
        std::future::pending::<()>().await;
    }
    loop {
        tokio::time::sleep(Duration::from_millis(200)).await;
        if ctx.idle_for() >= ctx.idle {
            return;
        }
    }
}

async fn state(State(ctx): State<Arc<Ctx>>) -> Json<Value> {
    Json(ctx.dash.state_json())
}

async fn nodes(State(ctx): State<Arc<Ctx>>) -> Json<Value> {
    Json(ctx.dash.nodes_json())
}

async fn selection(State(ctx): State<Arc<Ctx>>) -> Json<Value> {
    Json(ctx.dash.selection_json())
}

async fn connections(State(ctx): State<Arc<Ctx>>) -> Json<Value> {
    Json(ctx.dash.connections_json())
}

/// The policy file is the single source of truth; the panel edits its text.
/// Stable content hash for optimistic concurrency. The panel keeps the hash it
/// read and sends it back on write; a different hash means another writer got
/// there first.
fn revision_of(bytes: &[u8]) -> String {
    // FNV-1a twice with different offsets: stable across processes and releases,
    // cheap, and long enough that an accidental collision is not a practical
    // concern for a local config revision.
    let mut a = 0xcbf2_9ce4_8422_2325u64;
    let mut b = 0x8422_2325_cbf2_9ce4u64;
    for byte in bytes {
        a ^= u64::from(*byte);
        a = a.wrapping_mul(0x0000_0100_0000_01b3);
        b ^= u64::from(*byte).wrapping_add(0x9e37_79b9_7f4a_7c15);
        b = b.wrapping_mul(0x0000_0100_0000_01b3).rotate_left(5);
    }
    format!("{a:016x}{b:016x}")
}

fn policy_revision(path: &std::path::Path) -> String {
    revision_of(&std::fs::read(path).unwrap_or_default())
}

fn revision_conflict(current: String) -> Response {
    (
        StatusCode::CONFLICT,
        Json(serde_json::json!({
            "ok": false,
            "error": "配置已被其他进程修改，请刷新后重试",
            "revision": current,
        })),
    )
        .into_response()
}

async fn policy_get(State(_ctx): State<Arc<Ctx>>) -> Response {
    let path = sv_rules::policy::resolve_path();
    match std::fs::read_to_string(&path) {
        Ok(text) => {
            return Json(serde_json::json!({
                "path": path.display().to_string(),
                "text": text,
                "revision": revision_of(text.as_bytes()),
            }))
            .into_response();
        }
        // Only a missing file may be seeded. Any other read failure — a policy
        // that is not UTF-8, a file the engine cannot open — is reported as
        // itself and leaves the bytes alone: seeding here answered with empty
        // text, and the panel's next PUT then replaced a file it never showed.
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            tracing::warn!("policy GET: {} {e}", path.display());
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": format!("{}: {e}", path.display()) })),
            )
                .into_response();
        }
        Err(_) => {}
    }
    // First run: seed a usable policy instead of answering 404, so the panel
    // always has something to show and edit.
    let seeded = sv_rules::policy::Policy::seeded();
    if let Err(e) = seeded.save(&path) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response();
    }
    let text = std::fs::read_to_string(&path).unwrap_or_default();
    Json(serde_json::json!({
        "path": path.display().to_string(),
        "text": text,
        "revision": revision_of(text.as_bytes()),
        "seeded": true,
    }))
    .into_response()
}

async fn policy_put(State(_ctx): State<Arc<Ctx>>, Json(body): Json<Value>) -> Response {
    let Some(text) = body.get("text").and_then(|v| v.as_str()) else {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": "text required" }))).into_response();
    };
    // Parse before touching the file: a broken policy must never be written.
    if let Err(e) = sv_rules::policy::Policy::parse(text) {
        tracing::warn!("policy PUT rejected: {e}");
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": e }))).into_response();
    }
    // The editor changes the stages of the group that is live; it never moves
    // `active:`. Switching groups is a confirmed activation.
    if let Some(problem) = active_conflict(text) {
        tracing::warn!("policy PUT rejected: {problem}");
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": problem }))).into_response();
    }
    // The group set is the profile identity: only the stage bodies of existing
    // groups may change here.
    if let Some(problem) = group_set_conflict(text) {
        tracing::warn!("policy PUT rejected: {problem}");
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": problem }))).into_response();
    }
    let path = sv_rules::policy::resolve_path();
    let base = body
        .get("base_revision")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    // Comparing the revision and replacing the file must be one region: a
    // second writer must either see this revision or win before this one.
    let outcome = sv_model::config_lock::with_config_lock(|| -> Result<String, (StatusCode, Value)> {
        if let Some(base) = base.as_deref() {
            let current = policy_revision(&path);
            if base != current {
                return Err((
                    StatusCode::CONFLICT,
                    serde_json::json!({
                        "ok": false,
                        "error": "配置已被其他进程修改，请刷新后重试",
                        "revision": current,
                    }),
                ));
            }
        }
        if let Err(e) = sv_model::atomic_file::write(&path, text.as_bytes()) {
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                serde_json::json!({ "error": e.to_string() }),
            ));
        }
        Ok(revision_of(text.as_bytes()))
    });
    match outcome {
        Ok(revision) => {
            tracing::info!("policy PUT accepted ({} bytes)", text.len());
            Json(serde_json::json!({
                "ok": true,
                "path": path.display().to_string(),
                "revision": revision,
            }))
            .into_response()
        }
        Err((code, body)) => (code, Json(body)).into_response(),
    }
}

/// POST /api/reload  {"text": "optional new policy"}  →  applies and reports.
/// Text is optional: without it the file on disk is reloaded as it stands.
/// Either way it reloads the **live** group's stages: a text (or a hand-edited
/// file) whose `active:` names another group is refused here, because switching
/// groups is what `/api/activate` is for.
async fn reload(State(ctx): State<Arc<Ctx>>, body: Option<Json<Value>>) -> Response {
    let text = body
        .as_ref()
        .and_then(|Json(v)| v.get("text"))
        .and_then(|v| v.as_str());
    // The guard reads what would actually be applied: the submitted text, or the
    // file when the caller sent none.
    let path = sv_rules::policy::resolve_path();
    let effective = match text {
        Some(text) => text.to_string(),
        None => std::fs::read_to_string(&path).unwrap_or_default(),
    };
    if let Some(problem) = active_conflict(&effective) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": problem })),
        )
            .into_response();
    }
    // Same rule as `PUT /api/policy`: a reload applies the live group's stages,
    // it does not add, delete or rename a group — that is what the group
    // endpoints are for, because a group is a policy stage set **and** a smart
    // profile written as a unit.
    if let Some(problem) = group_set_conflict(&effective) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": problem })),
        )
            .into_response();
    }
    // A reload with text writes the file. Keep the revision check and that
    // write in one config-lock region; a reload without text only reads.
    let out = match text {
        Some(text) => sv_model::config_lock::with_config_lock(|| -> Result<Value, Response> {
            if let Some(base) = body
                .as_ref()
                .and_then(|Json(v)| v.get("base_revision"))
                .and_then(|v| v.as_str())
            {
                let current = policy_revision(&path);
                if base != current {
                    return Err(revision_conflict(current));
                }
            }
            Ok(ctx.dash.reload_json(Some(text)))
        }),
        None => Ok(ctx.dash.reload_json(None)),
    };
    let mut out = match out {
        Ok(out) => out,
        Err(response) => return response,
    };
    if out.get("ok").and_then(|v| v.as_bool()) == Some(true) {
        out["revision"] = Value::String(revision_of(
            &std::fs::read(&path).unwrap_or_default(),
        ));
    }
    let code = if out.get("ok").and_then(|v| v.as_bool()) == Some(true) {
        StatusCode::OK
    } else {
        StatusCode::BAD_REQUEST
    };
    (code, Json(out)).into_response()
}

/// `POST /api/activate {group}`: the one path that changes which group the
/// engine runs. One config-lock region covers the `active:` write and the
/// routing swap, so no other writer — the panel's save, the probe's row write —
/// can slip an edit between them.
///
/// A failure before the swap restores the previous text, so the file again names
/// the group the engine is still running. After the swap the new group stays
/// live: [`sv_net::routing::activate`] logs the hosts errors it does
/// not roll back, and the hosts block keeps its own retry schedule.
async fn activate(State(_ctx): State<Arc<Ctx>>, Json(body): Json<Value>) -> Response {
    let Some(raw) = body.get("group").and_then(|v| v.as_str()) else {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": "group required" }))).into_response();
    };
    let group = raw.trim().to_string();
    if group.is_empty() {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": "group required" }))).into_response();
    }
    let policy_path = sv_rules::policy::resolve_path();
    let Some(store) = smart_path() else {
        return no_smart_store_response();
    };
    let outcome = sv_model::config_lock::with_config_lock(
        || -> Result<u64, (StatusCode, String)> {
            let Ok(text) = std::fs::read_to_string(&policy_path) else {
                return Err((
                    StatusCode::NOT_FOUND,
                    format!("no policy file at {}", policy_path.display()),
                ));
            };
            let policy = match sv_rules::policy::Policy::parse(&text) {
                Ok(policy) => policy,
                Err(e) => return Err((StatusCode::BAD_REQUEST, e)),
            };
            let target = match policy.with_active(&group) {
                Ok(target) => target,
                Err(e) => return Err((StatusCode::BAD_REQUEST, e)),
            };
            let Some(pipeline) = target.active_pipeline().cloned() else {
                return Err((StatusCode::BAD_REQUEST, "策略文件里没有可用的组".to_string()));
            };
            // The store is read inside the same lock the probe's writer takes,
            // and the target profile is validated **before** `active:` moves: a
            // broken profile is a 400 that changes no file at all. A group with
            // no slot is smart routing off, not a problem.
            let file = match read_smart_file() {
                Ok(file) => file,
                Err(problem) => return Err((StatusCode::INTERNAL_SERVER_ERROR, problem)),
            };
            if let Err(e) = file.profile_smart(&group) {
                if !matches!(e, sv_smart::LoadError::Group(_)) {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        format!("profile {group:?} 不可用：{e}"),
                    ));
                }
            }
            if let Err(e) = target.save(&policy_path) {
                return Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("{}: {e}", policy_path.display()),
                ));
            }
            match sv_net::routing::activate(pipeline, &file, &group, &store) {
                Ok(epoch) => Ok(epoch),
                Err(problem) => {
                    // Pre-swap refusal: the previous text goes back, so the file
                    // names the group the engine is still running.
                    if let Err(e) = sv_model::atomic_file::write(&policy_path, text.as_bytes()) {
                        tracing::error!(
                            "activate: {problem}; and {} cannot be restored ({e})",
                            policy_path.display()
                        );
                    }
                    Err((StatusCode::BAD_REQUEST, problem))
                }
            }
        },
    );
    match outcome {
        Ok(epoch) => {
            tracing::info!("activate: group {group:?} is live (epoch {epoch})");
            Json(serde_json::json!({ "ok": true, "active": group, "epoch": epoch })).into_response()
        }
        Err((status, problem)) => {
            tracing::warn!("activate {group:?} refused: {problem}");
            (status, Json(serde_json::json!({ "ok": false, "error": problem }))).into_response()
        }
    }
}

/// Retired: `active:` used to move through a name-only write, which left the
/// smart profile, the failure counters and the managed hosts block belonging to
/// the group it replaced. One path does that swap now.
async fn policy_activate_retired(Json(_body): Json<Value>) -> Response {
    (
        StatusCode::GONE,
        Json(serde_json::json!({
            "ok": false,
            "error": "POST /api/policy/activate 已退役：切换活动组请用 POST /api/activate {\"group\": ...}"
        })),
    )
        .into_response()
}

/// `POST /api/groups {"name": "新组", "copy_from": "日常办公"}`: create a group
/// **and** its smart profile.
///
/// A group is two files — a stage set in `policy.cfg` and a profile slot in
/// `smart.json`, both keyed by the same name — so creating one has to fail as a
/// unit. Both documents are built and validated in memory before anything is
/// written: the name is checked against **both** files (a profile with no group
/// still owns the identity), and the new profile goes through the same
/// `profile_smart` the engine will use when it loads it. Any refusal is a 400
/// that changes no byte.
///
/// Then, inside one config-lock region, the store is written first and the
/// policy second; if the policy write fails, the store goes back to the bytes it
/// had. That is the repair the two-file layout needs — the alternative is a
/// profile whose group does not exist.
///
/// The new group is never activated: `active:` stays where it was, and the panel
/// views the draft until the user confirms `POST /api/activate`.
async fn group_create(State(_ctx): State<Arc<Ctx>>, Json(body): Json<Value>) -> Response {
    let Some(raw) = body.get("name").and_then(|v| v.as_str()) else {
        return group_refusal(StatusCode::BAD_REQUEST, "name required".to_string());
    };
    let name = raw.trim().to_string();
    if name.is_empty() {
        return group_refusal(StatusCode::BAD_REQUEST, "name required".to_string());
    }
    // An absent or blank `copy_from` is the panel's 建空组: a group with nothing
    // in it, not a request to copy a group named "".
    let copy_from = body
        .get("copy_from")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|src| !src.is_empty())
        .map(str::to_string);
    let policy_path = sv_rules::policy::resolve_path();
    let Some(store) = smart_path() else {
        return group_refusal(StatusCode::INTERNAL_SERVER_ERROR, no_smart_store());
    };
    let outcome = sv_model::config_lock::with_config_lock(
        || -> Result<(), (StatusCode, String)> {
            let Ok(text) = std::fs::read_to_string(&policy_path) else {
                return Err((
                    StatusCode::NOT_FOUND,
                    format!("no policy file at {}", policy_path.display()),
                ));
            };
            let policy = match sv_rules::policy::Policy::parse(&text) {
                Ok(policy) => policy,
                Err(e) => return Err((StatusCode::BAD_REQUEST, e)),
            };
            let file = match read_smart_file() {
                Ok(file) => file,
                Err(problem) => return Err((StatusCode::INTERNAL_SERVER_ERROR, problem)),
            };
            // The store is half of the identity: a leftover profile for a name
            // no group uses would otherwise be adopted silently by the new
            // group, with domains its owner never chose.
            if file.for_group(&name).is_some() {
                return Err((
                    StatusCode::BAD_REQUEST,
                    format!("smart.json 里已有名为 {name:?} 的 profile：先删除它，再建组"),
                ));
            }
            // Also refuses an empty or repeated name and an unknown `copy_from`.
            let next_policy = match policy.create_group(&name, copy_from.as_deref()) {
                Ok(next) => next,
                Err(e) => return Err((StatusCode::BAD_REQUEST, e)),
            };
            let profile = match &copy_from {
                None => empty_profile(&name),
                Some(src) => match file.profile_smart(src) {
                    Ok(source) => sv_smart::Profile {
                        group: name.clone(),
                        resolvers: source.resolvers,
                        domains: source.domains.iter().map(copied_domain).collect(),
                    },
                    // A group with no slot is smart routing off, not a broken
                    // profile: the copy simply has no configuration to take.
                    Err(sv_smart::LoadError::Group(_)) => empty_profile(&name),
                    Err(e) => {
                        return Err((
                            StatusCode::BAD_REQUEST,
                            format!("profile {src:?} 不可用：{e}"),
                        ))
                    }
                },
            };
            // The candidate store, validated with the loader the engine uses:
            // a profile this build cannot read back must never reach the disk.
            let mut next_file = file.clone();
            next_file.upsert(profile);
            if let Err(e) = next_file.profile_smart(&name) {
                return Err((
                    StatusCode::BAD_REQUEST,
                    format!("新组 {name:?} 的 smart 配置不可用：{e}"),
                ));
            }
            let previous_smart = std::fs::read(&store).ok();
            if let Err(problem) = write_smart_file(&next_file) {
                return Err((StatusCode::INTERNAL_SERVER_ERROR, problem));
            }
            if let Err(e) = next_policy.save(&policy_path) {
                restore_smart(&store, previous_smart);
                return Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("{}: {e}", policy_path.display()),
                ));
            }
            Ok(())
        },
    );
    match outcome {
        Ok(()) => {
            tracing::info!("group {name:?} created (copied from {copy_from:?})");
            Json(serde_json::json!({
                "ok": true,
                "group": name,
                "copy_from": copy_from,
                "active": false,
            }))
            .into_response()
        }
        Err((status, problem)) => {
            tracing::warn!("group {name:?} refused: {problem}");
            group_refusal(status, problem)
        }
    }
}

/// `DELETE /api/groups?name=X`: removes the policy group and its smart profile,
/// under the same lock and in the same order as the create.
///
/// The active group is refused: the engine is running that pair — its pipeline,
/// its profile, its hosts records — and deleting it would leave the live routing
/// pointing at a group the file no longer names. Switching first is what
/// `POST /api/activate` is for.
///
/// A name the policy no longer has a group for can still own a profile — a create
/// that wrote the store and failed before the policy write, or a policy edited by
/// hand. That orphan has to be deletable too, or the name stays taken (`POST
/// /api/groups` refuses it) with no way to clear it. So the rule is: delete
/// whichever halves exist, and answer 404 only when neither does.
async fn group_delete(
    axum::extract::Query(query): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Response {
    let Some(name) = query
        .get("name")
        .map(|name| name.trim().to_string())
        .filter(|name| !name.is_empty())
    else {
        return group_refusal(StatusCode::BAD_REQUEST, "name required".to_string());
    };
    let policy_path = sv_rules::policy::resolve_path();
    let Some(store) = smart_path() else {
        return group_refusal(StatusCode::INTERNAL_SERVER_ERROR, no_smart_store());
    };
    let outcome = sv_model::config_lock::with_config_lock(
        || -> Result<(bool, bool), (StatusCode, String)> {
            // A missing policy file means there is no group to remove, not that
            // nothing is deletable. A file that exists but does not parse is the
            // user's to fix: this writer never rewrites it.
            let policy = match std::fs::read_to_string(&policy_path) {
                Ok(text) => match sv_rules::policy::Policy::parse(&text) {
                    Ok(policy) => Some(policy),
                    Err(e) => return Err((StatusCode::BAD_REQUEST, e)),
                },
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        format!("{}: {e}", policy_path.display()),
                    ))
                }
            };
            let file = match read_smart_file() {
                Ok(file) => file,
                Err(problem) => return Err((StatusCode::INTERNAL_SERVER_ERROR, problem)),
            };
            // Either half being live is enough to refuse: the installed profile
            // is what the engine routes, the file's `active:` is what the panel
            // shows, and a group named by either is in use.
            let live = active_group();
            let active = policy
                .as_ref()
                .and_then(|policy| policy.groups.get(policy.active))
                .map(|group| group.name.clone())
                .unwrap_or_default();
            if live.as_deref() == Some(name.as_str()) || active == name {
                return Err((
                    StatusCode::BAD_REQUEST,
                    format!("{name} 是当前活动组：切换活动组请用 POST /api/activate {{\"group\": ...}}"),
                ));
            }
            let in_policy = policy
                .as_ref()
                .is_some_and(|policy| policy.groups.iter().any(|g| g.name.trim() == name));
            let in_store = file.for_group(&name).is_some();
            if !in_policy && !in_store {
                return Err((
                    StatusCode::NOT_FOUND,
                    format!("no policy group and no smart profile named {name}"),
                ));
            }
            let next_policy = match policy {
                Some(policy) if in_policy => match policy.remove_group(&name) {
                    Ok(next) => Some(next),
                    Err(e) => return Err((StatusCode::BAD_REQUEST, e)),
                },
                // The orphan case: only the store changes.
                _ => None,
            };
            let mut next_file = file.clone();
            next_file.remove(&name);
            let previous_smart = std::fs::read(&store).ok();
            if let Err(problem) = write_smart_file(&next_file) {
                return Err((StatusCode::INTERNAL_SERVER_ERROR, problem));
            }
            if let Some(next_policy) = next_policy {
                if let Err(e) = next_policy.save(&policy_path) {
                    restore_smart(&store, previous_smart);
                    return Err((
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!("{}: {e}", policy_path.display()),
                    ));
                }
            }
            Ok((in_policy, in_store))
        },
    );
    match outcome {
        Ok((in_policy, in_store)) => {
            tracing::info!(
                "group {name:?} deleted ({} and {})",
                if in_policy { "policy group" } else { "no policy group" },
                if in_store { "profile" } else { "no profile" }
            );
            Json(serde_json::json!({ "ok": true, "group": name })).into_response()
        }
        Err((status, problem)) => {
            tracing::warn!("delete group {name:?} refused: {problem}");
            group_refusal(status, problem)
        }
    }
}

fn group_refusal(status: StatusCode, problem: String) -> Response {
    (status, Json(serde_json::json!({ "ok": false, "error": problem }))).into_response()
}

/// A profile with nothing in it: a new group starts with smart routing off.
fn empty_profile(group: &str) -> sv_smart::Profile {
    sv_smart::Profile {
        group: group.to_string(),
        resolvers: Vec::new(),
        domains: Vec::new(),
    }
}

/// One domain as a copy takes it: the probe configuration — name, aliases,
/// method, request, interval, thresholds — and none of the runtime state. The
/// new group has measured nothing, so its state is free and the pin, the last
/// samples, the failure counters and the manual lock all stay with
/// the group that earned them. `auto_http` is derived from the request string,
/// the same rule the save path uses, so a copied URL row is still a URL row.
fn copied_domain(source: &sv_smart::Domain) -> sv_smart::Domain {
    let mut row = sv_smart::Domain::new(source.domain.clone());
    row.aliases = source.aliases.clone();
    row.method = source.method;
    row.request = source.request.clone();
    let request = source.request.trim();
    row.auto_http = request.is_empty() || sv_smart::is_http_url(request);
    row.interval_s = source.interval_s;
    row.thresholds = source.thresholds;
    // The exit set is configuration, not runtime state: the copy keeps it.
    // With it in hand, the state is re-derived, so a tunnel-only source lands
    // in `Tunnel` at once instead of pretending to be a direct row.
    row.exits = Some(source.exit_set());
    row.reconcile_state();
    row
}

/// Puts `smart.json` back to the bytes it had before a group write replaced it.
/// `None` means there was no file at all, so the new one is removed rather than
/// replaced by an empty store: a failed group write leaves the directory as it
/// was found.
fn restore_smart(path: &std::path::Path, previous: Option<Vec<u8>>) {
    match previous {
        Some(bytes) => {
            if let Err(e) = sv_model::atomic_file::write(path, &bytes) {
                tracing::error!("group write: {} cannot be restored ({e})", path.display());
            }
        }
        None => {
            if let Err(e) = std::fs::remove_file(path) {
                if e.kind() != std::io::ErrorKind::NotFound {
                    tracing::error!("group write: {} cannot be removed ({e})", path.display());
                }
            }
        }
    }
}

fn nodegroups_path() -> Option<std::path::PathBuf> {
    if let Ok(p) = std::env::var("SMARTVPN_NODEGROUPS") {
        return Some(std::path::PathBuf::from(p));
    }
    // One file for the engine and the panel: the machine-wide copy wins when it
    // exists, otherwise the per-user one. Two files meant the panel edited
    // groups the relay never read. macOS always answers the machine-wide path —
    // the engine is root and must not write a user's home.
    sv_model::paths::shared_file("nodegroups.json")
}

fn node_names(dash: &Arc<dyn Dashboard>) -> Vec<String> {
    dash.nodes_json()
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|n| n["name"].as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// One group as the panel sees it: raw disk members plus the resolved list.
fn group_json(cfg: &sv_net::groups::Cfg, names: &[String]) -> Value {
    let resolved = sv_net::select::resolve_members(cfg, names);
    let mut warnings = cfg.warnings.clone();
    let resolved_set: std::collections::HashSet<&str> =
        resolved.iter().map(String::as_str).collect();
    for member in &cfg.members {
        if !resolved_set.contains(member.as_str()) {
            warnings.push(format!("member 不在当前订阅：{member}"));
        }
    }
    if resolved.is_empty() {
        warnings.push(if cfg.members.is_empty() {
            "订阅里没有节点".into()
        } else {
            "members 都不在当前订阅".into()
        });
    }
    serde_json::json!({
        "id": cfg.id,
        "members": cfg.members,
        "all": cfg.members.is_empty(),
        "resolved_members": resolved,
        "only": cfg.only,
        "order": cfg.order,
        "max_ms": cfg.max_ms,
        "on_fail": cfg.on_fail,
        "prefer": cfg.prefer,
        "warnings": warnings,
    })
}

fn default_nodegroups(names: &[String]) -> serde_json::Value {
    let groups: Vec<Value> = sv_net::groups::defaults()
        .iter()
        .map(|g| group_json(g, names))
        .collect();
    serde_json::json!({ "version": 2, "groups": groups })
}

async fn nodegroups_get(State(ctx): State<Arc<Ctx>>) -> Response {
    let names = node_names(&ctx.dash);
    match nodegroups_path().map(std::fs::read_to_string) {
        Some(Ok(text)) => match sv_net::groups::parse(&text) {
            Some(mut cfgs) => {
                // Legacy `active` index → `prefer`, resolved against the
                // current subscription; the index itself is never emitted.
                for cfg in &mut cfgs {
                    sv_net::select::resolve_prefer_index(cfg, &names);
                }
                let groups: Vec<Value> = cfgs.iter().map(|g| group_json(g, &names)).collect();
                Json(serde_json::json!({ "version": 2, "groups": groups })).into_response()
            }
            None => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": "nodegroups.json 不是有效的组配置" })),
            )
                .into_response(),
        },
        _ => Json(default_nodegroups(&names)).into_response(),
    }
}

async fn nodegroups_put(State(ctx): State<Arc<Ctx>>, Json(body): Json<Value>) -> Response {
    let groups = body.get("groups").and_then(|g| g.as_array());
    let shape_ok = groups
        .map(|a| {
            a.len() == 3
                && a.iter().all(|g| {
                    g.is_object()
                        && g.get("members").map(|v| v.is_array()).unwrap_or(true)
                        && g.get("only").map(|v| v.is_array()).unwrap_or(true)
                        && g.get("order").map(|v| v.is_array()).unwrap_or(true)
                        && g.get("max_ms").map(|v| v.is_u64()).unwrap_or(true)
                        && g.get("active").map(|v| v.is_u64()).unwrap_or(true)
                        && g.get("prefer").map(|v| v.is_string() || v.is_null()).unwrap_or(true)
                        && g.get("active_name")
                            .map(|v| v.is_string() || v.is_null())
                            .unwrap_or(true)
                        && g.get("on_fail").map(|v| v.is_string()).unwrap_or(true)
                })
        })
        .unwrap_or(false);
    if !shape_ok {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "groups 必须是三个对象，members/only/order 为数组，max_ms/active 为整数，prefer/active_name 为字符串或 null"
            })),
        )
            .into_response();
    }
    let names = node_names(&ctx.dash);
    // A panel opened before the first subscription install never saw a
    // resolved `prefer`; without this merge its save would erase the legacy
    // start index that the selector is still waiting to resolve.
    let existing_active: std::collections::HashMap<String, usize> =
        nodegroups_path()
            .and_then(|path| std::fs::read_to_string(path).ok())
            .and_then(|text| sv_net::groups::parse(&text))
            .map(|cfgs| {
                cfgs.into_iter()
                    .filter_map(|c| c.active.map(|a| (c.id, a)))
                    .collect()
            })
            .unwrap_or_default();
    let mut out = Vec::new();
    for raw in groups.expect("shape checked") {
        let Ok(mut cfg) = serde_json::from_value::<sv_net::groups::Cfg>(raw.clone()) else {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "组配置里有无法解析的字段" })),
            )
                .into_response();
        };
        sv_net::groups::normalize(&mut cfg);
        if cfg.active.is_none() {
            cfg.active = existing_active.get(&cfg.id).copied();
        }
        sv_net::select::resolve_prefer_index(&mut cfg, &names);
        // `all` means "every node": persist an empty list, never today's
        // expanded names, or a refresh could never add new nodes.
        if raw.get("all").and_then(|v| v.as_bool()) == Some(true) {
            cfg.members.clear();
        }
        out.push(serde_json::json!({
            "id": cfg.id,
            "members": cfg.members,
            "only": cfg.only,
            "order": cfg.order,
            "max_ms": cfg.max_ms,
            "on_fail": cfg.on_fail,
            "prefer": cfg.prefer,
        }));
    }
    let Some(path) = nodegroups_path() else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": "没有机器级状态目录：nodegroups.json 无处可写" })),
        )
            .into_response();
    };
    let doc = serde_json::json!({ "version": 2, "groups": out });
    match sv_model::atomic_file::write(&path, doc.to_string().as_bytes()) {
        Ok(()) => {
            ctx.dash.nodegroups_changed();
            Json(serde_json::json!({ "ok": true })).into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

/// Runs a probe round off the reactor and returns the measurements.
async fn runtime(State(ctx): State<Arc<Ctx>>) -> Json<Value> {
    Json(ctx.dash.runtime_json())
}

/// The engine and the panel share one file: `SMARTVPN_SMART` wins (tests and
/// hand runs), otherwise the machine-wide copy — `%PROGRAMDATA%\\SmartVPN` on
/// Windows, `/Library/Application Support/SmartVPN` on macOS.
///
/// `None` means this platform has no machine-wide base at all, and the caller
/// reports that instead of writing a store nobody can find.
fn smart_path() -> Option<std::path::PathBuf> {
    if let Ok(p) = std::env::var("SMARTVPN_SMART") {
        return Some(std::path::PathBuf::from(p));
    }
    sv_model::paths::state_file("smart.json")
}

/// The one message a caller gets when the platform has no machine-wide store:
/// silence would make the panel look like a failed save.
fn no_smart_store() -> String {
    "no machine-wide state directory on this platform: smart.json cannot be located".to_string()
}

fn no_smart_store_response() -> Response {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(serde_json::json!({ "error": no_smart_store() })),
    )
        .into_response()
}

/// The v2 store: one profile per policy group. `Ok(empty)` means there is no
/// file yet. An existing but unreadable file is an error: the panel must see it
/// instead of receiving defaults it might save over the bytes the engine
/// quarantined.
fn read_smart_file() -> Result<sv_smart::SmartFile, String> {
    let Some(path) = smart_path() else {
        return Err(no_smart_store());
    };
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(sv_smart::SmartFile {
                version: sv_smart::FILE_VERSION,
                profiles: Vec::new(),
            })
        }
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    sv_smart::SmartFile::from_json(&text).map_err(|e| format!("{}: {e}", path.display()))
}

/// Writes the whole store back. Every caller holds `with_config_lock` across
/// its own read-modify-write: the probe rewrites one row of this same file, and
/// two read-modify-writes interleaving would leave behind a file that never
/// existed.
fn write_smart_file(file: &sv_smart::SmartFile) -> Result<(), String> {
    let text = serde_json::to_vec_pretty(file).map_err(|e| e.to_string())?;
    let Some(path) = smart_path() else {
        return Err(no_smart_store());
    };
    // The directory is created by the engine's own startup (the policy seed and
    // the published endpoint go through the resolver). A hand run that pointed
    // `SMARTVPN_SMART` elsewhere owns its own directory anyway.
    sv_model::atomic_file::write(&path, &text).map_err(|e| format!("{}: {e}", path.display()))
}

/// The group whose profile is live: the one the engine has installed. Before
/// the first install the policy file's `active:` line decides.
///
/// `None` means there is no group to write to: the engine installed no profile
/// and the policy file is missing or unreadable. Guessing a name would create a
/// profile the user's policy does not name — and a blank name would produce a
/// store this build refuses to read back — so the caller reads defaults and
/// refuses the write instead.
fn active_group() -> Option<String> {
    let installed = sv_net::routing::routing_snapshot().profile.clone();
    if !installed.is_empty() {
        return Some(installed);
    }
    let policy = sv_rules::policy::Policy::load(&sv_rules::policy::resolve_path())?;
    policy
        .groups
        .get(policy.active)
        .map(|group| group.name.clone())
        .filter(|name| !name.trim().is_empty())
}

/// The rule `/api/reload` and `PUT /api/policy` share: a submitted policy text
/// has to name the group the engine already runs. Switching groups is a
/// confirmed activation, so a reload or a stage edit that moves `active:` is
/// refused rather than silently swapping the profile the probe rows, the failure
/// counters and the managed hosts block all belong to.
///
/// With nothing installed and no readable policy there is no server-side active
/// to preserve, so the write is left to the caller's own validation. A text that
/// does not parse is reported by the caller that parses it for real; this guard
/// only answers the question it owns.
fn active_conflict(text: &str) -> Option<String> {
    let current = active_group()?;
    let Ok(policy) = sv_rules::policy::Policy::parse(text) else {
        return None;
    };
    let requested = policy
        .groups
        .get(policy.active)
        .map(|group| group.name.clone())
        .unwrap_or_default();
    (requested != current).then(|| {
        format!(
            "不能切换活动组（当前 {current:?}，请求 {requested:?}）：切换请用 POST /api/activate {{\"group\": ...}}"
        )
    })
}

/// The other half of the PUT guard. The editor changes the stage bodies of the
/// groups that exist; the **set** of group names is the identity of a profile —
/// `smart.json` keys its slot, learned state, pins and hosts records by it —
/// so adding, deleting or renaming a group belongs to `POST /api/groups` and
/// `DELETE /api/groups`, which write the policy group and its profile together
/// inside one config-lock region. A PUT that renamed a group would leave that
/// whole profile behind under the old name and start the new one empty.
///
/// With no readable policy there is no group set to preserve, so the write is
/// left to the caller's own validation, exactly as `active_conflict` does.
fn group_set_conflict(text: &str) -> Option<String> {
    let current = sv_rules::policy::Policy::load(&sv_rules::policy::resolve_path())?;
    let next = sv_rules::policy::Policy::parse(text).ok()?;
    let gone: Vec<&str> = current
        .groups
        .iter()
        .map(|g| g.name.as_str())
        .filter(|name| !next.groups.iter().any(|g| g.name == *name))
        .collect();
    let added: Vec<&str> = next
        .groups
        .iter()
        .map(|g| g.name.as_str())
        .filter(|name| !current.groups.iter().any(|g| g.name == *name))
        .collect();
    if gone.is_empty() && added.is_empty() {
        return None;
    }
    // A rename arrives as one name gone and another added; the message says so.
    let mut parts = Vec::new();
    if !gone.is_empty() {
        parts.push(format!("删除/改名了组 {:?}", gone));
    }
    if !added.is_empty() {
        parts.push(format!("新增了组 {:?}", added));
    }
    Some(format!(
        "不能增删或重命名组（{}）：建组请用 POST /api/groups，删除请用 DELETE /api/groups?name=...；PUT 只能修改已有组的阶段",
        parts.join("，")
    ))
}

/// The `group` query parameter, trimmed. `None` means "the active profile".
fn requested_group(query: &std::collections::HashMap<String, String>) -> Option<String> {
    query
        .get("group")
        .map(|group| group.trim().to_string())
        .filter(|group| !group.is_empty())
}

/// A name the panel is allowed to ask a scoped route about: a group `policy.cfg`
/// declares, or a slot `smart.json` still holds (an orphan slot is readable so
/// it can be cleaned up). A policy group whose profile was never written is
/// smart routing off for that group, not an unknown name: the panel has to open
/// it, and its first save creates the slot.
fn known_group(file: &sv_smart::SmartFile, name: &str) -> bool {
    file.for_group(name).is_some() || policy_has_group(name)
}

/// The same question with no store to consult: an unreadable `smart.json` cannot
/// vouch for any slot, but the policy file still says which names are real.
fn policy_has_group(name: &str) -> bool {
    sv_rules::policy::Policy::load(&sv_rules::policy::resolve_path())
        .is_some_and(|policy| policy.groups.iter().any(|group| group.name == name))
}

/// The card's live fields belong to the engine; the editable model comes from
/// the file. Keeping both in one answer is what lets the panel round-trip a
/// save without dropping `resolvers`, `request` or `thresholds`.
///
/// No query reads the active profile; `?group=X` reads profile X, which is
/// stored config (`live:false`) unless X is the active group. A policy group
/// with no slot reads as the empty profile it effectively runs. An X that
/// neither `policy.cfg` nor `smart.json` names is a 400: guessing would show
/// the user one group's rows under another's name.
async fn smart(
    State(ctx): State<Arc<Ctx>>,
    axum::extract::Query(query): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Response {
    let card = ctx.dash.smart_json();
    let file = read_smart_file();
    let active = active_group();
    let scoped = requested_group(&query);
    let group = scoped.clone().or_else(|| active.clone());
    if let Some(requested) = &scoped {
        // Only a name in neither file is a guess. A policy group with no slot
        // reads as the empty profile it effectively runs, so the panel can show
        // and configure it; the store being unreadable does not make its groups
        // unknown.
        let known = match file.as_ref() {
            Ok(file) => known_group(file, requested),
            Err(_) => policy_has_group(requested),
        };
        if !known {
            return smart_problems(
                StatusCode::BAD_REQUEST,
                vec![format!("没有名为 {requested:?} 的组")],
            );
        }
    }
    let live = group.is_some() && group == active;

    let profile: Option<Result<sv_smart::Smart, sv_smart::LoadError>> = match (&file, &group) {
        (Ok(file), Some(group)) => Some(file.profile_smart(group)),
        // No group at all (no engine profile, no readable policy): there is no
        // profile to read, which is not the same as a broken file.
        _ => None,
    };
    let default_model = sv_smart::Smart::default();
    let model: Option<&sv_smart::Smart> = match (&file, &profile) {
        // An unreadable store has no edit base: the panel must not save
        // defaults over bytes the engine quarantined.
        (Err(_), _) => None,
        (Ok(_), Some(Ok(smart))) => Some(smart),
        // A group with no profile yet is an empty profile, not a problem: the
        // panel edits it and its first save creates the slot.
        (Ok(_), None) | (Ok(_), Some(Err(sv_smart::LoadError::Group(_)))) => Some(&default_model),
        // A profile that exists but does not validate: report the problem
        // rather than hand back defaults the panel might save over it.
        (Ok(_), Some(Err(_))) => None,
    };
    let problem: Option<String> = match (&file, &profile) {
        (Err(problem), _) => Some(problem.clone()),
        (_, Some(Err(sv_smart::LoadError::Group(_)))) => None,
        (_, Some(Err(e))) => Some(format!("{e}")),
        _ => None,
    };

    let mut out = match model.and_then(|m| serde_json::to_value(m).ok()) {
        Some(Value::Object(map)) => map,
        _ => serde_json::json!({
            "version": sv_smart::VERSION,
            "resolvers": [],
            "domains": [],
        })
        .as_object()
        .cloned()
        .unwrap_or_default(),
    };
    out.insert(
        "smart".into(),
        model
            .and_then(|m| serde_json::to_value(m).ok())
            .unwrap_or(Value::Null),
    );
    // Which profile this answer is, and whether the engine is routing it. The
    // panel keeps its viewed group separate from the server's active one; a
    // null group means nothing is active, and the model is an empty default.
    out.insert(
        "group".into(),
        group.map(Value::String).unwrap_or(Value::Null),
    );
    out.insert("live".into(), Value::Bool(live));
    if let Some(problem) = &problem {
        out.insert("smart_problem".into(), Value::String(problem.clone()));
    }

    if let Value::Object(runtime) = &card {
        for key in ["enabled", "hits", "passive"] {
            if let Some(value) = runtime.get(key) {
                out.insert(key.into(), value.clone());
            }
        }
        // The file holds the last persisted state; the engine owns the live
        // one. Overlay only the card's view, never the `smart` edit base, and
        // only for the profile the engine actually runs: a stored profile that
        // shares a domain name with the active one must keep its own numbers.
        if live {
            if let (Some(Value::Array(rows)), Some(Value::Array(domains))) =
                (runtime.get("domains"), out.get_mut("domains"))
            {
                for entry in domains.iter_mut() {
                    let Some(name) = entry.get("domain").and_then(Value::as_str) else {
                        continue;
                    };
                    let Some(row) = rows.iter().find(|row| {
                        row.get("domain")
                            .and_then(Value::as_str)
                            .is_some_and(|n| n.eq_ignore_ascii_case(name))
                    }) else {
                        continue;
                    };
                    let Some(entry) = entry.as_object_mut() else {
                        continue;
                    };
                    // The probe layer owns these: state, pin and the
                    // hysteresis bookkeeping are engine values, and a save has
                    // to carry them back rather than reset them. The selection
                    // rev (§6) belongs to the same set — a row that loses its
                    // rev on a save turns every live decision into a legacy one,
                    // and the planner would then refuse it. So does the round
                    // receipt (§7): it names whether the engine's last answer
                    // was a confirmed commit, and it never belongs in the file.
                    // Neither does the `round` object — the slot facts behind
                    // that word are the probe layer's, not editable model.
                    for key in [
                        "state",
                        "generation",
                        "selection_rev",
                        "receipt",
                        "round",
                        "manual",
                        "next_check_at",
                        "last",
                        "pin",
                    ] {
                        if let Some(value) = row.get(key) {
                            entry.insert(key.into(), value.clone());
                        }
                    }
                }
            }
            // §23: the pool/reaper counters are live engine state, and only
            // meaningful for the profile the engine actually routes. They ride
            // the card root for display — into the `smart` edit base they
            // never go, or the next save would hand engine numbers back as
            // user-editable fields.
            if let Some(value) = runtime.get("diagnostics") {
                out.insert("diagnostics".into(), value.clone());
            }
        }
    }

    // Probe addresses ride on the root entry only. The `smart` object is the
    // edit base: a probe field there would be saved back into smart.json.
    // Only the live profile has been probed, so a stored one stays as stored.
    if live {
        if let Some(Value::Array(domains)) = out.get_mut("domains") {
            for entry in domains.iter_mut() {
                let name = entry
                    .get("domain")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                let Some(name) = name else { continue };
                let Some(probe) = sv_net::probe::last_probe(&name) else {
                    continue;
                };
                let Ok(probe) = serde_json::to_value(probe) else {
                    continue;
                };
                if let Some(entry) = entry.as_object_mut() {
                    entry.insert("probe".into(), probe);
                }
            }
        }
    }

    // The managed hosts section is engine state, not editable model: report the
    // last write (or the zeroed default before the first sync) at the root.
    // `hosts` is never null, so the panel has one shape to render.
    let hosts = sv_net::hosts_sync::last_outcome().unwrap_or_default();
    let skipped: Vec<Value> = hosts
        .skipped
        .iter()
        .map(|s| serde_json::json!({"domain": s.domain, "reason": s.reason}))
        .collect();
    let warnings: Vec<Value> = hosts
        .warnings
        .iter()
        .map(|w| serde_json::json!({"domain": w.domain, "reason": w.reason}))
        .collect();
    let written_pins: Vec<Value> = hosts
        .written_pins
        .iter()
        .map(|p| serde_json::json!({"domain": p.domain, "ip": p.ip}))
        .collect();
    let mut hosts_json = serde_json::json!({
        "applied": hosts.applied,
        "written": hosts.written,
        "conflicts": hosts.conflicts,
        "skipped": skipped,
        "warnings": warnings,
        "written_pins": written_pins,
        "pending": sv_net::hosts_sync::pending_retry(),
        "error": hosts.error,
    });
    // macOS publishes a "do not dial this family" record beside a single-family
    // pin; it is reported on its own so `written_pins` stays the set of addresses
    // the rows chose. Windows never writes one and keeps the older shape.
    #[cfg(target_os = "macos")]
    {
        let blackholes: Vec<Value> = hosts
            .blackholes
            .iter()
            .map(|b| serde_json::json!({"domain": b.domain, "ip": b.ip, "family": b.family}))
            .collect();
        hosts_json["blackholes"] = serde_json::json!(blackholes);
    }
    out.insert("hosts".into(), hosts_json);

    if !out.contains_key("enabled") {
        let enabled = out
            .get("domains")
            .and_then(Value::as_array)
            .is_some_and(|domains| !domains.is_empty());
        out.insert("enabled".into(), Value::Bool(enabled));
    }
    if !out.contains_key("hits") {
        out.insert(
            "hits".into(),
            serde_json::json!({"total": 0, "direct": 0, "tunnel": 0}),
        );
    }
    Json(Value::Object(out)).into_response()
}

/// Re-stamp one submitted row with the engine-owned numbers (§6): the row's
/// `selection_rev`, and the `rev_stamp` of a pin it carries. The caller's
/// values are never consulted — a panel echoing the live card, or a hand-built
/// request, must not lower or invent a rev, because a live round, a hosts
/// record and a flow are all only honored while they match the row's live
/// number. The live row wins (it is what the engine's own comparisons read),
/// then the stored slot's row of the same name, then 0 for a row neither has.
fn keep_engine_revs(
    row: &mut sv_smart::Domain,
    live: Option<&sv_smart::Smart>,
    stored_body: Option<&Value>,
) {
    let name = row.domain.trim_end_matches('.');
    let same_name = |candidate: &str| candidate.trim_end_matches('.').eq_ignore_ascii_case(name);
    let live_row =
        live.and_then(|smart| smart.domains.iter().find(|entry| same_name(&entry.domain)));
    let stored_row = stored_body
        .and_then(|body| body.get("domains"))
        .and_then(Value::as_array)
        .and_then(|rows| {
            rows.iter().find(|entry| {
                entry
                    .get("domain")
                    .and_then(Value::as_str)
                    .is_some_and(|domain| same_name(domain))
            })
        });
    row.selection_rev = live_row
        .map(|entry| entry.selection_rev)
        .or_else(|| {
            stored_row
                .and_then(|entry| entry.get("selection_rev"))
                .and_then(Value::as_u64)
        })
        .unwrap_or(0);
    // A user save is a new configuration generation. Advancing it invalidates
    // a probe that was measured against the old row even while the new file is
    // still waiting for the watcher: without this, a generation reset to 0
    // lets that round apply its stale sample to the user's fresh edit.
    row.generation = live_row
        .map(|entry| entry.generation)
        .or_else(|| {
            stored_row
                .and_then(|entry| entry.get("generation"))
                .and_then(Value::as_u64)
        })
        .unwrap_or(0)
        .saturating_add(1);
    if let Some(pin) = row.pin.as_mut() {
        pin.rev_stamp = live_row
            .and_then(|entry| entry.pin.as_ref())
            .map(|stored_pin| stored_pin.rev_stamp)
            .or_else(|| {
                stored_row
                    .and_then(|entry| entry.get("pin"))
                    .and_then(|pin| pin.get("rev_stamp"))
                    .and_then(Value::as_u64)
            })
            .unwrap_or(0);
    }
}

/// `PUT /api/smart` takes one profile payload (`{group, resolvers, domains}`),
/// validates it, and only then writes. A key this build no longer has (an old
/// `group_id`) is accepted and dropped. No query upserts the active
/// profile; `?group=X` upserts profile X, creating its slot when X is a policy
/// group that has none, and answers 400 when neither `policy.cfg` nor
/// `smart.json` names X.
/// Either way every other profile in the store is copied through byte-for-value:
/// a save for one group must never delete another group's routing.
///
/// A validation failure leaves the file untouched: the engine's watcher would
/// otherwise move the bad file to `smart.json.bad` and turn routing off. The
/// read-modify-write runs inside the process-wide config lock — the same lock
/// the probe's persistence path takes on this file — so the two writers cannot
/// interleave into a file that never existed.
async fn smart_put(
    axum::extract::Query(query): axum::extract::Query<std::collections::HashMap<String, String>>,
    body: Result<Json<Value>, JsonRejection>,
) -> Response {
    let body = match body {
        Ok(Json(body)) => body,
        Err(e) => {
            return smart_problems(
                StatusCode::BAD_REQUEST,
                vec![format!("invalid JSON body: {e}")],
            )
        }
    };
    let active = active_group();
    let scoped = requested_group(&query);
    // A no-query save writes the active profile. With no active group there is
    // nothing to write into: an empty group name would add a slot that
    // `SmartFile::from_json` rejects, and the engine's next reload would
    // quarantine the whole store.
    let group = match scoped.clone().or_else(|| active.clone()) {
        Some(group) => group,
        None => {
            return smart_problems(
                StatusCode::BAD_REQUEST,
                vec!["no active group (没有活动组：引擎没有安装任何 profile)".to_string()],
            )
        }
    };
    // `group` names the slot; a payload without it (the panel's no-query save)
    // belongs to the group this request is scoped to.
    let mut body = body;
    if let Value::Object(map) = &mut body {
        map.entry("group".to_string())
            .or_insert_with(|| Value::String(group.clone()));
    }
    let submitted = match serde_json::from_value::<sv_smart::Profile>(body) {
        Ok(mut profile) => {
            profile.group = group.clone();
            profile
        }
        Err(e) => {
            return smart_problems(
                StatusCode::BAD_REQUEST,
                vec![format!("invalid smart config: {e}")],
            )
        }
    };
    // The same strict write-path validation as the flat model got, applied to
    // one profile: normalization, duplicate names, interval floor, request
    // shape. `version` is the store's, not the profile's, so it is not asked
    // of the caller.
    let model = sv_smart::Smart {
        version: sv_smart::VERSION,
        resolvers: submitted.resolvers,
        domains: submitted.domains,
    };
    let model = match model.prepare_for_write() {
        Ok(model) => model,
        Err(problems) => return smart_problems(StatusCode::BAD_REQUEST, problems),
    };
    let mut profile = sv_smart::Profile {
        group: group.clone(),
        resolvers: model.resolvers,
        domains: model.domains,
    };
    let domains = profile.domains.len();
    // The live rows this write could regress: only when this group is the one
    // the engine actually runs, and then the snapshot is the same live state
    // the probe layer compares its rounds against.
    let written = sv_model::config_lock::with_config_lock(
        || -> Result<bool, (StatusCode, Vec<String>)> {
            // Read the live model and invalidate in-flight probes under the
            // same config lock as the write. Outside it, a probe can persist
            // the old row between this save's file write and the epoch bump
            // and overwrite the user's edit.
            let live_now = active.as_deref() == Some(group.as_str());
            let live_smart = live_now
                .then(|| sv_net::routing::routing_snapshot().smart.clone());
            let mut file = match read_smart_file() {
                Ok(file) => file,
                Err(problem) => return Err((StatusCode::INTERNAL_SERVER_ERROR, vec![problem])),
            };
            if scoped.is_some() && !known_group(&file, &group) {
                return Err((StatusCode::BAD_REQUEST, vec![format!("没有名为 {group:?} 的组")]));
            }
            let stored_body = file.for_group(&group).map(|slot| slot.body.clone());
            for row in &mut profile.domains {
                keep_engine_revs(row, live_smart.as_deref(), stored_body.as_ref());
            }
            file.upsert(profile.clone());
            write_smart_file(&file)
                .map_err(|problem| (StatusCode::INTERNAL_SERVER_ERROR, vec![problem]))?;
            if live_now {
                // The file is the source of truth; the watcher reloads it.
                // Bumping the epoch here makes a probe already in flight drop
                // its result instead of overwriting the user's fresh save.
                sv_net::routing::invalidate_probes();
            }
            Ok(live_now)
        },
    );
    let live = match written {
        Ok(live) => live,
        Err((status, problems)) => return smart_problems(status, problems),
    };
    tracing::info!("smart PUT accepted for profile {group:?} ({domains} domains)");
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": true,
            "group": group,
            "live": live,
            "smart": profile,
            "problems": [],
        })),
    )
        .into_response()
}

fn smart_problems(status: StatusCode, problems: Vec<String>) -> Response {
    (
        status,
        Json(serde_json::json!({ "ok": false, "problems": problems })),
    )
        .into_response()
}

/// `POST /api/smart/test` measures one domain now, in the matching row's selected families, through
/// the same pinned path and budgets as the scheduler (`resolve` → `rank` →
/// method probe). It is read-only by construction: the probe stops before
/// `Domain::apply` and this handler never calls `atomic_file::write`, so a
/// manual test cannot move a route or disturb the next hysteresis vote.
async fn smart_test(body: Result<Json<Value>, JsonRejection>) -> Response {
    let body = match body {
        Ok(Json(Value::Object(body))) => Value::Object(body),
        Ok(_) => {
            return smart_problems(
                StatusCode::BAD_REQUEST,
                vec!["请求体必须是一个 JSON 对象".to_string()],
            )
        }
        Err(e) => {
            return smart_problems(
                StatusCode::BAD_REQUEST,
                vec![format!("invalid JSON body: {e}")],
            )
        }
    };
    let Some(raw_domain) = body.get("domain").and_then(Value::as_str) else {
        return smart_problems(StatusCode::BAD_REQUEST, vec!["domain 缺失".to_string()]);
    };
    // Same normalization the model applies on save: trim, drop the root dot,
    // case-fold. A row can be tested before it is ever written.
    let domain = raw_domain
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let method = match body.get("method").and_then(Value::as_str).unwrap_or("tls") {
        "tls" => sv_smart::Method::Tls,
        "http" => sv_smart::Method::Http,
        other => {
            return smart_problems(
                StatusCode::BAD_REQUEST,
                vec![format!("method 只能是 tls / http，收到 {other:?}")],
            )
        }
    };
    let request = body
        .get("request")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    // The mode comes from the string itself, exactly like the save path: an
    // empty or http(s)-URL request is URL mode, a GET/HEAD text is a template.
    // `auto_http` in the body is accepted for compatibility and ignored.
    let trimmed = request.trim();
    let auto_http = trimmed.is_empty() || sv_smart::is_http_url(trimmed);
    // A test is not a way around write-time validation: the same strict check
    // a save would run (scheme, userinfo, port 0, GET/HEAD). A URL's host is
    // not required to be the entry name: the row probes that host and pins it
    // under the entry name.
    let mut candidate = sv_smart::Domain::new(domain.clone());
    candidate.method = method;
    candidate.request = request.clone();
    candidate.auto_http = auto_http;
    if let Err(problem) = candidate.validate() {
        return smart_problems(StatusCode::BAD_REQUEST, vec![problem.to_string()]);
    }
    if method == sv_smart::Method::Http {
        if let Err(problem) = sv_smart::validate_http_request(&request, &domain) {
            return smart_problems(StatusCode::BAD_REQUEST, vec![problem.to_string()]);
        }
    }
    let resolvers = smart_test_resolvers();
    let families = smart_test_families(&domain);
    let report = sv_net::probe::test(&domain, method, &request, auto_http, &resolvers, &families)
        .await;
    Json(report).into_response()
}

/// `POST /api/smart/packet-test {url, timeout_ms?}` — the one-packet
/// diagnostic: dial the URL host through the same pinned path and candidate
/// ranking as the scheduler, then stop at the first body-data read. One
/// deadline (default 5000 ms, clamped to 500..15000) covers DNS, the ranked
/// dials, TLS, the request, the head and that read; expiring before any body
/// byte is `stalled`, never a success. Read-only by construction: no pin, no
/// sample, no `LAST_PROBES`, no hosts sync, no file write.
async fn smart_packet_test(body: Result<Json<Value>, JsonRejection>) -> Response {
    let body = match body {
        Ok(Json(Value::Object(body))) => Value::Object(body),
        Ok(_) => {
            return smart_problems(
                StatusCode::BAD_REQUEST,
                vec!["请求体必须是一个 JSON 对象".to_string()],
            )
        }
        Err(e) => {
            return smart_problems(
                StatusCode::BAD_REQUEST,
                vec![format!("invalid JSON body: {e}")],
            )
        }
    };
    let Some(raw_url) = body.get("url").and_then(Value::as_str) else {
        return smart_problems(StatusCode::BAD_REQUEST, vec!["url 缺失".to_string()]);
    };
    let url = raw_url.trim();
    if !sv_smart::is_http_url(url) {
        return smart_problems(
            StatusCode::BAD_REQUEST,
            vec![format!("url 必须是 http(s) URL，收到 {raw_url:?}")],
        );
    }
    let timeout_ms = match body.get("timeout_ms") {
        None => 5_000,
        Some(Value::Number(n)) => match n.as_u64() {
            Some(v) => v.clamp(500, 15_000),
            None => {
                return smart_problems(
                    StatusCode::BAD_REQUEST,
                    vec!["timeout_ms 必须是整数毫秒（500..15000）".to_string()],
                )
            }
        },
        Some(other) => {
            return smart_problems(
                StatusCode::BAD_REQUEST,
                vec![format!("timeout_ms 必须是整数毫秒（500..15000），收到 {other}")],
            )
        }
    };
    let report = sv_net::probe::packet_test(url, timeout_ms).await;
    Json(report).into_response()
}

/// The scheduler resolves through the live snapshot. Before the first install
/// (or with smart routing off) the file the panel edits is the next best
/// source; an unreadable file falls back to the system resolver rather than
/// blocking a manual test.
fn smart_test_resolvers() -> Vec<String> {
    if let Some(snapshot) = sv_net::smart_snapshot() {
        return snapshot.resolvers.clone();
    }
    let group = match active_group() {
        Some(group) => group,
        // No profile installed and no readable policy: fall back to the system
        // resolver rather than guess a profile.
        None => return Vec::new(),
    };
    read_smart_file()
        .ok()
        .and_then(|file| file.profile_smart(&group).ok())
        .map(|smart| smart.resolvers)
        .unwrap_or_default()
}

/// The families a manual test may touch: exactly the matching row's selected
/// exits. An unconfigured ad-hoc name is the only case that probes both.
fn smart_test_families(domain: &str) -> Vec<sv_smart::Family> {
    let from_smart = |smart: &sv_smart::Smart| {
        smart
            .matches(domain)
            .map(|i| smart.domains[i].exit_set().families)
    };
    if let Some(snapshot) = sv_net::smart_snapshot() {
        if let Some(families) = from_smart(&snapshot) {
            return families;
        }
    }
    if let Some(group) = active_group() {
        if let Ok(file) = read_smart_file() {
            if let Ok(smart) = file.profile_smart(&group) {
                if let Some(families) = from_smart(&smart) {
                    return families;
                }
            }
        }
    }
    vec![sv_smart::Family::V4, sv_smart::Family::V6]
}

async fn probe_now(State(ctx): State<Arc<Ctx>>, body: Option<Json<Value>>) -> Response {
    let dash = ctx.dash.clone();
    let body = body.map(|Json(v)| v).unwrap_or(Value::Null);
    let names: Vec<String> = body
        .get("names")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let only: Vec<String> = body
        .get("only")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let explicit = !names.is_empty();
    let (names, only) = if explicit {
        (names, only)
    } else if let Some(group) = body.get("group").filter(|g| !g.is_null()) {
        match dash.resolve_group(group) {
            Some(members) if members.is_empty() => {
                // An empty group is not "probe everything"; report no rows.
                return Json(sv_net::select::probe_result(false)).into_response();
            }
            Some(members) => (members, Vec::new()),
            None => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "error": "没有这个节点组" })),
                )
                    .into_response();
            }
        }
    } else {
        (Vec::new(), only)
    };
    match tokio::task::spawn_blocking(move || dash.probe_filtered(&names, &only, explicit)).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn quit(State(ctx): State<Arc<Ctx>>) -> Json<Value> {
    Json(ctx.dash.request_quit())
}

async fn subscription(State(ctx): State<Arc<Ctx>>) -> Json<Value> {
    Json(ctx.dash.subscription_json())
}

async fn subscription_put(
    State(ctx): State<Arc<Ctx>>,
    Json(body): Json<Value>,
) -> Response {
    let Some(url) = body.get("url").and_then(|v| v.as_str()) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "url 缺失" })),
        )
            .into_response();
    };
    let out = ctx.dash.set_subscription_url(url);
    let ok = out.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
    if ok {
        Json(out).into_response()
    } else {
        (StatusCode::BAD_REQUEST, Json(out)).into_response()
    }
}

async fn subscription_refresh(State(ctx): State<Arc<Ctx>>) -> Json<Value> {
    Json(ctx.dash.request_refresh_json())
}

async fn ws_events(ws: WebSocketUpgrade, State(ctx): State<Arc<Ctx>>) -> Response {
    let proto = format!("smtv.{}", ctx.token);
    ws.protocols([proto])
        .on_upgrade(move |socket| run_ws(socket, ctx))
}

async fn run_ws(mut socket: WebSocket, ctx: Arc<Ctx>) {
    let mut tick = tokio::time::interval(Duration::from_millis(500));
    loop {
        tokio::select! {
            _ = tick.tick() => {
                ctx.touch();
                let payload = serde_json::to_string(&ctx.dash.state_json()).unwrap_or_default();
                if socket.send(Message::Text(payload.into())).await.is_err() {
                    break;
                }
            }
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(_)) => ctx.touch(),
                    _ => break,
                }
            }
        }
    }
}

fn tick_refusal(status: StatusCode, problem: String) -> Response {
    (status, Json(serde_json::json!({ "ok": false, "error": problem }))).into_response()
}

fn tick_mode_name(mode: sv_net::tick::Mode) -> &'static str {
    match mode {
        sv_net::tick::Mode::Ip => "ip",
        sv_net::tick::Mode::Tunnel => "tunnel",
    }
}

/// `POST /api/tick {domain,mode,ip?,ttl_s?}`: a memory-only, time-boxed route.
///
/// An `ip` tick is only committed when this hosts write actually publishes its
/// pin — the receipt is scanned rather than trusting `applied`, because a write
/// can land while the resolver-cache flush still reports an error. A missing
/// pin rolls the registry back so no flow can use an address the resolver does
/// not have. `tunnel` touches no file at all.
async fn tick_post(body: Result<Json<Value>, JsonRejection>) -> Response {
    let body = match body {
        Ok(Json(body)) => body,
        Err(e) => return tick_refusal(StatusCode::BAD_REQUEST, format!("invalid JSON body: {e}")),
    };
    let Some(domain) = body.get("domain").and_then(Value::as_str) else {
        return tick_refusal(StatusCode::BAD_REQUEST, "domain is required".into());
    };
    // The hosts writer's name rules are the authority for what a tick domain
    // may be: a wildcard or a name it cannot publish must not be accepted even
    // in tunnel mode, where this POST does not reach the writer.
    let domain = sv_net::tick::canonical_key(domain);
    if let Err(problem) = sv_smart::validate_names(&[domain.clone()]) {
        return tick_refusal(StatusCode::BAD_REQUEST, problem);
    }
    let mode = match body.get("mode").and_then(Value::as_str) {
        Some("ip") => sv_net::tick::Mode::Ip,
        Some("tunnel") => sv_net::tick::Mode::Tunnel,
        _ => return tick_refusal(StatusCode::BAD_REQUEST, "mode must be ip or tunnel".into()),
    };
    let ip = match body.get("ip") {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) => match text.parse::<std::net::IpAddr>() {
            Ok(ip) => Some(ip),
            Err(_) => {
                return tick_refusal(
                    StatusCode::BAD_REQUEST,
                    "ip must be one public unicast address".into(),
                )
            }
        },
        Some(_) => {
            return tick_refusal(
                StatusCode::BAD_REQUEST,
                "ip must be one public unicast address".into(),
            )
        }
    };
    let ttl_s = match body.get("ttl_s") {
        None | Some(Value::Null) => 60,
        Some(value) => match value.as_u64() {
            Some(ttl) => ttl,
            None => {
                return tick_refusal(
                    StatusCode::BAD_REQUEST,
                    "ttl_s must be an integer between 1 and 180".into(),
                )
            }
        },
    };
    if mode == sv_net::tick::Mode::Ip && ip.is_none() {
        return tick_refusal(StatusCode::BAD_REQUEST, "ip mode requires an IP address".into());
    }
    if mode == sv_net::tick::Mode::Tunnel && ip.is_some() {
        return tick_refusal(StatusCode::BAD_REQUEST, "tunnel mode requires no IP address".into());
    }

    let outcome = match sv_net::tick::install(&domain, mode, ip, ttl_s) {
        Ok(outcome) => outcome,
        Err(problem) => return tick_refusal(StatusCode::BAD_REQUEST, problem),
    };
    // A replacement can remove an IP pin (IP -> tunnel) even though the new
    // mode is tunnel; rebuild hosts for every replacement, not only for the
    // IP mode that is currently being installed.
    let mut hosts_warning: Option<String> = None;
    if mode == sv_net::tick::Mode::Ip || outcome.replaced {
        // IP installs must not use an outer timeout: dropping the join handle
        // leaves a blocking sync that can write the pin after rollback. The
        // sync itself bounds gate acquisition, and this await owns the task.
        let receipt = if mode == sv_net::tick::Mode::Ip {
            match tokio::task::spawn_blocking(sv_net::hosts_sync::sync_now).await {
                Ok(receipt) => receipt,
                Err(_) => {
                    // The installed tick has no hosts write behind it; remove
                    // only this request's exact entry before reporting the
                    // internal failure, or a concurrent replacement would be
                    // deleted too.
                    sv_net::tick::remove_if_matching(&outcome.domain, outcome.mode, outcome.ip);
                    return tick_refusal(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "hosts sync task failed".into(),
                    );
                }
            }
        } else {
            match tokio::time::timeout(
                Duration::from_secs(3),
                tokio::task::spawn_blocking(sv_net::hosts_sync::sync_now),
            )
            .await
            {
                Ok(Ok(receipt)) => receipt,
                Ok(Err(e)) => {
                    hosts_warning = Some(format!("hosts sync task failed: {e}"));
                    sv_net::hosts_file::Outcome::default()
                }
                Err(_) => {
                    hosts_warning = Some("hosts rebuild timed out".into());
                    sv_net::hosts_file::Outcome::default()
                }
            }
        };
        if mode == sv_net::tick::Mode::Ip {
            let installed_ip = outcome.ip;
            if !receipt.written_pins.iter().any(|pin| {
                pin.domain.eq(&outcome.domain)
                    && installed_ip.is_some_and(|ip| pin.ip == ip.to_string())
            }) {
                // A concurrent POST may have replaced this domain while sync r
                // the registry only removes the entry this request installed.
                sv_net::tick::remove_if_matching(&outcome.domain, outcome.mode, outcome.ip);
                let why = receipt.error.unwrap_or_else(|| {
                    format!("hosts pin for {} was not written", outcome.domain)
                });
                return tick_refusal(StatusCode::CONFLICT, why);
            }
        } else if !receipt.applied || receipt.error.is_some() {
            hosts_warning = receipt.error.or_else(|| Some("hosts rebuild did not apply".into()));
        }
    }

    let status = if outcome.replaced { StatusCode::OK } else { StatusCode::CREATED };
    (
        status,
        Json(serde_json::json!({
            "domain": outcome.domain,
            "mode": tick_mode_name(outcome.mode),
            "ip": outcome.ip.map(|ip| ip.to_string()),
            "ttl_s": ttl_s,
            "expires_at_ms": outcome.expires_at_ms,
            "replaced": outcome.replaced,
            "hosts_warning": hosts_warning,
        })),
    )
        .into_response()
}

/// `GET /api/tick`: the live registry, newest remaining time first is not a
/// thing here — the registry's deterministic domain order is kept so agents
/// can diff two reads without noise.
async fn tick_list() -> Json<Value> {
    let ticks: Vec<Value> = sv_net::tick::list()
        .into_iter()
        .map(|view| {
            serde_json::json!({
                "domain": view.domain,
                "mode": tick_mode_name(view.mode),
                "ip": view.ip.map(|ip| ip.to_string()),
                "expires_in_s": view.expires_in_s,
                "expires_at_ms": view.expires_at_ms,
            })
        })
        .collect();
    Json(serde_json::json!({ "ticks": ticks }))
}

/// `DELETE /api/tick?domain=X`: removing an IP tick also rebuilds hosts right
/// away, so its pin cannot outlive the route it was installed for.
async fn tick_delete(
    axum::extract::Query(query): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Response {
    let Some(domain) = query.get("domain").map(String::as_str).filter(|d| !d.trim().is_empty())
    else {
        return tick_refusal(StatusCode::BAD_REQUEST, "domain is required".into());
    };
    let Some(_removed) = sv_net::tick::remove(domain) else {
        return tick_refusal(StatusCode::NOT_FOUND, format!("no tick for {domain}"));
    };
    let hosts_warning = match tokio::time::timeout(
        Duration::from_secs(3),
        tokio::task::spawn_blocking(sv_net::hosts_sync::sync_now),
    )
    .await
    {
        Ok(Ok(outcome)) if outcome.applied && outcome.error.is_none() => None,
        Ok(Ok(outcome)) => outcome.error,
        Ok(Err(e)) => Some(format!("hosts sync task failed: {e}")),
        Err(_) => Some("hosts sync timed out".into()),
    };
    (StatusCode::OK, Json(serde_json::json!({
        "ok": true,
        "domain": domain,
        "hosts_warning": hosts_warning,
    }))).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    struct Fake;

    impl Dashboard for Fake {
        fn state_json(&self) -> Value {
            json!({"tun": false, "plan_rev": 1})
        }
        fn nodes_json(&self) -> Value {
            json!([{"name": "hk-example-1", "latency_ms": 353}])
        }
        fn connections_json(&self) -> Value {
            json!([])
        }
        /// The host half of `/api/reload`, faithful to the engine's: write the
        /// text, then hand the active group's pipeline to the forwarder. It
        /// deliberately does **not** look at `active:` — refusing a group switch
        /// is the control plane's job, which is what the reload tests measure.
        fn reload_json(&self, text: Option<&str>) -> Value {
            let path = sv_rules::policy::resolve_path();
            if let Some(text) = text {
                if let Some(dir) = path.parent() {
                    let _ = std::fs::create_dir_all(dir);
                }
                if let Err(e) = sv_model::atomic_file::write(&path, text.as_bytes()) {
                    return json!({ "ok": false, "error": e.to_string() });
                }
            }
            let Some(policy) = sv_rules::policy::Policy::load(&path) else {
                return json!({ "ok": false, "error": "no policy file" });
            };
            let group = policy
                .groups
                .get(policy.active)
                .map(|g| g.name.clone())
                .unwrap_or_default();
            let Some(active) = policy.active_pipeline().cloned() else {
                return json!({ "ok": false, "error": "策略文件里没有可用的组" });
            };
            let generation =
                sv_net::install_routing(sv_net::RoutingUpdate::Pipeline(std::sync::Arc::new(active)));
            json!({ "ok": true, "group": group, "generation": generation })
        }
    }

    fn start(idle: Duration) -> ControlHandle {
        ControlHost::start(
            ControlConfig { token: "t0k".into(), port: 0, idle },
            Arc::new(Fake),
        )
        .unwrap()
    }

    /// Publishes a routing snapshot whose smart half is this model. `profile` is
    /// the policy group the engine then owns — the only profile identity there
    /// is, so the card and the probe writer both read it from here.
    fn install(model: Arc<sv_smart::Smart>, profile: &str) -> u64 {
        sv_net::install_routing(sv_net::RoutingUpdate::Smart { profile, smart: model })
    }

    #[tokio::test]
    async fn rejects_missing_and_wrong_token() {
        let h = start(Duration::from_secs(30));
        let base = format!("http://{}", h.addr);
        let c = reqwest::Client::new();

        assert_eq!(c.get(format!("{base}/api/state")).send().await.unwrap().status(), 401);
        assert_eq!(
            c.get(format!("{base}/api/state"))
                .bearer_auth("wrong")
                .send()
                .await
                .unwrap()
                .status(),
            401
        );
        let ok = c
            .get(format!("{base}/api/state"))
            .bearer_auth("t0k")
            .send()
            .await
            .unwrap();
        assert_eq!(ok.status(), 200);
        assert_eq!(ok.json::<Value>().await.unwrap()["plan_rev"], 1);

        h.shutdown();
    }

    #[tokio::test]
    async fn the_smart_card_is_served_only_with_a_token() {
        let h = start(Duration::from_secs(30));
        let base = format!("http://{}", h.addr);
        let c = reqwest::Client::new();

        assert_eq!(
            c.get(format!("{base}/api/smart"))
                .send()
                .await
                .unwrap()
                .status(),
            401
        );
        let ok = c
            .get(format!("{base}/api/smart"))
            .bearer_auth("t0k")
            .send()
            .await
            .unwrap();
        assert_eq!(ok.status(), 200);
        // The endpoint always answers an object now; the editable model rides
        // under `smart` and the card fields stay at the top level.
        let card = ok.json::<Value>().await.unwrap();
        assert!(card.is_object(), "card must be an object: {card}");
        assert!(card.get("smart").is_some(), "edit base missing: {card}");

        h.shutdown();
    }

    #[tokio::test]
    async fn a_group_with_no_profile_yet_reads_as_empty_and_the_first_save_creates_it() {
        // The panel opens a group that has no smart.json at all, or no slot for
        // it, and must get an editable empty profile rather than a problem it
        // cannot act on. `smart_problem` is for a file that exists and does not
        // parse.
        let _serial = SMART_ENV.lock().await;
        let dir = smart_temp_dir("no-profile");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("smart.json");
        std::env::set_var("SMARTVPN_SMART", &path);
        install(Arc::new(sv_smart::Smart::default()), "A");

        let h = start(Duration::from_secs(30));
        let base = format!("http://{}", h.addr);
        let c = reqwest::Client::new();

        let card = get_smart(&c, &base, None).await;
        assert_eq!(card["live"], true, "{card}");
        assert_eq!(card["group"], "A");
        assert!(card["smart"].is_object(), "an empty edit base: {card}");
        assert_eq!(card["smart"]["domains"], json!([]));
        assert_eq!(card["domains"], json!([]));
        assert!(card.get("smart_problem").is_none(), "{card}");

        // The first save for this group is accepted and creates the slot.
        let (status, out) = put_smart(
            &c,
            &base,
            None,
            &json!({"domains": [{"domain": "a.example.com"}]}),
        )
        .await;
        assert_eq!(status, 200, "{out}");
        let file = sv_smart::SmartFile::from_json(&std::fs::read_to_string(&path).unwrap())
            .expect("the save wrote a v2 store");
        assert_eq!(file.profiles.len(), 1, "one slot, this group");
        assert_eq!(file.for_group("A").expect("the new slot").group, "A");

        h.shutdown();
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn with_no_active_group_the_card_stays_readable_and_a_no_query_put_is_refused() {
        // An unreadable policy leaves the engine with no profile identity, and
        // the engine never records a blank name. The card still answers so the
        // panel has something to render, but a no-query save has no slot to
        // write: an empty group would add a row the store refuses to read back,
        // and the engine's next reload would quarantine the file.
        let _serial = SMART_ENV.lock().await;
        let dir = smart_temp_dir("no-active-group");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("smart.json");
        std::env::set_var("SMARTVPN_SMART", &path);
        std::env::set_var("SMARTVPN_POLICY", dir.join("policy.cfg"));
        // One gate stage and no `[decide]`: the policy exists but does not parse.
        std::fs::write(
            &dir.join("policy.cfg"),
            "active: 甲\ngroup: 甲\n[gate] a\nmode: whitelist\n",
        )
        .unwrap();
        install(Arc::new(sv_smart::Smart::default()), "");
        assert_eq!(
            sv_net::routing::routing_snapshot().profile,
            "",
            "a blank install records no identity"
        );
        std::fs::write(&path, TWO_PROFILES).unwrap();

        let h = start(Duration::from_secs(30));
        let base = format!("http://{}", h.addr);
        let c = reqwest::Client::new();

        let card = get_smart(&c, &base, None).await;
        assert!(card["smart"].is_object(), "the card keeps an edit base: {card}");
        assert_eq!(card["smart"]["domains"], json!([]));
        assert_eq!(card["group"], Value::Null, "nothing is active: {card}");
        assert_eq!(card["live"], false, "{card}");
        assert!(card.get("smart_problem").is_none(), "{card}");

        let (status, out) = put_smart(
            &c,
            &base,
            None,
            &json!({"domains": [{"domain": "x.example.com"}]}),
        )
        .await;
        assert_eq!(status, 400, "{out}");
        assert!(
            out["problems"]
                .as_array()
                .is_some_and(|p| p.iter().any(|m| m
                    .as_str()
                    .unwrap_or_default()
                    .contains("no active group"))),
            "{out}"
        );
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            TWO_PROFILES,
            "a refused save appends no empty-group slot"
        );

        // A scoped save still works: the request names the group it owns.
        let (status, out) = put_smart(
            &c,
            &base,
            Some("B"),
            &json!({"group": "B", "domains": [{"domain": "b.example.com"}]}),
        )
        .await;
        assert_eq!(status, 200, "{out}");
        assert_eq!(out["live"], false, "nothing is live with no installed profile");

        h.shutdown();
        install(Arc::new(sv_smart::Smart::default()), "A");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn hosts_is_never_null_and_probe_overlays_only_the_root_domains() {
        let _serial = SMART_ENV.lock().await;
        let dir = smart_temp_dir("shape");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("smart.json");
        std::env::set_var("SMARTVPN_SMART", &path);
        let h = start(Duration::from_secs(30));
        let base = format!("http://{}", h.addr);
        let c = reqwest::Client::new();

        // Before the first sync there is no outcome; the field is still a full
        // object with the zero values, never null. Another test of this process
        // may already have run one — activation syncs hosts — so the zeros are
        // asserted only while the process really has no outcome, and when it has
        // one the card has to mirror it.
        let card: Value = c
            .get(format!("{base}/api/smart"))
            .bearer_auth("t0k")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let hosts = card
            .get("hosts")
            .and_then(Value::as_object)
            .unwrap_or_else(|| panic!("hosts must be an object before sync: {card}"));
        match sv_net::hosts_sync::last_outcome() {
            None => {
                assert_eq!(hosts["applied"], false);
                assert_eq!(hosts["written"], 0);
                assert_eq!(hosts["conflicts"], json!([]));
                assert_eq!(hosts["skipped"], json!([]));
                assert_eq!(hosts["warnings"], json!([]));
                assert_eq!(hosts["written_pins"], json!([]));
                assert_eq!(hosts["error"], Value::Null);
            }
            Some(last) => {
                assert_eq!(hosts["applied"], json!(last.applied), "{hosts:?}");
                assert_eq!(hosts["written"], json!(last.written), "{hosts:?}");
                assert_eq!(hosts["conflicts"], json!(last.conflicts), "{hosts:?}");
                assert_eq!(
                    hosts["error"].as_str(),
                    last.error.as_deref(),
                    "{hosts:?}"
                );
                for key in ["skipped", "warnings", "written_pins"] {
                    assert!(hosts[key].is_array(), "{key} must stay an array: {hosts:?}");
                }
            }
        }
        assert!(hosts.contains_key("pending"));
        assert!(card["domains"].as_array().is_some_and(Vec::is_empty));

        // One configured domain with a finished probe round. The root entry is
        // the live view; `smart` stays the file-backed edit base. The engine
        // runs profile "A", so the no-query GET reads exactly that profile.
        std::fs::write(
            &path,
            json!({
                "version": 2,
                "profiles": [{
                    "group": "A",
                    "resolvers": [],
                    "domains": [{"domain": "example.com"}],
                }],
            })
            .to_string(),
        )
        .unwrap();
        let model = sv_smart::SmartFile::from_json(&std::fs::read_to_string(&path).unwrap())
            .unwrap()
            .profile_smart("A")
            .unwrap();
        install(Arc::new(model), "A");
        sv_net::probe::record_last_probe(
            "example.com",
            sv_net::probe::LastProbe {
                at_ms: 1_700_000_000_000,
                target: String::new(),
                v4: sv_net::probe::ProbeFamily {
                    sample: sv_smart::Sample::Fast,
                    addr: Some("203.0.113.7".into()),
                    method_ms: Some(23),
                    tcp_ms: Some(9),
                    ok: true,
                },
                v6: sv_net::probe::ProbeFamily {
                    sample: sv_smart::Sample::Absent,
                    addr: None,
                    method_ms: None,
                    tcp_ms: None,
                    ok: false,
                },
                selected: Some(sv_net::probe::Selected {
                    family: sv_smart::Family::V4,
                    addr: "203.0.113.7".into(),
                    method_ms: Some(23),
                    tcp_ms: Some(9),
                }),
                selection_rev: 3,
                tunnel: sv_smart::TunnelSample::NotMeasured,
            },
        );

        let card: Value = c
            .get(format!("{base}/api/smart"))
            .bearer_auth("t0k")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let root = &card["domains"][0];
        assert_eq!(root["domain"], "example.com");
        assert_eq!(root["probe"]["at_ms"], 1_700_000_000_000u64);
        assert_eq!(root["probe"]["v4"]["sample"], "fast");
        assert_eq!(root["probe"]["v4"]["addr"], "203.0.113.7");
        assert_eq!(root["probe"]["v4"]["method_ms"], 23);
        assert_eq!(root["probe"]["v4"]["tcp_ms"], 9);
        assert_eq!(root["probe"]["v6"]["sample"], "absent");
        assert!(
            root["probe"]["v6"].get("addr").is_none()
                && root["probe"]["v6"].get("method_ms").is_none()
                && root["probe"]["v6"].get("tcp_ms").is_none(),
            "an absent family has no address and no measurement: {root}"
        );
        // §4: the round the planner is allowed to use — the committed address,
        // the rev it was published at, and what the round learned about the
        // tunnel.
        assert_eq!(root["probe"]["selection_rev"], 3u64, "{root}");
        assert_eq!(root["probe"]["tunnel"], "not_measured", "{root}");
        assert_eq!(root["probe"]["selected"]["family"], "v4", "{root}");
        assert_eq!(root["probe"]["selected"]["addr"], "203.0.113.7", "{root}");
        assert_eq!(root["probe"]["selected"]["method_ms"], 23, "{root}");
        assert_eq!(root["probe"]["selected"]["tcp_ms"], 9, "{root}");
        // A probe in the edit base would be saved back into smart.json by the
        // panel's next PUT.
        assert!(
            card["smart"]["domains"][0].get("probe").is_none(),
            "probe leaked into the edit base: {card}"
        );
        assert!(card.get("hosts").is_some(), "hosts must stay at the root");
        assert!(card["smart"].get("hosts").is_none());

        h.shutdown();
        // Leave the process-wide snapshot empty: an install with entries makes
        // the next `install` rebuild the Arc (hysteresis carry-over), and
        // another test's identity assertion would then depend on test order.
        install(Arc::new(sv_smart::Smart::default()), "A");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A card whose live rows carry a selection rev. This is the shape
    /// `EngineState::smart_json` sends (sv-cli builds it from the live snapshot);
    /// the fixture keeps it to the one row and the keys the merge reads, so what
    /// is under test is the merge, not the engine.
    struct RevCard {
        rows: Value,
        diagnostics: Value,
    }

    impl Dashboard for RevCard {
        fn state_json(&self) -> Value {
            json!({"tun": false, "plan_rev": 1})
        }
        fn nodes_json(&self) -> Value {
            json!([])
        }
        fn connections_json(&self) -> Value {
            json!([])
        }
        fn smart_json(&self) -> Value {
            json!({
                "enabled": true,
                "group": "A",
                "live": true,
                "hits": {"total": 0, "direct": 0, "tunnel": 0},
                "domains": self.rows,
                "diagnostics": self.diagnostics,
            })
        }
    }

    /// §6: the rev belongs to the live row, so the card's live view has to carry
    /// it — a panel that cannot see a row's rev cannot tell its current decision
    /// from a stale one. The edit base stays exactly what the file says: the
    /// engine's number is never handed back as a user field.
    #[tokio::test]
    async fn the_live_view_carries_the_selection_rev_the_edit_base_does_not() {
        let _serial = SMART_ENV.lock().await;
        let dir = smart_temp_dir("selection-rev");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("smart.json");
        std::env::set_var("SMARTVPN_SMART", &path);
        std::env::set_var("SMARTVPN_POLICY", dir.join("policy.txt"));
        std::fs::write(
            dir.join("policy.txt"),
            "# SmartVPN routing policy\nactive = \"A\"\n",
        )
        .unwrap();
        // The stored row has no rev of its own: the file was written before the
        // engine moved this row three times.
        std::fs::write(
            &path,
            json!({
                "version": 2,
                "profiles": [{
                    "group": "A",
                    "resolvers": [],
                    "domains": [{"domain": "example.com"}],
                }],
            })
            .to_string(),
        )
        .unwrap();
        install(Arc::new(sv_smart::Smart::default()), "A");

        let h = ControlHost::start(
            ControlConfig {
                token: "t0k".into(),
                port: 0,
                idle: Duration::from_secs(30),
            },
            Arc::new(RevCard {
                rows: json!([{
                    "domain": "example.com",
                    "state": "force_v4",
                    "generation": 1,
                    "selection_rev": 7,
                    "manual": false,
                    "next_check_at": 1_234,
                    "last": {"v4": "fast", "v6": "absent"},
                    "pin": null,
                }]),
                diagnostics: json!({
                    "superseded_pool": {"entries": 0, "oldest_silence_ms": 0},
                    "reaper": {
                        "scans": 0, "closed": 0,
                        "deferred_by_cap": 0, "dropped_ended": 0, "panics": 0
                    },
                }),
            }),
        )
        .unwrap();
        let base = format!("http://{}", h.addr);
        let c = reqwest::Client::new();
        let card: Value = c
            .get(format!("{base}/api/smart"))
            .bearer_auth("t0k")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            card["domains"][0]["selection_rev"],
            7u64,
            "the live view follows the engine: {card}"
        );
        assert_eq!(
            card["domains"][0]["state"], "force_v4",
            "the rev joins the other engine-owned keys, it does not replace them: {card}"
        );
        assert_eq!(
            card["smart"]["domains"][0]["selection_rev"],
            0u64,
            "the edit base stays the file's bytes: {card}"
        );

        h.shutdown();
        install(Arc::new(sv_smart::Smart::default()), "A");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// True when `key` appears nowhere in the value's object tree.
    fn no_key(value: &Value, key: &str) -> bool {
        match value {
            Value::Object(map) => {
                !map.contains_key(key) && map.values().all(|v| no_key(v, key))
            }
            Value::Array(items) => items.iter().all(|v| no_key(v, key)),
            _ => true,
        }
    }

    /// §7/§23: the row's round receipt and the pool/reaper counters ride the
    /// live card so the panel can see which decision was confirmed and what the
    /// grace machinery is holding. They never enter the edit base: a number the
    /// engine owns must not come back as a field the panel can save, and a save
    /// that echoes the live rows must still write only the file's own fields.
    #[tokio::test]
    async fn the_receipt_and_counters_ride_the_card_never_the_edit_base() {
        let _serial = SMART_ENV.lock().await;
        let dir = smart_temp_dir("receipt-diagnostics");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("smart.json");
        std::env::set_var("SMARTVPN_SMART", &path);
        std::env::set_var("SMARTVPN_POLICY", dir.join("policy.txt"));
        std::fs::write(
            dir.join("policy.txt"),
            "# SmartVPN routing policy\nactive = \"A\"\n",
        )
        .unwrap();
        std::fs::write(
            &path,
            json!({
                "version": 2,
                "profiles": [{
                    "group": "A",
                    "resolvers": [],
                    "domains": [{"domain": "example.com"}],
                }],
            })
            .to_string(),
        )
        .unwrap();
        install(Arc::new(sv_smart::Smart::default()), "A");

        let h = ControlHost::start(
            ControlConfig {
                token: "t0k".into(),
                port: 0,
                idle: Duration::from_secs(30),
            },
            Arc::new(RevCard {
                rows: json!([{
                    "domain": "example.com",
                    "state": "force_v4",
                    "generation": 1,
                    "selection_rev": 7,
                    "receipt": "verified",
                    "round": {
                        "outcome": "alternative",
                        "base_rev": 4,
                        "validated_rev": 7,
                        "joined": 2,
                        "age_ms": 120
                    },
                    "manual": false,
                    "next_check_at": 1_234,
                    "last": {"v4": "fast", "v6": "absent"},
                    "pin": null,
                }]),
                diagnostics: json!({
                    "superseded_pool": {"entries": 3, "oldest_silence_ms": 1_500},
                    "reaper": {
                        "scans": 41, "closed": 3,
                        "deferred_by_cap": 0, "dropped_ended": 1, "panics": 0
                    },
                }),
            }),
        )
        .unwrap();
        let base = format!("http://{}", h.addr);
        let c = reqwest::Client::new();
        let card: Value = c
            .get(format!("{base}/api/smart"))
            .bearer_auth("t0k")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();

        // The live view carries the engine's numbers…
        assert_eq!(
            card["domains"][0]["receipt"], "verified",
            "the row shows whether its last round's commit was confirmed: {card}"
        );
        assert_eq!(
            card["domains"][0]["round"]["outcome"], "alternative",
            "the row names the round that owns its slot: {card}"
        );
        assert_eq!(card["domains"][0]["round"]["base_rev"], 4u64, "{card}");
        assert_eq!(card["domains"][0]["round"]["validated_rev"], 7u64, "{card}");
        assert_eq!(card["domains"][0]["round"]["joined"], 2u64, "{card}");
        assert_eq!(card["domains"][0]["round"]["age_ms"], 120u64, "{card}");
        assert_eq!(
            card["diagnostics"]["superseded_pool"]["entries"], 3u64,
            "the pool size rides the card root: {card}"
        );
        assert_eq!(
            card["diagnostics"]["superseded_pool"]["oldest_silence_ms"],
            1_500u64,
            "{card}"
        );
        assert_eq!(
            card["diagnostics"]["reaper"]["scans"], 41u64,
            "the reaper counters too: {card}"
        );
        // …and the edit base stays exactly the file's model — no receipt, no
        // counters, and no baseline/suppression state either.
        assert!(
            card["smart"]["domains"][0].get("receipt").is_none(),
            "a receipt in the edit base would be saved back into smart.json: {card}"
        );
        assert!(
            card["smart"]["domains"][0].get("round").is_none(),
            "a round object in the edit base would be saved back too: {card}"
        );
        assert!(
            card["smart"].get("diagnostics").is_none(),
            "counters in the edit base would be editable engine state: {card}"
        );
        for forbidden in ["baseline", "suppression", "suppressed"] {
            assert!(
                no_key(&card, forbidden),
                "{forbidden} has no place on the card: {card}"
            );
        }

        // A save that echoes the whole live row (a dumb panel, a copy-paste)
        // still writes only the fields the model owns.
        let (status, out) = put_smart(
            &c,
            &base,
            None,
            &json!({
                "domains": [{
                    "domain": "example.com",
                    "state": "force_v4",
                    "manual": false,
                    "selection_rev": 7,
                    "receipt": "verified",
                    "round": {
                        "outcome": "alternative",
                        "base_rev": 4,
                        "validated_rev": 7,
                        "joined": 2,
                        "age_ms": 120
                    },
                }],
                "diagnostics": {
                    "superseded_pool": {"entries": 99, "oldest_silence_ms": 9}
                },
            }),
        )
        .await;
        assert_eq!(status, 200, "{out}");
        assert!(
            out["smart"]["domains"][0].get("receipt").is_none(),
            "the PUT response's edit base omits the echoed keys: {out}"
        );
        assert!(
            out["smart"]["domains"][0].get("round").is_none(),
            "the round object is dropped like the receipt: {out}"
        );
        let on_disk = std::fs::read_to_string(&path).unwrap();
        for forbidden in ["receipt", "round", "diagnostics", "baseline", "suppression"] {
            assert!(
                !on_disk.contains(forbidden),
                "the file never learned the echoed engine keys ({forbidden}): {on_disk}"
            );
        }
        // And the next GET keeps the live row whole while the file stays clean.
        let get = get_smart(&c, &base, None).await;
        assert_eq!(
            get["domains"][0]["receipt"], "verified",
            "the live row still carries the receipt after a save: {get}"
        );
        assert_eq!(
            get["domains"][0]["round"]["outcome"], "alternative",
            "and the round facts: {get}"
        );
        assert!(
            get["smart"]["domains"][0].get("receipt").is_none(),
            "the save preserved the edit base's purity: {get}"
        );

        h.shutdown();
        install(Arc::new(sv_smart::Smart::default()), "A");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// §6: `selection_rev` (and the pin's `rev_stamp`) are the engine's. A PUT
    /// that lowers or invents one turns every live round and hosts decision
    /// into a stale one, so the write path must take the number from the live
    /// row (active group) or the stored row (inactive group) — never from the
    /// submitted body. A row neither side knows gets 0.
    #[tokio::test]
    async fn a_put_cannot_move_the_selection_rev_the_engine_owns() {
        let _serial = SMART_ENV.lock().await;
        let dir = smart_temp_dir("rev-ownership");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("smart.json");
        std::env::set_var("SMARTVPN_SMART", &path);
        std::env::set_var("SMARTVPN_POLICY", dir.join("policy.txt"));
        std::fs::write(
            dir.join("policy.txt"),
            "# SmartVPN routing policy\nactive = \"A\"\n",
        )
        .unwrap();
        // The file lags the engine: A's row moved to 7 in memory (installed
        // below) while the last persisted rev is 3. B is not live, so its
        // stored rev 4 is all any save may preserve.
        std::fs::write(
            &path,
            json!({
                "version": 2,
                "profiles": [
                    {"group": "A", "resolvers": [], "domains": [{
                        "domain": "example.com",
                        "selection_rev": 3,
                        "pin": {"family": "v4", "ips": ["203.0.113.1"], "source": "x",
                                "at_ms": 10, "target": "", "rev_stamp": 5},
                    }]},
                    {"group": "B", "resolvers": [], "domains": [
                        {"domain": "b.example.com", "selection_rev": 4},
                    ]},
                ],
            })
            .to_string(),
        )
        .unwrap();
        // The engine runs A with the row already at rev 7 and a pin stamped 6.
        let mut live_row = sv_smart::Domain::new("example.com");
        live_row.selection_rev = 7;
        live_row.pin = Some(sv_smart::Pin {
            family: sv_smart::Family::V4,
            ips: vec!["203.0.113.1".into()],
            source: "x".into(),
            at_ms: 10,
            target: String::new(),
            rev_stamp: 6,
        });
        install(
            Arc::new(sv_smart::Smart {
                version: sv_smart::VERSION,
                resolvers: Vec::new(),
                domains: vec![live_row],
            }),
            "A",
        );

        let h = start(Duration::from_secs(30));
        let base = format!("http://{}/api/smart", h.addr);
        let c = reqwest::Client::new();

        // A save for the live group invents a rev and restamps the pin.
        let (status, out) = put_smart(
            &c,
            &format!("http://{}", h.addr),
            None,
            &json!({
                "domains": [{
                    "domain": "example.com",
                    "selection_rev": 1,
                    "pin": {"family": "v4", "ips": ["203.0.113.1"], "source": "x",
                            "at_ms": 10, "target": "", "rev_stamp": 99},
                }],
            }),
        )
        .await;
        assert_eq!(status, 200, "{out}");
        assert_eq!(
            out["smart"]["domains"][0]["selection_rev"], 7u64,
            "the accepted profile keeps the live row's rev: {out}"
        );
        assert_eq!(
            out["smart"]["domains"][0]["pin"]["rev_stamp"], 6u64,
            "and the live pin's stamp: {out}"
        );

        // A save for the inactive group tries to zero a stored rev and mint
        // one for a brand-new row.
        let (status, out) = put_smart(
            &c,
            &format!("http://{}", h.addr),
            Some("B"),
            &json!({
                "domains": [
                    {"domain": "b.example.com", "selection_rev": 0},
                    {"domain": "new.example.com", "selection_rev": 42},
                ],
            }),
        )
        .await;
        assert_eq!(status, 200, "{out}");
        let b_domains = out["smart"]["domains"].as_array().cloned().unwrap();
        assert_eq!(b_domains[0]["selection_rev"], 4u64, "{out}");
        assert_eq!(b_domains[1]["selection_rev"], 0u64, "{out}");

        // What lands on disk is what the next engine reload reads.
        let on_disk: Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let profiles = on_disk["profiles"].as_array().cloned().unwrap();
        let a = profiles.iter().find(|p| p["group"] == "A").unwrap();
        assert_eq!(
            a["domains"][0]["selection_rev"], 7u64,
            "the file keeps the live rev, not the submitted 1: {on_disk}"
        );
        assert_eq!(
            a["domains"][0]["pin"]["rev_stamp"], 6u64,
            "and the live pin's stamp, not the submitted 99: {on_disk}"
        );
        let b = profiles.iter().find(|p| p["group"] == "B").unwrap();
        assert_eq!(
            b["domains"][0]["selection_rev"], 4u64,
            "a stored rev survives a save that zeroed it: {on_disk}"
        );
        assert_eq!(
            b["domains"][1]["selection_rev"], 0u64,
            "a row neither the file nor the engine knows starts at 0: {on_disk}"
        );

        h.shutdown();
        install(Arc::new(sv_smart::Smart::default()), "A");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn policy_is_read_and_written_through_the_api() {
        // `SMARTVPN_POLICY` is process-wide, and the smart handlers read the
        // policy file to name the active profile: this test must not move it
        // under another smart test's feet.
        let _serial = SMART_ENV.lock().await;
        let dir = std::env::temp_dir().join(format!("sv-pol-{}", std::process::id()));
        std::env::set_var("SMARTVPN_POLICY", dir.join("policy.txt"));
        // A policy write keeps the group the engine runs, so the engine has to
        // be running the group this test writes.
        install(Arc::new(sv_smart::Smart::default()), "甲");
        let h = start(Duration::from_secs(30));
        let base = format!("http://{}", h.addr);
        let c = reqwest::Client::new();

        let good = "active: 甲\nmiss: direct\n\ngroup: 甲\n[gate] a\nmode: whitelist\nPROCESS: chrome.exe\n[gate] b\nmode: blacklist\nDOMAIN-SUFFIX: ads.example\n[decide] c\nANY:  -> tunnel 0\n";
        let put = c
            .put(format!("{base}/api/policy"))
            .bearer_auth("t0k")
            .json(&serde_json::json!({ "text": good }))
            .send()
            .await
            .unwrap();
        assert_eq!(put.status(), 200);

        let got: Value = c
            .get(format!("{base}/api/policy"))
            .bearer_auth("t0k")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(got["text"], good);
        let revision = got["revision"].as_str().expect("GET policy returns a revision");

        // A stale editor must not overwrite a newer file.
        let stale = c
            .put(format!("{base}/api/policy"))
            .bearer_auth("t0k")
            .json(&serde_json::json!({ "text": good, "base_revision": "stale" }))
            .send()
            .await
            .unwrap();
        assert_eq!(stale.status(), 409);
        let after_stale: Value = c
            .get(format!("{base}/api/policy"))
            .bearer_auth("t0k")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(after_stale["text"], good, "409 must not write");
        assert_eq!(after_stale["revision"], revision);

        // The current revision is accepted and the response carries the new one.
        let edited = good.replace("chrome.exe", "firefox.exe");
        let fresh = c
            .put(format!("{base}/api/policy"))
            .bearer_auth("t0k")
            .json(&serde_json::json!({ "text": edited, "base_revision": revision }))
            .send()
            .await
            .unwrap();
        assert_eq!(fresh.status(), 200);
        let fresh_body: Value = fresh.json().await.unwrap();
        assert_eq!(fresh_body["revision"].as_str().map(str::len), Some(32));
        let got: Value = c
            .get(format!("{base}/api/policy"))
            .bearer_auth("t0k")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(got["text"], edited);
        assert_eq!(got["revision"], fresh_body["revision"]);

        // Reload has the same CAS and writes atomically under the config lock.
        let stale_reload = c
            .post(format!("{base}/api/reload"))
            .bearer_auth("t0k")
            .json(&serde_json::json!({ "text": edited, "base_revision": "stale" }))
            .send()
            .await
            .unwrap();
        assert_eq!(stale_reload.status(), 409);
        let reload = c
            .post(format!("{base}/api/reload"))
            .bearer_auth("t0k")
            .json(&serde_json::json!({
                "text": edited,
                "base_revision": fresh_body["revision"].clone(),
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(reload.status(), 200);
        let reloaded: Value = reload.json().await.unwrap();
        assert_eq!(reloaded["ok"], true, "{reloaded}");
        assert_eq!(reloaded["revision"].as_str().map(str::len), Some(32));

        // A broken policy is rejected and the file keeps its previous content.
        let bad = c
            .put(format!("{base}/api/policy"))
            .bearer_auth("t0k")
            .json(&serde_json::json!({ "text": "group: 甲\n[gate] a\n" }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad.status(), 400);
        let still: Value = c
            .get(format!("{base}/api/policy"))
            .bearer_auth("t0k")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(still["text"], edited);

        std::fs::remove_dir_all(&dir).ok();
        h.shutdown();
        install(Arc::new(sv_smart::Smart::default()), "");
    }

    /// Two groups whose stages differ in one visible place (`first.name`), so a
    /// snapshot can be checked for which group it actually carries.
    const POLICY_TWO_GROUPS: &str = "\
active: A
miss: direct

group: A
[gate] a
mode: whitelist
PROCESS: chrome.exe
[gate] a2
mode: blacklist
DOMAIN-SUFFIX: ads.example
[decide] d
ANY:  -> tunnel 0

group: B
[gate] b
mode: whitelist
PROCESS: git.exe
[gate] b2
mode: blacklist
DOMAIN-SUFFIX: tracker.example
[decide] d
ANY:  -> tunnel 1
";

    async fn post_reload(c: &reqwest::Client, base: &str, body: &Value) -> (StatusCode, Value) {
        let resp = c
            .post(format!("{base}/api/reload"))
            .bearer_auth("t0k")
            .json(body)
            .send()
            .await
            .unwrap();
        let status = resp.status();
        (status, resp.json().await.unwrap_or(Value::Null))
    }

    async fn post_activate(c: &reqwest::Client, base: &str, body: &Value) -> (StatusCode, Value) {
        let resp = c
            .post(format!("{base}/api/activate"))
            .bearer_auth("t0k")
            .json(body)
            .send()
            .await
            .unwrap();
        let status = resp.status();
        (status, resp.json().await.unwrap_or(Value::Null))
    }

    async fn put_policy(c: &reqwest::Client, base: &str, text: &str) -> StatusCode {
        c.put(format!("{base}/api/policy"))
            .bearer_auth("t0k")
            .json(&json!({ "text": text }))
            .send()
            .await
            .unwrap()
            .status()
    }

    async fn get_policy(c: &reqwest::Client, base: &str) -> String {
        let body: Value = c
            .get(format!("{base}/api/policy"))
            .bearer_auth("t0k")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        body["text"].as_str().unwrap_or_default().to_string()
    }

    #[tokio::test]
    async fn reload_cannot_change_active_without_activation() {
        let _serial = SMART_ENV.lock().await;
        let dir = smart_temp_dir("reload-active");
        std::fs::create_dir_all(&dir).unwrap();
        let policy = dir.join("policy.cfg");
        std::env::set_var("SMARTVPN_POLICY", &policy);
        std::env::set_var("SMARTVPN_SMART", dir.join("smart.json"));
        std::fs::write(&policy, POLICY_TWO_GROUPS).unwrap();
        install(Arc::new(sv_smart::Smart::default()), "A");

        let h = start(Duration::from_secs(30));
        let base = format!("http://{}", h.addr);
        let c = reqwest::Client::new();

        // The live group's own stages: an ordinary reload, host included.
        let (status, out) = post_reload(&c, &base, &json!({ "text": POLICY_TWO_GROUPS })).await;
        assert_eq!(status, 200, "{out}");
        assert_eq!(out["ok"], true, "{out}");

        // The same text with a different `active:` is a group switch, and a
        // switch is a confirmed activation — not something a reload may do.
        let moved = POLICY_TWO_GROUPS.replace("active: A", "active: B");
        let (status, out) = post_reload(&c, &base, &json!({ "text": moved })).await;
        assert_eq!(status, 400, "{out}");
        assert!(
            out["error"].as_str().unwrap_or_default().contains("/api/activate"),
            "the refusal has to name the way out: {out}"
        );
        assert!(
            get_policy(&c, &base).await.contains("active: A"),
            "the file keeps the live group"
        );
        assert_eq!(sv_net::routing::routing_snapshot().profile, "A", "the engine still runs A");

        // A text-less reload re-reads the file, so a hand-edited `active:` is
        // refused by the same rule.
        std::fs::write(&policy, &moved).unwrap();
        let (status, _) = post_reload(&c, &base, &json!({})).await;
        assert_eq!(status, 400);
        assert_eq!(sv_net::routing::routing_snapshot().profile, "A");

        h.shutdown();
        install(Arc::new(sv_smart::Smart::default()), "");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn activating_a_group_writes_active_and_swaps_the_pair() {
        let _serial = SMART_ENV.lock().await;
        let dir = smart_temp_dir("activate");
        std::fs::create_dir_all(&dir).unwrap();
        let policy = dir.join("policy.cfg");
        std::env::set_var("SMARTVPN_POLICY", &policy);
        std::env::set_var("SMARTVPN_SMART", dir.join("smart.json"));
        // Activation rebuilds the managed hosts block; the writer must stay in
        // this temp dir.
        std::env::set_var("SMARTVPN_HOSTS", dir.join("hosts"));
        std::fs::write(&policy, POLICY_TWO_GROUPS).unwrap();
        std::fs::write(dir.join("smart.json"), TWO_PROFILES).unwrap();
        let a_model = sv_smart::SmartFile::from_json(TWO_PROFILES)
            .unwrap()
            .profile_smart("A")
            .unwrap();
        install(Arc::new(a_model), "A");

        let h = start(Duration::from_secs(30));
        let base = format!("http://{}", h.addr);
        let c = reqwest::Client::new();

        // A group the policy does not contain: refused, nothing moves.
        let (status, out) = post_activate(&c, &base, &json!({ "group": "missing" })).await;
        assert_eq!(status, 400, "{out}");
        assert_eq!(sv_net::routing::routing_snapshot().profile, "A");
        assert!(get_policy(&c, &base).await.contains("active: A"));

        let (status, out) = post_activate(&c, &base, &json!({ "group": "B" })).await;
        assert_eq!(status, 200, "{out}");
        assert_eq!(out["active"], "B", "{out}");
        assert!(
            get_policy(&c, &base).await.contains("active: B"),
            "the file names the new group"
        );
        let live = sv_net::routing::routing_snapshot();
        assert_eq!(live.profile, "B", "the profile half moved");
        assert_eq!(live.pipeline.first.name, "b", "the policy half moved with it");
        assert!(
            live.smart
                .domains
                .iter()
                .any(|row| row.domain == "b.example.com"),
            "the live model now reads B's domains"
        );

        h.shutdown();
        install(Arc::new(sv_smart::Smart::default()), "");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn policy_put_cannot_move_the_active_group() {
        let _serial = SMART_ENV.lock().await;
        let dir = smart_temp_dir("put-active");
        std::fs::create_dir_all(&dir).unwrap();
        let policy = dir.join("policy.cfg");
        std::env::set_var("SMARTVPN_POLICY", &policy);
        std::env::set_var("SMARTVPN_SMART", dir.join("smart.json"));
        std::fs::write(&policy, POLICY_TWO_GROUPS).unwrap();
        install(Arc::new(sv_smart::Smart::default()), "A");

        let h = start(Duration::from_secs(30));
        let base = format!("http://{}", h.addr);
        let c = reqwest::Client::new();

        // Editing the live group's stages is what PUT is for.
        let edited = POLICY_TWO_GROUPS.replace("PROCESS: chrome.exe", "PROCESS: firefox.exe");
        assert_eq!(put_policy(&c, &base, &edited).await, 200);
        let text = get_policy(&c, &base).await;
        assert!(text.contains("firefox.exe"), "{text}");
        assert!(text.contains("active: A"), "the write kept the server's group");

        // The same text with `active:` moved is refused: the panel's editor may
        // change stages, only `/api/activate` changes the group.
        let moved = POLICY_TWO_GROUPS.replace("active: A", "active: B");
        assert_eq!(put_policy(&c, &base, &moved).await, 400);
        let text = get_policy(&c, &base).await;
        assert!(text.contains("active: A"), "the refusal wrote nothing: {text}");

        h.shutdown();
        install(Arc::new(sv_smart::Smart::default()), "");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A policy the panel cannot read is not a first run. A non-UTF-8 file used
    /// to answer with an empty seeded body — and the panel's next PUT then
    /// replaced rules the user was never shown. Only a missing file seeds.
    #[tokio::test]
    async fn an_unreadable_policy_is_reported_and_left_alone() {
        let _serial = SMART_ENV.lock().await;
        let dir = smart_temp_dir("policy-binary");
        std::fs::create_dir_all(&dir).unwrap();
        let policy = dir.join("policy.cfg");
        std::env::set_var("SMARTVPN_POLICY", &policy);
        std::env::set_var("SMARTVPN_SMART", dir.join("smart.json"));
        let bytes: Vec<u8> = b"active: A\nmiss: direct\n\xff\xfe\x00c\0\n".to_vec();
        std::fs::write(&policy, &bytes).unwrap();
        install(Arc::new(sv_smart::Smart::default()), "A");

        let h = start(Duration::from_secs(30));
        let base = format!("http://{}", h.addr);
        let c = reqwest::Client::new();

        let resp = c
            .get(format!("{base}/api/policy"))
            .bearer_auth("t0k")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 500, "a broken file is an error, not a blank editor");
        let body: Value = resp.json().await.unwrap();
        assert!(
            body.get("error").and_then(|v| v.as_str()).is_some(),
            "the answer says what failed: {body}"
        );
        assert_eq!(
            std::fs::read(&policy).unwrap(),
            bytes,
            "the read failure must not touch the bytes"
        );

        h.shutdown();
        install(Arc::new(sv_smart::Smart::default()), "");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// The editor changes the stage bodies of the groups that exist. The set of
    /// group names is the profile identity — `smart.json` keys the domains,
    /// learned state, pins and hosts records by it — so adding, deleting or
    /// renaming a group is what the group endpoints are for: they write both
    /// files as a unit. A PUT that only renamed a group would orphan the
    /// profile.
    #[tokio::test]
    async fn policy_put_cannot_add_delete_or_rename_a_group() {
        let _serial = SMART_ENV.lock().await;
        let dir = smart_temp_dir("put-group-set");
        std::fs::create_dir_all(&dir).unwrap();
        let policy = dir.join("policy.cfg");
        std::env::set_var("SMARTVPN_POLICY", &policy);
        std::env::set_var("SMARTVPN_SMART", dir.join("smart.json"));
        std::fs::write(&policy, POLICY_TWO_GROUPS).unwrap();
        install(Arc::new(sv_smart::Smart::default()), "A");

        let h = start(Duration::from_secs(30));
        let base = format!("http://{}", h.addr);
        let c = reqwest::Client::new();

        let added = format!(
            "{POLICY_TWO_GROUPS}\ngroup: C\n[gate] c\nmode: whitelist\n[gate] c2\nmode: blacklist\n[decide] d\nANY:  -> tunnel 0\n"
        );
        assert_eq!(
            put_policy(&c, &base, &added).await,
            400,
            "a new group is POST /api/groups"
        );
        let deleted = POLICY_TWO_GROUPS.split("\ngroup: B").next().unwrap();
        assert_eq!(
            put_policy(&c, &base, deleted).await,
            400,
            "removing a group is DELETE /api/groups"
        );
        let renamed = POLICY_TWO_GROUPS.replace("group: B", "group: B2");
        assert_eq!(
            put_policy(&c, &base, &renamed).await,
            400,
            "a rename is a delete plus an add"
        );

        let text = get_policy(&c, &base).await;
        assert_eq!(text, POLICY_TWO_GROUPS, "no refusal wrote a byte");

        // The guard is the refusal, not a frozen editor: the same groups with
        // edited stages still land.
        let edited = POLICY_TWO_GROUPS.replace("PROCESS: chrome.exe", "PROCESS: firefox.exe");
        assert_eq!(put_policy(&c, &base, &edited).await, 200);
        let text = get_policy(&c, &base).await;
        assert!(text.contains("firefox.exe"), "{text}");
        assert!(text.contains("group: B"), "the group set is unchanged");

        h.shutdown();
        install(Arc::new(sv_smart::Smart::default()), "");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// `/api/reload` applies the live group's stages too — it must not add,
    /// delete or rename a group either. Same refusal as `PUT /api/policy`, same
    /// pointer to the group endpoints, and nothing is written.
    #[tokio::test]
    async fn reload_cannot_add_delete_or_rename_a_group() {
        let _serial = SMART_ENV.lock().await;
        let dir = smart_temp_dir("reload-group-set");
        std::fs::create_dir_all(&dir).unwrap();
        let policy = dir.join("policy.cfg");
        std::env::set_var("SMARTVPN_POLICY", &policy);
        std::env::set_var("SMARTVPN_SMART", dir.join("smart.json"));
        std::fs::write(&policy, POLICY_TWO_GROUPS).unwrap();
        install(Arc::new(sv_smart::Smart::default()), "A");

        let h = start(Duration::from_secs(30));
        let base = format!("http://{}", h.addr);
        let c = reqwest::Client::new();

        let added = format!(
            "{POLICY_TWO_GROUPS}\ngroup: C\n[gate] c\nmode: whitelist\n[gate] c2\nmode: blacklist\n[decide] d\nANY:  -> tunnel 0\n"
        );
        let deleted = POLICY_TWO_GROUPS
            .split("\ngroup: B")
            .next()
            .unwrap()
            .to_string();
        let renamed = POLICY_TWO_GROUPS.replace("group: B", "group: B2");
        for (label, text) in [("add", added), ("delete", deleted), ("rename", renamed)] {
            let (status, out) = post_reload(&c, &base, &json!({ "text": text })).await;
            assert_eq!(status, 400, "{label}: {out}");
            assert_eq!(out["ok"], false, "{label}: {out}");
            let err = out["error"].as_str().unwrap_or_default();
            assert!(err.contains("/api/groups"), "{label}: {err}");
        }
        let text = get_policy(&c, &base).await;
        assert_eq!(text, POLICY_TWO_GROUPS, "no refusal wrote a byte");

        // The guard is the refusal, not a dead reload: the live group's own
        // stages still land through the same endpoint.
        let edited = POLICY_TWO_GROUPS.replace("PROCESS: chrome.exe", "PROCESS: firefox.exe");
        let (status, out) = post_reload(&c, &base, &json!({ "text": edited })).await;
        assert_eq!(status, 200, "{out}");

        h.shutdown();
        install(Arc::new(sv_smart::Smart::default()), "");
        std::fs::remove_dir_all(&dir).ok();
    }

    // ── POST /api/groups, DELETE /api/groups ────────────────────────────────

    /// A policy whose decide stage carries an explicit `default:` that is not
    /// the parse default, so a copy that lost the stage's tail is visible.
    const POLICY_WITH_DEFAULT: &str = "\
active: A
miss: block

group: A
[gate] a
mode: whitelist
PROCESS: chrome.exe
[gate] a2
mode: blacklist
DOMAIN-SUFFIX: ads.example
[decide] d
GEOIP: CN -> direct
default: tunnel 1

group: B
[gate] b
mode: whitelist
PROCESS: git.exe
[gate] b2
mode: blacklist
DOMAIN-SUFFIX: tracker.example
[decide] d
ANY:  -> tunnel 1
";

    /// A store whose one profile carries runtime state — a learned state, the
    /// manual lock, a pin, samples, counters. A copy takes the configuration
    /// and leaves every one of those behind.
    const PROFILE_WITH_RUNTIME: &str = r#"{"version":2,"profiles":[
        {"group":"A","resolvers":["8.8.8.8"],"domains":[
            {"domain":"a.example.com","aliases":["www.a.example.com"],"method":"http",
             "request":"https://a.example.com/","auto_http":false,"interval_s":120,
             "thresholds":{"slow_ms":200},
             "exits":{"families":["v4"],"tunnel":true},
             "state":"tunnel","manual":true,"generation":7,"state_since_ms":1234,
             "next_check_ms":5678,
             "pin":{"family":"v4","ips":["1.2.3.4"],"source":"probe","at_ms":99},
             "last":{"v4":"fast","v6":"slow"}}
        ]}
    ]}"#;

    /// A store with a slot the policy has no group for: the name is taken even
    /// though no group shows it.
    const STORE_WITH_AN_ORPHAN: &str = r#"{"version":2,"profiles":[
        {"group":"A","resolvers":[],"domains":[{"domain":"a.example.com"}]},
        {"group":"ghost","resolvers":[],"domains":[{"domain":"g.example.com"}]}
    ]}"#;

    /// A profile that cannot be used: a domain name the loader rejects.
    const STORE_WITH_A_BROKEN_PROFILE: &str = r#"{"version":2,"profiles":[
        {"group":"A","resolvers":[],"domains":[{"domain":"localhost"}]}
    ]}"#;

    async fn post_group(c: &reqwest::Client, base: &str, body: &Value) -> (StatusCode, Value) {
        let resp = c
            .post(format!("{base}/api/groups"))
            .bearer_auth("t0k")
            .json(body)
            .send()
            .await
            .unwrap();
        let status = resp.status();
        (status, resp.json().await.unwrap_or(Value::Null))
    }

    async fn delete_group(c: &reqwest::Client, base: &str, name: &str) -> (StatusCode, Value) {
        let resp = c
            .delete(format!("{base}/api/groups?name={name}"))
            .bearer_auth("t0k")
            .send()
            .await
            .unwrap();
        let status = resp.status();
        (status, resp.json().await.unwrap_or(Value::Null))
    }

    /// The panel must resolve the same nodegroups file the engine and relay
    /// read. On Windows the machine copy wins only when it exists; otherwise
    /// the per-user copy is the one truth. `state_file` would always answer the
    /// machine path and silently split the two writers.
    #[cfg(windows)]
    #[tokio::test]
    async fn nodegroups_path_falls_back_to_the_users_file_like_the_engine() {
        let _serial = SMART_ENV.lock().await;
        let root = std::env::temp_dir().join(format!("sv-nodegroups-{}-panel", std::process::id()));
        let machine = root.join("machine");
        let user = root.join("user");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(machine.join("SmartVPN")).unwrap();
        std::fs::create_dir_all(user.join("SmartVPN")).unwrap();
        let user_file = user.join("SmartVPN").join("nodegroups.json");
        std::fs::write(&user_file, b"{}").unwrap();

        let restore = |name: &str, value: Option<std::ffi::OsString>| match value {
            Some(v) => std::env::set_var(name, v),
            None => std::env::remove_var(name),
        };
        let old_pd = std::env::var_os("PROGRAMDATA");
        let old_la = std::env::var_os("LOCALAPPDATA");
        let old_ng = std::env::var_os("SMARTVPN_NODEGROUPS");
        std::env::set_var("PROGRAMDATA", &machine);
        std::env::set_var("LOCALAPPDATA", &user);
        std::env::remove_var("SMARTVPN_NODEGROUPS");
        let resolved = nodegroups_path();
        restore("PROGRAMDATA", old_pd);
        restore("LOCALAPPDATA", old_la);
        restore("SMARTVPN_NODEGROUPS", old_ng);
        let _ = std::fs::remove_dir_all(&root);

        assert_eq!(resolved, Some(user_file));
    }

    /// Points `SMARTVPN_POLICY`/`SMARTVPN_SMART` at a fresh temp dir holding
    /// `policy` and `smart`, and tells the engine it is running group `A` — the
    /// live group every group-management refusal is measured against.
    fn group_env(tag: &str, policy: &str, smart: &str) -> (std::path::PathBuf, std::path::PathBuf) {
        let dir = smart_temp_dir(tag);
        std::fs::create_dir_all(&dir).unwrap();
        let policy_path = dir.join("policy.cfg");
        let smart_path = dir.join("smart.json");
        std::env::set_var("SMARTVPN_POLICY", &policy_path);
        std::env::set_var("SMARTVPN_SMART", &smart_path);
        std::fs::write(&policy_path, policy).unwrap();
        std::fs::write(&smart_path, smart).unwrap();
        install(Arc::new(sv_smart::Smart::default()), "A");
        (policy_path, smart_path)
    }

    #[tokio::test]
    async fn creating_an_empty_group_writes_both_files_and_leaves_active_alone() {
        let _serial = SMART_ENV.lock().await;
        let (policy_path, smart_path) = group_env(
            "group-create",
            POLICY_TWO_GROUPS,
            TWO_PROFILES,
        );

        let h = start(Duration::from_secs(30));
        let base = format!("http://{}", h.addr);
        let c = reqwest::Client::new();

        let (status, out) = post_group(&c, &base, &json!({ "name": "C" })).await;
        assert_eq!(status, 200, "{out}");
        assert_eq!(out["ok"], true, "{out}");
        assert_eq!(out["group"], "C", "{out}");

        let text = get_policy(&c, &base).await;
        let policy = sv_rules::policy::Policy::parse(&text).expect("the written policy parses");
        assert_eq!(policy.groups.len(), 3, "{text}");
        assert_eq!(
            policy.groups[policy.active].name,
            "A",
            "creating a group never activates it"
        );
        let fresh = policy
            .groups
            .iter()
            .find(|g| g.name == "C")
            .expect("the new group is in the file");
        assert!(fresh.pipeline.first.entries.is_empty(), "{text}");
        assert_eq!(fresh.pipeline.decide.default, sv_rules::pipeline::Decision::Direct);

        let file = sv_smart::SmartFile::from_json(&std::fs::read_to_string(&smart_path).unwrap())
            .expect("the store is still a v2 file");
        assert_eq!(file.profiles.len(), 3, "the profile was created with the group");
        let slot = file.for_group("C").expect("C has a slot");
        assert_eq!(slot.body["domains"].as_array().unwrap().len(), 0);

        // The new group is now a group the panel can open: stored config, not
        // live, and the engine still routes A.
        assert_eq!(get_smart_status(&c, &base, Some("C")).await, 200);
        assert_eq!(get_smart(&c, &base, Some("C")).await["live"], false);
        assert_eq!(sv_net::routing::routing_snapshot().profile, "A");

        h.shutdown();
        install(Arc::new(sv_smart::Smart::default()), "");
        std::fs::remove_dir_all(policy_path.parent().unwrap()).ok();
    }

    #[tokio::test]
    async fn creating_a_group_copies_default_and_smart_config_without_runtime_state() {
        let _serial = SMART_ENV.lock().await;
        let (policy_path, smart_path) = group_env(
            "group-copy",
            POLICY_WITH_DEFAULT,
            PROFILE_WITH_RUNTIME,
        );

        let h = start(Duration::from_secs(30));
        let base = format!("http://{}", h.addr);
        let c = reqwest::Client::new();

        let (status, out) = post_group(&c, &base, &json!({ "name": "C", "copy_from": "A" })).await;
        assert_eq!(status, 200, "{out}");

        // Policy: all three stages, including the `default:` a hand-rolled copy
        // loses.
        let text = get_policy(&c, &base).await;
        let policy = sv_rules::policy::Policy::parse(&text).expect("parses");
        let a = policy.groups.iter().find(|g| g.name == "A").unwrap();
        let copy = policy.groups.iter().find(|g| g.name == "C").unwrap();
        assert_eq!(
            copy.pipeline.decide.default,
            sv_rules::pipeline::Decision::Tunnel(1),
            "the copied stage keeps its default: {text}"
        );
        assert_eq!(copy.pipeline.decide.default, a.pipeline.decide.default);
        assert_eq!(copy.pipeline.first.mode, a.pipeline.first.mode);
        assert_eq!(copy.pipeline.first.entries.len(), 1, "{text}");
        assert_eq!(copy.pipeline.second.entries.len(), 1, "{text}");
        assert_eq!(policy.groups[policy.active].name, "A");

        // Smart: the configuration is copied, the runtime state is not.
        let file = sv_smart::SmartFile::from_json(&std::fs::read_to_string(&smart_path).unwrap())
            .expect("the store is still a v2 file");
        let copied = file.for_group("C").expect("C has a profile").body.clone();
        assert_eq!(copied["resolvers"], json!(["8.8.8.8"]));
        let row = &copied["domains"][0];
        assert_eq!(row["domain"], "a.example.com");
        assert_eq!(row["aliases"], json!(["www.a.example.com"]));
        assert_eq!(row["method"], "http");
        assert_eq!(row["request"], "https://a.example.com/");
        assert_eq!(row["interval_s"], 120);
        assert_eq!(
            row["thresholds"],
            json!({"slow_ms": 200})
        );
        // The switch is derived from the request, exactly as the save path
        // derives it: a copied URL row is a URL row.
        assert_eq!(row["auto_http"], true, "{row}");
        // The exit set is configuration: the copy keeps the user's choice.
        assert_eq!(
            row["exits"],
            json!({"families": ["v4"], "tunnel": true}),
            "a copy keeps the exit set: {row}"
        );
        assert_eq!(row["state"], "free", "a copy has learned nothing");
        assert_eq!(row["manual"], false);
        assert_eq!(row["pin"], Value::Null);
        assert_eq!(row["last"], json!({"v4": "absent", "v6": "absent"}));
        assert_eq!(row["generation"], 0);
        assert_eq!(row["state_since_ms"], 0);
        assert_eq!(row["next_check_ms"], 0);

        // The source profile keeps its state, and the engine still runs A.
        let source = file.for_group("A").expect("A still has a profile").body.clone();
        assert_eq!(source["domains"][0]["state"], "tunnel");
        assert_eq!(source["domains"][0]["pin"]["at_ms"], 99);
        assert_eq!(sv_net::routing::routing_snapshot().profile, "A");

        h.shutdown();
        install(Arc::new(sv_smart::Smart::default()), "");
        std::fs::remove_dir_all(policy_path.parent().unwrap()).ok();
    }

    /// The copy rule the JSON test above measures end to end, stated directly:
    /// a tunnel-only source row comes back as a tunnel-only row that already
    /// knows it can only use the tunnel, with no pin and no samples.
    #[test]
    fn copied_tunnel_only_row_gets_tunnel_state() {
        let mut source = sv_smart::Domain::new("tunnel-only.example.com");
        source.exits = Some(sv_smart::Exits::new(vec![], true));
        let copy = copied_domain(&source);
        assert_eq!(copy.state, sv_smart::State::Tunnel);
        assert!(copy.pin.is_none());
        assert_eq!(copy.exit_set(), source.exit_set());
    }

    #[tokio::test]
    async fn a_duplicate_create_writes_nothing() {
        let _serial = SMART_ENV.lock().await;
        let (policy_path, smart_path) = group_env(
            "group-duplicate",
            POLICY_TWO_GROUPS,
            TWO_PROFILES,
        );
        let before_policy = std::fs::read(&policy_path).unwrap();
        let before_smart = std::fs::read(&smart_path).unwrap();

        let h = start(Duration::from_secs(30));
        let base = format!("http://{}", h.addr);
        let c = reqwest::Client::new();

        // A name the policy already has.
        let (status, _) = post_group(&c, &base, &json!({ "name": "A" })).await;
        assert_eq!(status, 400);
        // A name only the store has: the profile is the other half of the
        // identity, so it blocks the name too.
        let (status, _) = post_group(&c, &base, &json!({ "name": "B" })).await;
        assert_eq!(status, 400);
        // No name at all.
        let (status, _) = post_group(&c, &base, &json!({ "name": "  " })).await;
        assert_eq!(status, 400);
        // Copying from a group that does not exist.
        let (status, _) = post_group(&c, &base, &json!({ "name": "C", "copy_from": "missing" }))
            .await;
        assert_eq!(status, 400);

        assert_eq!(std::fs::read(&policy_path).unwrap(), before_policy);
        assert_eq!(std::fs::read(&smart_path).unwrap(), before_smart);

        h.shutdown();
        install(Arc::new(sv_smart::Smart::default()), "");
        std::fs::remove_dir_all(policy_path.parent().unwrap()).ok();
    }

    #[tokio::test]
    async fn a_name_taken_only_by_a_profile_is_refused() {
        let _serial = SMART_ENV.lock().await;
        let (policy_path, smart_path) = group_env(
            "group-orphan-name",
            POLICY_TWO_GROUPS,
            STORE_WITH_AN_ORPHAN,
        );
        let before_policy = std::fs::read(&policy_path).unwrap();
        let before_smart = std::fs::read(&smart_path).unwrap();

        let h = start(Duration::from_secs(30));
        let base = format!("http://{}", h.addr);
        let c = reqwest::Client::new();

        let (status, out) = post_group(&c, &base, &json!({ "name": "ghost" })).await;
        assert_eq!(status, 400, "{out}");
        assert!(
            out.to_string().contains("ghost"),
            "the refusal names the group: {out}"
        );
        assert_eq!(std::fs::read(&policy_path).unwrap(), before_policy);
        assert_eq!(std::fs::read(&smart_path).unwrap(), before_smart);

        h.shutdown();
        install(Arc::new(sv_smart::Smart::default()), "");
        std::fs::remove_dir_all(policy_path.parent().unwrap()).ok();
    }

    #[tokio::test]
    async fn copying_an_unusable_profile_is_refused_before_any_write() {
        let _serial = SMART_ENV.lock().await;
        let (policy_path, smart_path) = group_env(
            "group-broken-copy",
            POLICY_TWO_GROUPS,
            STORE_WITH_A_BROKEN_PROFILE,
        );
        let before_policy = std::fs::read(&policy_path).unwrap();
        let before_smart = std::fs::read(&smart_path).unwrap();

        let h = start(Duration::from_secs(30));
        let base = format!("http://{}", h.addr);
        let c = reqwest::Client::new();

        let (status, out) = post_group(&c, &base, &json!({ "name": "C", "copy_from": "A" })).await;
        assert_eq!(status, 400, "{out}");
        assert_eq!(std::fs::read(&policy_path).unwrap(), before_policy);
        assert_eq!(std::fs::read(&smart_path).unwrap(), before_smart);

        h.shutdown();
        install(Arc::new(sv_smart::Smart::default()), "");
        std::fs::remove_dir_all(policy_path.parent().unwrap()).ok();
    }

    /// A group name is written into `policy.cfg` as `group: <name>` and read
    /// back line by line, so a name that carries a newline is a way of writing
    /// another policy line: `C\nactive: B` would create group C **and** move
    /// `active:`. The name is refused before anything is rendered, and the
    /// file on disk still parses to the group it named before.
    #[tokio::test]
    async fn a_group_name_cannot_inject_a_policy_line() {
        let _serial = SMART_ENV.lock().await;
        let (policy_path, smart_path) = group_env(
            "group-injection",
            POLICY_TWO_GROUPS,
            TWO_PROFILES,
        );
        let before_policy = std::fs::read(&policy_path).unwrap();
        let before_smart = std::fs::read(&smart_path).unwrap();

        let h = start(Duration::from_secs(30));
        let base = format!("http://{}", h.addr);
        let c = reqwest::Client::new();

        for name in [
            "C\nactive: B",
            "C\r\nmiss: tunnel 0",
            "C\n\ngroup: D",
            "C\tD",
        ] {
            let (status, out) = post_group(&c, &base, &json!({ "name": name })).await;
            assert_eq!(status, 400, "{name:?}: {out}");
        }

        assert_eq!(std::fs::read(&policy_path).unwrap(), before_policy);
        assert_eq!(std::fs::read(&smart_path).unwrap(), before_smart);
        let policy =
            sv_rules::policy::Policy::parse(&std::fs::read_to_string(&policy_path).unwrap())
                .expect("the file on disk still parses");
        assert_eq!(policy.groups.len(), 2, "no group was injected");
        assert_eq!(policy.groups[policy.active].name, "A", "active: still names A");

        h.shutdown();
        install(Arc::new(sv_smart::Smart::default()), "");
        std::fs::remove_dir_all(policy_path.parent().unwrap()).ok();
    }

    #[tokio::test]
    async fn deleting_a_group_removes_the_policy_group_and_its_profile() {
        let _serial = SMART_ENV.lock().await;
        let (policy_path, smart_path) = group_env(
            "group-delete",
            POLICY_TWO_GROUPS,
            TWO_PROFILES,
        );

        let h = start(Duration::from_secs(30));
        let base = format!("http://{}", h.addr);
        let c = reqwest::Client::new();

        let (status, out) = delete_group(&c, &base, "B").await;
        assert_eq!(status, 200, "{out}");
        assert_eq!(out["ok"], true, "{out}");

        let text = get_policy(&c, &base).await;
        let policy = sv_rules::policy::Policy::parse(&text).expect("parses");
        assert_eq!(policy.groups.len(), 1, "{text}");
        assert_eq!(policy.groups[policy.active].name, "A", "the live group is untouched");

        let file = sv_smart::SmartFile::from_json(&std::fs::read_to_string(&smart_path).unwrap())
            .expect("the store is still a v2 file");
        assert!(file.for_group("B").is_none(), "the profile went with the group");
        assert_eq!(file.for_group("A").expect("A stays").group, "A");

        // A name neither the policy nor the store owns is a 404 that changes
        // nothing: there is nothing to delete, and that is not the caller's
        // mistake to correct.
        let before_policy = std::fs::read(&policy_path).unwrap();
        let before_smart = std::fs::read(&smart_path).unwrap();
        let (status, _) = delete_group(&c, &base, "missing").await;
        assert_eq!(status, 404);
        assert_eq!(std::fs::read(&policy_path).unwrap(), before_policy);
        assert_eq!(std::fs::read(&smart_path).unwrap(), before_smart);

        h.shutdown();
        install(Arc::new(sv_smart::Smart::default()), "");
        std::fs::remove_dir_all(policy_path.parent().unwrap()).ok();
    }

    /// A profile the policy has no group for still owns the name: `POST
    /// /api/groups` refuses it, so the delete has to be able to clear it. Only the
    /// store changes — the policy bytes stay exactly as they were.
    #[tokio::test]
    async fn deleting_an_orphan_profile_removes_the_profile_and_leaves_the_policy() {
        let _serial = SMART_ENV.lock().await;
        let (policy_path, smart_path) = group_env(
            "group-delete-orphan",
            POLICY_TWO_GROUPS,
            STORE_WITH_AN_ORPHAN,
        );
        let before_policy = std::fs::read(&policy_path).unwrap();

        let h = start(Duration::from_secs(30));
        let base = format!("http://{}", h.addr);
        let c = reqwest::Client::new();

        let (status, out) = delete_group(&c, &base, "ghost").await;
        assert_eq!(status, 200, "{out}");
        assert_eq!(out["ok"], true, "{out}");
        assert_eq!(out["group"], "ghost", "{out}");

        let file = sv_smart::SmartFile::from_json(&std::fs::read_to_string(&smart_path).unwrap())
            .expect("the store is still a v2 file");
        assert!(file.for_group("ghost").is_none(), "the orphan profile is gone");
        assert_eq!(file.for_group("A").expect("A stays").group, "A");
        assert_eq!(
            std::fs::read(&policy_path).unwrap(),
            before_policy,
            "the policy never moved: there was no group named ghost"
        );

        // The name is free again — the create that used to refuse it now works.
        let (status, out) = post_group(&c, &base, &json!({ "name": "ghost" })).await;
        assert_eq!(status, 200, "{out}");
        let text = get_policy(&c, &base).await;
        let policy = sv_rules::policy::Policy::parse(&text).expect("parses");
        assert_eq!(policy.groups.len(), 3, "the policy gained the group now: {text}");
        assert_eq!(policy.groups[policy.active].name, "A", "active: stays put");

        h.shutdown();
        install(Arc::new(sv_smart::Smart::default()), "");
        std::fs::remove_dir_all(policy_path.parent().unwrap()).ok();
    }

    #[tokio::test]
    async fn deleting_the_active_group_is_refused_and_writes_nothing() {
        let _serial = SMART_ENV.lock().await;
        let (policy_path, smart_path) = group_env(
            "group-delete-active",
            POLICY_TWO_GROUPS,
            TWO_PROFILES,
        );
        let before_policy = std::fs::read(&policy_path).unwrap();
        let before_smart = std::fs::read(&smart_path).unwrap();

        let h = start(Duration::from_secs(30));
        let base = format!("http://{}", h.addr);
        let c = reqwest::Client::new();

        let (status, out) = delete_group(&c, &base, "A").await;
        assert_eq!(status, 400, "{out}");
        assert!(
            out.to_string().contains("/api/activate"),
            "the refusal has to name the way out: {out}"
        );
        assert_eq!(std::fs::read(&policy_path).unwrap(), before_policy);
        assert_eq!(std::fs::read(&smart_path).unwrap(), before_smart);
        assert_eq!(sv_net::routing::routing_snapshot().profile, "A");

        h.shutdown();
        install(Arc::new(sv_smart::Smart::default()), "");
        std::fs::remove_dir_all(policy_path.parent().unwrap()).ok();
    }

    /// The two writes are ordered, not magical: when the policy write fails
    /// after the store was already written, the store goes back to the bytes it
    /// had, so a half-created group is not left behind. The policy file is held
    /// open without delete sharing, which is what makes the rename fail while
    /// the read still works.
    #[cfg(windows)]
    #[tokio::test]
    async fn a_failed_policy_write_puts_the_smart_store_back() {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ: u32 = 0x1;

        let _serial = SMART_ENV.lock().await;
        let (policy_path, smart_path) = group_env(
            "group-rollback",
            POLICY_TWO_GROUPS,
            TWO_PROFILES,
        );
        let before_smart = std::fs::read(&smart_path).unwrap();
        let _held = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(&policy_path)
            .expect("the policy file opens for reading");

        let h = start(Duration::from_secs(30));
        let base = format!("http://{}", h.addr);
        let c = reqwest::Client::new();

        let (status, out) = post_group(&c, &base, &json!({ "name": "C" })).await;
        assert_eq!(status, 500, "the policy write failed: {out}");
        assert_eq!(
            std::fs::read(&smart_path).unwrap(),
            before_smart,
            "the store is back to the bytes it had"
        );
        let file = sv_smart::SmartFile::from_json(&std::fs::read_to_string(&smart_path).unwrap())
            .expect("the store is still a v2 file");
        assert!(file.for_group("C").is_none(), "no half-created group");

        h.shutdown();
        install(Arc::new(sv_smart::Smart::default()), "");
        drop(_held);
        std::fs::remove_dir_all(policy_path.parent().unwrap()).ok();
    }

    #[tokio::test]
    async fn the_retired_policy_activate_endpoint_answers_410() {
        let h = start(Duration::from_secs(30));
        let base = format!("http://{}", h.addr);
        let c = reqwest::Client::new();

        let resp = c
            .post(format!("{base}/api/policy/activate"))
            .bearer_auth("t0k")
            .json(&json!({ "name": "A" }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 410, "the old path is retired, not silently live");
        let out: Value = resp.json().await.unwrap();
        assert!(
            out["error"].as_str().unwrap_or_default().contains("/api/activate"),
            "the answer points at the one activation path: {out}"
        );

        h.shutdown();
    }

    #[tokio::test]
    async fn the_policy_page_is_served_without_a_token_but_the_api_is_not() {
        let h = start(Duration::from_secs(30));
        let base = format!("http://{}", h.addr);
        let c = reqwest::Client::new();

        // 200 once the page is embedded in ui-dist; 404 here only means this
        // build did not include it. What matters is that it is never 401, or an
        // iframe would be refused before it could read the token from its hash.
        let page = c.get(format!("{base}/policy.html")).send().await.unwrap();
        assert_ne!(page.status(), 401, "the static shell must not require a token");

        let api = c.get(format!("{base}/api/state")).send().await.unwrap();
        assert_eq!(api.status(), 401, "data still needs the token");

        h.shutdown();
    }

    #[tokio::test]
    async fn rejects_foreign_origin() {
        let h = start(Duration::from_secs(30));
        let base = format!("http://{}", h.addr);
        let c = reqwest::Client::new();
        let resp = c
            .get(format!("{base}/api/state"))
            .bearer_auth("t0k")
            .header(ORIGIN.as_str(), "http://evil.example")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 403);
        h.shutdown();
    }

    #[tokio::test]
    async fn idle_host_exits_thread_and_frees_port() {
        let h = start(Duration::from_millis(600));
        let addr = h.addr;
        let base = format!("http://{addr}");
        reqwest::Client::new()
            .get(format!("{base}/api/state"))
            .bearer_auth("t0k")
            .send()
            .await
            .unwrap();

        tokio::time::sleep(Duration::from_millis(1400)).await;
        assert!(h.join.is_finished(), "control thread must exit after idle timeout");
        assert!(
            std::net::TcpStream::connect(addr).is_err(),
            "port must be released once the host exits"
        );
    }

    #[tokio::test]
    async fn serves_shell_without_token_but_not_data() {
        let h = start(Duration::from_secs(30));
        let base = format!("http://{}", h.addr);
        let c = reqwest::Client::new();

        let shell = c.get(format!("{base}/")).send().await.unwrap();
        assert_eq!(shell.status(), 200);
        let html = shell.text().await.unwrap();
        assert!(!html.is_empty(), "shell must not be empty");
        if cfg!(ui_embedded) {
            assert!(
                html.contains("id=\"smartCard\""),
                "shell must be the built console, not the placeholder: {html}"
            );
            // The console is one self-contained file: no external assets by design.
            assert!(
                !html.contains("/assets/"),
                "the console must not depend on build artifacts: {html}"
            );
        }

        assert_eq!(
            c.get(format!("{base}/api/state")).send().await.unwrap().status(),
            401
        );
        h.shutdown();
    }

    #[tokio::test]
    async fn ws_subprotocol_auths_and_keeps_host_alive() {
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;

        let h = start(Duration::from_millis(700));
        let addr = h.addr;
        let url = format!("ws://{addr}/api/events");

        // Wrong subprotocol must be rejected before the upgrade.
        let mut bad = url.clone().into_client_request().unwrap();
        bad.headers_mut()
            .insert("Sec-WebSocket-Protocol", "smtv.wrong".parse().unwrap());
        assert!(tokio_tungstenite::connect_async(bad).await.is_err());

        let mut req = url.into_client_request().unwrap();
        req.headers_mut()
            .insert("Sec-WebSocket-Protocol", "smtv.t0k".parse().unwrap());
        let (ws, resp) = tokio_tungstenite::connect_async(req).await.unwrap();
        assert_eq!(
            resp.headers().get("sec-websocket-protocol").unwrap(),
            "smtv.t0k",
            "server must echo the subprotocol or browsers drop the socket"
        );

        // An open dashboard must keep the host alive past the idle timeout.
        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert!(!h.join.is_finished(), "open WS must count as activity");

        drop(ws);
        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert!(h.join.is_finished(), "host must exit after the WS closes");
    }

    // `SMARTVPN_SMART` is process-wide, so tests that change it serialize.
    static SMART_ENV: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    fn smart_temp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("sv-smart-{}-{tag}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        dir
    }

    async fn put_smart(
        c: &reqwest::Client,
        base: &str,
        group: Option<&str>,
        body: &Value,
    ) -> (StatusCode, Value) {
        let resp = c
            .put(smart_url(base, group))
            .bearer_auth("t0k")
            .json(body)
            .send()
            .await
            .unwrap();
        let status = resp.status();
        (status, resp.json().await.unwrap())
    }

    fn smart_url(base: &str, group: Option<&str>) -> String {
        match group {
            Some(group) => format!("{base}/api/smart?group={group}"),
            None => format!("{base}/api/smart"),
        }
    }

    async fn get_smart_response(
        c: &reqwest::Client,
        base: &str,
        group: Option<&str>,
    ) -> reqwest::Response {
        c.get(smart_url(base, group))
            .bearer_auth("t0k")
            .send()
            .await
            .unwrap()
    }

    async fn get_smart(c: &reqwest::Client, base: &str, group: Option<&str>) -> Value {
        let resp = get_smart_response(c, base, group).await;
        assert_eq!(resp.status(), 200, "{} must answer", smart_url(base, group));
        resp.json().await.unwrap()
    }

    async fn get_smart_status(
        c: &reqwest::Client,
        base: &str,
        group: Option<&str>,
    ) -> StatusCode {
        get_smart_response(c, base, group).await.status()
    }

    /// A v2 file with two profiles, used by the scoped tests.
    const TWO_PROFILES: &str = r#"{"version":2,"profiles":[
        {"group":"A","resolvers":[],"domains":[{"domain":"a.example.com"}]},
        {"group":"B","resolvers":[],"domains":[{"domain":"b.example.com"}]}
    ]}"#;

    #[tokio::test]
    async fn smart_put_is_profile_scoped_and_preserves_the_other_profile() {
        let _serial = SMART_ENV.lock().await;
        let dir = smart_temp_dir("scoped");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("smart.json");
        std::env::set_var("SMARTVPN_SMART", &path);
        std::fs::write(&path, TWO_PROFILES).unwrap();
        // The engine's installed profile is the active one; the panel's
        // no-query view is that profile and nothing else.
        let model = sv_smart::SmartFile::from_json(TWO_PROFILES)
            .unwrap()
            .profile_smart("A")
            .unwrap();
        install(Arc::new(model), "A");

        let h = start(Duration::from_secs(30));
        let base = format!("http://{}", h.addr);
        let c = reqwest::Client::new();

        let live = get_smart(&c, &base, None).await;
        assert_eq!(live["live"], true, "{live}");
        assert_eq!(live["group"], "A");
        assert_eq!(live["domains"][0]["domain"], "a.example.com");
        assert_eq!(live["smart"]["domains"][0]["domain"], "a.example.com");

        // A stored profile reads back as stored config, marked not live.
        let stored = get_smart(&c, &base, Some("B")).await;
        assert_eq!(stored["live"], false, "{stored}");
        assert_eq!(stored["domains"][0]["domain"], "b.example.com");

        let (status, out) = put_smart(
            &c,
            &base,
            Some("B"),
            &json!({
                "group": "B",
                "resolvers": ["1.1.1.1"],
                "domains": [{"domain": "b.example.com"}, {"domain": "new.example.com"}],
            }),
        )
        .await;
        assert_eq!(status, 200, "{out}");
        assert_eq!(out["ok"], true);
        assert_eq!(out["live"], false, "writing a stored profile does not make it live");

        let a = get_smart(&c, &base, Some("A")).await;
        assert_eq!(
            a["domains"][0]["domain"], "a.example.com",
            "the active profile is untouched"
        );
        assert_eq!(a["live"], true);
        let b = get_smart(&c, &base, Some("B")).await;
        assert_eq!(b["domains"].as_array().unwrap().len(), 2, "{b}");
        assert_eq!(b["resolvers"], json!(["1.1.1.1"]));

        // A save into the live profile installs the just-written model and
        // bumps the epoch, so a probe already in flight cannot commit over it.
        let before = sv_net::routing_snapshot().epoch;
        let (status, out) = put_smart(
            &c,
            &base,
            None,
            &json!({
                "group": "A",
                "resolvers": [],
                "domains": [{"domain": "a.example.com", "state": "free", "manual": false}],
            }),
        )
        .await;
        assert_eq!(status, 200, "{out}");
        assert!(
            sv_net::routing_snapshot().epoch > before,
            "a live save must invalidate in-flight probes"
        );

        let file = sv_smart::SmartFile::from_json(&std::fs::read_to_string(&path).unwrap())
            .expect("the file stays a v2 store");
        assert_eq!(file.profiles.len(), 2, "a scoped PUT never deletes a profile");

        // An unknown group is a 400 for both verbs.
        assert_eq!(get_smart_status(&c, &base, Some("missing")).await, 400);
        let (status, out) = put_smart(
            &c,
            &base,
            Some("missing"),
            &json!({"group": "missing", "domains": []}),
        )
        .await;
        assert_eq!(status, 400, "{out}");
        assert_eq!(out["ok"], false);
        assert!(out["problems"].as_array().is_some_and(|p| !p.is_empty()));
        let file = sv_smart::SmartFile::from_json(&std::fs::read_to_string(&path).unwrap())
            .expect("still a v2 store");
        assert_eq!(file.profiles.len(), 2, "a rejected PUT writes nothing");

        h.shutdown();
        install(Arc::new(sv_smart::Smart::default()), "A");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A policy group whose profile was never written is smart routing off for
    /// that group, not an unknown name: the panel has to be able to open it, and
    /// its first save has to create the slot. Only a name neither file names is
    /// a guess worth refusing.
    #[tokio::test]
    async fn a_policy_group_with_no_slot_reads_and_saves_through_the_scoped_route() {
        let _serial = SMART_ENV.lock().await;
        let one_profile = r#"{"version":2,"profiles":[
            {"group":"A","resolvers":[],"domains":[{"domain":"a.example.com"}]}
        ]}"#;
        // policy.cfg declares A and B; the store only has A. B is the group the
        // rail shows without activating it.
        let (policy_path, smart_path) = group_env("scoped-no-slot", POLICY_TWO_GROUPS, one_profile);

        let h = start(Duration::from_secs(30));
        let base = format!("http://{}", h.addr);
        let c = reqwest::Client::new();

        let b = get_smart(&c, &base, Some("B")).await;
        assert_eq!(b["live"], false, "{b}");
        assert_eq!(b["group"], "B", "{b}");
        assert!(b["smart"].is_object(), "an editable empty profile: {b}");
        assert_eq!(b["domains"], json!([]), "{b}");
        assert!(b.get("smart_problem").is_none(), "no slot is not a broken file: {b}");

        // The panel's first save for that group creates its slot and leaves the
        // active profile's bytes alone.
        let (status, out) = put_smart(
            &c,
            &base,
            Some("B"),
            &json!({"domains": [{"domain": "b.example.com"}]}),
        )
        .await;
        assert_eq!(status, 200, "{out}");
        assert_eq!(out["live"], false, "a stored profile does not become live by being saved");
        let file = sv_smart::SmartFile::from_json(&std::fs::read_to_string(&smart_path).unwrap())
            .expect("the save wrote a v2 store");
        assert_eq!(file.profiles.len(), 2, "B's slot joined A's");
        assert_eq!(
            file.for_group("B").expect("B's new slot").body["domains"][0]["domain"],
            "b.example.com"
        );
        assert_eq!(
            file.for_group("A").expect("A keeps its slot").body["domains"][0]["domain"],
            "a.example.com",
            "a scoped save never touches the active profile"
        );
        let b = get_smart(&c, &base, Some("B")).await;
        assert_eq!(b["domains"][0]["domain"], "b.example.com", "{b}");

        // A name in neither file is still a 400 for both verbs.
        assert_eq!(get_smart_status(&c, &base, Some("missing")).await, 400);
        let (status, out) = put_smart(
            &c,
            &base,
            Some("missing"),
            &json!({"group": "missing", "domains": []}),
        )
        .await;
        assert_eq!(status, 400, "{out}");
        let file = sv_smart::SmartFile::from_json(&std::fs::read_to_string(&smart_path).unwrap())
            .expect("still a v2 store");
        assert_eq!(file.profiles.len(), 2, "a rejected PUT writes nothing");

        h.shutdown();
        install(Arc::new(sv_smart::Smart::default()), "");
        std::fs::remove_dir_all(policy_path.parent().unwrap()).ok();
    }

    #[tokio::test]
    async fn smart_put_rejects_bad_models_and_leaves_no_file() {
        let _serial = SMART_ENV.lock().await;
        let dir = smart_temp_dir("bad");
        let path = dir.join("smart.json");
        std::env::set_var("SMARTVPN_SMART", &path);
        // A no-query save writes the active profile, so the engine has to have
        // one installed for these bodies to reach validation at all.
        install(Arc::new(sv_smart::Smart::default()), "A");
        let h = start(Duration::from_secs(30));
        let base = format!("http://{}", h.addr);
        let c = reqwest::Client::new();

        let cases = [
            (
                "duplicate",
                json!({"domains": [
                    {"domain": "Example.com"},
                    {"domain": "example.com."},
                ]}),
                "duplicate",
            ),
            (
                "host",
                json!({"domains": [
                    {"domain": "http://example.com/x"},
                ]}),
                "scheme",
            ),
            (
                "interval",
                json!({"domains": [
                    {"domain": "example.com", "interval_s": 5},
                ]}),
                "minimum is 60",
            ),
            (
                "interval",
                json!({"domains": [
                    {"domain": "example.com", "interval_s": 30},
                ]}),
                "the minimum is 60",
            ),
            (
                "resolver",
                json!({"resolvers": ["dns.example.com"], "domains": []}),
                "not an IP address",
            ),
        ];

        for (name, body, expected) in cases {
            let (status, out) = put_smart(&c, &base, None, &body).await;
            assert_eq!(status, 400, "{name}: {out}");
            assert_eq!(out["ok"], false, "{name}: {out}");
            assert!(
                out["problems"]
                    .as_array()
                    .is_some_and(|p| p.iter().any(|m| m.as_str().unwrap_or_default().contains(expected))),
                "{name}: expected {expected:?} in {out}"
            );
            assert!(!path.exists(), "{name}: rejected write must not create the file");
        }

        // A body that is not JSON at all still uses the contract's shape.
        let resp = c
            .put(format!("{base}/api/smart"))
            .bearer_auth("t0k")
            .header("content-type", "application/json")
            .body("{")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 400);
        let out: Value = resp.json().await.unwrap();
        assert_eq!(out["ok"], false);
        assert!(out["problems"].as_array().is_some_and(|p| !p.is_empty()));
        assert!(!path.exists());

        h.shutdown();
        std::fs::remove_dir_all(&dir).ok();
    }

    /// An old panel, an old file or a hand-edited body may still carry
    /// `group_id`: smart routing owns no node group any more, so the key is
    /// accepted, ignored, and never written back.
    #[tokio::test]
    async fn a_put_with_a_stray_group_id_is_accepted_and_the_key_is_dropped() {
        let _serial = SMART_ENV.lock().await;
        let dir = smart_temp_dir("stray-group-id");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("smart.json");
        std::env::set_var("SMARTVPN_SMART", &path);
        install(Arc::new(sv_smart::Smart::default()), "A");
        let h = start(Duration::from_secs(30));
        let base = format!("http://{}", h.addr);
        let c = reqwest::Client::new();

        let (status, out) = put_smart(
            &c,
            &base,
            None,
            &json!({
                "group_id": "legacy",
                "domains": [{"domain": "example.com", "state": "tunnel"}],
            }),
        )
        .await;
        assert_eq!(status, 200, "{out}");
        assert_eq!(out["ok"], true, "{out}");
        assert!(
            out["smart"].get("group_id").is_none(),
            "the response omits the key: {out}"
        );

        let on_disk = std::fs::read_to_string(&path).unwrap();
        assert!(!on_disk.contains("group_id"), "the file omits it: {on_disk}");
        let get = get_smart(&c, &base, None).await;
        assert!(get.get("group_id").is_none(), "the card omits it: {get}");
        assert!(
            get["smart"].get("group_id").is_none(),
            "the edit base omits it: {get}"
        );

        h.shutdown();
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn smart_put_accepts_an_automatic_forced_family() {
        // The classifier returns ForceV4/ForceV6 on its own, so the engine can
        // hold a forced family with manual:false. Saving it back must work.
        let _serial = SMART_ENV.lock().await;
        let dir = smart_temp_dir("forced-auto");
        let path = dir.join("smart.json");
        std::env::set_var("SMARTVPN_SMART", &path);
        install(Arc::new(sv_smart::Smart::default()), "A");
        let h = start(Duration::from_secs(30));
        let base = format!("http://{}", h.addr);
        let c = reqwest::Client::new();

        let body = json!({"domains": [
            {"domain": "example.com", "state": "force_v4", "manual": false},
        ]});
        let (status, out) = put_smart(&c, &base, None, &body).await;
        assert_eq!(status, 200, "{out}");
        assert_eq!(out["smart"]["domains"][0]["state"], "force_v4");
        assert_eq!(out["smart"]["domains"][0]["manual"], false);
        assert!(path.exists(), "an accepted write must persist");

        h.shutdown();
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn smart_put_normalizes_and_the_get_reads_it_back() {
        let _serial = SMART_ENV.lock().await;
        let dir = smart_temp_dir("ok");
        let path = dir.join("smart.json");
        std::env::set_var("SMARTVPN_SMART", &path);
        install(Arc::new(sv_smart::Smart::default()), "A");
        let h = start(Duration::from_secs(30));
        let base = format!("http://{}", h.addr);
        let c = reqwest::Client::new();

        let body = json!({
            "resolvers": [" 1.1.1.1 ", "", "[2400:3200::1]:53"],
            "domains": [
                {
                    "domain": " Example.COM. ",
                    "method": "http",
                    "request": "GET /v1/models HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n",
                    "auto_http": false,
                    "interval_s": 300,
                    "thresholds": {"slow_ms": 900},
                    "state": "force_v4",
                    "manual": true,
                    "pin": {"family": "v4", "ips": ["203.0.113.9"], "source": "probe-direct", "at_ms": 1700000000000u64},
                    "last": {"v4": "fast", "v6": "slow"}
                },
                {
                    "domain": "api.example.org",
                    "method": "tls",
                    "state": "tunnel"
                }
            ]
        });

        let (status, put) = put_smart(&c, &base, None, &body).await;
        assert_eq!(status, 200, "{put}");
        assert_eq!(put["ok"], true);
        assert_eq!(put["problems"], json!([]));
        let normalized = put["smart"].clone();
        assert!(
            normalized.get("group_id").is_none(),
            "the write owns no node group: {normalized}"
        );
        assert_eq!(normalized["resolvers"], json!(["1.1.1.1", "[2400:3200::1]:53"]));
        assert_eq!(normalized["domains"][0]["domain"], "example.com");
        assert_eq!(normalized["domains"][0]["interval_s"], 300);
        assert_eq!(normalized["domains"][0]["thresholds"]["slow_ms"], 900);
        assert_eq!(normalized["domains"][0]["pin"]["ips"][0], "203.0.113.9");
        assert_eq!(
            normalized["domains"][1]["interval_s"],
            sv_smart::DEFAULT_INTERVAL_S,
            "serde fills the default"
        );

        // The file is the store with the normalized profile inside it, not the
        // raw request.
        let on_disk =
            sv_smart::SmartFile::from_json(&std::fs::read_to_string(&path).unwrap())
                .expect("the file stays a v2 store");
        assert_eq!(
            on_disk.profiles.len(),
            1,
            "a no-query PUT writes one profile"
        );
        assert_eq!(
            on_disk.profiles[0].body, normalized,
            "the file holds the normalized profile"
        );

        let get: Value = c
            .get(format!("{base}/api/smart"))
            .bearer_auth("t0k")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            get["smart"]["domains"], normalized["domains"],
            "GET must round-trip the write"
        );
        assert_eq!(get["live"], true, "the no-query GET reads the active profile");
        assert_eq!(get["enabled"], true);
        assert!(
            get.get("group_id").is_none(),
            "the card no longer names a node group: {get}"
        );
        assert_eq!(get["domains"][0]["domain"], "example.com");
        assert!(get.get("smart_problem").is_none(), "{get}");

        // A rejected edit after a good write must leave the bytes alone.
        let before = std::fs::read_to_string(&path).unwrap();
        let (status, bad) = put_smart(
            &c,
            &base,
            None,
            &json!({"domains": [{"domain": "localhost"}]}),
        )
        .await;
        assert_eq!(status, 400);
        assert_eq!(bad["ok"], false);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), before);

        h.shutdown();
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Writes `body` through `PUT /api/smart` against a fresh empty store and
    /// returns the response, so a test can ask what the write path stored —
    /// exactly what the panel reads back, not what it sent.
    async fn put_smart_body(tag: &str, body: &Value) -> (StatusCode, Value) {
        let _serial = SMART_ENV.lock().await;
        let dir = smart_temp_dir(tag);
        let path = dir.join("smart.json");
        std::env::set_var("SMARTVPN_SMART", &path);
        install(std::sync::Arc::new(sv_smart::Smart::default()), "A");
        let h = start(Duration::from_secs(30));
        let base = format!("http://{}", h.addr);
        let c = reqwest::Client::new();
        let out = put_smart(&c, &base, None, body).await;
        h.shutdown();
        std::fs::remove_dir_all(&dir).ok();
        out
    }

    #[tokio::test]
    async fn smart_put_round_trips_exit_sets() {
        let body = json!({"domains": [{
            "domain": "exit.example.com",
            "exits": {"families": ["v4"], "tunnel": true}
        }]});
        let (status, out) = put_smart_body("exit-set", &body).await;
        assert_eq!(status, 200, "{out}");
        assert_eq!(out["smart"]["domains"][0]["exits"]["families"], json!(["v4"]));
        assert_eq!(out["smart"]["domains"][0]["exits"]["tunnel"], true);
        assert_eq!(out["smart"]["domains"][0]["manual"], false);
    }

    #[tokio::test]
    async fn legacy_auto_payload_migrates_by_manual_not_state() {
        let body = json!({"domains": [{
            "domain": "legacy.example.com",
            "state": "force_v4",
            "manual": false
        }]});
        let (status, out) = put_smart_body("legacy-exits", &body).await;
        assert_eq!(status, 200, "{out}");
        assert_eq!(out["smart"]["domains"][0]["exits"]["families"], json!(["v4", "v6"]));
        assert_eq!(out["smart"]["domains"][0]["exits"]["tunnel"], true);
    }

    #[tokio::test]
    async fn invalid_exit_set_is_rejected() {
        let body = json!({"domains": [{
            "domain": "bad.example.com",
            "exits": {"families": [], "tunnel": false}
        }]});
        let (status, out) = put_smart_body("bad-exits", &body).await;
        assert_eq!(status, 400, "{out}");
        assert!(out["problems"].as_array().unwrap().iter()
            .any(|p| p.as_str().unwrap_or("").contains("at least one")));
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn smart_test_uses_the_rows_selected_families_without_writing_or_applying() {
        let _serial = SMART_ENV.lock().await;
        let dir = smart_temp_dir("test-probe");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("smart.json");
        let text = serde_json::to_string_pretty(&json!({
            "version": 2,
            "profiles": [{
                "group": "A",
                "resolvers": ["223.5.5.5"],
                "domains": [{
                    "domain": "example.com",
                    "method": "tls",
                    "interval_s": 300,
                    "exits": {"families": ["v4"], "tunnel": false},
                    "thresholds": {"slow_ms": 900},
                }]
            }]
        }))
        .unwrap();
        std::fs::write(&path, &text).unwrap();
        std::env::set_var("SMARTVPN_SMART", &path);

        // A live snapshot exists, so this exercises the same read-only path
        // the engine uses. Takeover is off in tests, which is exactly the
        // "cannot pin" case: the answer must be inconclusive, never a dial.
        let model = sv_smart::SmartFile::from_json(&text)
            .unwrap()
            .profile_smart("A")
            .unwrap();
        let installed = Arc::new(model.clone());
        install(installed.clone(), "A");

        let h = start(Duration::from_secs(30));
        let base = format!("http://{}", h.addr);
        let c = reqwest::Client::new();

        let resp = c
            .post(format!("{base}/api/smart/test"))
            .bearer_auth("t0k")
            .json(&json!({
                "domain": " Example.COM. ",
                "method": "http",
                "request": "GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n",
                "auto_http": false
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["ok"], true);
        assert_eq!(body["domain"], "example.com");
        assert_eq!(body["v4"]["sample"], "inconclusive", "{body}");
        assert_eq!(body["v4"]["candidates"], json!([]), "{body}");
        assert!(body["v4"]["chosen"].is_null(), "{body}");
        assert!(
            body["v4"]["reason"].as_str().is_some_and(|r| !r.is_empty()),
            "a refused probe must say why: {body}"
        );
        assert_eq!(body["v6"]["sample"], "not_measured", "{body}");
        assert_eq!(body["v6"]["candidates"], json!([]), "{body}");
        assert!(body["v6"]["chosen"].is_null(), "{body}");
        assert!(body["elapsed_ms"].is_u64(), "{body}");
        assert!(
            body["elapsed_ms"].as_u64().unwrap() < 2_000,
            "no dial may happen without a takeover: {body}"
        );

        // `method` and `request` default to tcp/empty; the response shape is
        // the same as the explicit call above.
        let defaults = c
            .post(format!("{base}/api/smart/test"))
            .bearer_auth("t0k")
            .json(&json!({"domain": "example.com"}))
            .send()
            .await
            .unwrap();
        assert_eq!(defaults.status(), 200);
        let defaults: Value = defaults.json().await.unwrap();
        assert_eq!(defaults["domain"], "example.com");
        assert_eq!(defaults["v4"]["sample"], "inconclusive", "{defaults}");
        assert_eq!(defaults["v6"]["sample"], "not_measured", "{defaults}");

        // Read-only: the file bytes and the published snapshot both survive.
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
        let after = sv_net::smart_snapshot().expect("snapshot stays installed");
        assert!(Arc::ptr_eq(&installed, &after), "snapshot must not be replaced");
        assert_eq!(
            serde_json::to_value(&*after).unwrap(),
            serde_json::to_value(&model).unwrap(),
            "no sample may be applied"
        );

        // Bad/empty bodies are 400 and still change nothing.
        let cases = [
            json!({}),
            json!({"domain": " "}),
            json!({"domain": "http://example.com/x"}),
            json!({"domain": "example.com", "method": "udp"}),
            json!({"domain": "example.com", "method": "http",
                   "request": "POST / HTTP/1.1\r\nHost: example.com\r\n\r\n"}),
        ];
        for bad in cases {
            let resp = c
                .post(format!("{base}/api/smart/test"))
                .bearer_auth("t0k")
                .json(&bad)
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), 400, "{bad}");
            let out: Value = resp.json().await.unwrap();
            assert_eq!(out["ok"], false, "{bad}: {out}");
            assert!(out["problems"].as_array().is_some_and(|p| !p.is_empty()), "{bad}");
        }
        // An unparseable body uses the same problem shape.
        let resp = c
            .post(format!("{base}/api/smart/test"))
            .bearer_auth("t0k")
            .header("content-type", "application/json")
            .body("{")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 400);

        assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
        assert!(Arc::ptr_eq(&installed, &sv_net::smart_snapshot().unwrap()));

        h.shutdown();
        install(Arc::new(sv_smart::Smart::default()), "A");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn packet_test_endpoint_answers_and_changes_nothing() {
        let _serial = SMART_ENV.lock().await;
        let dir = smart_temp_dir("packet-test");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("smart.json");
        let text = serde_json::to_string_pretty(&json!({
            "version": 2,
            "profiles": [{
                "group": "A",
                "resolvers": ["223.5.5.5"],
                "domains": [{
                    "domain": "example.com",
                    "method": "tls",
                    "interval_s": 300,
                    "thresholds": {"slow_ms": 900},
                }]
            }]
        }))
        .unwrap();
        std::fs::write(&path, &text).unwrap();
        std::env::set_var("SMARTVPN_SMART", &path);
        let model = sv_smart::SmartFile::from_json(&text)
            .unwrap()
            .profile_smart("A")
            .unwrap();
        let installed = Arc::new(model.clone());
        install(installed.clone(), "A");

        let h = start(Duration::from_secs(30));
        let base = format!("http://{}", h.addr);
        let c = reqwest::Client::new();

        // Takeover is off in tests: the honest refusal, never a dial and
        // never a success. The parsed target is still echoed back.
        let resp = c
            .post(format!("{base}/api/smart/packet-test"))
            .bearer_auth("t0k")
            .json(&json!({"url": " https://Packet-Diagnostic.example/x "}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["ok"], false, "{body}");
        assert_eq!(body["stalled"], false, "{body}");
        assert_eq!(body["host"], "packet-diagnostic.example", "{body}");
        assert_eq!(body["port"], 443, "{body}");
        assert_eq!(body["tls"], true, "{body}");
        assert_eq!(body["bytes_read"], 0, "{body}");
        assert!(body["status"].is_null(), "{body}");
        assert!(
            body["reason"].as_str().is_some_and(|r| !r.is_empty()),
            "a refused diagnostic must say why: {body}"
        );
        assert_ne!(body["phase"], "dial", "no dial may happen without a takeover: {body}");

        // Read-only: the file bytes, the published snapshot and LAST_PROBES
        // all survive a diagnostic call.
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
        let after = sv_net::smart_snapshot().expect("snapshot stays installed");
        assert!(Arc::ptr_eq(&installed, &after), "snapshot must not be replaced");
        assert_eq!(
            serde_json::to_value(&*after).unwrap(),
            serde_json::to_value(&model).unwrap(),
            "no sample or pin may be applied"
        );
        assert!(sv_net::probe::last_probe("packet-diagnostic.example").is_none());

        // Validation: the same 400 problem shape as the rest of the API.
        let cases = [
            json!({}),
            json!({"url": " "}),
            json!({"url": "ftp://example.com/"}),
            json!({"url": "example.com"}),
            json!({"url": "https://example.com/", "timeout_ms": "soon"}),
            json!({"url": "https://example.com/", "timeout_ms": -1}),
            json!({"url": "https://example.com/", "timeout_ms": 1.5}),
            json!({"url": "https://example.com/", "timeout_ms": null}),
        ];
        for bad in cases {
            let resp = c
                .post(format!("{base}/api/smart/packet-test"))
                .bearer_auth("t0k")
                .json(&bad)
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), 400, "{bad}");
            let out: Value = resp.json().await.unwrap();
            assert_eq!(out["ok"], false, "{bad}: {out}");
            assert!(
                out["problems"].as_array().is_some_and(|p| !p.is_empty()),
                "{bad}: {out}"
            );
        }

        // Out-of-range numbers clamp instead of failing: 1 ms becomes the
        // 500 ms floor, 99999 the 15 s ceiling — both still refuse without a
        // dial, so the answer shape is the same.
        for timeout in [1u64, 99_999] {
            let resp = c
                .post(format!("{base}/api/smart/packet-test"))
                .bearer_auth("t0k")
                .json(&json!({"url": "http://packet-diagnostic.example/", "timeout_ms": timeout}))
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), 200, "{timeout}");
            let out: Value = resp.json().await.unwrap();
            assert_eq!(out["ok"], false, "{out}");
            assert_eq!(out["port"], 80, "{out}");
            assert_eq!(out["tls"], false, "{out}");
        }

        assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
        assert!(Arc::ptr_eq(&installed, &sv_net::smart_snapshot().unwrap()));

        h.shutdown();
        install(Arc::new(sv_smart::Smart::default()), "A");
        std::fs::remove_dir_all(&dir).ok();
    }

    // The registry and the hosts path are process-wide; these tests must not
    // interleave with each other or with the other suites' env changes.
    static TICK_ENV: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    fn restore_env(name: &str, old: Option<std::ffi::OsString>) {
        match old {
            Some(value) => std::env::set_var(name, value),
            None => std::env::remove_var(name),
        }
    }

    async fn post_tick(c: &reqwest::Client, base: &str, body: &Value) -> (StatusCode, Value) {
        let resp = c
            .post(format!("{base}/api/tick"))
            .bearer_auth("t0k")
            .json(body)
            .send()
            .await
            .unwrap();
        let status = resp.status();
        (status, resp.json().await.unwrap_or(Value::Null))
    }

    async fn get_ticks(c: &reqwest::Client, base: &str) -> Value {
        c.get(format!("{base}/api/tick"))
            .bearer_auth("t0k")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap()
    }

    async fn delete_tick(c: &reqwest::Client, base: &str, domain: &str) -> StatusCode {
        c.delete(format!("{base}/api/tick?domain={domain}"))
            .bearer_auth("t0k")
            .send()
            .await
            .unwrap()
            .status()
    }

    #[tokio::test]
    async fn tick_post_get_delete_round_trip() {
        let _serial = TICK_ENV.lock().await;
        let _env = SMART_ENV.lock().await;
        let dir = smart_temp_dir("tick-round-trip");
        std::fs::create_dir_all(&dir).unwrap();
        let hosts = dir.join("hosts");
        let initial = "127.0.0.1 localhost\n";
        std::fs::write(&hosts, initial).unwrap();
        let old_hosts = std::env::var_os("SMARTVPN_HOSTS");
        std::env::set_var("SMARTVPN_HOSTS", &hosts);
        sv_net::tick::clear();

        let h = start(Duration::from_secs(30));
        let base = format!("http://{}", h.addr);
        let c = reqwest::Client::new();

        let (status, out) = post_tick(
            &c,
            &base,
            &json!({"domain": "Example.COM", "mode": "tunnel", "ttl_s": 60}),
        )
        .await;
        assert_eq!(status, 201, "{out}");
        assert_eq!(out["domain"], "example.com", "{out}");
        assert_eq!(out["mode"], "tunnel", "{out}");
        assert_eq!(out["ip"], Value::Null, "{out}");
        assert_eq!(out["ttl_s"], 60, "{out}");
        assert_eq!(out["replaced"], false, "{out}");
        assert!(out["expires_at_ms"].as_u64().unwrap() > sv_net::probe::now_ms());

        let (status, out) = post_tick(
            &c,
            &base,
            &json!({"domain": "example.com", "mode": "tunnel", "ttl_s": 30}),
        )
        .await;
        assert_eq!(status, 200, "{out}");
        assert_eq!(out["replaced"], true, "{out}");

        let list = get_ticks(&c, &base).await;
        let ticks = list["ticks"].as_array().unwrap();
        assert_eq!(ticks.len(), 1, "{list}");
        assert_eq!(ticks[0]["domain"], "example.com", "{list}");
        assert_eq!(ticks[0]["mode"], "tunnel", "{list}");
        assert_eq!(ticks[0]["ip"], Value::Null, "{list}");
        assert!(ticks[0]["expires_in_s"].as_u64().unwrap() <= 30, "{list}");
        assert!(ticks[0]["expires_at_ms"].as_u64().unwrap() > sv_net::probe::now_ms());

        // A tunnel tick is memory-only: neither POST nor DELETE touches hosts.
        assert_eq!(std::fs::read_to_string(&hosts).unwrap(), initial);

        assert_eq!(c.get(format!("{base}/api/tick")).send().await.unwrap().status(), 401);
        assert_eq!(
            c.post(format!("{base}/api/tick"))
                .json(&json!({"domain": "a.example", "mode": "tunnel"}))
                .send()
                .await
                .unwrap()
                .status(),
            401
        );
        assert_eq!(
            c.delete(format!("{base}/api/tick?domain=example.com"))
                .send()
                .await
                .unwrap()
                .status(),
            401
        );

        assert_eq!(delete_tick(&c, &base, "example.com").await, 200);
        assert_eq!(get_ticks(&c, &base).await["ticks"].as_array().unwrap().len(), 0);
        assert_eq!(delete_tick(&c, &base, "example.com").await, 404);
        assert_eq!(std::fs::read_to_string(&hosts).unwrap(), initial);

        h.shutdown();
        sv_net::tick::clear();
        restore_env("SMARTVPN_HOSTS", old_hosts);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn tick_post_rejects_bad_ttl_missing_ip_and_special_use_ip() {
        let _serial = TICK_ENV.lock().await;
        sv_net::tick::clear();
        let h = start(Duration::from_secs(30));
        let base = format!("http://{}", h.addr);
        let c = reqwest::Client::new();

        for body in [
            json!({"domain": "a.example", "mode": "tunnel", "ttl_s": 181}),
            json!({"domain": "a.example", "mode": "tunnel", "ttl_s": 0}),
            json!({"domain": "a.example", "mode": "tunnel", "ttl_s": -1}),
            json!({"domain": "a.example", "mode": "tunnel", "ttl_s": 1.5}),
            json!({"domain": "a.example", "mode": "tunnel", "ttl_s": "60"}),
            json!({"domain": "a.example", "mode": "ip"}),
            json!({"domain": "a.example", "mode": "bogus", "ttl_s": 60}),
            json!({"domain": "https://a.example", "mode": "tunnel", "ttl_s": 60}),
            json!({"domain": "a.example:443", "mode": "tunnel", "ttl_s": 60}),
            json!({"domain": "*.example", "mode": "tunnel", "ttl_s": 60}),
            json!({"domain": "a.example", "mode": "tunnel", "ip": "8.8.8.8", "ttl_s": 60}),
            json!({"domain": "a.example", "mode": "ip", "ip": "8.8.8.8:443", "ttl_s": 60}),
            json!({"domain": "a.example", "mode": "ip", "ip": "https://8.8.8.8/", "ttl_s": 60}),
            json!({"domain": "a.example", "mode": "ip", "ip": ["8.8.8.8"], "ttl_s": 60}),
        ] {
            assert_eq!(post_tick(&c, &base, &body).await.0, 400, "{body}");
        }
        for ip in [
            "127.0.0.1",
            "169.254.169.254",
            "10.0.0.1",
            "::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "192.0.2.1",
            "198.51.100.7",
            "203.0.113.9",
            "2001:db8::1",
            "224.0.0.1",
            "0.0.0.0",
        ] {
            let body = json!({"domain": "a.example", "mode": "ip", "ip": ip, "ttl_s": 60});
            assert_eq!(post_tick(&c, &base, &body).await.0, 400, "{ip}");
        }
        assert!(get_ticks(&c, &base).await["ticks"].as_array().unwrap().is_empty());

        // No ttl_s means the documented 60-second default.
        let (status, out) = post_tick(&c, &base, &json!({"domain": "a.example", "mode": "tunnel"})).await;
        assert_eq!(status, 201, "{out}");
        assert_eq!(out["ttl_s"], 60, "{out}");

        h.shutdown();
        sv_net::tick::clear();
    }

    #[tokio::test]
    async fn tick_ip_persists_the_hosts_pin_and_rolls_back_a_missing_pin() {
        let _serial = TICK_ENV.lock().await;
        let _env = SMART_ENV.lock().await;
        let dir = smart_temp_dir("tick-ip");
        std::fs::create_dir_all(&dir).unwrap();
        let hosts = dir.join("hosts");
        std::fs::write(&hosts, "127.0.0.1 localhost\n").unwrap();
        let old_hosts = std::env::var_os("SMARTVPN_HOSTS");
        std::env::set_var("SMARTVPN_HOSTS", &hosts);
        sv_net::tick::clear();

        let h = start(Duration::from_secs(30));
        let base = format!("http://{}", h.addr);
        let c = reqwest::Client::new();

        let (status, out) = post_tick(
            &c,
            &base,
            &json!({"domain": "IP.Example", "mode": "ip", "ip": "8.8.8.8", "ttl_s": 90}),
        )
        .await;
        assert_eq!(status, 201, "{out}");
        assert_eq!(out["domain"], "ip.example", "{out}");
        assert_eq!(out["mode"], "ip", "{out}");
        assert_eq!(out["ip"], "8.8.8.8", "{out}");
        assert_eq!(out["ttl_s"], 90, "{out}");
        let text = std::fs::read_to_string(&hosts).unwrap();
        assert!(text.contains("ip.example"), "{text}");
        assert!(text.contains("8.8.8.8"), "{text}");

        let (status, out) = post_tick(
            &c,
            &base,
            &json!({"domain": "ip.example", "mode": "ip", "ip": "1.1.1.1", "ttl_s": 30}),
        )
        .await;
        assert_eq!(status, 200, "{out}");
        assert_eq!(out["replaced"], true, "{out}");
        let text = std::fs::read_to_string(&hosts).unwrap();
        assert!(text.contains("1.1.1.1"), "{text}");
        assert!(!text.contains("8.8.8.8"), "{text}");

        assert_eq!(delete_tick(&c, &base, "ip.example").await, 200);
        let text = std::fs::read_to_string(&hosts).unwrap();
        assert!(!text.contains("ip.example"), "{text}");
        assert!(!text.contains("1.1.1.1"), "{text}");

        // A user-owned record for the same name makes the writer skip the pin.
        // The receipt has no written pin for the domain, so the tick must not
        // stay registered.
        std::fs::write(&hosts, "9.9.9.9 conflict.example\n").unwrap();
        let (status, out) = post_tick(
            &c,
            &base,
            &json!({"domain": "Conflict.Example", "mode": "ip", "ip": "8.8.8.8", "ttl_s": 60}),
        )
        .await;
        assert_eq!(status, 409, "{out}");
        let list = get_ticks(&c, &base).await;
        assert!(
            list["ticks"].as_array().unwrap().iter().all(|t| t["domain"] != "conflict.example"),
            "{list}"
        );

        h.shutdown();
        sv_net::tick::clear();
        restore_env("SMARTVPN_HOSTS", old_hosts);
        std::fs::remove_dir_all(&dir).ok();
    }
}
