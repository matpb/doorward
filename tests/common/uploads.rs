//! Helpers for the file upload tests of statements 106 to 114: an upstream that also takes uploads,
//! the calls that mint a ticket, the uploads themselves, and the real binary with one upload server.

use std::fs;
use std::future::IntoFuture;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::{Request, State};
use axum::http::header::{CONNECTION, CONTENT_LENGTH, HOST, TRANSFER_ENCODING};
use axum::http::{HeaderMap, Method};
use axum::response::Response;
use doorward::Config;
use futures_util::StreamExt;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{oneshot, watch};

use super::admin::{self, ServerSpec};
use super::binary::{Run, free_port, write_file};
use super::client::{OAuthApp, TestClient, Tokens};
use super::mcp::McpClient;
use super::upstream::{FakeUpstream, Recorded, UpstreamOptions};
use super::world::{SECRET_HEADER, World, secret_for};

pub const BOB: &str = "bob@example.com";
/// The upload path the tests give a server.
pub const UPLOAD_PATH: &str = "/upload";
/// A one-time token as the upstream server would make it.
pub const TOKEN: &str = "tok-0123456789abcdef";
pub const URL_HEADER: &str = "doorward-upload-url";
pub const EXPIRES_HEADER: &str = "doorward-upload-expires";
pub const CALLER_HEADER: &str = "doorward-upload-caller";
pub const TICKET_PREFIX: &str = "dw_up_";
/// The default `limits.upload_bytes`.
pub const DEFAULT_UPLOAD_BYTES: usize = 26_214_400;
/// The longest any signal or answer is waited for.
pub const WAIT: Duration = Duration::from_secs(20);

// ---- The upstream that takes uploads ----

/// How far the body of an upload came.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Progress {
    Open,
    /// The body ended and holds the declared length.
    Complete,
    /// The connection ended, or the body ended short of the declared length.
    Broken,
}

/// One request the upstream got that was not an MCP request.
#[derive(Clone, Debug)]
pub struct Upload {
    pub method: String,
    pub path: String,
    /// Lower-cased names, duplicates kept.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub progress: Progress,
}

impl Upload {
    pub fn header_all(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
            .collect()
    }
}

/// What the upstream answers to an upload once its body is in.
#[derive(Clone, Debug)]
pub struct Answer {
    pub status: u16,
    pub headers: Vec<(&'static str, String)>,
    pub body: Vec<u8>,
    /// No answer is ever sent.
    pub never: bool,
}

impl Answer {
    pub fn new(status: u16, content_type: &str, body: impl Into<Vec<u8>>) -> Answer {
        Answer {
            status,
            headers: vec![("content-type", content_type.to_string())],
            body: body.into(),
            never: false,
        }
    }

    pub fn with(mut self, name: &'static str, value: &str) -> Answer {
        self.headers.push((name, value.to_string()));
        self
    }

    pub fn never() -> Answer {
        Answer {
            status: 200,
            headers: Vec::new(),
            body: Vec::new(),
            never: true,
        }
    }
}

impl Default for Answer {
    fn default() -> Self {
        Answer::new(200, "application/json", r#"{"stored":true}"#)
    }
}

#[derive(Default)]
struct Store {
    requests: Vec<Recorded>,
    uploads: Vec<Upload>,
    answer: Answer,
}

struct Front {
    store: Mutex<Store>,
    /// Bumped on every change of `store`.
    changed: watch::Sender<u64>,
    /// Answers to uploads wait while this is false.
    gate: watch::Sender<bool>,
    inner: String,
    http: reqwest::Client,
}

impl Front {
    fn lock(&self) -> MutexGuard<'_, Store> {
        self.store.lock().expect("upload upstream state")
    }

    fn bump(&self) {
        self.changed.send_modify(|version| *version += 1);
    }
}

/// A fake upstream on one port: MCP requests are passed to a `FakeUpstream`, everything else is
/// kept as an upload. It runs on a thread of its own so that `down` closes every connection.
pub struct UploadServer {
    url: String,
    front: Arc<Front>,
    mcp: FakeUpstream,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl UploadServer {
    pub async fn start(options: UpstreamOptions) -> UploadServer {
        let mcp = FakeUpstream::start(options).await;
        let inner = mcp.url().trim_end_matches("/mcp").to_string();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        listener.set_nonblocking(true).expect("non-blocking");
        let port = listener.local_addr().expect("local addr").port();
        let front = Arc::new(Front {
            store: Mutex::new(Store::default()),
            changed: watch::channel(0).0,
            gate: watch::channel(true).0,
            inner,
            http: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .expect("http client"),
        });
        let (stop, stopped) = oneshot::channel::<()>();
        let shared = Arc::clone(&front);
        let thread = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("upload upstream runtime");
            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).expect("listener");
                let router = Router::new().fallback(handle).with_state(shared);
                tokio::select! {
                    served = axum::serve(listener, router).into_future() => {
                        served.expect("serve upload upstream");
                    }
                    _ = stopped => {}
                }
            });
        });
        UploadServer {
            url: format!("http://127.0.0.1:{port}/mcp"),
            front,
            mcp,
            stop: Some(stop),
            thread: Some(thread),
        }
    }

    pub fn url(&self) -> String {
        self.url.clone()
    }

    pub fn origin(&self) -> String {
        self.url.trim_end_matches("/mcp").to_string()
    }

    /// The MCP requests received, as they arrived.
    pub fn requests(&self) -> Vec<Recorded> {
        self.front.lock().requests.clone()
    }

    /// The tools/call requests received for `tool`.
    pub fn calls(&self, tool: &str) -> Vec<Recorded> {
        self.requests()
            .into_iter()
            .filter(|request| request.tool.as_deref() == Some(tool))
            .collect()
    }

    /// Every request that was not an MCP request: a PUT, or any request off the MCP path.
    pub fn uploads(&self) -> Vec<Upload> {
        self.front.lock().uploads.clone()
    }

    pub fn clear(&self) {
        let mut store = self.front.lock();
        store.requests.clear();
        store.uploads.clear();
    }

    pub fn set_answer(&self, answer: Answer) {
        self.front.lock().answer = answer;
    }

    /// Answers to uploads wait until `release`.
    pub fn hold(&self) {
        self.front.gate.send_replace(false);
    }

    pub fn release(&self) {
        self.front.gate.send_replace(true);
    }

    /// Waits until `done` holds for the uploads; panics with `what` when it never does.
    pub async fn wait_uploads(&self, what: &str, done: impl Fn(&[Upload]) -> bool) {
        let mut changed = self.front.changed.subscribe();
        let waited = tokio::time::timeout(WAIT, async {
            loop {
                if done(&self.front.lock().uploads) {
                    return;
                }
                changed.changed().await.expect("the upload upstream runs");
            }
        })
        .await;
        assert!(waited.is_ok(), "the upstream never saw {what}");
    }

    /// Stops the upstream and closes every connection to it.
    pub fn down(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(thread) = self.thread.take() {
            thread.join().expect("upload upstream thread");
        }
    }
}

impl Drop for UploadServer {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
    }
}

/// Marks an upload broken when its handler ends before the body does.
struct Receiving {
    front: Arc<Front>,
    index: usize,
}

impl Drop for Receiving {
    fn drop(&mut self) {
        {
            let mut store = self.front.lock();
            // `clear` may have removed the record.
            if let Some(upload) = store.uploads.get_mut(self.index)
                && upload.progress == Progress::Open
            {
                upload.progress = Progress::Broken;
            }
        }
        self.front.bump();
    }
}

fn text_headers(headers: &HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(name, value)| {
            (
                name.as_str().to_string(),
                String::from_utf8_lossy(value.as_bytes()).into_owned(),
            )
        })
        .collect()
}

async fn handle(State(front): State<Arc<Front>>, request: Request) -> Response {
    if request.method() != Method::PUT && request.uri().path() == "/mcp" {
        relay(&front, request).await
    } else {
        take_upload(&front, request).await
    }
}

async fn take_upload(front: &Arc<Front>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let declared = parts
        .headers
        .get(CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|text| text.parse::<usize>().ok());
    let index = {
        let mut store = front.lock();
        store.uploads.push(Upload {
            method: parts.method.as_str().to_string(),
            path: parts
                .uri
                .path_and_query()
                .map_or("/", |path| path.as_str())
                .to_string(),
            headers: text_headers(&parts.headers),
            body: Vec::new(),
            progress: Progress::Open,
        });
        store.uploads.len() - 1
    };
    front.bump();
    let receiving = Receiving {
        front: Arc::clone(front),
        index,
    };
    let mut stream = body.into_data_stream();
    let mut ended = true;
    while let Some(chunk) = stream.next().await {
        let Ok(chunk) = chunk else {
            ended = false;
            break;
        };
        if let Some(upload) = front.lock().uploads.get_mut(index) {
            upload.body.extend_from_slice(&chunk);
        }
        front.bump();
    }
    if let Some(upload) = front.lock().uploads.get_mut(index) {
        let whole = declared.is_none_or(|length| length == upload.body.len());
        upload.progress = if ended && whole {
            Progress::Complete
        } else {
            Progress::Broken
        };
    }
    drop(receiving);
    let answer = front.lock().answer.clone();
    if answer.never {
        std::future::pending::<()>().await;
    }
    let mut gate = front.gate.subscribe();
    let _ = gate.wait_for(|open| *open).await;
    let mut response = Response::builder().status(answer.status);
    for (name, value) in &answer.headers {
        response = response.header(*name, value);
    }
    response
        .body(Body::from(answer.body))
        .expect("upload answer")
}

/// Keeps the MCP request as it arrived and passes it to the inner fake upstream.
async fn relay(front: &Arc<Front>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let body = to_bytes(body, 16 * 1024 * 1024).await.expect("MCP body");
    let path = parts
        .uri
        .path_and_query()
        .map_or("/", |path| path.as_str())
        .to_string();
    let parsed: Option<Value> = serde_json::from_slice(&body).ok();
    let rpc_method = parsed
        .as_ref()
        .and_then(|message| message.get("method")?.as_str())
        .map(str::to_string);
    let tool = parsed
        .as_ref()
        .filter(|_| rpc_method.as_deref() == Some("tools/call"))
        .and_then(|message| message.get("params")?.get("name")?.as_str())
        .map(str::to_string);
    front.lock().requests.push(Recorded {
        http_method: parts.method.as_str().to_string(),
        path: path.clone(),
        headers: text_headers(&parts.headers),
        body: body.to_vec(),
        rpc_method,
        tool,
    });
    front.bump();
    let mut headers = parts.headers;
    for name in [HOST, CONTENT_LENGTH, TRANSFER_ENCODING, CONNECTION] {
        headers.remove(name);
    }
    let answered = front
        .http
        .request(parts.method, format!("{}{path}", front.inner))
        .headers(headers)
        .body(body.to_vec())
        .send()
        .await
        .expect("the inner fake upstream answers");
    let mut response = Response::builder().status(answered.status());
    for (name, value) in answered.headers() {
        if name != CONTENT_LENGTH && name != TRANSFER_ENCODING && name != CONNECTION {
            response = response.header(name, value);
        }
    }
    response
        .body(Body::from_stream(answered.bytes_stream()))
        .expect("relayed answer")
}

// ---- A server with uploads in a test world ----

/// The options of an upload upstream behind the secret gate of `slug`.
fn gated(slug: &str) -> UpstreamOptions {
    UpstreamOptions {
        require_header: Some((SECRET_HEADER.into(), secret_for(slug))),
        ..UpstreamOptions::default()
    }
}

/// Adds `upstream` as server `slug` with its secret and `upload_path`, and fetches its tools.
async fn add_server(owner: &TestClient, slug: &str, url: &str, upload_path: &str) -> String {
    let secret = secret_for(slug);
    let page = admin::add_server_with_upload_path(
        owner,
        &ServerSpec {
            name: slug,
            slug,
            upstream_url: url,
            secret: Some((SECRET_HEADER, &secret)),
            pass_resources: false,
            pass_prompts: false,
        },
        upload_path,
    )
    .await;
    let id = page
        .location()
        .and_then(|location| location.strip_prefix("/admin/servers/").map(str::to_string))
        .unwrap_or_else(|| {
            panic!(
                "adding {slug} with upload path {upload_path:?} answered {} with error {:?}",
                page.status,
                page.error()
            )
        });
    let page = admin::refresh_tools(owner, &id).await;
    assert_eq!(page.status, 303, "the tools of {slug} must be fetched");
    id
}

/// An upstream added as server `slug` with `upload_path`; empty leaves uploads off.
pub async fn upload_server(w: &World, slug: &str, upload_path: &str) -> (UploadServer, String) {
    let upstream = UploadServer::start(gated(slug)).await;
    let id = add_server(&w.owner, slug, &upstream.url(), upload_path).await;
    upstream.clear();
    (upstream, id)
}

/// Saves the settings of server `id` again, with its secret and the given path.
pub async fn resave(
    w: &World,
    id: &str,
    slug: &str,
    url: &str,
    upload_path: &str,
) -> super::client::Page {
    // The secret stays the one of server "s" when the slug changes, so the upstream gate still passes.
    let secret = secret_for("s");
    admin::update_server_with_upload_path(
        &w.owner,
        id,
        &ServerSpec {
            name: slug,
            slug,
            upstream_url: url,
            secret: Some((SECRET_HEADER, &secret)),
            pass_resources: false,
            pass_prompts: false,
        },
        upload_path,
    )
    .await
}

/// Server `s` with uploads on, and bob assigned to it with a token for `/s`.
pub struct Scene {
    pub w: World,
    pub up: UploadServer,
    pub id: String,
    pub bob: TestClient,
    pub bob_id: String,
    pub tokens: Tokens,
}

pub async fn scene() -> Scene {
    let w = World::start().await;
    let (up, id) = upload_server(&w, "s", UPLOAD_PATH).await;
    let bob = w.user(BOB).await;
    w.grant(BOB, &[id.as_str()]).await;
    let bob_id = w.user_id(BOB).await;
    let tokens = w.token(&bob, "s").await;
    Scene {
        w,
        up,
        id,
        bob,
        bob_id,
        tokens,
    }
}

impl Scene {
    pub fn client(&self) -> McpClient {
        self.w.stateless_mcp("s", &self.tokens)
    }

    /// Bob calls `echo` and the upstream's upload headers are read back.
    pub async fn mint(&self) -> Minted {
        mint(&self.up, &self.client(), "echo", "echo").await
    }

    /// One upload that must succeed, so that a later refusal means something. The upstream's
    /// records are cleared after it.
    pub async fn control(&self) {
        let minted = self.mint().await;
        let reply = put(&minted.target(TOKEN), b"control").await;
        assert_eq!(reply.status, 200, "the control upload must succeed");
        let uploads = self.up.uploads();
        assert_eq!(uploads.len(), 1, "the control upload must reach upstream");
        assert_eq!(uploads[0].body, b"control", "the control body must arrive");
        self.up.clear();
    }

    /// The answer to a well-formed ticket that was never made, on server `slug`.
    pub async fn unknown_ticket(&self, slug: &str) -> Reply {
        let ticket = format!("{TICKET_PREFIX}{}", "A".repeat(43));
        let url = format!("{}/{slug}/uploads/{ticket}/{TOKEN}", self.w.base());
        let reply = put(&url, b"x").await;
        assert_eq!(reply.status, 404, "an unknown ticket must answer 404");
        reply
    }

    /// The upload activity rows with their details, newest first.
    pub async fn upload_rows(&self) -> Vec<(admin::ActivityRow, String)> {
        upload_rows(&self.w.owner).await
    }
}

pub async fn upload_rows(owner: &TestClient) -> Vec<(admin::ActivityRow, String)> {
    admin::activity_with_details(owner, None, None)
        .await
        .into_iter()
        .filter(|(row, _)| row.kind == "upload")
        .collect()
}

/// The upload address an allowed call carried upstream.
#[derive(Clone, Debug)]
pub struct Minted {
    pub url: String,
    pub ticket: String,
    /// The `Doorward-Upload-Caller` value of the call.
    pub caller: String,
    /// The tools/call request the upstream received.
    pub call: Recorded,
}

impl Minted {
    /// The address with a one-time token appended, as the upstream server would return it.
    pub fn target(&self, token: &str) -> String {
        format!("{}/{token}", self.url)
    }
}

/// Calls `name` and reads the upload headers the upstream received for `tool`.
pub async fn mint(up: &UploadServer, client: &McpClient, name: &str, tool: &str) -> Minted {
    let before = up.calls(tool).len();
    let reply = client.call_tool(name, json!({})).await;
    assert_eq!(
        reply.text(),
        Some(format!("called: {tool}")),
        "the call of {name} must be answered unchanged, status {}",
        reply.status
    );
    let calls = up.calls(tool);
    assert_eq!(
        calls.len(),
        before + 1,
        "{name} must reach the upstream once"
    );
    let call = calls[before].clone();
    let urls = call.header_all(URL_HEADER);
    assert_eq!(
        urls.len(),
        1,
        "the allowed call of {name} must carry one Doorward-Upload-Url header upstream"
    );
    let url = urls[0].to_string();
    let ticket = url.rsplit('/').next().unwrap_or_default().to_string();
    let callers = call.header_all(CALLER_HEADER);
    assert_eq!(
        callers.len(),
        1,
        "the allowed call of {name} must carry one Doorward-Upload-Caller header upstream"
    );
    let caller = callers[0].to_string();
    assert!(
        caller.len() == 43
            && caller
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'),
        "Doorward-Upload-Caller must be 43 base64url characters, got {caller:?}"
    );
    Minted {
        url,
        ticket,
        caller,
        call,
    }
}

/// Asserts that no MCP request the upstream received carries a Doorward header.
pub fn assert_no_upload_headers(up: &UploadServer, what: &str) {
    for request in up.requests() {
        let found: Vec<&(String, String)> = request
            .headers
            .iter()
            .filter(|(name, _)| name.starts_with("doorward-"))
            .collect();
        assert!(
            found.is_empty(),
            "{what}: {} {:?} must carry no Doorward header, got {found:?}",
            request.http_method,
            request.rpc_method
        );
    }
}

/// Asserts the headers of an upstream upload: the length, the type, the secret, the gateway's
/// User-Agent and caller value, and nothing else but the Host and an HTTP client's `Accept: */*`.
pub fn assert_upload_headers(upload: &Upload, slug: &str, length: usize) {
    let allowed = [
        "host",
        "content-length",
        "content-type",
        "user-agent",
        "accept",
        SECRET_HEADER,
        CALLER_HEADER,
    ];
    for (name, value) in &upload.headers {
        assert!(
            allowed.contains(&name.as_str()),
            "the upload must not carry the header {name}: {value}"
        );
    }
    assert_eq!(
        upload.header_all(CALLER_HEADER).len(),
        1,
        "the upload must carry one caller value"
    );
    assert_eq!(
        upload.header_all("content-length"),
        [length.to_string().as_str()],
        "the upload must carry its length"
    );
    assert_eq!(
        upload.header_all("content-type"),
        ["application/octet-stream"],
        "the upload must be sent as application/octet-stream"
    );
    assert_eq!(
        upload.header_all("user-agent"),
        [concat!("doorward/", env!("CARGO_PKG_VERSION"))],
        "the upload must carry the gateway's User-Agent"
    );
    assert_eq!(
        upload.header_all(SECRET_HEADER),
        [secret_for(slug).as_str()],
        "the upload must carry the server's secret header once"
    );
    assert!(
        upload.header_all("accept").iter().all(|v| *v == "*/*"),
        "the upload must not carry an Accept of the client"
    );
}

/// Sets a `limits` value by name. A setting the gateway does not have yet fails here by name.
pub fn set_limit(config: &mut Config, name: &str, value: u64) {
    let mut text = serde_json::to_value(&*config).expect("serialise the config");
    text["limits"][name] = json!(value);
    *config = serde_json::from_value(text)
        .unwrap_or_else(|err| panic!("the configuration has no setting limits.{name}: {err}"));
}

// ---- Uploads by a client ----

/// An answer as a client saw it. Status 0 means no answer arrived.
#[derive(Debug)]
pub struct Reply {
    pub status: u16,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

impl Reply {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name)?.to_str().ok()
    }

    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    /// Every header but `date`, sorted.
    pub fn headers_without_date(&self) -> Vec<(String, String)> {
        let mut headers = text_headers(&self.headers);
        headers.retain(|(name, _)| name != "date");
        headers.sort();
        headers
    }

    /// The names of the CORS headers in the answer.
    pub fn cors_headers(&self) -> Vec<&str> {
        self.headers
            .keys()
            .map(|name| name.as_str())
            .filter(|name| name.starts_with("access-control-"))
            .collect()
    }
}

/// Asserts the one 404 of every ticket failure: the status, the headers but `date`, and the body.
pub fn assert_same_refusal(reply: &Reply, unknown: &Reply, what: &str) {
    assert_eq!(reply.status, 404, "{what} must answer 404");
    assert_eq!(
        reply.headers_without_date(),
        unknown.headers_without_date(),
        "{what} must send the headers of an unknown ticket"
    );
    assert_eq!(
        reply.text(),
        unknown.text(),
        "{what} must send the body of an unknown ticket"
    );
}

pub async fn send(method: Method, url: &str, headers: &[(&str, &str)], body: Vec<u8>) -> Reply {
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(60))
        .build()
        .expect("http client");
    let mut request = http.request(method, url);
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    if !body.is_empty() {
        request = request.body(body);
    }
    let none = |headers| Reply {
        status: 0,
        headers,
        body: Vec::new(),
    };
    match request.send().await {
        Ok(response) => {
            let status = response.status().as_u16();
            let headers = response.headers().clone();
            match response.bytes().await {
                Ok(body) => Reply {
                    status,
                    headers,
                    body: body.to_vec(),
                },
                Err(_) => none(headers),
            }
        }
        Err(_) => none(HeaderMap::new()),
    }
}

pub async fn put(url: &str, body: &[u8]) -> Reply {
    send(Method::PUT, url, &[], body.to_vec()).await
}

// ---- Raw requests, for what an HTTP client would normalise or refuse to send ----

/// Connects to the gateway at `base` and writes the head of a PUT of `path`: `Host`, then each
/// line of `headers` as written.
pub async fn open_put(base: &str, path: &str, headers: &[&str]) -> TcpStream {
    let authority = base.trim_start_matches("http://");
    let mut stream = TcpStream::connect(authority)
        .await
        .expect("the gateway accepts a connection");
    let mut head = format!("PUT {path} HTTP/1.1\r\nHost: {authority}\r\n");
    for line in headers {
        head.push_str(line);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    stream
        .write_all(head.as_bytes())
        .await
        .expect("the head is written");
    stream
}

/// Reads one answer: the head and a body of its Content-Length, or all until the close.
pub async fn read_answer<R: AsyncReadExt + Unpin>(stream: &mut R) -> Reply {
    let mut raw = Vec::new();
    // A timeout, a close or a reset ends the reading; what has arrived is parsed.
    let _ = tokio::time::timeout(WAIT, async {
        let mut chunk = [0u8; 8192];
        loop {
            match stream.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => raw.extend_from_slice(&chunk[..n]),
            }
            if let Some(reply) = parse_answer(&raw)
                && reply
                    .header("content-length")
                    .and_then(|length| length.parse::<usize>().ok())
                    .is_some_and(|length| reply.body.len() >= length)
            {
                break;
            }
        }
    })
    .await;
    parse_answer(&raw).unwrap_or(Reply {
        status: 0,
        headers: HeaderMap::new(),
        body: Vec::new(),
    })
}

fn parse_answer(raw: &[u8]) -> Option<Reply> {
    let split = raw.windows(4).position(|window| window == b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let mut lines = head.lines();
    let status = lines.next()?.split_whitespace().nth(1)?.parse().ok()?;
    let mut headers = HeaderMap::new();
    for line in lines {
        let (name, value) = line.split_once(':')?;
        headers.append(
            axum::http::HeaderName::from_bytes(name.as_bytes()).ok()?,
            value.trim().parse().ok()?,
        );
    }
    Some(Reply {
        status,
        headers,
        body: raw[split + 4..].to_vec(),
    })
}

/// A whole raw PUT with `Connection: close`, and its answer.
pub async fn raw_put(base: &str, path: &str, headers: &[&str], body: &[u8]) -> Reply {
    let mut all = vec!["Connection: close"];
    all.extend_from_slice(headers);
    let mut stream = open_put(base, path, &all).await;
    // A gateway that refuses on the head may close before the body is written.
    let _ = stream.write_all(body).await;
    read_answer(&mut stream).await
}

// ---- The real binary with one upload server ----

const EMAIL: &str = "owner@example.com";
const PASSWORD: &str = "correct horse battery staple";
const CALLBACK: &str = "http://127.0.0.1:8765/callback";

/// The `doorward` binary with default limits, its owner assigned to server `s` with uploads on.
pub struct Binary {
    pub run: Run,
    pub base: String,
    pub owner: TestClient,
    pub owner_id: String,
    pub server_id: String,
    pub tokens: Tokens,
    pub up: UploadServer,
    config: String,
    port: u16,
    dir: TempDir,
}

impl Binary {
    pub async fn start() -> Binary {
        let dir = tempfile::tempdir().expect("temp dir");
        let port = free_port();
        let text = format!(
            "public_url = \"http://127.0.0.1:{port}\"\nlisten = \"127.0.0.1:{port}\"\n\
             database = '{}'\n",
            dir.path().join("doorward.db").display()
        );
        let config = write_file(dir.path(), "doorward.toml", &text)
            .display()
            .to_string();
        let mut run = Run::spawn(&["--config", config.as_str()], &[]);
        run.wait_until_healthy(port);
        let base = format!("http://127.0.0.1:{port}");
        let code = run
            .stderr()
            .lines()
            .find_map(|line| line.strip_prefix("doorward setup code: "))
            .map(str::to_owned)
            .expect("the binary prints a setup code while no owner exists");
        let owner = TestClient::new(&base);
        let page = owner.setup_owner(&code, EMAIL, PASSWORD).await;
        assert_eq!(page.status, 303, "setup must make the owner");
        let up = UploadServer::start(gated("s")).await;
        let server_id = add_server(&owner, "s", &up.url(), UPLOAD_PATH).await;
        let owner_id = admin::user_id(&owner, EMAIL).await.expect("the owner");
        let page = admin::assign(&owner, &owner_id, &[server_id.as_str()]).await;
        assert_eq!(page.status, 303, "the owner must be assigned to s");
        let registered = owner.register("Upload Probe", &[CALLBACK]).await;
        let client_id = registered
            .json()
            .and_then(|json| json["client_id"].as_str().map(str::to_owned))
            .expect("registration answers with a client_id");
        let app = OAuthApp {
            client_id,
            redirect_uri: CALLBACK.to_owned(),
        };
        let tokens = owner.connect(&app, &format!("{base}/s")).await;
        up.clear();
        Binary {
            run,
            base,
            owner,
            owner_id,
            server_id,
            tokens,
            up,
            config,
            port,
            dir,
        }
    }

    pub async fn mint(&self) -> Minted {
        let client =
            McpClient::stateless(&format!("{}/s", self.base), Some(&self.tokens.access_token));
        mint(&self.up, &client, "echo", "echo").await
    }

    pub fn database(&self) -> std::path::PathBuf {
        self.dir.path().join("doorward.db")
    }

    /// A new process on the same database and port.
    pub fn restart(&mut self) {
        self.run.stop();
        self.run = Run::spawn(&["--config", self.config.as_str()], &[]);
        self.run.wait_until_healthy(self.port);
    }

    /// Sets the process's peak resident memory back to its current resident memory.
    pub fn reset_peak(&self) {
        fs::write(format!("/proc/{}/clear_refs", self.run.pid()), "5")
            .expect("reset the peak resident memory");
    }

    /// The peak resident memory of the binary so far, in KiB.
    pub fn peak_kib(&self) -> u64 {
        let status = fs::read_to_string(format!("/proc/{}/status", self.run.pid()))
            .expect("read the process status");
        status
            .lines()
            .find_map(|line| line.strip_prefix("VmHWM:"))
            .and_then(|rest| rest.split_whitespace().next())
            .and_then(|kib| kib.parse().ok())
            .expect("the status holds VmHWM")
    }
}
