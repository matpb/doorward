//! Statements 106 to 114 where a test has to reach behind the gateway: a database fault, a row
//! written by hand, a restart, an upstream that answers early, and the shipped Caddyfile.

mod common;

use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::{Request, State};
use axum::http::Method;
use axum::http::header::{CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, HOST, TRANSFER_ENCODING};
use axum::response::Response;
use common::headers::stateless_call;
use common::uploads::{
    Answer, BOB, Binary, CALLER_HEADER, Progress, Reply, Scene, TOKEN, URL_HEADER,
    assert_same_refusal, open_put, put, read_answer, resave, scene, set_limit,
};
use common::upstream::{FakeUpstream, UpstreamOptions};
use common::world::{SECRET_HEADER, secret_for};
use doorward::Config;
use futures_util::StreamExt;
use rusqlite::{Connection, params};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

const LARGE: usize = 1_048_576;
const EVIL_ADDRESS: &str = "https://evil.example.com/s/uploads/forged";
const NOT_TAKEN: &str = "The server did not take the upload.\n";
const UNUSABLE: &str = "The server's answer could not be used. The file may have arrived.\n";
const UNCHECKED: &str = "The upload could not be checked.\n";
const UNCHECKED_SENT: &str = "The upload could not be checked. The file may have arrived.\n";
const NOT_HELD: &str = "The gateway could not hold the server's answer.\n";
const NOT_HELD_SENT: &str =
    "The gateway could not hold the server's answer. The file may have arrived.\n";

fn database(sc: &Scene) -> Connection {
    Connection::open(sc.w.gw.db_path()).expect("the database opens")
}

/// Renames a table the access check reads, so that the check fails; `mend` puts it back.
fn break_database(sc: &Scene) {
    database(sc)
        .execute_batch("ALTER TABLE tool_switches RENAME TO tool_switches_away")
        .expect("rename");
}

fn mend_database(sc: &Scene) {
    database(sc)
        .execute_batch("ALTER TABLE tool_switches_away RENAME TO tool_switches")
        .expect("rename back");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_database_fault_before_the_upload_answers_503_and_keeps_the_ticket() {
    let sc = scene().await;
    sc.control().await;
    let minted = sc.mint().await;
    let rows = sc.upload_rows().await.len();
    break_database(&sc);
    let reply = put(&minted.target(TOKEN), b"body").await;
    mend_database(&sc);
    assert_eq!(reply.status, 503);
    assert_eq!(reply.header("retry-after"), Some("1"));
    assert_eq!(reply.text(), UNCHECKED);
    assert_eq!(reply.header("cache-control"), Some("no-store"));
    assert!(sc.up.uploads().is_empty(), "nothing may reach upstream");
    assert_eq!(sc.upload_rows().await.len(), rows, "no row");
    assert_eq!(put(&minted.target(TOKEN), b"body").await.status, 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_database_fault_during_the_upload_answers_503_and_never_completes_upstream() {
    let sc = scene().await;
    sc.control().await;
    let minted = sc.mint().await;
    let url = minted.target(TOKEN);
    let path = url.strip_prefix(sc.w.base()).expect("on the gateway");
    let length = format!("Content-Length: {LARGE}");
    let mut stream = open_put(sc.w.base(), path, &["Connection: close", &length]).await;
    let half = vec![b'a'; LARGE / 2];
    stream.write_all(&half).await.expect("the first half");
    sc.up
        .wait_uploads("the first bytes", |uploads| {
            uploads.iter().any(|upload| !upload.body.is_empty())
        })
        .await;
    break_database(&sc);
    stream.write_all(&half).await.expect("the second half");
    let reply = read_answer(&mut stream).await;
    mend_database(&sc);
    assert_eq!(reply.status, 503);
    assert_eq!(
        reply.header("retry-after"),
        None,
        "the ticket is used up, so a retry cannot work"
    );
    assert_eq!(reply.text(), UNCHECKED, "the file did not go out whole");
    sc.up
        .wait_uploads("the end of the upload", |uploads| {
            uploads
                .iter()
                .all(|upload| upload.progress != Progress::Open)
        })
        .await;
    assert_eq!(sc.up.uploads()[0].progress, Progress::Broken);
    let rows = sc.upload_rows().await;
    assert_eq!(rows.len(), 2);
    let (row, detail) = rows
        .iter()
        .find(|(row, _)| row.outcome != "ok")
        .expect("the failed upload's row");
    assert_eq!(row.outcome, "unavailable");
    assert_eq!(detail, "1048576 bytes, the access check could not be done");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_check_after_the_whole_file_went_answers_503_without_retry_after_and_says_so() {
    let sc = scene().await;
    sc.control().await;
    let minted = sc.mint().await;
    let url = minted.target(TOKEN);
    sc.up
        .set_answer(Answer::new(200, "text/plain", "UPSTREAM-BODY-MARKER"));
    sc.up.hold();
    let running = tokio::spawn(async move { put(&url, b"whole").await });
    sc.up
        .wait_uploads("the whole body", |uploads| {
            uploads
                .iter()
                .any(|upload| upload.progress == Progress::Complete)
        })
        .await;
    break_database(&sc);
    sc.up.release();
    let reply = running.await.expect("the upload task");
    mend_database(&sc);
    assert_eq!(reply.status, 503);
    assert_eq!(reply.header("retry-after"), None);
    assert_eq!(reply.text(), UNCHECKED_SENT);
    let rows = sc.upload_rows().await;
    assert_eq!(rows.len(), 2);
    let (row, detail) = rows
        .iter()
        .find(|(row, _)| row.outcome != "ok")
        .expect("the failed upload's row");
    assert_eq!(row.outcome, "unavailable");
    assert_eq!(detail, "5 bytes, the access check could not be done");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_token_of_16_to_128_characters_is_taken_and_one_of_15_or_129_keeps_the_ticket() {
    let sc = scene().await;
    sc.control().await;
    let unknown = sc.unknown_ticket("s").await;
    for (short, fits) in [(15, 16), (129, 128)] {
        let minted = sc.mint().await;
        sc.up.clear();
        let reply = put(&minted.target(&"k".repeat(short)), b"x").await;
        assert_same_refusal(&reply, &unknown, &format!("a token of {short}"));
        assert!(sc.up.uploads().is_empty(), "nothing may reach upstream");
        let token = "k".repeat(fits);
        assert_eq!(put(&minted.target(&token), b"x").await.status, 200);
        assert_eq!(sc.up.uploads()[0].path, format!("/upload/{token}"));
    }
    for bad in ["tok.0123456789abcdef", "tok~0123456789abcdef"] {
        let minted = sc.mint().await;
        let reply = put(&minted.target(bad), b"x").await;
        assert_same_refusal(&reply, &unknown, bad);
    }
    let minted = sc.mint().await;
    let queried = format!("{}?a=1", minted.target(TOKEN));
    assert_same_refusal(&put(&queried, b"x").await, &unknown, "a query");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_upload_is_answered_only_after_its_body_was_read() {
    let sc = scene().await;
    sc.control().await;
    let url = sc.mint().await.target(TOKEN);
    assert_eq!(put(&url, b"x").await.status, 200, "uses the ticket up");
    let path = url.strip_prefix(sc.w.base()).expect("on the gateway");
    // Over body_bytes, so that only the upload route reads what is left.
    let length = format!("Content-Length: {}", 2 * LARGE);
    let mut stream = open_put(sc.w.base(), path, &["Connection: close", &length]).await;
    let half = vec![b'a'; LARGE];
    stream.write_all(&half).await.expect("the first half");
    let mut byte = [0u8; 1];
    let early = tokio::time::timeout(Duration::from_millis(400), stream.peek(&mut byte)).await;
    assert!(early.is_err(), "no answer while the body is still arriving");
    stream.write_all(&half).await.expect("the second half");
    assert_eq!(read_answer(&mut stream).await.status, 404);
}

#[tokio::test(flavor = "multi_thread")]
async fn upload_addresses_count_against_the_address_limit() {
    let mut sc = scene().await;
    sc.w.tighten(|config| {
        config.limits.general_burst = 2;
        config.limits.general_per_minute = 1;
    })
    .await;
    let url = format!("{}/s/uploads/dw_up_{}/{TOKEN}", sc.w.base(), "A".repeat(43));
    for _ in 0..2 {
        assert_eq!(put(&url, b"x").await.status, 404);
    }
    let limited = put(&url, b"x").await;
    assert_eq!(limited.status, 429);
    assert!(limited.header("retry-after").is_some());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_restart_forgets_every_ticket() {
    let mut gateway = Binary::start().await;
    let used = gateway.mint().await;
    assert_eq!(put(&used.target(TOKEN), b"x").await.status, 200);
    let kept = gateway.mint().await;
    gateway.restart();
    gateway.up.clear();
    let reply = put(&kept.target(TOKEN), b"x").await;
    assert_eq!(reply.status, 404);
    assert_eq!(
        reply.text(),
        "This upload address is not valid or has already been used.\n"
    );
    assert!(
        gateway.up.uploads().is_empty(),
        "nothing may reach upstream"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_declared_upload_header_written_by_hand_never_reaches_the_upstream() {
    let sc = scene().await;
    sc.control().await;
    let db = database(&sc);
    db.execute(
        "INSERT INTO server_headers (server_id, name, name_lower, required, created_at) \
         VALUES (?1, 'Doorward-Upload-Url', 'doorward-upload-url', 0, 0), \
                (?1, 'Doorward-Upload-Caller', 'doorward-upload-caller', 0, 0), \
                (?1, 'Doorward-Other', 'doorward-other', 0, 0)",
        params![sc.id],
    )
    .expect("insert");
    db.execute(
        "UPDATE servers SET pass_headers = 1 WHERE id = ?1",
        params![sc.id],
    )
    .expect("pass on");
    let forged = [
        ("Doorward-Upload-Url", EVIL_ADDRESS),
        ("Doorward-Upload-Caller", "forged"),
        ("Doorward-Other", "passed-on"),
    ];
    let combined = sc.w.token(&sc.bob, "mcp").await;
    stateless_call(&sc.client(), "echo", &forged).await;
    stateless_call(&sc.w.stateless_mcp("mcp", &combined), "s__echo", &forged).await;
    let calls = sc.up.calls("echo");
    assert_eq!(calls.len(), 2);
    for call in &calls {
        let urls = call.header_all(URL_HEADER);
        assert_eq!(urls.len(), 1, "got {urls:?}");
        assert!(urls[0].starts_with(sc.w.base()), "got {urls:?}");
        assert_eq!(call.header_all(CALLER_HEADER).len(), 1);
        assert_ne!(call.header_all(CALLER_HEADER), ["forged"]);
        // Outside doorward-upload- a declared header goes upstream as any other does.
        assert_eq!(call.header_all("doorward-other"), ["passed-on"]);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_that_leaves_while_the_answer_is_awaited_still_gets_one_row() {
    let sc = scene().await;
    sc.control().await;
    let minted = sc.mint().await;
    let url = minted.target(TOKEN);
    let path = url.strip_prefix(sc.w.base()).expect("on the gateway");
    sc.up.hold();
    let mut stream = open_put(sc.w.base(), path, &["Content-Length: 5"]).await;
    stream.write_all(b"hello").await.expect("the body");
    sc.up
        .wait_uploads("the whole body", |uploads| {
            uploads
                .iter()
                .any(|upload| upload.progress == Progress::Complete)
        })
        .await;
    drop(stream);
    let mut rows = Vec::new();
    for _ in 0..100 {
        rows = sc.upload_rows().await;
        if rows.len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    sc.up.release();
    assert_eq!(rows.len(), 2, "the control's row and this one");
    let (row, detail) = rows
        .iter()
        .find(|(row, _)| row.outcome != "ok")
        .expect("the row");
    assert_eq!(row.outcome, "error");
    assert_eq!(detail, "5 bytes, the client left before the answer");
}

/// How the body of a refused PUT ended on the upstream's side: true when it was complete.
type Ended = Arc<Mutex<Option<bool>>>;

/// What `odd_upstream` does with a PUT.
#[derive(Clone, Copy)]
enum OnPut {
    /// Answers with this status, type and body at the first bytes, while it goes on reading.
    Early(u16, &'static str, &'static str),
    /// Never reads the body and never answers.
    Stall,
    /// Reads the body, then breaks off in the middle of its answer.
    Broken,
}

/// An upstream that answers MCP through a `FakeUpstream` and treats a PUT as `on_put` says.
async fn odd_upstream(on_put: OnPut) -> (String, FakeUpstream, Ended) {
    let mcp = FakeUpstream::start(UpstreamOptions {
        require_header: Some((SECRET_HEADER.into(), secret_for("s"))),
        ..UpstreamOptions::default()
    })
    .await;
    let inner = mcp.url();
    let ended = Ended::default();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = listener.local_addr().expect("address").port();
    let router =
        Router::new()
            .fallback(odd_or_relay)
            .with_state((inner, Arc::clone(&ended), on_put));
    tokio::spawn(async move { axum::serve(listener, router).await.expect("serve") });
    (format!("http://127.0.0.1:{port}/mcp"), mcp, ended)
}

async fn odd_put(request: Request, ended: Ended, on_put: OnPut) -> Response {
    match on_put {
        OnPut::Early(status, content_type, text) => {
            let mut body = request.into_body().into_data_stream();
            let _first = body.next().await;
            tokio::spawn(async move {
                let mut whole = true;
                while let Some(piece) = body.next().await {
                    whole &= piece.is_ok();
                }
                *ended.lock().expect("lock") = Some(whole);
            });
            Response::builder()
                .status(status)
                .header(CONTENT_TYPE, content_type)
                .body(Body::from(text))
                .expect("answer")
        }
        OnPut::Stall => {
            let _unread = request;
            std::future::pending().await
        }
        OnPut::Broken => {
            let _body = to_bytes(request.into_body(), LARGE).await;
            // The wait lets the head and the first piece leave before the connection is dropped.
            let pieces = futures_util::stream::iter([Ok("half an ans"), Err("broken off")]).then(
                |piece| async move {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    piece
                },
            );
            Response::builder()
                .header(CONTENT_TYPE, "text/plain")
                .body(Body::from_stream(pieces))
                .expect("answer")
        }
    }
}

async fn odd_or_relay(
    State((inner, ended, on_put)): State<(String, Ended, OnPut)>,
    request: Request,
) -> Response {
    if request.method() == Method::PUT {
        return odd_put(request, ended, on_put).await;
    }
    let (parts, body) = request.into_parts();
    let body = to_bytes(body, LARGE).await.expect("body");
    let mut headers = parts.headers;
    for name in [HOST, CONTENT_LENGTH, TRANSFER_ENCODING, CONNECTION] {
        headers.remove(name);
    }
    let answered = reqwest::Client::new()
        .request(parts.method, inner)
        .headers(headers)
        .body(body.to_vec())
        .send()
        .await
        .expect("relay");
    let mut response = Response::builder().status(answered.status());
    for (name, value) in answered.headers() {
        if name != CONTENT_LENGTH && name != TRANSFER_ENCODING && name != CONNECTION {
            response = response.header(name, value);
        }
    }
    response
        .body(Body::from_stream(answered.bytes_stream()))
        .expect("relayed")
}

/// Saves server `s` with the address of an `odd_upstream` and returns the path of one upload
/// address, made by a call of `echo`.
async fn path_on(sc: &Scene, url: &str, mcp: &FakeUpstream) -> String {
    let page = resave(&sc.w, &sc.id, "s", url, "/upload").await;
    assert_eq!(page.status, 303);
    let tokens = sc.w.token(&sc.bob, "s").await;
    let client = sc.w.stateless_mcp("s", &tokens);
    let reply = client.call_tool("echo", serde_json::json!({})).await;
    assert_eq!(reply.text().as_deref(), Some("called: echo"));
    let address = mcp
        .requests()
        .iter()
        .find_map(|request| request.header(URL_HEADER).map(str::to_string))
        .expect("the call carried the address");
    let path = address.strip_prefix(sc.w.base()).expect("on the gateway");
    format!("{path}/{TOKEN}")
}

/// Sends the first half of a 1 MiB upload and reads the answer that comes before the rest.
async fn put_half(sc: &Scene, path: &str) -> Reply {
    let length = format!("Content-Length: {LARGE}");
    let mut stream = open_put(sc.w.base(), path, &["Connection: close", &length]).await;
    stream
        .write_all(&vec![b'a'; LARGE / 2])
        .await
        .expect("the first half");
    read_answer(&mut stream).await
}

/// Waits for the upstream to see the end of the body and asserts that it was broken off.
async fn assert_aborted(ended: &Ended) {
    for _ in 0..50 {
        if ended.lock().expect("lock").is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        *ended.lock().expect("lock"),
        Some(false),
        "the request upstream is aborted, not left open"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_answer_sent_before_the_body_ended_is_relayed_and_the_body_is_never_completed() {
    let sc = scene().await;
    let (url, mcp, ended) = odd_upstream(OnPut::Early(413, "text/plain", "too big for us")).await;
    let path = path_on(&sc, &url, &mcp).await;
    let reply = put_half(&sc, &path).await;
    assert_eq!(reply.status, 413, "{}", reply.text());
    assert_eq!(reply.text(), "too big for us");
    assert_aborted(&ended).await;
    let rows = sc.upload_rows().await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0.outcome, "error");
    assert_eq!(rows[0].0.user, BOB);
    assert_eq!(
        rows[0].1,
        format!("{LARGE} bytes, the upstream answered 413")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_2xx_sent_before_the_whole_file_went_to_the_server_is_a_502() {
    let sc = scene().await;
    let (url, mcp, ended) = odd_upstream(OnPut::Early(200, "text/plain", "stored")).await;
    let path = path_on(&sc, &url, &mcp).await;
    let reply = put_half(&sc, &path).await;
    assert_eq!(reply.status, 502, "{}", reply.text());
    assert_eq!(reply.text(), NOT_TAKEN);
    assert_aborted(&ended).await;
    let rows = sc.upload_rows().await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0.outcome, "error");
    assert_eq!(
        rows[0].1,
        format!("{LARGE} bytes, an answer before the whole file was sent")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_early_answer_that_cannot_be_relayed_says_the_server_did_not_take_the_upload() {
    for (status, content_type) in [(500, "text/html"), (413, "text/html")] {
        let sc = scene().await;
        let (url, mcp, _) = odd_upstream(OnPut::Early(status, content_type, "<p>no</p>")).await;
        let path = path_on(&sc, &url, &mcp).await;
        let reply = put_half(&sc, &path).await;
        assert_eq!(reply.status, 502, "{status}");
        assert_eq!(reply.text(), NOT_TAKEN, "{status}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_answer_that_cannot_be_relayed_after_the_whole_file_says_the_file_may_have_arrived() {
    let sc = scene().await;
    sc.control().await;
    let marker = "UPSTREAM-BODY-MARKER";
    let html = |status| Answer::new(status, "text/html", marker);
    let untyped = |status| Answer {
        status,
        headers: Vec::new(),
        body: marker.as_bytes().to_vec(),
        never: false,
    };
    let cases = [
        ("HTML", html(200)),
        (
            "over 64 KiB",
            Answer::new(200, "text/plain", "y".repeat(65_537)),
        ),
        ("a 500", html(500)),
        ("a redirect", html(307).with("location", "/elsewhere")),
        ("a 401", html(401)),
        ("a 407", html(407)),
        ("no type", untyped(200)),
        ("a 500 with no type", untyped(500)),
    ];
    for (what, answer) in cases {
        let minted = sc.mint().await;
        sc.up.set_answer(answer);
        let reply = put(&minted.target(TOKEN), b"body").await;
        assert_eq!(reply.status, 502, "{what}");
        assert_eq!(reply.text(), UNUSABLE, "{what}");
    }
    // A 2xx with no type and no body is a plain success.
    let minted = sc.mint().await;
    sc.up.set_answer(Answer {
        status: 200,
        headers: Vec::new(),
        body: Vec::new(),
        never: false,
    });
    let reply = put(&minted.target(TOKEN), b"body").await;
    assert_eq!(reply.status, 200);
    assert!(reply.body.is_empty());
    assert_eq!(reply.header("content-type"), None);

    let (url, mcp, _) = odd_upstream(OnPut::Broken).await;
    let path = path_on(&sc, &url, &mcp).await;
    let reply = put(&format!("{}{path}", sc.w.base()), b"body").await;
    assert_eq!(reply.status, 502, "a broken answer");
    assert_eq!(reply.text(), UNUSABLE, "a broken answer");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_stops_reading_is_answered_502_after_the_deadline_and_never_408() {
    // Far more than the socket buffers between the gateway and the server hold.
    const UNREAD: usize = 16 * LARGE;
    let mut sc = scene().await;
    sc.w.tighten(|config| set_limit(config, "upload_seconds", 2))
        .await;
    let (url, mcp, _) = odd_upstream(OnPut::Stall).await;
    let path = path_on(&sc, &url, &mcp).await;
    let length = format!("Content-Length: {UNREAD}");
    let started = Instant::now();
    let stream = open_put(sc.w.base(), &path, &["Connection: close", &length]).await;
    let (mut read, mut write) = stream.into_split();
    let writer = tokio::spawn(async move {
        let _ = write.write_all(&vec![b'a'; UNREAD]).await;
        write
    });
    let reply = read_answer(&mut read).await;
    let took = started.elapsed();
    writer.abort();
    assert_eq!(reply.status, 502, "{}", reply.text());
    assert_eq!(reply.text(), NOT_TAKEN);
    assert!(
        took >= Duration::from_secs(3),
        "one second after the client's deadline, it took {took:?}"
    );
    let rows = sc.upload_rows().await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0.outcome, "error");
    assert_eq!(
        rows[0].1,
        format!("{UNREAD} bytes, the server stopped reading")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_stops_reading_long_before_the_deadline_is_recorded_as_stopped_reading() {
    // Far more than the socket buffers between the gateway and the server hold.
    const UNREAD: usize = 16 * LARGE;
    let mut sc = scene().await;
    // Longer than the 30 seconds after which the connection to the server is given up.
    sc.w.tighten(|config| set_limit(config, "upload_seconds", 45))
        .await;
    let (url, mcp, _) = odd_upstream(OnPut::Stall).await;
    let path = path_on(&sc, &url, &mcp).await;
    let length = format!("Content-Length: {UNREAD}");
    let started = Instant::now();
    let stream = open_put(sc.w.base(), &path, &["Connection: close", &length]).await;
    let (mut read, mut write) = stream.into_split();
    let writer = tokio::spawn(async move {
        let _ = write.write_all(&vec![b'a'; UNREAD]).await;
        write
    });
    // The answer comes later than `read_answer` waits, so its first byte is waited for here.
    let mut byte = [0u8; 1];
    let _ = tokio::time::timeout(Duration::from_secs(50), read.peek(&mut byte)).await;
    let reply = read_answer(&mut read).await;
    let took = started.elapsed();
    writer.abort();
    assert_eq!(reply.status, 502, "{}", reply.text());
    assert_eq!(reply.text(), NOT_TAKEN);
    assert!(
        took >= Duration::from_secs(20) && took < Duration::from_secs(44),
        "when the connection is given up, before the client's deadline, it took {took:?}"
    );
    let rows = sc.upload_rows().await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0.outcome, "error");
    assert_eq!(
        rows[0].1,
        format!("{UNREAD} bytes, the server stopped reading")
    );
}

/// A scene whose answer memory budget is smaller than the upload answers below.
async fn small_budget_scene() -> Scene {
    let mut sc = scene().await;
    sc.w.tighten(|config| {
        config.limits.tools_list_bytes = 16_384;
        config.limits.answer_memory_bytes = 16_384;
    })
    .await;
    sc
}

#[tokio::test(flavor = "multi_thread")]
async fn an_answer_the_memory_budget_refuses_is_a_503_of_the_gateway_without_retry_after() {
    let long: &'static str = "y".repeat(40_000).leak();

    let sc = small_budget_scene().await;
    let minted = sc.mint().await;
    sc.up.set_answer(Answer::new(200, "text/plain", long));
    let reply = put(&minted.target(TOKEN), b"body").await;
    assert_eq!(reply.status, 503, "{}", reply.text());
    assert_eq!(reply.header("retry-after"), None);
    assert_eq!(reply.header("cache-control"), Some("no-store"));
    assert_eq!(reply.text(), NOT_HELD_SENT);
    let rows = sc.upload_rows().await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0.outcome, "unavailable");
    assert_eq!(rows[0].1, "4 bytes, the answer memory budget is exhausted");

    // An early answer: the file has not gone, so the text must not say it may have.
    let sc = small_budget_scene().await;
    let (url, mcp, ended) = odd_upstream(OnPut::Early(413, "text/plain", long)).await;
    let path = path_on(&sc, &url, &mcp).await;
    let reply = put_half(&sc, &path).await;
    assert_eq!(reply.status, 503, "{}", reply.text());
    assert_eq!(reply.header("retry-after"), None);
    assert_eq!(reply.text(), NOT_HELD);
    assert_aborted(&ended).await;
    let rows = sc.upload_rows().await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0.outcome, "unavailable");
    assert_eq!(
        rows[0].1,
        format!("{LARGE} bytes, the answer memory budget is exhausted")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_post_to_an_upload_address_with_a_body_over_body_bytes_is_not_waited_for() {
    let sc = scene().await;
    let url = sc.mint().await.target(TOKEN);
    let path = url.strip_prefix(sc.w.base()).expect("on the gateway");
    let authority = sc.w.base().trim_start_matches("http://");
    let mut stream = TcpStream::connect(authority).await.expect("connect");
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\
         Content-Length: {}\r\n\r\nten bytes.",
        2 * LARGE
    );
    let started = Instant::now();
    stream
        .write_all(request.as_bytes())
        .await
        .expect("the head and some bytes");
    let reply = read_answer(&mut stream).await;
    let took = started.elapsed();
    assert_eq!(reply.status, 405);
    assert!(
        took < Duration::from_millis(1500),
        "only a PUT is read up to upload_bytes, it took {took:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_upload_whose_client_never_sends_the_rest_is_answered_in_under_3_seconds() {
    let sc = scene().await;
    sc.control().await;
    let url = sc.mint().await.target(TOKEN);
    assert_eq!(put(&url, b"x").await.status, 200, "uses the ticket up");
    let path = url.strip_prefix(sc.w.base()).expect("on the gateway");
    // Below and above body_bytes.
    for declared in [1000, 2 * LARGE] {
        let length = format!("Content-Length: {declared}");
        let started = Instant::now();
        let mut stream = open_put(sc.w.base(), path, &["Connection: close", &length]).await;
        stream.write_all(b"ten bytes.").await.expect("some bytes");
        let reply = read_answer(&mut stream).await;
        let took = started.elapsed();
        assert_eq!(reply.status, 404, "{declared}");
        assert!(
            took < Duration::from_secs(3),
            "a body of {declared} is waited for once, it took {took:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_secret_header_stored_by_hand_under_an_upload_header_name_is_never_sent() {
    let sc = scene().await;
    sc.control().await;
    let secret = secret_for("s");
    let rename = |name: &str| {
        database(&sc)
            .execute(
                "UPDATE servers SET secret_header_name = ?1 WHERE id = ?2",
                params![name, sc.id],
            )
            .expect("rename the secret header");
    };
    for name in ["doorward-upload-caller", "doorward-upload-url"] {
        rename(&SECRET_HEADER.to_ascii_lowercase());
        let minted = sc.mint().await;
        rename(name);
        sc.up.clear();
        assert_eq!(put(&minted.target(TOKEN), b"x").await.status, 200);
        let uploads = sc.up.uploads();
        assert_eq!(
            uploads[0].header_all(CALLER_HEADER),
            [minted.caller.as_str()]
        );
        assert!(uploads[0].header_all(URL_HEADER).is_empty());
        assert!(
            uploads[0].headers.iter().all(|(_, value)| *value != secret),
            "{name}: the stored value must not be sent"
        );
        // The call: the upstream refuses it without the secret, and records what it got.
        sc.client().call_tool("echo", serde_json::json!({})).await;
        let call = sc.up.calls("echo").pop().expect("the call arrives");
        assert_eq!(call.header_all(CALLER_HEADER), [minted.caller.as_str()]);
        assert!(
            call.headers.iter().all(|(_, value)| *value != secret),
            "{name}: the stored value must not be sent with a call"
        );
    }
}

#[test]
fn the_upload_limits_have_their_defaults_and_bounds() {
    let load = |vars: &[(&str, &str)]| {
        let mut all = vec![
            (
                "DOORWARD_PUBLIC_URL".to_owned(),
                "https://doorward.example.com".to_owned(),
            ),
            ("DOORWARD_DATABASE".to_owned(), "doorward.db".to_owned()),
        ];
        all.extend(
            vars.iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned())),
        );
        Config::from_sources(None, &all).map_err(|err| err.to_string())
    };
    let config = load(&[]).expect("defaults");
    assert_eq!(config.limits.upload_bytes, 26_214_400);
    assert_eq!(config.limits.upload_seconds, 120);
    for (name, path, most) in [
        (
            "DOORWARD_LIMITS_UPLOAD_BYTES",
            "upload_bytes",
            1_073_741_824,
        ),
        ("DOORWARD_LIMITS_UPLOAD_SECONDS", "upload_seconds", 600_u64),
    ] {
        assert!(load(&[(name, "1")]).is_ok());
        assert!(load(&[(name, &most.to_string())]).is_ok());
        assert_eq!(
            load(&[(name, "0")]).err(),
            Some(format!("invalid config: limits.{path} must be at least 1"))
        );
        assert_eq!(
            load(&[(name, &(most + 1).to_string())]).err(),
            Some(format!(
                "invalid config: limits.{path} must be at most {most}"
            ))
        );
    }
}

#[test]
fn the_caddyfile_redacts_upload_addresses_in_both_logs_and_limits_them_apart() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("Caddyfile");
    let text = fs::read_to_string(path).expect("the Caddyfile");
    // One expression per log, so that nothing depends on how two filters of one field combine.
    let filters: Vec<&str> = text
        .lines()
        .map(|line| line.trim_start_matches(['#', ' ', '\t']))
        .filter(|line| line.starts_with("request>uri "))
        .collect();
    assert_eq!(filters.len(), 2, "one in each log: {filters:?}");
    for filter in filters {
        assert_eq!(
            filter,
            r#"request>uri regexp "(?i)(/reset/|/invite/|/account/disconnect/|/uploads/|dw_up_|\?)[^?]+" "${1}REDACTED""#
        );
    }
    for part in [
        "@upload path /*/uploads/*/*",
        "@other not path /*/uploads/*/*",
        "request_body @upload {\n\t\tmax_size {$DOORWARD_LIMITS_UPLOAD_BYTES:26214400}\n\t}",
        "request_body @other {\n\t\tmax_size {$DOORWARD_LIMITS_BODY_BYTES:1048576}\n\t}",
    ] {
        assert!(text.contains(part), "the Caddyfile must hold {part:?}");
    }
    let compose =
        fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("compose.caddy.yaml"))
            .expect("compose.caddy.yaml");
    assert!(
        compose.contains("DOORWARD_LIMITS_UPLOAD_BYTES: ${DOORWARD_LIMITS_UPLOAD_BYTES:-26214400}")
    );
}
