mod common;

use std::time::{Duration, Instant};

use common::admin;
use common::headers::{declare_header, header_id, session_call, set_switches, stateless_call};
use common::switches::{deny_tool, post_switches};
use common::uploads::{
    Answer, BOB, Binary, CALLER_HEADER, DEFAULT_UPLOAD_BYTES, EXPIRES_HEADER, Minted, Progress,
    Reply, Scene, TICKET_PREFIX, TOKEN, UPLOAD_PATH, URL_HEADER, UploadServer, WAIT,
    assert_no_upload_headers, assert_same_refusal, assert_upload_headers, mint, open_put, put,
    raw_put, read_answer, resave, scene, send, set_limit, upload_server,
};
use common::upstream::UpstreamOptions;
use common::values::store_value;
use common::world::{PASSWORD, SECRET_HEADER};
use reqwest::Method;
use rusqlite::types::ValueRef;
use serde_json::json;
use tokio::io::AsyncWriteExt;
use tokio::task::JoinSet;

const CAROL: &str = "carol@example.com";
const EVIL: &str = "https://evil.example.com";
const EVIL_ADDRESS: &str = "https://evil.example.com/s/uploads/forged";
const FORGED_CALLER: &str = "forged-caller-AAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const BUSY: &str = "Too many uploads are running.\n";
const EMPTY: &str = "An upload must not be empty.\n";
const ENCODED: &str = "An upload must not be encoded.\n";
const NO_LENGTH: &str = "An upload needs a Content-Length.\n";
const TOO_LARGE: &str = "The file is too large.\n";
const LATE: &str = "The upload took too long.\n";
const BROKEN: &str = "The upload ended early.\n";
const NOT_TAKEN: &str = "The server did not take the upload.\n";
const UNANSWERED: &str = "The server did not answer. The file may have arrived.\n";
const INITIALIZE: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test-client","version":"0"}}}"#;
/// The body length of the uploads that are sent in two halves.
const LARGE: usize = 1_048_576;

/// The path of an address on the gateway, for a raw request line.
fn path_of<'a>(sc: &Scene, url: &'a str) -> &'a str {
    url.strip_prefix(sc.w.base())
        .expect("the address is on the gateway")
}

/// The number of upload rows with `outcome`.
async fn rows_with(sc: &Scene, outcome: &str) -> usize {
    sc.upload_rows()
        .await
        .iter()
        .filter(|(row, _)| row.outcome == outcome)
        .count()
}

/// The ticket answers like an unknown one and nothing reaches the upstream.
async fn assert_dead(sc: &Scene, minted: &Minted, what: &str) {
    let unknown = sc.unknown_ticket("s").await;
    let reply = put(&minted.target(TOKEN), b"late").await;
    assert_same_refusal(&reply, &unknown, what);
    assert!(
        sc.up.uploads().is_empty(),
        "{what}: nothing may reach the upstream"
    );
}

/// `assert_dead` for a caller who lost access, which also writes one refused row.
async fn assert_access_lost(sc: &Scene, minted: &Minted, what: &str) {
    assert_dead(sc, minted, what).await;
    assert_eq!(
        rows_with(sc, "refused").await,
        1,
        "{what} must write one refused upload row"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_used_ticket_gets_404_and_the_upstream_sees_one_upload() {
    let sc = scene().await;
    sc.control().await;
    let minted = sc.mint().await;
    assert_eq!(put(&minted.target(TOKEN), b"first").await.status, 200);
    let unknown = sc.unknown_ticket("s").await;
    for token in [TOKEN, "tok-another-0123456789"] {
        let reply = put(&minted.target(token), b"second").await;
        assert_same_refusal(&reply, &unknown, "a used ticket");
    }
    let uploads = sc.up.uploads();
    assert_eq!(uploads.len(), 1, "the upstream must see one upload");
    assert_eq!(uploads[0].body, b"first");
}

#[tokio::test(flavor = "multi_thread")]
async fn of_twenty_concurrent_uploads_on_one_ticket_exactly_one_reaches_the_upstream() {
    let sc = scene().await;
    sc.control().await;
    let minted = sc.mint().await;
    sc.up.hold();
    let mut running = JoinSet::new();
    for _ in 0..20 {
        let url = minted.target(TOKEN);
        running.spawn(async move { put(&url, b"race").await });
    }
    sc.up
        .wait_uploads("one of the twenty uploads", |uploads| !uploads.is_empty())
        .await;
    for _ in 0..19 {
        let reply = tokio::time::timeout(WAIT, running.join_next())
            .await
            .expect("nineteen uploads are answered while one runs")
            .expect("twenty uploads")
            .expect("the upload task");
        assert!(
            reply.status == 404 || reply.status == 429,
            "a losing upload must answer 404 or 429, got {}",
            reply.status
        );
    }
    sc.up.release();
    let winner = running
        .join_next()
        .await
        .expect("the twentieth upload")
        .expect("the upload task");
    assert_eq!(winner.status, 200, "one upload must succeed");
    assert_eq!(sc.up.uploads().len(), 1, "exactly one may reach upstream");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unknown_expired_malformed_or_wrong_slug_ticket_gets_the_same_404() {
    let sc = scene().await;
    sc.control().await;
    let live = sc.mint().await;
    let base = sc.w.base().to_string();
    let unknown = sc.unknown_ticket("s").await;

    let wrong_slug = format!("{base}/nowhere/uploads/{}/{TOKEN}", live.ticket);
    let reply = put(&wrong_slug, b"x").await;
    assert_same_refusal(&reply, &unknown, "a ticket on another slug");

    for ticket in [
        "x".to_string(),
        TICKET_PREFIX.to_string(),
        format!("{TICKET_PREFIX}short"),
        format!("{TICKET_PREFIX}{}", "A".repeat(42)),
        format!("{TICKET_PREFIX}{}", "A".repeat(44)),
        format!("{TICKET_PREFIX}{}~", "A".repeat(42)),
        format!("{TICKET_PREFIX}{}", "A".repeat(4000)),
        live.ticket[TICKET_PREFIX.len()..].to_string(),
        sc.tokens.access_token.clone(),
    ] {
        let url = format!("{base}/s/uploads/{ticket}/{TOKEN}");
        let reply = put(&url, b"x").await;
        assert_same_refusal(&reply, &unknown, &format!("the ticket {ticket:?}"));
    }
    assert!(sc.up.uploads().is_empty(), "nothing may reach upstream");

    let in_time = sc.mint().await;
    sc.w.gw.clock.advance(time::Duration::seconds(599));
    assert_eq!(
        put(&in_time.target(TOKEN), b"in time").await.status,
        200,
        "a ticket must work 599 seconds after it was made"
    );
    sc.up.clear();
    let expired = sc.mint().await;
    sc.w.gw.clock.advance(time::Duration::seconds(601));
    assert_dead(&sc, &expired, "an expired ticket").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_ticket_for_one_server_is_refused_on_the_path_of_another() {
    let sc = scene().await;
    sc.control().await;
    let (other, other_id) = upload_server(&sc.w, "b", UPLOAD_PATH).await;
    sc.w.grant(BOB, &[sc.id.as_str(), other_id.as_str()]).await;
    let tokens = sc.w.token(&sc.bob, "b").await;
    let client = sc.w.stateless_mcp("b", &tokens);
    let own = mint(&other, &client, "echo", "echo").await;
    assert_eq!(put(&own.target(TOKEN), b"b").await.status, 200);
    other.clear();

    let minted = sc.mint().await;
    let unknown = sc.unknown_ticket("b").await;
    let crossed = format!("{}/b/uploads/{}/{TOKEN}", sc.w.base(), minted.ticket);
    let reply = put(&crossed, b"x").await;
    assert_same_refusal(&reply, &unknown, "a ticket of s on the path of b");
    assert!(sc.up.uploads().is_empty(), "nothing may reach s");
    assert!(other.uploads().is_empty(), "nothing may reach b");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_ticket_is_refused_once_the_connection_is_revoked() {
    let sc = scene().await;
    sc.control().await;
    let minted = sc.mint().await;
    let family = sc
        .bob
        .get("/account")
        .await
        .attr("[data-family]", "data-family")
        .expect("the account page lists bob's connection");
    let page = sc
        .bob
        .submit(
            "/account",
            &format!("/account/clients/{family}/disconnect"),
            &[],
        )
        .await;
    assert_eq!(page.status, 303, "the disconnect must be accepted");
    assert_access_lost(&sc, &minted, "a revoked connection").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_ticket_is_refused_once_the_user_is_disabled() {
    let sc = scene().await;
    sc.control().await;
    let minted = sc.mint().await;
    let page = admin::user_action(&sc.w.owner, &sc.bob_id, "disable").await;
    assert_eq!(page.status, 303, "disabling must be accepted");
    assert_access_lost(&sc, &minted, "a disabled user").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_ticket_is_refused_once_the_password_is_changed() {
    let sc = scene().await;
    sc.control().await;
    let minted = sc.mint().await;
    let page = sc
        .bob
        .change_password(PASSWORD, "another long password")
        .await;
    assert_eq!(page.status, 303, "the password change must be accepted");
    assert_access_lost(&sc, &minted, "a changed password").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_ticket_is_refused_once_the_user_is_unassigned() {
    let sc = scene().await;
    sc.control().await;
    let minted = sc.mint().await;
    let page = admin::assign(&sc.w.owner, &sc.bob_id, &[]).await;
    assert_eq!(page.status, 303, "unassigning must be accepted");
    assert_access_lost(&sc, &minted, "an unassigned user").await;
}

/// Declares `name` on server `s` and returns its id.
async fn declare(sc: &Scene, name: &str) -> String {
    let page = declare_header(&sc.w.owner, &sc.id, name, false).await;
    assert_eq!(page.status, 303, "declaring {name} must be accepted");
    header_id(&sc.w.owner, &sc.id, name)
        .await
        .expect("the declared header is listed")
}

async fn switches(sc: &Scene, pass: bool, store: bool) {
    let page = set_switches(&sc.w.owner, &sc.id, pass, store).await;
    assert_eq!(page.status, 303, "the header switches must be saved");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_ticket_is_refused_once_a_stored_value_is_changed() {
    let sc = scene().await;
    sc.control().await;
    let header = declare(&sc, "X-App-Key").await;
    switches(&sc, false, true).await;
    let page = store_value(&sc.bob, "s", &header, "value-one").await;
    assert_eq!(page.status, 303, "the value must be stored");
    let minted = sc.mint().await;
    assert_eq!(minted.call.header("x-app-key"), Some("value-one"));
    let page = store_value(&sc.bob, "s", &header, "value-two").await;
    assert_eq!(page.status, 303, "the value must be changed");
    assert_access_lost(&sc, &minted, "a changed stored value").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_ticket_is_refused_once_a_new_rule_denies_its_tool() {
    let sc = scene().await;
    sc.control().await;
    let minted = sc.mint().await;
    deny_tool(&sc.w, "everyone", &sc.id, "echo").await;
    assert_access_lost(&sc, &minted, "a denied tool").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_ticket_is_refused_once_its_tool_is_switched_off() {
    let sc = scene().await;
    sc.control().await;
    let minted = sc.mint().await;
    let page = post_switches(&sc.bob, "s", "chosen", &["search", "delete_db"]).await;
    assert_eq!(page.status, 303, "switching echo off must be accepted");
    assert_access_lost(&sc, &minted, "a switched-off tool").await;
}

/// Saves server `s` with these settings.
async fn change_server(sc: &Scene, slug: &str, url: &str, upload_path: &str) {
    let page = resave(&sc.w, &sc.id, slug, url, upload_path).await;
    assert_eq!(page.status, 303, "the server change must be saved");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_ticket_is_refused_once_uploads_are_turned_off() {
    let sc = scene().await;
    sc.control().await;
    let minted = sc.mint().await;
    change_server(&sc, "s", &sc.up.url(), "").await;
    let reply = put(&minted.target(TOKEN), b"late").await;
    let unknown = sc.unknown_ticket("s").await;
    assert_same_refusal(&reply, &unknown, "uploads turned off");
    assert!(sc.up.uploads().is_empty(), "nothing may reach upstream");
    assert_eq!(rows_with(&sc, "refused").await, 1, "one refused row");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_ticket_is_refused_once_the_upload_path_is_changed() {
    let sc = scene().await;
    sc.control().await;
    let minted = sc.mint().await;
    change_server(&sc, "s", &sc.up.url(), "/elsewhere").await;
    assert_access_lost(&sc, &minted, "a changed upload path").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_ticket_is_refused_once_the_upstream_address_is_changed() {
    let sc = scene().await;
    sc.control().await;
    let minted = sc.mint().await;
    let second = UploadServer::start(UpstreamOptions::default()).await;
    change_server(&sc, "s", &second.url(), UPLOAD_PATH).await;
    assert_access_lost(&sc, &minted, "a changed upstream address").await;
    assert!(
        second.uploads().is_empty(),
        "nothing may reach the new address"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_ticket_is_refused_once_the_slug_is_changed() {
    let sc = scene().await;
    sc.control().await;
    let minted = sc.mint().await;
    change_server(&sc, "t", &sc.up.url(), UPLOAD_PATH).await;
    assert_access_lost(&sc, &minted, "the old path after a slug change").await;
    let moved = format!("{}/t/uploads/{}/{TOKEN}", sc.w.base(), minted.ticket);
    let reply = put(&moved, b"late").await;
    let unknown = sc.unknown_ticket("t").await;
    assert_same_refusal(&reply, &unknown, "the new path after a slug change");
    assert!(sc.up.uploads().is_empty(), "nothing may reach upstream");
}

#[tokio::test(flavor = "multi_thread")]
async fn access_removed_while_the_body_is_arriving_never_lets_the_upstream_receive_a_complete_body()
{
    let sc = scene().await;
    sc.control().await;
    let minted = sc.mint().await;
    let url = minted.target(TOKEN);
    let length = format!("Content-Length: {LARGE}");
    let mut stream = open_put(
        sc.w.base(),
        path_of(&sc, &url),
        &["Connection: close", &length],
    )
    .await;
    let half = vec![b'a'; LARGE / 2];
    stream.write_all(&half).await.expect("the first half");
    sc.up
        .wait_uploads("the first bytes of the body", |uploads| {
            uploads.iter().any(|upload| !upload.body.is_empty())
        })
        .await;
    let page = admin::user_action(&sc.w.owner, &sc.bob_id, "disable").await;
    assert_eq!(page.status, 303, "disabling must be accepted");
    // The gateway may refuse and close before the second half is written.
    let _ = stream.write_all(&half).await;
    let reply = read_answer(&mut stream).await;
    assert_eq!(reply.status, 404, "the upload must be refused");
    sc.up
        .wait_uploads("the end of the upload", |uploads| {
            uploads
                .iter()
                .all(|upload| upload.progress != Progress::Open)
        })
        .await;
    let uploads = sc.up.uploads();
    assert_eq!(uploads.len(), 1);
    assert_eq!(uploads[0].progress, Progress::Broken);
    assert!(
        uploads[0].body.len() < LARGE,
        "the upstream must not get the whole body"
    );
    assert_eq!(rows_with(&sc, "refused").await, 1);
    let rows = sc.upload_rows().await;
    let (_, detail) = rows
        .iter()
        .find(|(row, _)| row.outcome == "refused")
        .expect("the refused row");
    assert_eq!(detail, &format!("{LARGE} bytes, access was lost"));
}

#[tokio::test(flavor = "multi_thread")]
async fn access_removed_while_the_answer_is_awaited_keeps_the_answer_from_the_caller() {
    let sc = scene().await;
    sc.control().await;
    let minted = sc.mint().await;
    sc.up
        .set_answer(Answer::new(200, "text/plain", "UPSTREAM-BODY-MARKER"));
    sc.up.hold();
    let url = minted.target(TOKEN);
    let running = tokio::spawn(async move { put(&url, b"whole").await });
    sc.up
        .wait_uploads("the whole body", |uploads| {
            uploads
                .iter()
                .any(|upload| upload.progress == Progress::Complete)
        })
        .await;
    let page = admin::user_action(&sc.w.owner, &sc.bob_id, "disable").await;
    assert_eq!(page.status, 303, "disabling must be accepted");
    sc.up.release();
    let reply = running.await.expect("the upload task");
    assert_eq!(reply.status, 404, "the upload must be refused");
    assert!(
        !reply.text().contains("UPSTREAM-BODY-MARKER"),
        "the answer must not be relayed"
    );
    assert_eq!(sc.up.uploads().len(), 1, "one upload reached upstream");
    assert_eq!(rows_with(&sc, "refused").await, 1);
    let rows = sc.upload_rows().await;
    let (_, detail) = rows
        .iter()
        .find(|(row, _)| row.outcome == "refused")
        .expect("the refused row");
    assert_eq!(detail, "5 bytes, access was lost after the file was sent");
}

#[tokio::test(flavor = "multi_thread")]
async fn denied_switched_off_and_unlisted_calls_carry_nothing_upstream() {
    let sc = scene().await;
    sc.control().await;
    let combined = sc.w.token(&sc.bob, "mcp").await;
    let both = sc.w.stateless_mcp("mcp", &combined);
    mint(&sc.up, &both, "s__echo", "echo").await;
    deny_tool(&sc.w, "everyone", &sc.id, "delete_db").await;
    let page = post_switches(&sc.bob, "s", "chosen", &["echo", "delete_db"]).await;
    assert_eq!(page.status, 303, "switching search off must be accepted");
    // Past the catalog's hold-off, so an unlisted name refreshes the list.
    sc.w.gw.clock.advance(time::Duration::seconds(31));
    sc.up.clear();

    let one = sc.client();
    let session = sc.w.session_mcp("s", &sc.tokens);
    assert_eq!(session.initialize().await.status, 200);
    let both_session = sc.w.session_mcp("mcp", &combined);
    assert_eq!(both_session.initialize().await.status, 200);
    for (client, prefix) in [
        (&one, ""),
        (&session, ""),
        (&both, "s__"),
        (&both_session, "s__"),
    ] {
        for tool in ["delete_db", "search", "not_a_tool"] {
            let name = format!("{prefix}{tool}");
            let reply = client.call_tool(&name, json!({})).await;
            assert_ne!(
                reply.text(),
                Some(format!("called: {tool}")),
                "{name} must be refused"
            );
        }
    }
    assert!(
        sc.up
            .requests()
            .iter()
            .all(|request| request.tool.is_none()),
        "no refused call may reach upstream"
    );
    assert_no_upload_headers(&sc.up, "refused calls");
    assert!(sc.up.uploads().is_empty(), "nothing may reach upstream");
}

#[tokio::test(flavor = "multi_thread")]
async fn no_request_but_an_allowed_tool_call_carries_an_upload_header() {
    let sc = scene().await;
    sc.control().await;
    let combined = sc.w.token(&sc.bob, "mcp").await;
    mint(
        &sc.up,
        &sc.w.stateless_mcp("mcp", &combined),
        "s__echo",
        "echo",
    )
    .await;
    sc.up.clear();

    for (slug, tokens) in [("s", &sc.tokens), ("mcp", &combined)] {
        let session = sc.w.session_mcp(slug, tokens);
        assert_eq!(session.initialize().await.status, 200);
        assert_eq!(session.list_tools().await.status, 200);
        session.get().await;
        session.delete().await;
        let stateless = sc.w.stateless_mcp(slug, tokens);
        assert_eq!(stateless.discover().await.status, 200);
        assert_eq!(stateless.list_tools().await.status, 200);
    }
    let page = admin::refresh_tools(&sc.w.owner, &sc.id).await;
    assert_eq!(page.status, 303, "the catalog refresh must be accepted");
    let page = admin::check_lockdown(&sc.w.owner, &sc.id).await;
    assert_eq!(page.status, 303, "the lock-down check must be accepted");

    let seen = sc.up.requests();
    for method in ["initialize", "server/discover", "tools/list"] {
        assert!(
            seen.iter()
                .any(|request| request.rpc_method.as_deref() == Some(method)),
            "the upstream must have received {method}"
        );
    }
    for method in ["GET", "DELETE"] {
        assert!(
            seen.iter().any(|request| request.http_method == method),
            "the upstream must have received a {method}"
        );
    }
    assert!(
        seen.iter()
            .any(|request| request.header(SECRET_HEADER).is_none()),
        "the upstream must have received the lock-down probe"
    );
    assert_no_upload_headers(&sc.up, "requests that are not allowed tool calls");
    assert!(sc.up.uploads().is_empty(), "nothing may reach upstream");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_upload_header_sent_by_the_client_never_reaches_the_upstream() {
    let sc = scene().await;
    sc.control().await;
    declare(&sc, "X-Trace-Id").await;
    switches(&sc, true, false).await;
    let (off, off_id) = upload_server(&sc.w, "off", "").await;
    sc.w.grant(BOB, &[sc.id.as_str(), off_id.as_str()]).await;
    let off_tokens = sc.w.token(&sc.bob, "off").await;
    let combined = sc.w.token(&sc.bob, "mcp").await;
    let forged = [
        ("Doorward-Upload-Url", EVIL_ADDRESS),
        ("Doorward-Upload-Expires", "999999"),
        ("Doorward-Upload-Caller", FORGED_CALLER),
    ];
    let own = format!("{}/s/uploads/{TICKET_PREFIX}", sc.w.base());

    // Bob on `s` has one value on both endpoints.
    let caller = sc.mint().await.caller;
    let session = sc.w.session_mcp("s", &sc.tokens);
    assert_eq!(session.initialize().await.status, 200);
    sc.up.clear();
    session_call(&session, "echo", &forged).await;
    stateless_call(&sc.client(), "echo", &forged).await;
    session_call(&sc.w.session_mcp("mcp", &combined), "s__echo", &forged).await;
    stateless_call(&sc.w.stateless_mcp("mcp", &combined), "s__echo", &forged).await;
    let calls = sc.up.calls("echo");
    assert_eq!(calls.len(), 4, "the four calls must arrive");
    for call in &calls {
        let urls = call.header_all(URL_HEADER);
        assert_eq!(urls.len(), 1, "one upload address, got {urls:?}");
        assert!(urls[0].starts_with(&own), "the gateway's, got {urls:?}");
        assert_eq!(call.header_all(EXPIRES_HEADER), ["600"]);
        assert_eq!(call.header_all(CALLER_HEADER), [caller.as_str()]);
    }

    sc.up.clear();
    sc.client().list_tools_with(&forged).await;
    sc.w.session_mcp("s", &sc.tokens)
        .raw(INITIALIZE.as_bytes(), &forged)
        .await;
    assert!(!sc.up.requests().is_empty(), "the requests must arrive");
    assert_no_upload_headers(&sc.up, "a list and a handshake");

    stateless_call(&sc.w.stateless_mcp("off", &off_tokens), "echo", &forged).await;
    stateless_call(&sc.w.stateless_mcp("mcp", &combined), "off__echo", &forged).await;
    assert_eq!(off.calls("echo").len(), 2, "both calls must arrive");
    assert_no_upload_headers(&off, "a server with uploads off");
    assert!(sc.up.uploads().is_empty() && off.uploads().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn an_upload_address_with_a_percent_sign_an_empty_segment_or_an_extra_segment_never_reaches_the_upstream()
 {
    let sc = scene().await;
    sc.control().await;
    // Sent the same raw way, so that both answers carry the same connection headers.
    let nobody = format!("/s/uploads/{TICKET_PREFIX}{}/{TOKEN}", "A".repeat(43));
    let unknown = raw_put(sc.w.base(), &nobody, &["Content-Length: 5"], b"hello").await;
    assert_eq!(unknown.status, 404, "an unknown ticket must answer 404");
    let cases = [
        "/s/uploads/{t}/%2e%2e",
        "/s/uploads/{t}/%2e%2e%2f{k}",
        "/s/uploads/{t}/{k}%2F..%2F..%2Fmcp",
        "/s/uploads/{t}/%74{k}",
        "/s/uploads/{t}/..",
        "/s/uploads/{t}/../{k}",
        "/s/uploads/{e}/{k}",
        "/%73/uploads/{t}/{k}",
        "/s/uploads/{t}/",
        "/s/uploads//{k}",
        "/s/uploads/{t}//{k}",
        "/s//uploads/{t}/{k}",
        "//s/uploads/{t}/{k}",
        "/s/uploads/{t}/{k}/extra",
        "/s/uploads/{t}/extra/{k}",
        "/s/uploads/{t}/{k}/",
    ];
    for case in cases {
        let minted = sc.mint().await;
        // The ticket with its first letter percent-encoded.
        let encoded = format!("%64{}", &minted.ticket[1..]);
        let path = case
            .replace("{t}", &minted.ticket)
            .replace("{e}", &encoded)
            .replace("{k}", TOKEN);
        let reply = raw_put(sc.w.base(), &path, &["Content-Length: 5"], b"hello").await;
        assert!(
            (400..500).contains(&reply.status),
            "{case} must be refused, got {}",
            reply.status
        );
        if case.contains("{e}") {
            assert_same_refusal(&reply, &unknown, "a percent-encoded ticket");
        }
        assert!(sc.up.uploads().is_empty(), "{case} must not reach upstream");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_upload_address_under_a_reserved_first_segment_is_the_same_not_found_page_for_every_method()
 {
    let sc = scene().await;
    sc.control().await;
    let minted = sc.mint().await;
    let base = sc.w.base().to_string();
    let methods = [
        Method::GET,
        Method::HEAD,
        Method::POST,
        Method::PUT,
        Method::DELETE,
        Method::OPTIONS,
        Method::PATCH,
    ];
    let page = |reply: &Reply| {
        (
            reply.status,
            reply.header("content-type").map(str::to_string),
            reply.header("allow").map(str::to_string),
            reply.text(),
        )
    };
    let mut expected = Vec::new();
    for method in &methods {
        let nowhere = format!("{base}/nothing-here/at/all/really/deeper");
        let reply = send(method.clone(), &nowhere, &[], b"x".to_vec()).await;
        assert_eq!(reply.status, 404, "the reference must be the 404 page");
        expected.push(page(&reply));
    }
    for word in doorward::servers::RESERVED {
        let url = format!("{base}/{word}/uploads/{}/{TOKEN}", minted.ticket);
        for (method, want) in methods.iter().zip(&expected) {
            let reply = send(method.clone(), &url, &[], b"x".to_vec()).await;
            assert_eq!(
                &page(&reply),
                want,
                "{method} under {word} must be the 404 page"
            );
        }
        // Refills the address's rate limit; the ticket stays well inside its lifetime.
        sc.w.gw.clock.advance(time::Duration::seconds(10));
    }
    assert!(sc.up.uploads().is_empty(), "nothing may reach upstream");
    assert_eq!(
        put(&minted.target(TOKEN), b"after").await.status,
        200,
        "the ticket must still work on its own address"
    );
}

/// `minted`, refused just before, still uploads `body`.
async fn still_works(sc: &Scene, minted: &Minted, body: &[u8], what: &str) {
    assert!(sc.up.uploads().is_empty(), "{what} must not reach upstream");
    let reply = put(&minted.target(TOKEN), body).await;
    assert_eq!(reply.status, 200, "{what} must not use up the ticket");
    assert_eq!(sc.up.uploads().len(), 1);
    sc.up.clear();
}

#[tokio::test(flavor = "multi_thread")]
async fn an_upload_without_a_plain_exact_length_in_bounds_is_refused_and_keeps_its_ticket() {
    let mut sc = scene().await;
    sc.control().await;
    let oversize = format!("Content-Length: {}", DEFAULT_UPLOAD_BYTES + 1);
    let chunks: &[u8] = b"5\r\nhello\r\n0\r\n\r\n";
    /// What is wrong, the framing headers, the body, and the status and text of the refusal.
    type Framed<'a> = (&'a str, Vec<&'a str>, &'a [u8], u16, &'a str);
    let framed: [Framed; 5] = [
        ("no Content-Length", vec![], b"", 411, NO_LENGTH),
        (
            "a chunked body",
            vec!["Transfer-Encoding: chunked"],
            chunks,
            411,
            NO_LENGTH,
        ),
        (
            "a Content-Encoding",
            vec!["Content-Encoding: gzip", "Content-Length: 5"],
            b"hello",
            400,
            ENCODED,
        ),
        ("an empty body", vec!["Content-Length: 0"], b"", 400, EMPTY),
        (
            "a length over the limit",
            vec![&oversize],
            b"",
            413,
            TOO_LARGE,
        ),
    ];
    for (what, headers, body, status, text) in framed {
        let minted = sc.mint().await;
        let url = minted.target(TOKEN);
        let reply = raw_put(sc.w.base(), path_of(&sc, &url), &headers, body).await;
        assert_eq!(reply.status, status, "{what} must answer {status}");
        assert_eq!(reply.text(), text, "{what}");
        still_works(&sc, &minted, b"hello", what).await;
    }

    let unframed = [
        (
            "Content-Length with Transfer-Encoding",
            vec!["Content-Length: 5", "Transfer-Encoding: chunked"],
            chunks,
        ),
        (
            "two different Content-Lengths",
            vec!["Content-Length: 5", "Content-Length: 6"],
            &b"hello!"[..],
        ),
    ];
    for (what, headers, body) in unframed {
        let minted = sc.mint().await;
        let url = minted.target(TOKEN);
        let reply = raw_put(sc.w.base(), path_of(&sc, &url), &headers, body).await;
        assert!(
            (400..500).contains(&reply.status),
            "{what} must be refused, got {}",
            reply.status
        );
        assert!(sc.up.uploads().is_empty(), "{what} must not reach upstream");
    }

    sc.w.tighten(|config| set_limit(config, "upload_bytes", 1000))
        .await;
    let minted = sc.mint().await;
    let reply = put(&minted.target(TOKEN), &[b'a'; 1001]).await;
    assert_eq!(reply.status, 413, "a body over upload_bytes must be 413");
    still_works(&sc, &minted, &[b'a'; 1000], "a body over upload_bytes").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_body_shorter_than_declared_never_completes_upstream() {
    let sc = scene().await;
    sc.control().await;
    let minted = sc.mint().await;
    let url = minted.target(TOKEN);
    let length = format!("Content-Length: {LARGE}");
    let mut stream = open_put(sc.w.base(), path_of(&sc, &url), &[&length]).await;
    stream
        .write_all(&vec![b'a'; LARGE / 2])
        .await
        .expect("half of the body");
    sc.up
        .wait_uploads("the first bytes of the body", |uploads| {
            uploads.iter().any(|upload| !upload.body.is_empty())
        })
        .await;
    stream.shutdown().await.expect("end the request early");
    let reply = read_answer(&mut stream).await;
    assert_eq!(reply.status, 400, "a short body must not succeed");
    assert_eq!(reply.text(), BROKEN);
    sc.up
        .wait_uploads("the end of the upload", |uploads| {
            uploads
                .iter()
                .all(|upload| upload.progress != Progress::Open)
        })
        .await;
    let uploads = sc.up.uploads();
    assert_eq!(uploads.len(), 1);
    assert_eq!(uploads[0].progress, Progress::Broken);
    assert!(uploads[0].body.len() <= LARGE / 2);
}

/// Sends a body of 1000 bytes one byte at a time and returns the answer and how long it took.
async fn trickle(base: String, path: String) -> (Reply, Duration) {
    let started = Instant::now();
    let stream = open_put(&base, &path, &["Content-Length: 1000"]).await;
    let (mut read, mut write) = stream.into_split();
    let writer = tokio::spawn(async move {
        while write.write_all(b"x").await.is_ok() {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    });
    let reply = read_answer(&mut read).await;
    writer.abort();
    (reply, started.elapsed())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_trickled_body_ends_at_the_upload_deadline_and_frees_its_slot() {
    let mut sc = scene().await;
    sc.control().await;
    sc.w.tighten(|config| set_limit(config, "upload_seconds", 3))
        .await;
    sc.control().await;
    let mut slow = Vec::new();
    for _ in 0..2 {
        let minted = sc.mint().await;
        let url = minted.target(TOKEN);
        let path = path_of(&sc, &url).to_string();
        slow.push(tokio::spawn(trickle(sc.w.base().to_string(), path)));
    }
    let third = sc.mint().await;
    sc.up
        .wait_uploads("both slow uploads", |uploads| uploads.len() == 2)
        .await;
    let reply = put(&third.target(TOKEN), b"third").await;
    assert_eq!(reply.status, 429, "both slots must be taken");
    for running in slow {
        let (reply, took) = running.await.expect("the slow upload");
        assert!(
            !(200..300).contains(&reply.status),
            "a trickled body must not succeed, got {}",
            reply.status
        );
        assert_eq!(reply.status, 408, "the client was the slow side");
        assert_eq!(reply.header("connection"), Some("close"));
        assert_eq!(reply.text(), LATE);
        assert!(
            took >= Duration::from_secs(2) && took < Duration::from_secs(10),
            "the upload must end at upload_seconds, it took {took:?}"
        );
    }
    sc.up
        .wait_uploads("the end of both uploads", |uploads| {
            uploads
                .iter()
                .all(|upload| upload.progress != Progress::Open)
        })
        .await;
    assert!(
        sc.up
            .uploads()
            .iter()
            .all(|upload| upload.progress == Progress::Broken),
        "no trickled body may complete upstream"
    );
    assert_eq!(
        put(&third.target(TOKEN), b"third").await.status,
        200,
        "the slot must be free again"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_third_running_upload_of_a_user_gets_429_and_keeps_its_ticket_while_another_user_uploads()
{
    let sc = scene().await;
    sc.control().await;
    let carol = sc.w.user(CAROL).await;
    sc.w.grant(CAROL, &[sc.id.as_str()]).await;
    let carol_tokens = sc.w.token(&carol, "s").await;
    let length = format!("Content-Length: {LARGE}");
    let half = vec![b'a'; LARGE / 2];
    let mut running = Vec::new();
    for _ in 0..2 {
        let minted = sc.mint().await;
        let url = minted.target(TOKEN);
        let mut stream = open_put(
            sc.w.base(),
            path_of(&sc, &url),
            &["Connection: close", &length],
        )
        .await;
        stream.write_all(&half).await.expect("the first half");
        running.push(stream);
    }
    sc.up
        .wait_uploads("both half bodies", |uploads| {
            uploads.len() == 2 && uploads.iter().all(|upload| !upload.body.is_empty())
        })
        .await;

    let third = sc.mint().await;
    let reply = put(&third.target(TOKEN), b"third").await;
    assert_eq!(reply.status, 429, "a third upload must answer 429");
    assert_eq!(reply.text(), BUSY);
    assert!(
        reply
            .header("retry-after")
            .and_then(|value| value.parse::<u64>().ok())
            .is_some_and(|seconds| seconds >= 1),
        "the 429 must say when to try again"
    );
    assert_eq!(
        sc.up.uploads().len(),
        2,
        "the third must not reach upstream"
    );

    let client = sc.w.stateless_mcp("s", &carol_tokens);
    let other = mint(&sc.up, &client, "echo", "echo").await;
    assert_eq!(
        put(&other.target(TOKEN), b"carol").await.status,
        200,
        "another user must not be affected"
    );

    for mut stream in running {
        stream.write_all(&half).await.expect("the second half");
        assert_eq!(read_answer(&mut stream).await.status, 200);
    }
    assert_eq!(
        put(&third.target(TOKEN), b"third").await.status,
        200,
        "the refused upload must have kept its ticket"
    );
    assert_eq!(sc.up.uploads().len(), 4);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_holds_two_uploads_does_not_block_the_same_users_upload_to_another() {
    let sc = scene().await;
    sc.control().await;
    let (other, other_id) = upload_server(&sc.w, "b", UPLOAD_PATH).await;
    sc.w.grant(BOB, &[sc.id.as_str(), other_id.as_str()]).await;
    let tokens = sc.w.token(&sc.bob, "b").await;
    let on_b = mint(&other, &sc.w.stateless_mcp("b", &tokens), "echo", "echo").await;
    sc.up.hold();
    let mut running = JoinSet::new();
    for _ in 0..2 {
        let url = sc.mint().await.target(TOKEN);
        running.spawn(async move { put(&url, b"held").await });
    }
    sc.up
        .wait_uploads("both held uploads", |uploads| uploads.len() == 2)
        .await;
    let third = sc.mint().await;
    let reply = put(&third.target(TOKEN), b"third").await;
    assert_eq!(reply.status, 429, "s has both slots taken");
    let reply = put(&on_b.target(TOKEN), b"to b").await;
    assert_eq!(
        reply.status,
        200,
        "b must not be affected: {}",
        reply.text()
    );
    assert_eq!(other.uploads().len(), 1);
    sc.up.release();
    while let Some(reply) = running.join_next().await {
        assert_eq!(reply.expect("the upload task").status, 200);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_redirect_401_500_html_cookie_oversize_or_missing_answer_of_the_upstream_is_contained() {
    let mut sc = scene().await;
    sc.control().await;
    let marker = "UPSTREAM-BODY-MARKER";
    let elsewhere = format!("{}/elsewhere", sc.up.origin());
    let answers = [
        (
            "a redirect",
            Answer::new(307, "text/html", marker).with("location", &elsewhere),
            502,
        ),
        (
            "a 401",
            Answer::new(401, "text/html", marker).with("www-authenticate", "Basic realm=\"up\""),
            502,
        ),
        ("a 500", Answer::new(500, "text/html", marker), 502),
        (
            "an HTML page",
            Answer::new(200, "text/html", format!("<script>{marker}</script>")),
            502,
        ),
        (
            "a Set-Cookie",
            Answer::new(200, "application/json", "{}").with("set-cookie", "upstream=1; Path=/"),
            200,
        ),
        (
            "an oversize answer",
            Answer::new(200, "text/plain", marker.repeat(65_536 / marker.len() + 1)),
            502,
        ),
    ];
    for (what, answer, status) in answers {
        let minted = sc.mint().await;
        sc.up.clear();
        sc.up.set_answer(answer);
        let reply = put(&minted.target(TOKEN), b"body").await;
        assert_eq!(reply.status, status, "{what} must answer {status}");
        assert!(
            !reply.text().contains(marker),
            "{what} must not relay the upstream's body"
        );
        for name in ["location", "set-cookie", "www-authenticate"] {
            assert_eq!(reply.header(name), None, "{what} must not pass {name} on");
        }
        assert_eq!(reply.header("x-content-type-options"), Some("nosniff"));
        assert_eq!(reply.header("content-security-policy"), Some("sandbox"));
        assert_eq!(reply.header("cache-control"), Some("no-store"));
        let uploads = sc.up.uploads();
        assert_eq!(uploads.len(), 1, "{what}: one upload, nothing followed");
        assert_eq!(uploads[0].path, format!("{UPLOAD_PATH}/{TOKEN}"));
    }

    sc.up.set_answer(Answer::default());
    sc.w.tighten(|config| {
        set_limit(config, "upload_seconds", 2);
        set_limit(config, "upstream_timeout_seconds", 2);
    })
    .await;
    sc.up.clear();
    sc.control().await;
    let minted = sc.mint().await;
    sc.up.set_answer(Answer::never());
    let started = Instant::now();
    let reply = put(&minted.target(TOKEN), b"body").await;
    assert_eq!(reply.status, 502, "an answer that never comes must be 502");
    assert_eq!(reply.text(), UNANSWERED);
    assert!(
        started.elapsed() < Duration::from_secs(15),
        "the gateway must give up in time, it took {:?}",
        started.elapsed()
    );
    assert_eq!(sc.up.uploads().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_callers_credentials_and_header_values_never_go_upstream_with_the_upload() {
    let sc = scene().await;
    sc.control().await;
    declare(&sc, "X-Trace-Id").await;
    let stored = declare(&sc, "X-App-Key").await;
    switches(&sc, true, true).await;
    let page = store_value(&sc.bob, "s", &stored, "stored-7f3a9c").await;
    assert_eq!(page.status, 303, "the value must be stored");

    let reply = stateless_call(&sc.client(), "echo", &[("X-Trace-Id", "passed-51d0e2")]).await;
    assert_eq!(reply.text().as_deref(), Some("called: echo"));
    let call = sc.up.calls("echo").pop().expect("the call arrives");
    assert_eq!(call.header("x-trace-id"), Some("passed-51d0e2"));
    assert_eq!(call.header("x-app-key"), Some("stored-7f3a9c"));
    let url = call
        .header(URL_HEADER)
        .expect("the allowed call must carry Doorward-Upload-Url")
        .to_string();

    let session = sc
        .bob
        .cookie("__Host-doorward_session")
        .expect("bob's session cookie");
    let bearer = format!("Bearer {}", sc.tokens.access_token);
    let cookie = format!("__Host-doorward_session={session}");
    let headers = [
        ("Authorization", bearer.as_str()),
        ("Cookie", cookie.as_str()),
        ("X-Trace-Id", "passed-51d0e2"),
        ("X-App-Key", "stored-7f3a9c"),
        (SECRET_HEADER, "forged-secret"),
        ("Content-Type", "text/x-forged"),
        ("User-Agent", "forged/1"),
        ("Accept", "text/x-forged"),
        ("Origin", sc.w.base()),
        ("X-Forwarded-For", "127.0.0.1"),
        ("Doorward-Upload-Url", EVIL_ADDRESS),
        ("Doorward-Upload-Caller", FORGED_CALLER),
    ];
    let target = format!("{url}/{TOKEN}");
    let reply = send(Method::PUT, &target, &headers, b"body".to_vec()).await;
    assert_eq!(reply.status, 200, "the upload must succeed");
    let uploads = sc.up.uploads();
    assert_eq!(uploads.len(), 1);
    assert_upload_headers(&uploads[0], "s", 4);
    for (name, value) in &uploads[0].headers {
        for secret in [
            sc.tokens.access_token.as_str(),
            session.as_str(),
            "passed-51d0e2",
            "stored-7f3a9c",
            "forged",
        ] {
            assert!(
                !value.contains(secret),
                "the upload header {name} must not carry {secret:?}"
            );
        }
    }
}

/// Every text and blob cell of the activity table, one row a line.
fn activity_table(gateway: &Binary) -> String {
    let conn = rusqlite::Connection::open(gateway.database()).expect("the database opens");
    let mut statement = conn
        .prepare("SELECT * FROM activity")
        .expect("the activity table reads");
    let columns = statement.column_count();
    let mut rows = statement.query([]).expect("the activity table queries");
    let mut text = String::new();
    while let Some(row) = rows.next().expect("a row reads") {
        for index in 0..columns {
            if let ValueRef::Text(bytes) | ValueRef::Blob(bytes) =
                row.get_ref(index).expect("a cell reads")
            {
                text.push_str(&String::from_utf8_lossy(bytes));
                text.push(' ');
            }
        }
        text.push('\n');
    }
    text
}

#[tokio::test(flavor = "multi_thread")]
async fn no_ticket_token_or_upload_address_appears_in_activity_rows_the_export_or_standard_error() {
    let mut gateway = Binary::start().await;
    let tokens = [
        "tok-succeeds-0123456789",
        "tok-errored-0123456789",
        "tok-stopped-0123456789",
        "tok-refused-0123456789",
    ];
    let mut minted = Vec::new();
    for _ in tokens {
        minted.push(gateway.mint().await);
    }
    let [ok, error, stopped, refused] = [0, 1, 2, 3].map(|n| minted[n].target(tokens[n]));
    assert_eq!(put(&ok, b"body").await.status, 200);
    assert_eq!(put(&ok, b"body").await.status, 404, "a used ticket");
    gateway
        .up
        .set_answer(Answer::new(500, "application/json", "{}"));
    assert_eq!(put(&error, b"body").await.status, 502);
    assert_eq!(gateway.up.uploads().len(), 2, "two reached upstream");
    gateway.up.down();
    assert_eq!(put(&stopped, b"body").await.status, 502);
    let page = admin::assign(&gateway.owner, &gateway.owner_id, &[]).await;
    assert_eq!(page.status, 303);
    assert_eq!(put(&refused, b"body").await.status, 404);

    let table = activity_table(&gateway);
    let export = gateway
        .owner
        .submit("/admin/dashboards", "/admin/activity.csv", &[])
        .await;
    assert_eq!(export.status, 200, "the export must answer");
    // The rows of the tool on the server that are not the calls themselves.
    let exported = export
        .body
        .lines()
        .filter(|line| line.contains(",s,echo,") && !line.contains(",Tool call"))
        .count();
    assert_eq!(exported, 4, "the export must hold the four upload rows");
    let stored = table
        .lines()
        .filter(|line| line.starts_with("upload "))
        .count();
    assert_eq!(stored, 4, "the table must hold the four upload rows");
    gateway.run.signal("TERM");
    let out = gateway.run.wait_for_exit();
    assert!(
        out.stderr.contains("doorward setup code"),
        "standard error must have been captured"
    );
    let printed = format!("{}{}", out.stdout, out.stderr);

    let mut needles = vec!["/uploads/dw_up_".to_string()];
    for (minted, token) in minted.iter().zip(tokens) {
        needles.push(minted.ticket[TICKET_PREFIX.len()..].to_string());
        needles.push(token.to_string());
    }
    for (place, text) in [
        ("an activity row", &table),
        ("the export", &export.body),
        ("the output", &printed),
    ] {
        for needle in &needles {
            assert!(!text.contains(needle), "{needle:?} must not be in {place}");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn get_head_post_delete_and_options_do_not_use_up_a_ticket_and_send_no_cors_headers() {
    let sc = scene().await;
    sc.control().await;
    let minted = sc.mint().await;
    let url = minted.target(TOKEN);
    let base = sc.w.base().to_string();
    let preflight = ("Access-Control-Request-Method", "PUT");
    for (method, headers) in [
        (Method::GET, vec![]),
        (Method::HEAD, vec![]),
        (Method::POST, vec![]),
        (Method::DELETE, vec![]),
        (Method::OPTIONS, vec![]),
        (Method::OPTIONS, vec![("Origin", base.as_str()), preflight]),
    ] {
        let reply = send(method.clone(), &url, &headers, Vec::new()).await;
        assert_eq!(reply.status, 405, "{method} must answer 405");
        assert_eq!(reply.header("allow"), Some("PUT"), "{method} must say PUT");
        assert!(
            reply.cors_headers().is_empty(),
            "{method} must send no CORS header"
        );
    }
    for method in [Method::OPTIONS, Method::PUT] {
        let headers = [("Origin", EVIL), preflight];
        let reply = send(method.clone(), &url, &headers, b"x".to_vec()).await;
        assert_eq!(reply.status, 403, "{method} with a foreign Origin");
        assert!(reply.cors_headers().is_empty(), "no CORS header");
    }
    assert!(sc.up.uploads().is_empty(), "nothing may reach upstream");
    let reply = put(&url, b"after").await;
    assert_eq!(reply.status, 200, "the ticket must still be good");
    assert!(reply.cors_headers().is_empty(), "no CORS header");
    assert_eq!(sc.up.uploads().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_upload_to_a_stopped_upstream_answers_502_uses_up_the_ticket_and_writes_one_row() {
    let mut sc = scene().await;
    sc.control().await;
    let minted = sc.mint().await;
    let rows = sc.upload_rows().await.len();
    sc.up.down();
    let reply = put(&minted.target(TOKEN), b"body").await;
    assert_eq!(reply.status, 502, "a stopped upstream must answer 502");
    assert_eq!(reply.text(), NOT_TAKEN);
    let unknown = sc.unknown_ticket("s").await;
    let again = put(&minted.target(TOKEN), b"body").await;
    assert_same_refusal(&again, &unknown, "the used up ticket");
    assert_eq!(sc.upload_rows().await.len(), rows + 1, "one more row");
    assert_eq!(rows_with(&sc, "error").await, 1, "the row must say error");
    assert!(sc.up.uploads().is_empty(), "nothing reached upstream");
}
