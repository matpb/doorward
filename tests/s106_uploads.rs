mod common;

use std::collections::HashSet;

use base64::Engine;
use base64::engine::DecodePaddingMode;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig, URL_SAFE_NO_PAD};
use common::admin::{self, ServerSpec};
use common::client::{TestClient, Tokens, tokens};
use common::headers::{declare_header, set_switches, stateless_call};
use common::mcp::McpClient;
use common::uploads::{
    Answer, BOB, Binary, CALLER_HEADER, DEFAULT_UPLOAD_BYTES, EXPIRES_HEADER, Minted, Progress,
    TICKET_PREFIX, TOKEN, UPLOAD_PATH, UploadServer, assert_no_upload_headers,
    assert_upload_headers, mint, put, resave, scene, upload_server,
};
use common::upstream::UpstreamOptions;
use common::world::{SECRET_HEADER, World};
use serde_json::json;
use sha2::{Digest, Sha256};

const CAROL: &str = "carol@example.com";
/// The most the peak resident memory may grow during one 25 MiB upload, in KiB.
const CEILING_KIB: u64 = 12_288;
const NOTICE: &str = r#"div.notice[data-notice="error"][role="alert"]"#;
const UPLOAD_FIELD: &str = r#"input[name="upload_path"]"#;

/// Every byte value, repeated to `length`.
fn every_byte(length: usize) -> Vec<u8> {
    (0..=u8::MAX).cycle().take(length).collect()
}

/// Asserts the address and lifetime a minted call carried: the real slug, then a ticket of
/// `dw_up_` and 43 base64url characters.
fn assert_address(minted: &Minted, base: &str, slug: &str) {
    let prefix = format!("{base}/{slug}/uploads/{TICKET_PREFIX}");
    let body = minted
        .url
        .strip_prefix(&prefix)
        .unwrap_or_else(|| panic!("the address must start with {prefix}, got {:?}", minted.url));
    assert_eq!(body.len(), 43, "a ticket has 43 characters after dw_up_");
    assert!(
        body.bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'),
        "a ticket is base64url, got {body:?}"
    );
    assert_eq!(
        minted.call.header_all(EXPIRES_HEADER),
        ["600"],
        "the call must carry the lifetime of 600 seconds"
    );
}

/// Uploads 100000 bytes on `minted` and asserts what the upstream got and what came back.
async fn assert_byte_exact(up: &UploadServer, minted: &Minted) {
    up.clear();
    let answer = r#"{"stored":true,"name":"report"}"#;
    up.set_answer(Answer::new(200, "application/json", answer));
    let body = every_byte(100_000);
    let reply = put(&minted.target(TOKEN), &body).await;
    assert_eq!(reply.status, 200, "the upload must succeed");
    assert_eq!(
        reply.text(),
        answer,
        "the upstream's answer must be relayed"
    );
    assert!(
        reply
            .header("content-type")
            .is_some_and(|value| value.starts_with("application/json")),
        "the answer must keep its content type"
    );
    assert_eq!(reply.header("x-content-type-options"), Some("nosniff"));
    assert_eq!(reply.header("content-security-policy"), Some("sandbox"));
    assert_eq!(reply.header("cache-control"), Some("no-store"));
    let uploads = up.uploads();
    assert_eq!(uploads.len(), 1, "the upstream must get one upload");
    assert_eq!(uploads[0].method, "PUT");
    assert_eq!(uploads[0].path, format!("{UPLOAD_PATH}/{TOKEN}"));
    assert_eq!(uploads[0].progress, Progress::Complete);
    assert!(
        uploads[0].body == body,
        "the upstream must get the {} bytes unchanged, got {}",
        body.len(),
        uploads[0].body.len()
    );
    assert_upload_headers(&uploads[0], "s", body.len());
    assert_eq!(
        uploads[0].header_all(CALLER_HEADER),
        [minted.caller.as_str()],
        "the upload must carry the caller value of the call"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_file_put_on_the_address_from_a_server_endpoint_call_reaches_the_upload_path_byte_for_byte_in_both_protocol_generations()
 {
    let sc = scene().await;
    let session = sc.w.session_mcp("s", &sc.tokens);
    assert_eq!(session.initialize().await.status, 200);
    let stateless = sc.client();
    let mut tickets = Vec::new();
    for client in [&session, &stateless] {
        let minted = mint(&sc.up, client, "echo", "echo").await;
        assert_address(&minted, sc.w.base(), "s");
        assert_byte_exact(&sc.up, &minted).await;
        tickets.push(minted.ticket);
    }
    assert_ne!(tickets[0], tickets[1], "each call must get its own ticket");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_file_put_on_the_address_from_a_combined_endpoint_call_reaches_the_upload_path_byte_for_byte_in_both_protocol_generations()
 {
    let sc = scene().await;
    let combined = sc.w.token(&sc.bob, "mcp").await;
    let session = sc.w.session_mcp("mcp", &combined);
    assert_eq!(session.initialize().await.status, 200);
    let stateless = sc.w.stateless_mcp("mcp", &combined);
    let clients: [&McpClient; 2] = [&session, &stateless];
    for client in clients {
        let minted = mint(&sc.up, client, "s__echo", "echo").await;
        assert_address(&minted, sc.w.base(), "s");
        assert_byte_exact(&sc.up, &minted).await;
    }
}

/// The upload path the server page shows; the field must be there.
async fn shown_path(owner: &TestClient, id: &str) -> String {
    let page = owner.get(&format!("/admin/servers/{id}")).await;
    assert_eq!(
        page.count(UPLOAD_FIELD),
        1,
        "the server page must have one upload_path field"
    );
    page.field("upload_path").unwrap_or_default()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_server_form_saves_shows_and_clears_the_upload_path() {
    let sc = scene().await;
    let owner = &sc.w.owner;
    let url = sc.up.url();
    assert_eq!(shown_path(owner, &sc.id).await, UPLOAD_PATH);

    let page = resave(&sc.w, &sc.id, "s", &url, "/files/in").await;
    assert_eq!(page.status, 303, "a new upload path must be saved");
    assert_eq!(shown_path(owner, &sc.id).await, "/files/in");
    let minted = sc.mint().await;
    assert_eq!(put(&minted.target(TOKEN), b"x").await.status, 200);
    assert_eq!(
        sc.up
            .uploads()
            .iter()
            .map(|upload| upload.path.clone())
            .collect::<Vec<_>>(),
        [format!("/files/in/{TOKEN}")],
        "the upload must go to the saved path"
    );

    let page = resave(&sc.w, &sc.id, "s", &url, "").await;
    assert_eq!(page.status, 303, "an empty upload path must be saved");
    assert_eq!(shown_path(owner, &sc.id).await, "");
    sc.up.clear();
    let reply = sc.client().call_tool("echo", json!({})).await;
    assert_eq!(reply.text().as_deref(), Some("called: echo"));
    assert_no_upload_headers(&sc.up, "after clearing the path");

    let page = resave(&sc.w, &sc.id, "s", &url, UPLOAD_PATH).await;
    assert_eq!(page.status, 303);
    assert_eq!(shown_path(owner, &sc.id).await, UPLOAD_PATH);
    let page = admin::update_server(
        owner,
        &sc.id,
        &ServerSpec {
            name: "s",
            slug: "s",
            upstream_url: &url,
            secret: None,
            pass_resources: false,
            pass_prompts: false,
        },
    )
    .await;
    assert_eq!(page.status, 303);
    assert_eq!(
        shown_path(owner, &sc.id).await,
        "",
        "a form without the field must turn uploads off"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_server_form_accepts_a_path_of_plain_segments_and_refuses_every_other_upload_path() {
    let sc = scene().await;
    sc.control().await;
    let url = sc.up.url();
    let longest = format!("/{}", "a".repeat(127));
    for good in [
        "/v1/A-b_c.d~e",
        "/.well-known/a..b/...",
        longest.as_str(),
        UPLOAD_PATH,
    ] {
        let page = resave(&sc.w, &sc.id, "s", &url, good).await;
        assert_eq!(page.status, 303, "{good:?} must be accepted");
        assert_eq!(shown_path(&sc.w.owner, &sc.id).await, good);
    }
    let too_long = format!("/{}", "a".repeat(128));
    assert_eq!(too_long.len(), 129, "the long path must be 129 characters");
    let bad = [
        "upload",
        "/",
        "/a/..",
        "/../a",
        "/.",
        "/a/./b",
        "//a",
        "/a//b",
        "/upload/",
        "/%2e%2e",
        "/a%2Fb",
        "/a?b=1",
        "/a#b",
        "/a\\b",
        "/a b",
        too_long.as_str(),
    ];
    for path in bad {
        let page = resave(&sc.w, &sc.id, "s", &url, path).await;
        assert_eq!(page.status, 400, "{path:?} must be refused");
        assert_eq!(page.count(NOTICE), 1, "{path:?} must show one error notice");
        assert_eq!(
            shown_path(&sc.w.owner, &sc.id).await,
            UPLOAD_PATH,
            "{path:?} must leave the stored path"
        );
        let page = admin::add_server_with_upload_path(
            &sc.w.owner,
            &ServerSpec {
                name: "other",
                slug: "other",
                upstream_url: &url,
                secret: None,
                pass_resources: false,
                pass_prompts: false,
            },
            path,
        )
        .await;
        assert_eq!(
            page.status, 400,
            "a new server with {path:?} must be refused"
        );
        assert_eq!(
            admin::server_id(&sc.w.owner, "other").await,
            None,
            "a refused form must add no server"
        );
    }
    assert!(sc.up.uploads().is_empty(), "nothing may reach upstream");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_header_name_that_starts_with_doorward_upload_is_refused_for_the_secret_and_for_declared_headers()
 {
    let sc = scene().await;
    sc.control().await;
    let (w, id) = (&sc.w, sc.id.as_str());
    let page = declare_header(&w.owner, id, "X-Doorward-Trace", false).await;
    assert_eq!(page.status, 303, "a name that only holds doorward is fine");
    let url = sc.up.url();
    for name in [
        "Doorward-Upload-Url",
        "doorward-upload-expires",
        "Doorward-Upload-Caller",
        "DOORWARD-UPLOAD-X",
    ] {
        let page = declare_header(&w.owner, id, name, false).await;
        assert_eq!(page.status, 400, "declaring {name} must be refused");
        assert_eq!(page.count(NOTICE), 1, "{name} must show one error notice");
        let spec = ServerSpec {
            name: "s",
            slug: "s",
            upstream_url: &url,
            secret: Some((name, "value")),
            pass_resources: false,
            pass_prompts: false,
        };
        let page = admin::update_server(&w.owner, id, &spec).await;
        assert_eq!(page.status, 400, "a secret header {name} must be refused");
        let page = admin::add_server_page(
            &w.owner,
            &ServerSpec {
                name: "other",
                slug: "other",
                ..spec
            },
        )
        .await;
        assert_eq!(
            page.status, 400,
            "a new server with secret header {name} must be refused"
        );
    }
    let page = w.owner.get(&format!("/admin/servers/{id}")).await;
    assert_eq!(
        page.count("tr[data-header]"),
        1,
        "only the allowed header may be declared"
    );
    assert_eq!(
        page.field("secret_header_name").as_deref(),
        Some(SECRET_HEADER),
        "the stored secret header must be unchanged"
    );
    assert_eq!(admin::server_id(&w.owner, "other").await, None);
    assert!(sc.up.uploads().is_empty(), "nothing may reach upstream");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_doorward_name_outside_doorward_upload_is_kept_and_goes_to_the_server_as_secret_or_declared_header()
 {
    let sc = scene().await;
    let (name, value) = ("doorward-secret", "value-of-doorward-secret");
    let up = UploadServer::start(UpstreamOptions {
        require_header: Some((name.into(), value.into())),
        ..UpstreamOptions::default()
    })
    .await;
    let url = up.url();
    let page = admin::add_server_with_upload_path(
        &sc.w.owner,
        &ServerSpec {
            name: "d",
            slug: "d",
            upstream_url: &url,
            secret: Some(("Doorward-Secret", value)),
            pass_resources: false,
            pass_prompts: false,
        },
        UPLOAD_PATH,
    )
    .await;
    assert_eq!(page.status, 303, "Doorward-Secret must be accepted");
    let id = admin::server_id(&sc.w.owner, "d").await.expect("server d");
    let page = admin::refresh_tools(&sc.w.owner, &id).await;
    assert_eq!(page.status, 303, "the tools of d must be fetched");
    let page = declare_header(&sc.w.owner, &id, "Doorward-Other", false).await;
    assert_eq!(page.status, 303, "Doorward-Other must be accepted");
    let page = set_switches(&sc.w.owner, &id, true, false).await;
    assert_eq!(page.status, 303, "passing headers must be saved");
    sc.w.grant(BOB, &[sc.id.as_str(), id.as_str()]).await;
    let tokens = sc.w.token(&sc.bob, "d").await;
    up.clear();

    let session = sc.w.session_mcp("d", &tokens);
    assert_eq!(session.initialize().await.status, 200);
    let client = sc.w.stateless_mcp("d", &tokens);
    let reply = stateless_call(&client, "echo", &[("Doorward-Other", "passed-on")]).await;
    assert_eq!(reply.text().as_deref(), Some("called: echo"));
    let requests = up.requests();
    assert!(
        requests
            .iter()
            .any(|request| request.rpc_method.as_deref() == Some("initialize")),
        "the handshake must reach the server"
    );
    for request in &requests {
        assert_eq!(
            request.header_all(name),
            [value],
            "{:?} must carry the secret header",
            request.rpc_method
        );
    }
    let call = up.calls("echo").pop().expect("the call arrives");
    assert_eq!(call.header_all("doorward-other"), ["passed-on"]);

    let minted = mint(&up, &client, "echo", "echo").await;
    assert_eq!(put(&minted.target(TOKEN), b"x").await.status, 200);
    let uploads = up.uploads();
    assert_eq!(uploads.len(), 1);
    assert_eq!(uploads[0].header_all(name), [value]);
    assert!(
        uploads[0].header_all("doorward-other").is_empty(),
        "no declared header goes with the upload"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn with_uploads_off_a_call_carries_no_upload_header_and_the_upload_address_answers_404() {
    let sc = scene().await;
    sc.control().await;
    let (off, off_id) = upload_server(&sc.w, "off", "").await;
    sc.w.grant(BOB, &[sc.id.as_str(), off_id.as_str()]).await;
    let tokens = sc.w.token(&sc.bob, "off").await;
    let combined = sc.w.token(&sc.bob, "mcp").await;
    let reply =
        sc.w.stateless_mcp("off", &tokens)
            .call_tool("echo", json!({}))
            .await;
    assert_eq!(reply.text().as_deref(), Some("called: echo"));
    let reply =
        sc.w.stateless_mcp("mcp", &combined)
            .call_tool("off__echo", json!({}))
            .await;
    assert_eq!(reply.text().as_deref(), Some("called: echo"));
    assert_eq!(off.calls("echo").len(), 2, "both calls must arrive");
    assert_no_upload_headers(&off, "uploads off");

    let minted = sc.mint().await;
    let unknown = sc.unknown_ticket("off").await;
    let elsewhere = format!("{}/off/uploads/{}/{TOKEN}", sc.w.base(), minted.ticket);
    let reply = put(&elsewhere, b"x").await;
    assert_eq!(reply.status, 404, "a server with uploads off answers 404");
    assert_eq!(reply.text(), unknown.text());
    assert!(off.uploads().is_empty(), "nothing may reach the server");
    assert!(sc.up.uploads().is_empty(), "nothing may reach the other");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_token_refreshed_after_the_call_still_uploads() {
    let sc = scene().await;
    sc.w.gw.clock.advance(time::Duration::seconds(3500));
    let minted = sc.mint().await;
    // The access token of the call is now past its 60 minutes; the ticket is 200 seconds old.
    sc.w.gw.clock.advance(time::Duration::seconds(200));
    let page = sc
        .bob
        .token_refresh(
            &sc.w.app(),
            &sc.tokens.refresh_token,
            Some(&sc.w.resource("s")),
        )
        .await;
    assert!(tokens(&page).is_some(), "the refresh must succeed");
    let reply = put(&minted.target(TOKEN), b"after refresh").await;
    assert_eq!(reply.status, 200, "the upload must succeed");
    let uploads = sc.up.uploads();
    assert_eq!(uploads.len(), 1);
    assert_eq!(uploads[0].body, b"after refresh");
}

/// The body a mapped answer must have.
enum Relayed {
    /// The upstream's bytes, under this content type.
    Body(&'static str, Vec<u8>),
    /// The gateway's own text: nothing of the upstream's.
    Own,
    /// The contract does not say.
    Any,
}

/// (what, the upstream's answer, the client's status, the client's body).
fn answer_cases(marker: &str) -> Vec<(String, Answer, u16, Relayed)> {
    let json_body = format!(r#"{{"note":"{marker}"}}"#);
    let mut cases = Vec::new();
    for status in [
        200u16, 201, 202, 299, 400, 403, 404, 409, 413, 422, 429, 451,
    ] {
        cases.push((
            format!("status {status}"),
            Answer::new(status, "application/json", json_body.clone()),
            status,
            Relayed::Body("application/json", json_body.clone().into_bytes()),
        ));
    }
    for status in [
        300u16, 301, 302, 303, 307, 308, 401, 407, 500, 502, 503, 599,
    ] {
        cases.push((
            format!("status {status}"),
            Answer::new(status, "application/json", json_body.clone()),
            502,
            Relayed::Body("application/json", json_body.clone().into_bytes()),
        ));
    }
    let largest = "y".repeat(65_536).into_bytes();
    cases.push((
        "an empty 204 of plain text".into(),
        Answer::new(204, "text/plain", ""),
        204,
        Relayed::Any,
    ));
    cases.push((
        "plain text with a charset".into(),
        Answer::new(201, "text/plain; charset=utf-8", marker),
        201,
        Relayed::Body("text/plain", marker.as_bytes().to_vec()),
    ));
    cases.push((
        "a 4xx of plain text".into(),
        Answer::new(422, "text/plain", marker),
        422,
        Relayed::Body("text/plain", marker.as_bytes().to_vec()),
    ));
    cases.push((
        "a body of exactly 64 KiB".into(),
        Answer::new(200, "text/plain", largest.clone()),
        200,
        Relayed::Body("text/plain", largest),
    ));
    cases.push((
        "a body one byte over 64 KiB".into(),
        Answer::new(200, "text/plain", "y".repeat(65_537)),
        502,
        Relayed::Own,
    ));
    for (kind, status) in [
        ("text/html", 200u16),
        ("text/html", 404),
        ("application/octet-stream", 200),
        ("text/event-stream", 200),
        ("application/xml", 201),
    ] {
        cases.push((
            format!("a {status} of {kind}"),
            Answer::new(status, kind, marker),
            502,
            Relayed::Own,
        ));
    }
    cases
}

#[tokio::test(flavor = "multi_thread")]
async fn the_upload_answer_keeps_a_2xx_or_4xx_status_and_turns_every_other_into_502() {
    let sc = scene().await;
    let marker = "UPSTREAM-BODY-MARKER";
    for (what, answer, status, relayed) in answer_cases(marker) {
        let minted = sc.mint().await;
        sc.up.clear();
        sc.up.set_answer(
            answer
                .with("set-cookie", "upstream=1; Path=/")
                .with("www-authenticate", "Basic realm=\"up\"")
                .with("location", "/elsewhere")
                .with("x-upstream-extra", "1"),
        );
        let reply = put(&minted.target(TOKEN), b"body").await;
        assert_eq!(reply.status, status, "{what} must answer {status}");
        assert_eq!(sc.up.uploads().len(), 1, "{what}: one upload, not followed");
        for name in [
            "set-cookie",
            "www-authenticate",
            "location",
            "x-upstream-extra",
        ] {
            assert_eq!(reply.header(name), None, "{what} must not pass {name} on");
        }
        for (name, value) in [
            ("x-content-type-options", "nosniff"),
            ("content-security-policy", "sandbox"),
            ("cache-control", "no-store"),
        ] {
            assert_eq!(reply.header(name), Some(value), "{what} must send {name}");
        }
        match relayed {
            Relayed::Body(content_type, body) => {
                assert!(
                    reply
                        .header("content-type")
                        .is_some_and(|value| value.starts_with(content_type)),
                    "{what} must answer as {content_type}"
                );
                assert!(
                    reply.body == body,
                    "{what} must relay the {} bytes, got {}",
                    body.len(),
                    reply.body.len()
                );
            }
            Relayed::Own => assert!(
                !reply.text().contains(marker) && reply.body.len() < 65_536,
                "{what} must answer with the gateway's own text"
            ),
            Relayed::Any => {}
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_upload_writes_one_activity_row_of_kind_upload_with_the_tool_outcome_and_size() {
    let sc = scene().await;
    let minted = sc.mint().await;
    let reply = put(&minted.target(TOKEN), &every_byte(12_345)).await;
    assert_eq!(reply.status, 200);
    let rows = sc.upload_rows().await;
    assert_eq!(rows.len(), 1, "one upload must write one row");
    let (row, detail) = &rows[0];
    assert_eq!(row.user, BOB);
    assert_eq!(row.server, "s");
    assert_eq!(row.tool, "echo");
    assert_eq!(row.decision, "allow");
    assert_eq!(row.outcome, "ok");
    assert!(
        detail.contains("12345"),
        "the detail must hold the size, got {detail:?}"
    );

    let minted = sc.mint().await;
    sc.up.set_answer(Answer::new(500, "application/json", "{}"));
    let reply = put(&minted.target(TOKEN), &every_byte(54_321)).await;
    assert_eq!(reply.status, 502);
    let rows = sc.upload_rows().await;
    assert_eq!(rows.len(), 2, "the failed upload must write one more row");
    let (row, detail) = rows
        .iter()
        .find(|(row, _)| row.outcome != "ok")
        .expect("the failed upload's row");
    assert_eq!(row.outcome, "error");
    assert_eq!(row.tool, "echo");
    assert_eq!(row.decision, "allow");
    assert!(
        detail.contains("54321"),
        "the detail must hold the size, got {detail:?}"
    );
}

/// The text of every chart on the overview, and the tool-call rows and count line of the activity
/// page under each tool-call filter.
async fn counted(owner: &TestClient) -> (Vec<String>, Vec<(usize, Option<String>)>) {
    let charts = owner.get("/admin").await.texts("figure.chart");
    let mut lists = Vec::new();
    for event in [
        "tool_any",
        "tool_call",
        "tool_let_through",
        "tool_refused",
        "tool_failed",
    ] {
        let page = owner.get(&format!("/admin/activity?event={event}")).await;
        assert_eq!(page.status, 200);
        lists.push((
            page.count("li[data-kind], tr[data-kind]"),
            page.text("[data-range]"),
        ));
    }
    (charts, lists)
}

#[tokio::test(flavor = "multi_thread")]
async fn uploads_change_no_tool_call_count_on_the_dashboards_or_the_activity_page() {
    let sc = scene().await;
    let ok = sc.mint().await;
    let error = sc.mint().await;
    let lost = sc.mint().await;
    // Charts are cached for the minute they were drawn in.
    sc.w.gw.clock.advance(time::Duration::seconds(61));
    let before = counted(&sc.w.owner).await;
    assert!(!before.0.is_empty(), "the overview must draw charts");
    assert_eq!(before.1[0].0, 3, "the three calls must be listed");

    assert_eq!(put(&ok.target(TOKEN), b"one").await.status, 200);
    sc.up.set_answer(Answer::new(500, "application/json", "{}"));
    assert_eq!(put(&error.target(TOKEN), b"two").await.status, 502);
    let page = admin::assign(&sc.w.owner, &sc.bob_id, &[]).await;
    assert_eq!(page.status, 303);
    assert_eq!(put(&lost.target(TOKEN), b"three").await.status, 404);
    assert_eq!(sc.upload_rows().await.len(), 3, "three upload rows");

    sc.w.gw.clock.advance(time::Duration::seconds(61));
    let after = counted(&sc.w.owner).await;
    assert_eq!(after.0, before.0, "no chart may change");
    assert_eq!(after.1, before.1, "no tool-call list may change");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_25_mib_upload_keeps_the_gateway_process_memory_flat() {
    let mut gateway = Binary::start().await;
    // A new process, so that the password hashing of the setup left no memory to reuse.
    gateway.restart();
    let minted = gateway.mint().await;
    assert_eq!(put(&minted.target(TOKEN), b"warm up").await.status, 200);
    let minted = gateway.mint().await;
    gateway.up.clear();
    let body = every_byte(DEFAULT_UPLOAD_BYTES);
    let sent = Sha256::digest(&body);

    gateway.reset_peak();
    let before = gateway.peak_kib();
    let reply = put(&minted.target(TOKEN), &body).await;
    let grown = gateway.peak_kib().saturating_sub(before);

    assert_eq!(reply.status, 200, "a 25 MiB upload must succeed");
    let uploads = gateway.up.uploads();
    assert_eq!(uploads.len(), 1);
    assert_eq!(uploads[0].body.len(), DEFAULT_UPLOAD_BYTES);
    assert_eq!(Sha256::digest(&uploads[0].body), sent);
    eprintln!("a 25 MiB upload grew the peak by {grown} KiB");
    assert!(
        grown < CEILING_KIB,
        "the peak grew {grown} KiB, the ceiling is {CEILING_KIB} KiB"
    );
}

/// The caller value of one `echo` call by a stateless client on `slug`.
async fn caller_of(
    up: &UploadServer,
    w: &World,
    slug: &str,
    tokens: &Tokens,
    name: &str,
) -> String {
    mint(up, &w.stateless_mcp(slug, tokens), name, "echo")
        .await
        .caller
}

/// Asserts that the caller value holds neither the user's email nor the user's id in a plain form.
fn assert_tells_nothing(value: &str, email: &str, id: &str) {
    let lenient = GeneralPurpose::new(
        &base64::alphabet::URL_SAFE,
        GeneralPurposeConfig::new()
            .with_decode_padding_mode(DecodePaddingMode::Indifferent)
            .with_decode_allow_trailing_bits(true),
    );
    let bytes = lenient.decode(value).expect("the value is base64url");
    let encoded = URL_SAFE_NO_PAD.encode(email);
    let hexed: String = email.bytes().map(|byte| format!("{byte:02x}")).collect();
    let name = email.split('@').next().expect("an email has a name");
    assert_ne!(value, id, "the value must not be the user's id");
    assert!(
        !value.contains(&encoded[..8]) && !value.contains(&hexed[..8]),
        "the value must not hold the encoded email, got {value}"
    );
    assert!(
        !bytes
            .windows(name.len())
            .any(|part| part == name.as_bytes()),
        "the value must not decode to the email, got {value}"
    );
    for plain in [email, id] {
        assert_ne!(
            bytes,
            Sha256::digest(plain).to_vec(),
            "the value must not be a bare hash of {plain}"
        );
    }
    // A padded id or a filler repeats a few bytes; 32 random bytes hardly ever do.
    let distinct: HashSet<&u8> = bytes.iter().collect();
    assert!(
        distinct.len() >= 16,
        "the value must look random, got {value}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_upload_caller_value_is_the_same_for_one_user_on_one_server_and_differs_for_another_user_or_server()
 {
    let sc = scene().await;
    let (b_up, b_id) = upload_server(&sc.w, "b", UPLOAD_PATH).await;
    let both = [sc.id.as_str(), b_id.as_str()];
    sc.w.grant(BOB, &both).await;
    let carol = sc.w.user(CAROL).await;
    sc.w.grant(CAROL, &both).await;
    let carol_id = sc.w.user_id(CAROL).await;

    let bob = sc.mint().await.caller;
    let mut same = vec![("a second call", sc.mint().await.caller)];
    let session = sc.w.session_mcp("s", &sc.tokens);
    assert_eq!(session.initialize().await.status, 200);
    let minted = mint(&sc.up, &session, "echo", "echo").await;
    same.push(("a session client", minted.caller));
    let second = sc.w.token(&sc.bob, "s").await;
    let value = caller_of(&sc.up, &sc.w, "s", &second, "echo").await;
    same.push(("another connection", value));
    let combined = sc.w.token(&sc.bob, "mcp").await;
    let value = caller_of(&sc.up, &sc.w, "mcp", &combined, "s__echo").await;
    same.push(("the combined endpoint", value));
    let bob_b = sc.w.token(&sc.bob, "b").await;
    let on_b = caller_of(&b_up, &sc.w, "b", &bob_b, "echo").await;
    let on_b_combined = caller_of(&b_up, &sc.w, "mcp", &combined, "b__echo").await;
    let carol_s = sc.w.token(&carol, "s").await;
    let carol_on_s = caller_of(&sc.up, &sc.w, "s", &carol_s, "echo").await;
    let carol_b = sc.w.token(&carol, "b").await;
    let carol_on_b = caller_of(&b_up, &sc.w, "b", &carol_b, "echo").await;

    // A day later, on a refreshed access token.
    sc.w.gw.clock.advance(time::Duration::days(1));
    let page = sc
        .bob
        .token_refresh(
            &sc.w.app(),
            &sc.tokens.refresh_token,
            Some(&sc.w.resource("s")),
        )
        .await;
    let refreshed = tokens(&page).expect("the refresh must succeed");
    let value = caller_of(&sc.up, &sc.w, "s", &refreshed, "echo").await;
    same.push(("a refreshed access token a day later", value));

    for (what, value) in same {
        assert_eq!(value, bob, "bob on s must keep one value for {what}");
    }
    assert_eq!(on_b_combined, on_b, "bob on b must have one value");
    let values = [&bob, &on_b, &carol_on_s, &carol_on_b];
    let distinct: HashSet<&&String> = values.iter().collect();
    assert_eq!(
        distinct.len(),
        4,
        "each user on each server must have its own value, got {values:?}"
    );
    for value in [&bob, &on_b] {
        assert_tells_nothing(value, BOB, &sc.bob_id);
    }
    for value in [&carol_on_s, &carol_on_b] {
        assert_tells_nothing(value, CAROL, &carol_id);
    }
}
