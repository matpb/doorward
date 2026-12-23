//! `PUT /{slug}/uploads/{ticket}/{token}`: one ticket, one upload, passed on to the server's upload
//! path (statements 106 to 113). No ticket, token or upload address is ever written anywhere.

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::{Body, HttpBody as _};
use axum::extract::{Request, State};
use axum::http::header::{CONTENT_ENCODING, CONTENT_LENGTH};
use axum::http::request::Parts;
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::Response;
use url::Url;

use super::stream::{ACCESS_LOST, Owed, Owned};
use super::tickets::{self, Offer, Running, Start, Ticket};
use super::upload_admission::{Admission, admission};
use super::upload_answer::{
    BUSY, EMPTY, ENCODED, Failure, NO_LENGTH, TOO_LARGE, Told, answered, gone, not_put, plain,
    retry_soon, unchecked, unsent,
};
use super::upload_body::{self, Phase, Relayed, Stop};
use super::upstream::{self, Cause, Target, time_limit};
use crate::app::AppState;
use crate::mcp;
use crate::oauth::guard::{Caller, is_token_shape};
use crate::rate::{Class, Key};
use crate::servers::valid_slug;
use crate::web::client_address;
use crate::web::limit::{now_nanos, peer_of, unknown_path};

/// How long after the body's deadline a server that stopped reading is given up on. The body's own
/// deadline, which waits for the client, comes first.
const STALL_GRACE: Duration = Duration::from_secs(1);

/// The upload headers of one allowed tools/call: None with uploads off or the ticket table full.
pub(super) fn offer(
    state: &AppState,
    caller: &Arc<Caller>,
    target: &Target,
    tool: &str,
) -> Option<Offer> {
    if target.upload_path.is_empty() {
        return None;
    }
    let ticket = Ticket::new(Arc::clone(caller), target, tool);
    let ticket = state.tickets.mint(ticket, unix_now(state))?;
    let url = format!(
        "{}/{}/uploads/{ticket}",
        state.config.public_url, target.slug
    );
    let value = state.tickets.caller_value(caller.user_id, target.server_id);
    Offer::new(&url, &value)
}

/// An upload that used up its ticket. `_running` holds the user's slot until it is dropped.
struct Admitted {
    ticket: Arc<Ticket>,
    target: Target,
    token: String,
    length: u64,
    _running: Running,
}

/// Every method on the upload route. Only a PUT with a live ticket reaches an upstream.
pub async fn upload(State(state): State<AppState>, request: Request) -> Response {
    let started = Instant::now();
    let slug = request.uri().path().split('/').nth(1).unwrap_or_default();
    if !valid_slug(slug) {
        return unknown_path(&state, &request);
    }
    if request.method() != Method::PUT {
        return not_put();
    }
    let (parts, body) = request.into_parts();
    let length = body.size_hint().exact();
    // A refused body is dropped unread; the layer outside every other one reads it.
    match admit(&state, &parts, length, started).await {
        Ok(admitted) => relay(&state, admitted, body, started).await,
        Err(refusal) => refusal,
    }
}

/// The checks before anything is sent. Only the last one uses up the ticket.
async fn admit(
    state: &AppState,
    parts: &Parts,
    length: Option<u64>,
    started: Instant,
) -> Result<Admitted, Response> {
    let peer = peer_of(&parts.extensions);
    let address = client_address(peer, &parts.headers, &state.config.trusted_proxies);
    let nanos = now_nanos(state.clock.as_ref());
    if let Err(wait) = state
        .limiter
        .take(Class::General, Key::address(address), nanos)
    {
        return Err(mcp::answer::limited(wait));
    }
    let (slug, text, token) = address_of(&parts.uri).ok_or_else(gone)?;
    let found = state
        .tickets
        .find(text, slug, unix_now(state))
        .ok_or_else(gone)?;
    let length = checked_length(&parts.headers, length, state.config.limits.upload_bytes)
        .map_err(|(status, text)| plain(status, text))?;
    let target = match admission(state, &found).await {
        Admission::Live(target) => target,
        Admission::Lost => {
            // Of concurrent requests only the one that removes the ticket writes the row.
            if state.tickets.remove(text) {
                let row = upload_row(state, &found, length, started);
                row.settle("refused", ACCESS_LOST).await;
            }
            return Err(gone());
        }
        Admission::Failed => return Err(unchecked()),
    };
    match state.tickets.start(text, unix_now(state)) {
        Start::Gone => Err(gone()),
        Start::Busy => Err(retry_soon(plain(StatusCode::TOO_MANY_REQUESTS, BUSY))),
        Start::Started(ticket, running) => Ok(Admitted {
            ticket,
            target,
            token: token.to_owned(),
            length,
            _running: running,
        }),
    }
}

/// The slug, ticket and token of a raw path in the one accepted shape: nothing percent-encoded, no
/// further segment and no query.
fn address_of(uri: &Uri) -> Option<(&str, &str, &str)> {
    if uri.query().is_some() || uri.path().contains('%') {
        return None;
    }
    let segments: Vec<&str> = uri.path().split('/').collect();
    let ["", slug, "uploads", ticket, token] = segments.as_slice() else {
        return None;
    };
    let plain = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_';
    let fits = is_token_shape(ticket, tickets::PREFIX)
        && (16..=128).contains(&token.len())
        && token.bytes().all(plain);
    fits.then_some((slug, ticket, token))
}

/// Statement 111: one exact Content-Length from 1 to `most`, and no Content-Encoding.
fn checked_length(
    headers: &HeaderMap,
    exact: Option<u64>,
    most: u64,
) -> Result<u64, (StatusCode, &'static str)> {
    if headers.contains_key(CONTENT_ENCODING) {
        return Err((StatusCode::BAD_REQUEST, ENCODED));
    }
    let single = headers.get_all(CONTENT_LENGTH).iter().count() == 1;
    match exact.filter(|_| single) {
        None => Err((StatusCode::LENGTH_REQUIRED, NO_LENGTH)),
        Some(0) => Err((StatusCode::BAD_REQUEST, EMPTY)),
        Some(length) if length > most => Err((StatusCode::PAYLOAD_TOO_LARGE, TOO_LARGE)),
        Some(length) => Ok(length),
    }
}

/// Stops the body when the handler is dropped because the client left.
struct StopOnDrop(Arc<Relayed>);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.stop(Stop::Broken);
    }
}

/// Sends the body, checks access once more and answers; writes the one row of the upload.
async fn relay(state: &AppState, upload: Admitted, body: Body, started: Instant) -> Response {
    let row = upload_row(state, &upload.ticket, upload.length, started);
    let relayed = Relayed::new(body);
    let _stop = StopOnDrop(Arc::clone(&relayed));
    let told = match send(state, &upload, &relayed).await {
        Ok(response) => {
            let told = answered(state, &upload.ticket, response, &relayed).await;
            match admission(state, &upload.ticket).await {
                Admission::Live(_) => told,
                Admission::Lost => Told::lost(relayed.seal()),
                Admission::Failed => Told::unchecked(relayed.seal()),
            }
        }
        Err(failure) => unsent(&upload.ticket.slug, failure, relayed.seal()),
    };
    // Taken from the request to the server and dropped, the rest of the client's body is read
    // by the layer outside every other one.
    drop(relayed.take());
    row.settle(told.outcome, &told.detail).await;
    told.response
}

/// The one activity row of a ticket that was used up or lost access.
fn upload_row(state: &AppState, ticket: &Ticket, size: u64, started: Instant) -> Owed {
    let owned = Owned {
        state: state.clone(),
        slug: ticket.slug.clone(),
        server_id: ticket.server_id,
        caller: Arc::clone(&ticket.caller),
        started,
    };
    Owed::upload(owned, &ticket.tool, size)
}

/// Streams the body to the server and waits for the head of its answer, which may come early. The
/// body has `limits.upload_seconds`; after it the server has `limits.upstream_timeout_seconds`.
async fn send(
    state: &AppState,
    upload: &Admitted,
    relayed: &Arc<Relayed>,
) -> Result<reqwest::Response, Failure> {
    let target = &upload.target;
    let url = target_url(&target.url, &upload.ticket.upload_path, &upload.token)
        .ok_or(Failure::Unanswered(Cause::NoConnection))?;
    let allowed = Duration::from_secs(state.config.limits.upload_seconds);
    let deadline = tokio::time::Instant::now() + allowed;
    let user = upload.ticket.caller.user_id;
    let caller = state.tickets.caller_value(user, target.server_id);
    let headers = upstream::upload_headers(target, upload.length, tickets::sensitive(&caller));
    let request = state.http.put(url).headers(headers);
    let body = upload_body::body(
        state.clone(),
        Arc::clone(&upload.ticket),
        Arc::clone(relayed),
        upload.length,
        deadline,
    );
    let sending = request.body(body).send();
    tokio::pin!(sending);
    let mut phase = relayed.watch();
    let early = tokio::select! {
        biased;
        answer = &mut sending => Some(answer),
        () = async { let _ = phase.wait_for(|phase| *phase != Phase::Sending).await; } => None,
        // A server that stops reading leaves the body unpolled, so the deadline is not seen there.
        () = tokio::time::sleep_until(deadline + STALL_GRACE) => {
            relayed.stop(Stop::Stalled);
            None
        }
    };
    if let Phase::Stopped(why) = relayed.phase() {
        return Err(Failure::Stopped(why));
    }
    let answer = match early {
        Some(answer) => answer,
        None => tokio::time::timeout(time_limit(state), sending)
            .await
            .map_err(|_| Failure::Unanswered(Cause::NoAnswerInTime))?,
    };
    answer.map_err(|err| {
        // A timeout while the body is still going out is the connection's user timeout.
        Failure::Unanswered(if !err.is_timeout() {
            Cause::NoConnection
        } else if err.is_connect() || relayed.phase() != Phase::Sending {
            Cause::NoAnswerInTime
        } else {
            Cause::StoppedReading
        })
    })
}

/// The stored address's origin with the upload path, `/` and the token; None if the origin differs.
fn target_url(stored: &str, upload_path: &str, token: &str) -> Option<Url> {
    let stored = Url::parse(stored).ok()?;
    let mut url = stored.clone();
    url.set_path(&format!("{upload_path}/{token}"));
    url.set_query(None);
    (url.origin() == stored.origin()).then_some(url)
}

fn unix_now(state: &AppState) -> i64 {
    state.clock.now().unix_timestamp()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_upload_goes_to_the_stored_origin_and_nowhere_else() {
        let stored = "https://mcp.example.com:8443/mcp?key=1";
        let url = target_url(stored, "/upload/in", "tok-0123456789abcdef").expect("url");
        assert_eq!(
            url.as_str(),
            "https://mcp.example.com:8443/upload/in/tok-0123456789abcdef"
        );
        let url = target_url("http://127.0.0.1:9/a/b", "/u", "k").expect("url");
        assert_eq!(url.as_str(), "http://127.0.0.1:9/u/k");
        assert!(target_url("not an address", "/u", "k").is_none());
    }

    #[test]
    fn only_the_exact_shape_of_an_upload_path_is_read() {
        let ticket = format!("dw_up_{}", "A".repeat(43));
        let shape = |path: String| {
            let uri: Uri = path.parse().expect("uri");
            address_of(&uri).map(|(slug, ticket, token)| format!("{slug} {ticket} {token}"))
        };
        let token = "k".repeat(16);
        assert_eq!(
            shape(format!("/s/uploads/{ticket}/{token}")),
            Some(format!("s {ticket} {token}"))
        );
        for path in [
            format!("/s/uploads/{ticket}/{}", "k".repeat(15)),
            format!("/s/uploads/{ticket}/{}", "k".repeat(129)),
            format!("/s/uploads/{ticket}/{token}/"),
            format!("/s/uploads/{ticket}/{token}?"),
            format!("/s/uploads/{ticket}/{token}%41"),
            format!("/s/upload/{ticket}/{token}"),
            format!("/s/uploads/{ticket}A/{token}"),
        ] {
            assert_eq!(shape(path.clone()), None, "{path}");
        }
    }
}
