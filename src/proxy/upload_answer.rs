//! What the caller of an upload is told and what the upload's row says (statements 110 and 112):
//! the gateway's texts, and the relay of the server's answer.

use axum::body::Body;
use axum::http::header::{ALLOW, CACHE_CONTROL, CONNECTION, CONTENT_TYPE, RETRY_AFTER};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::Response;

use super::handle::bare;
use super::stream::{ACCESS_LOST, CHECK_FAILED};
use super::tickets::Ticket;
use super::upload_body::{Relayed, Stop};
use super::upstream::{self, Cause, Fault};
use crate::app::AppState;
use crate::web::limit::hold;

/// The most of the server's answer that is relayed.
const ANSWER_BYTES: u64 = 65_536;

const GONE: &str = "This upload address is not valid or has already been used.\n";
pub(super) const ENCODED: &str = "An upload must not be encoded.\n";
pub(super) const NO_LENGTH: &str = "An upload needs a Content-Length.\n";
pub(super) const EMPTY: &str = "An upload must not be empty.\n";
pub(super) const TOO_LARGE: &str = "The file is too large.\n";
pub(super) const BUSY: &str = "Too many uploads are running.\n";
const UNCHECKED: &str = "The upload could not be checked.\n";
const UNCHECKED_SENT: &str = "The upload could not be checked. The file may have arrived.\n";
const LATE: &str = "The upload took too long.\n";
const BROKEN: &str = "The upload ended early.\n";
const NOT_TAKEN: &str = "The server did not take the upload.\n";
const UNANSWERED: &str = "The server did not answer. The file may have arrived.\n";
const UNUSABLE: &str = "The server's answer could not be used. The file may have arrived.\n";
const NOT_HELD: &str = "The gateway could not hold the server's answer.\n";
const NOT_HELD_SENT: &str =
    "The gateway could not hold the server's answer. The file may have arrived.\n";

/// The activity details of an upload that failed on the client's side.
const TOOK_TOO_LONG: &str = "the upload took too long";
const BROKE_OFF: &str = "the client broke off";
/// The detail of a caller who lost access when the server already had every byte.
const LOST_AFTER_SENT: &str = "access was lost after the file was sent";

/// What the caller is told and what the upload's row says.
pub(super) struct Told {
    pub(super) response: Response,
    pub(super) outcome: &'static str,
    /// Empty for an upload that succeeded.
    pub(super) detail: String,
}

impl Told {
    fn new(response: Response, outcome: &'static str, detail: &str) -> Told {
        Told {
            response,
            outcome,
            detail: detail.to_owned(),
        }
    }

    /// The caller lost access; `sent` when every byte had been released to the server.
    pub(super) fn lost(sent: bool) -> Told {
        let detail = if sent { LOST_AFTER_SENT } else { ACCESS_LOST };
        Told::new(gone(), "refused", detail)
    }

    /// The check could not be made. The ticket is used up, so there is no Retry-After.
    pub(super) fn unchecked(sent: bool) -> Told {
        let text = if sent { UNCHECKED_SENT } else { UNCHECKED };
        let response = plain(StatusCode::SERVICE_UNAVAILABLE, text);
        Told::new(response, "unavailable", CHECK_FAILED)
    }
}

/// Why the server gave no answer.
pub(super) enum Failure {
    Stopped(Stop),
    Unanswered(Cause),
}

/// The answer when the server gave none; `sent` when every byte had gone to it.
pub(super) fn unsent(slug: &str, failure: Failure, sent: bool) -> Told {
    match failure {
        Failure::Stopped(Stop::Lost) => Told::lost(sent),
        Failure::Stopped(Stop::Unchecked) => Told::unchecked(sent),
        Failure::Stopped(Stop::Late) => {
            let mut response = plain(StatusCode::REQUEST_TIMEOUT, LATE);
            response
                .headers_mut()
                .insert(CONNECTION, HeaderValue::from_static("close"));
            Told::new(response, "error", TOOK_TOO_LONG)
        }
        Failure::Stopped(Stop::Broken) => {
            Told::new(plain(StatusCode::BAD_REQUEST, BROKEN), "error", BROKE_OFF)
        }
        Failure::Stopped(Stop::Stalled) => {
            let phrase = upstream::fail(slug, Cause::StoppedReading);
            Told::new(plain(StatusCode::BAD_GATEWAY, NOT_TAKEN), "error", &phrase)
        }
        Failure::Unanswered(cause) => {
            let text = if sent { UNANSWERED } else { NOT_TAKEN };
            let phrase = upstream::fail(slug, cause);
            Told::new(plain(StatusCode::BAD_GATEWAY, text), "error", &phrase)
        }
    }
}

/// The content type of the server's answer, as far as it decides what is relayed.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Typed {
    Untyped,
    Json,
    Text,
    Other,
}

impl Typed {
    fn of(headers: &HeaderMap) -> Typed {
        let mut values = headers.get_all(CONTENT_TYPE).iter();
        let value = match (values.next(), values.next()) {
            (None, _) => return Typed::Untyped,
            (Some(value), None) => value,
            _ => return Typed::Other,
        };
        let essence = value
            .to_str()
            .ok()
            .and_then(|text| text.split(';').next())
            .map(|essence| essence.trim().to_ascii_lowercase());
        match essence.as_deref() {
            Some("application/json") => Typed::Json,
            Some("text/plain") => Typed::Text,
            _ => Typed::Other,
        }
    }

    /// The gateway's own header for the type; the server's text is not copied.
    fn header(self) -> Option<HeaderValue> {
        match self {
            Typed::Json => Some(HeaderValue::from_static("application/json")),
            Typed::Text => Some(HeaderValue::from_static("text/plain; charset=utf-8")),
            Typed::Untyped | Typed::Other => None,
        }
    }
}

/// Statement 112: relays a 2xx or 4xx (not 401 or 407), else 502, the body only as JSON or text.
/// An unfinished request body stops at once on a 2xx, else after the read, so an early 4xx is whole.
pub(super) async fn answered(
    state: &AppState,
    ticket: &Ticket,
    response: reqwest::Response,
    relayed: &Relayed,
) -> Told {
    let status = response.status();
    // A 2xx counts only when the whole file had gone.
    if status.is_success() && !relayed.seal() {
        let phrase = upstream::fail(&ticket.slug, Cause::EarlyAnswer);
        return Told::new(plain(StatusCode::BAD_GATEWAY, NOT_TAKEN), "error", &phrase);
    }
    let kept =
        (status.is_success() || status.is_client_error()) && !matches!(status.as_u16(), 401 | 407);
    let typed = Typed::of(response.headers());
    let mut held = state
        .links
        .budget()
        .reservation(Some(ticket.caller.user_id));
    let body = if typed == Typed::Other {
        Err(Cause::WrongContentType)
    } else {
        upstream::body(state, response, ANSWER_BYTES, &mut held)
            .await
            .map_err(|Fault(cause)| cause)
            .and_then(|bytes| {
                // Without a type only a kept status with no body passes.
                if typed == Typed::Untyped && !(kept && bytes.is_empty()) {
                    Err(Cause::WrongContentType)
                } else {
                    Ok(bytes)
                }
            })
    };
    let sent = relayed.seal();
    // The gateway's own memory budget, not a fault of the server.
    if let Err(cause) = body
        && upstream::budget_refused(cause)
    {
        let text = if sent { NOT_HELD_SENT } else { NOT_HELD };
        let response = plain(StatusCode::SERVICE_UNAVAILABLE, text);
        let phrase = upstream::fail(&ticket.slug, cause);
        return Told::new(response, "unavailable", &phrase);
    }
    let refused = Cause::Status(status.as_u16());
    // A relayed 4xx is the server's own answer, so it writes no failure line.
    let failed = match &body {
        _ if !kept => Some(upstream::fail(&ticket.slug, refused)),
        Err(cause) => Some(upstream::fail(&ticket.slug, *cause)),
        Ok(_) => (!status.is_success()).then(|| Fault(refused).to_string()),
    };
    let response = match body {
        Ok(bytes) => {
            let shown = if kept {
                status
            } else {
                StatusCode::BAD_GATEWAY
            };
            let mut response = upload_response(shown, Body::from(bytes));
            if let Some(content_type) = typed.header() {
                response.headers_mut().insert(CONTENT_TYPE, content_type);
            }
            hold(response, held)
        }
        Err(_) => {
            let text = if sent { UNUSABLE } else { NOT_TAKEN };
            plain(StatusCode::BAD_GATEWAY, text)
        }
    };
    Told {
        response,
        outcome: if failed.is_none() { "ok" } else { "error" },
        detail: failed.unwrap_or_default(),
    }
}

/// Every answer of this route: inert in a browser and never cached.
fn upload_response(status: StatusCode, body: Body) -> Response {
    let mut response = bare(status);
    *response.body_mut() = body;
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// One of the gateway's own texts.
pub(super) fn plain(status: StatusCode, text: &'static str) -> Response {
    let mut response = upload_response(status, Body::from(text));
    response.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response
}

/// The one answer of every unknown, used, expired or malformed address and of lost access.
pub(super) fn gone() -> Response {
    plain(StatusCode::NOT_FOUND, GONE)
}

/// The 503 of a check that failed before the upload started: the ticket is kept.
pub(super) fn unchecked() -> Response {
    retry_soon(plain(StatusCode::SERVICE_UNAVAILABLE, UNCHECKED))
}

pub(super) fn retry_soon(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(RETRY_AFTER, HeaderValue::from_static("1"));
    response
}

pub(super) fn not_put() -> Response {
    let mut response = upload_response(StatusCode::METHOD_NOT_ALLOWED, Body::empty());
    response
        .headers_mut()
        .insert(ALLOW, HeaderValue::from_static("PUT"));
    response
}
