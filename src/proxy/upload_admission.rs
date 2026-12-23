//! Whether a ticket's caller may still upload: asked before the upload starts, before the last
//! bytes go on and before the answer is relayed (statements 109 and 110).

use super::combined;
use super::tickets::Ticket;
use super::upstream::{self, Cause, Target, TargetError};
use crate::app::AppState;
use crate::oauth::guard::Recheck;
use crate::policy;
use crate::report;

/// Whether a ticket's caller may still upload.
pub(super) enum Admission {
    Live(Target),
    Lost,
    Failed,
}

/// The access check of a call, the rules and switches, and the server as the ticket holds it.
pub(super) async fn admission(state: &AppState, ticket: &Ticket) -> Admission {
    let (user, server) = (ticket.caller.user_id, ticket.server_id);
    match combined::recheck(state, &ticket.caller, &ticket.slug, server).await {
        Recheck::Live => {}
        Recheck::Lost => return Admission::Lost,
        Recheck::Failed => return Admission::Failed,
    }
    let read = state
        .db
        .call(move |conn| policy::access(conn, user, server))
        .await;
    match read {
        Ok(access) if access.refusal(user, server, &ticket.tool).is_some() => {
            return Admission::Lost;
        }
        Ok(_) => {}
        Err(err) => {
            report::failure("tool rules and switches", &err);
            return Admission::Failed;
        }
    }
    match upstream::target(state, server).await {
        Ok(Some(target))
            if target.slug == ticket.slug
                && target.url == ticket.upstream_url
                && target.upload_path == ticket.upload_path =>
        {
            Admission::Live(target)
        }
        Ok(_) => Admission::Lost,
        Err(TargetError::Secret) => {
            upstream::fail(&ticket.slug, Cause::SecretUnreadable);
            Admission::Failed
        }
        Err(TargetError::Db(err)) => {
            report::failure("server", &err);
            Admission::Failed
        }
    }
}
