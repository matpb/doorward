//! The body of an upload on its way to the server: the client's bytes as they arrive, the last
//! piece held back until the caller's access was checked again (statements 108, 110 and 111).

use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::Poll;

use axum::body::{Body, Bytes};
use futures_util::stream;
use http_body::{Body as _, Frame};
use tokio::sync::watch;
use tokio::time::{Instant, timeout_at};

use super::tickets::Ticket;
use super::upload_admission::{Admission, admission};
use crate::app::AppState;

/// Why the gateway stopped an upload's body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Stop {
    /// The caller lost access.
    Lost,
    /// The access check could not be made.
    Unchecked,
    /// It did not arrive within `limits.upload_seconds`.
    Late,
    /// The client's body failed or was not as long as declared.
    Broken,
    /// The server stopped reading it, so the body was not polled when its time ran out.
    Stalled,
}

/// How far the body came. It leaves `Sending` once, so a stopped body is never completed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Phase {
    Sending,
    /// The last piece went to the server.
    Released,
    Stopped(Stop),
}

/// The client's body and its phase, shared by the handler and the request to the server.
pub(super) struct Relayed {
    body: Mutex<Option<Body>>,
    phase: watch::Sender<Phase>,
}

impl Relayed {
    pub(super) fn new(body: Body) -> Arc<Relayed> {
        Arc::new(Relayed {
            body: Mutex::new(Some(body)),
            phase: watch::channel(Phase::Sending).0,
        })
    }

    pub(super) fn phase(&self) -> Phase {
        *self.phase.borrow()
    }

    pub(super) fn watch(&self) -> watch::Receiver<Phase> {
        self.phase.subscribe()
    }

    pub(super) fn stop(&self, why: Stop) {
        self.leave(Phase::Stopped(why));
    }

    /// Stops a body still on its way; true when every byte of it had been released.
    pub(super) fn seal(&self) -> bool {
        self.stop(Stop::Broken);
        self.phase() == Phase::Released
    }

    /// Moves from `Sending` to `next`; false when the phase was left before.
    fn leave(&self, next: Phase) -> bool {
        self.phase.send_if_modified(|phase| {
            let sending = *phase == Phase::Sending;
            if sending {
                *phase = next;
            }
            sending
        })
    }

    /// The rest of the client's body; the request to the server gets no more of it.
    pub(super) fn take(&self) -> Option<Body> {
        self.body().take()
    }

    fn body(&self) -> MutexGuard<'_, Option<Body>> {
        self.body.lock().unwrap_or_else(PoisonError::into_inner)
    }

    async fn frame(&self) -> Option<Result<Frame<Bytes>, axum::Error>> {
        poll_fn(|cx| match self.body().as_mut() {
            Some(body) => Pin::new(body).poll_frame(cx),
            None => Poll::Ready(None),
        })
        .await
    }
}

struct Feed {
    state: AppState,
    ticket: Arc<Ticket>,
    relayed: Arc<Relayed>,
    /// The declared bytes not yet passed on.
    left: u64,
    deadline: Instant,
}

impl Feed {
    async fn piece(&mut self) -> Result<Bytes, Stop> {
        let data = self.data().await?;
        self.left = u64::try_from(data.len())
            .ok()
            .and_then(|length| self.left.checked_sub(length))
            .ok_or(Stop::Broken)?;
        if self.left == 0 {
            self.release().await?;
        }
        Ok(data)
    }

    /// The next bytes of the client's body. A stop from outside ends the wait: the handler has
    /// taken the body then, and nothing else would wake this.
    async fn data(&self) -> Result<Bytes, Stop> {
        let mut phase = self.relayed.watch();
        let next = async {
            loop {
                let frame = timeout_at(self.deadline, self.relayed.frame())
                    .await
                    .map_err(|_| Stop::Late)?;
                let Some(Ok(frame)) = frame else {
                    return Err(Stop::Broken);
                };
                if let Ok(data) = frame.into_data()
                    && !data.is_empty()
                {
                    return Ok(data);
                }
            }
        };
        tokio::select! {
            biased;
            _ = phase.wait_for(|phase| *phase != Phase::Sending) => Err(Stop::Broken),
            data = next => data,
        }
    }

    /// The check before the piece that completes the body goes on.
    async fn release(&self) -> Result<(), Stop> {
        match admission(&self.state, &self.ticket).await {
            Admission::Live(_) => {}
            Admission::Lost => return Err(Stop::Lost),
            Admission::Failed => return Err(Stop::Unchecked),
        }
        if self.relayed.leave(Phase::Released) {
            Ok(())
        } else {
            Err(Stop::Broken)
        }
    }
}

/// The body of the request to the server: `length` bytes of `relayed`, or an error that aborts it.
pub(super) fn body(
    state: AppState,
    ticket: Arc<Ticket>,
    relayed: Arc<Relayed>,
    length: u64,
    deadline: Instant,
) -> reqwest::Body {
    let feed = Feed {
        state,
        ticket,
        relayed,
        left: length,
        deadline,
    };
    reqwest::Body::wrap_stream(stream::unfold(Some(feed), |feed| async {
        let mut feed = feed?;
        if feed.left == 0 {
            return None;
        }
        match feed.piece().await {
            Ok(data) => Some((Ok(data), Some(feed))),
            Err(why) => {
                feed.relayed.stop(why);
                Some((Err(io::Error::other("the upload was stopped")), None))
            }
        }
    }))
}
