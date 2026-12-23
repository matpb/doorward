//! The upload tickets (statements 107, 109, 111 and 114): kept in memory as hashes, good for one
//! upload, forgotten at a restart. No request handling here.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use axum::http::HeaderValue;

use super::upstream::Target;
use crate::crypto::{fill_random, keyed_id, random_token, token_hash};
use crate::oauth::guard::Caller;

/// What every ticket starts with.
pub const PREFIX: &str = "dw_up_";
/// How long a ticket works. It must stay under the 3600 s for which expired access rows are kept.
pub const LIFETIME_SECONDS: i64 = 600;
const MAX_PER_USER: usize = 1_000;
const MAX_TOTAL: usize = 65_536;
/// The uploads one user may have running at once on one server.
const MAX_RUNNING: usize = 2;

/// What one ticket is good for: the caller, the server as it was, and the tool.
pub struct Ticket {
    pub caller: Arc<Caller>,
    pub server_id: i64,
    pub slug: String,
    pub tool: String,
    pub upstream_url: String,
    pub upload_path: String,
    expires_at: i64,
}

impl Ticket {
    /// A ticket for `tool` on the server as `target` holds it; `mint` sets its expiry.
    pub fn new(caller: Arc<Caller>, target: &Target, tool: &str) -> Ticket {
        Ticket {
            caller,
            server_id: target.server_id,
            slug: target.slug.clone(),
            tool: tool.to_owned(),
            upstream_url: target.url.clone(),
            upload_path: target.upload_path.clone(),
            expires_at: 0,
        }
    }
}

/// Leaves out the addresses.
impl fmt::Debug for Ticket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ticket")
            .field("caller", &self.caller)
            .field("server_id", &self.server_id)
            .field("tool", &self.tool)
            .finish_non_exhaustive()
    }
}

/// The upload headers of one tools/call. Both values are sensitive, so Debug does not print them.
#[derive(Clone, Debug)]
pub struct Offer {
    pub url: HeaderValue,
    pub caller: HeaderValue,
}

impl Offer {
    /// None when a text cannot be a header value.
    pub fn new(url: &str, caller: &str) -> Option<Offer> {
        Some(Offer {
            url: sensitive(url)?,
            caller: sensitive(caller)?,
        })
    }
}

/// `text` as a header value that Debug does not print; None when it cannot be one.
pub(super) fn sensitive(text: &str) -> Option<HeaderValue> {
    let mut value = HeaderValue::from_str(text).ok()?;
    value.set_sensitive(true);
    Some(value)
}

/// What `start` found.
pub enum Start {
    /// Unknown, used or expired.
    Gone,
    /// The user has `MAX_RUNNING` uploads running on the server; the ticket is kept.
    Busy,
    /// The ticket is used up; the guard holds the upload's slot.
    Started(Arc<Ticket>, Running),
}

/// One running upload of a user on a server; dropping it frees the slot.
pub struct Running {
    state: Arc<Mutex<State>>,
    /// The user and the server.
    slot: (i64, i64),
}

impl Drop for Running {
    fn drop(&mut self) {
        let mut state = lock(&self.state);
        let left = state.running.get_mut(&self.slot).map(|count| {
            *count = count.saturating_sub(1);
            *count
        });
        if left == Some(0) {
            state.running.remove(&self.slot);
        }
    }
}

struct Held {
    ticket: Arc<Ticket>,
    /// Its place in the user's order.
    seq: u64,
}

#[derive(Default)]
struct State {
    /// By the hash of the ticket text.
    table: HashMap<String, Held>,
    /// Each user's hashes, oldest first; a user without a ticket has no entry.
    order: HashMap<i64, BTreeMap<u64, String>>,
    /// By user and server.
    running: HashMap<(i64, i64), usize>,
    next: u64,
    swept_at: Option<i64>,
}

impl State {
    fn remove(&mut self, hash: &str) -> Option<Arc<Ticket>> {
        let held = self.table.remove(hash)?;
        let user = held.ticket.caller.user_id;
        if let Some(order) = self.order.get_mut(&user) {
            order.remove(&held.seq);
            if order.is_empty() {
                self.order.remove(&user);
            }
        }
        Some(held.ticket)
    }

    /// The ticket of `hash` while it has not expired; an expired one is removed.
    fn live(&mut self, hash: &str, now: i64) -> Option<Arc<Ticket>> {
        let ticket = Arc::clone(&self.table.get(hash)?.ticket);
        if now < ticket.expires_at {
            return Some(ticket);
        }
        self.remove(hash);
        None
    }

    fn held_by(&self, user: i64) -> usize {
        self.order.get(&user).map_or(0, BTreeMap::len)
    }

    fn oldest_of(&self, user: i64) -> Option<String> {
        self.order.get(&user)?.values().next().cloned()
    }

    /// At a cap: expired tickets go first, then the user's own oldest. Nobody else's live ticket goes.
    fn make_room(&mut self, user: i64, now: i64) {
        if self.held_by(user) >= MAX_PER_USER {
            while let Some(oldest) = self.oldest_of(user)
                && self.live(&oldest, now).is_none()
            {}
            if self.held_by(user) >= MAX_PER_USER
                && let Some(oldest) = self.oldest_of(user)
            {
                self.remove(&oldest);
            }
        }
        // The scan of the whole table runs at most once per second of `now`.
        if self.table.len() >= MAX_TOTAL && self.swept_at.is_none_or(|last| now > last) {
            self.sweep(now);
        }
    }

    fn sweep(&mut self, now: i64) {
        let expired: Vec<String> = self
            .table
            .iter()
            .filter(|(_, held)| now >= held.ticket.expires_at)
            .map(|(hash, _)| hash.clone())
            .collect();
        for hash in expired {
            self.remove(&hash);
        }
        self.swept_at = Some(now);
    }
}

/// A lock poisoned by a panic is taken as it is, as the upstream links do.
fn lock(state: &Mutex<State>) -> MutexGuard<'_, State> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The tickets of this process.
pub struct Tickets {
    state: Arc<Mutex<State>>,
    /// Random per process; the key of `caller_value`.
    key: [u8; 32],
}

impl Default for Tickets {
    fn default() -> Self {
        Self::new()
    }
}

/// Prints counts only.
impl fmt::Debug for Tickets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tickets")
            .field("tickets", &lock(&self.state).table.len())
            .finish_non_exhaustive()
    }
}

impl Tickets {
    pub fn new() -> Tickets {
        let mut key = [0u8; 32];
        fill_random(&mut key);
        Tickets {
            state: Arc::default(),
            key,
        }
    }

    /// A new ticket's text. None only when the table is full of live tickets.
    pub fn mint(&self, mut ticket: Ticket, now: i64) -> Option<String> {
        let user = ticket.caller.user_id;
        ticket.expires_at = now.saturating_add(LIFETIME_SECONDS);
        let text = random_token(PREFIX);
        let hash = token_hash(&text);
        let mut state = lock(&self.state);
        state.make_room(user, now);
        if state.table.len() >= MAX_TOTAL {
            return None;
        }
        let seq = state.next;
        state.next += 1;
        state
            .order
            .entry(user)
            .or_default()
            .insert(seq, hash.clone());
        let ticket = Arc::new(ticket);
        state.table.insert(hash, Held { ticket, seq });
        Some(text)
    }

    /// The live ticket of this text on the server `slug`.
    pub fn find(&self, ticket: &str, slug: &str, now: i64) -> Option<Arc<Ticket>> {
        lock(&self.state)
            .live(&token_hash(ticket), now)
            .filter(|found| found.slug == slug)
    }

    /// Takes the ticket for an upload, under one lock: of concurrent callers one gets it.
    pub fn start(&self, ticket: &str, now: i64) -> Start {
        let hash = token_hash(ticket);
        let mut state = lock(&self.state);
        let Some(found) = state.live(&hash, now) else {
            return Start::Gone;
        };
        let slot = (found.caller.user_id, found.server_id);
        if state.running.get(&slot).copied().unwrap_or(0) >= MAX_RUNNING {
            return Start::Busy;
        }
        state.remove(&hash);
        *state.running.entry(slot).or_insert(0) += 1;
        let running = Running {
            state: Arc::clone(&self.state),
            slot,
        };
        Start::Started(found, running)
    }

    /// Forgets a ticket; true when this call removed it.
    pub fn remove(&self, ticket: &str) -> bool {
        lock(&self.state).remove(&token_hash(ticket)).is_some()
    }

    /// Removes the expired tickets.
    pub fn sweep(&self, now: i64) {
        lock(&self.state).sweep(now);
    }

    /// The value that stays the same for one user on one server until a restart, and tells nothing else.
    pub fn caller_value(&self, user_id: i64, server_id: i64) -> String {
        keyed_id(&self.key, format!("{user_id}:{server_id}").as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_000_000;

    fn caller(user_id: i64) -> Arc<Caller> {
        Arc::new(Caller {
            user_id,
            user_email: "bob@example.com".to_owned(),
            family_id: 1,
            server_id: Some(1),
            client_name: "client".to_owned(),
            token_hash: "hash".to_owned(),
            admitted: NOW,
            values_version: 0,
        })
    }

    fn ticket(user_id: i64) -> Ticket {
        let target = Target {
            server_id: 1,
            slug: "s".to_owned(),
            url: "http://127.0.0.1:9/mcp".to_owned(),
            upload_path: "/upload".to_owned(),
            secret: None,
        };
        Ticket::new(caller(user_id), &target, "echo")
    }

    fn mint(tickets: &Tickets, user: i64, now: i64) -> String {
        tickets.mint(ticket(user), now).expect("room")
    }

    fn started(tickets: &Tickets, text: &str, now: i64) -> Running {
        match tickets.start(text, now) {
            Start::Started(_, running) => running,
            _ => panic!("the upload must start"),
        }
    }

    #[test]
    fn a_ticket_is_dw_up_and_43_characters_and_the_table_holds_only_its_hash() {
        let tickets = Tickets::new();
        let text = mint(&tickets, 7, NOW);
        let body = text.strip_prefix("dw_up_").expect("the prefix");
        assert_eq!(body.len(), 43);
        let state = lock(&tickets.state);
        let keys: Vec<&String> = state.table.keys().collect();
        assert_eq!(keys, [&token_hash(&text)]);
        assert_eq!(state.order[&7].values().collect::<Vec<_>>(), keys);
    }

    #[test]
    fn a_ticket_is_found_on_its_slug_until_600_seconds_have_passed() {
        let tickets = Tickets::new();
        let text = mint(&tickets, 7, NOW);
        assert!(tickets.find(&text, "other", NOW).is_none());
        assert!(tickets.find("dw_up_unknown", "s", NOW).is_none());
        let found = tickets.find(&text, "s", NOW + 599).expect("live");
        assert_eq!(found.tool, "echo");
        assert_eq!(found.upload_path, "/upload");
        assert!(tickets.find(&text, "s", NOW + 600).is_none());
        let state = lock(&tickets.state);
        assert!(state.table.is_empty() && state.order.is_empty());
    }

    #[test]
    fn an_expired_ticket_does_not_start() {
        let tickets = Tickets::new();
        let text = mint(&tickets, 7, NOW);
        assert!(matches!(tickets.start(&text, NOW + 600), Start::Gone));
        assert!(lock(&tickets.state).running.is_empty());
    }

    #[test]
    fn of_concurrent_starts_on_one_ticket_exactly_one_starts() {
        let tickets = Tickets::new();
        for _ in 0..50 {
            let text = mint(&tickets, 7, NOW);
            let barrier = std::sync::Barrier::new(8);
            let started: usize = std::thread::scope(|scope| {
                let workers: Vec<_> = (0..8)
                    .map(|_| {
                        scope.spawn(|| {
                            barrier.wait();
                            usize::from(matches!(tickets.start(&text, NOW), Start::Started(..)))
                        })
                    })
                    .collect();
                workers
                    .into_iter()
                    .map(|worker| worker.join().expect("worker"))
                    .sum()
            });
            assert_eq!(started, 1);
        }
    }

    #[test]
    fn a_third_running_upload_is_busy_and_keeps_its_ticket_until_a_slot_is_freed() {
        let tickets = Tickets::new();
        let [a, b, c] = [0, 1, 2].map(|_| mint(&tickets, 7, NOW));
        let first = started(&tickets, &a, NOW);
        let second = started(&tickets, &b, NOW);
        assert!(matches!(tickets.start(&c, NOW), Start::Busy));
        let other = mint(&tickets, 8, NOW);
        let others = started(&tickets, &other, NOW);
        drop(first);
        let third = started(&tickets, &c, NOW);
        drop((second, third, others));
        let state = lock(&tickets.state);
        assert!(state.table.is_empty() && state.order.is_empty() && state.running.is_empty());
    }

    #[test]
    fn running_uploads_are_counted_per_user_and_server() {
        let tickets = Tickets::new();
        let [a, b, c] = [0, 1, 2].map(|_| mint(&tickets, 7, NOW));
        let first = started(&tickets, &a, NOW);
        let second = started(&tickets, &b, NOW);
        let mut elsewhere = ticket(7);
        elsewhere.server_id = 2;
        let elsewhere = tickets.mint(elsewhere, NOW).expect("room");
        let third = started(&tickets, &elsewhere, NOW);
        assert!(matches!(tickets.start(&c, NOW), Start::Busy));
        drop((first, second, third));
        assert!(lock(&tickets.state).running.is_empty());
    }

    #[test]
    fn a_panic_frees_the_slot() {
        let tickets = Tickets::new();
        let text = mint(&tickets, 7, NOW);
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _running = started(&tickets, &text, NOW);
            panic!("in the upload");
        }));
        assert!(panicked.is_err());
        assert!(lock(&tickets.state).running.is_empty());
    }

    #[test]
    fn a_poisoned_lock_is_still_used() {
        let tickets = Tickets::new();
        let poisoned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _state = lock(&tickets.state);
            panic!("with the lock held");
        }));
        assert!(poisoned.is_err());
        let text = mint(&tickets, 7, NOW);
        assert!(tickets.find(&text, "s", NOW).is_some());
    }

    #[test]
    fn remove_says_whether_it_removed_and_cleans_the_index() {
        let tickets = Tickets::new();
        let text = mint(&tickets, 7, NOW);
        assert!(tickets.remove(&text));
        assert!(!tickets.remove(&text));
        assert!(lock(&tickets.state).order.is_empty());
    }

    #[test]
    fn sweep_removes_the_expired_tickets_only() {
        let tickets = Tickets::new();
        let old = mint(&tickets, 7, NOW);
        let new = mint(&tickets, 8, NOW + 1);
        tickets.sweep(NOW + 600);
        let state = lock(&tickets.state);
        assert!(!state.table.contains_key(&token_hash(&old)));
        assert!(state.table.contains_key(&token_hash(&new)));
        assert_eq!(state.order.keys().collect::<Vec<_>>(), [&8]);
    }

    #[test]
    fn a_user_at_1000_tickets_loses_their_own_oldest_and_nobody_elses() {
        let tickets = Tickets::new();
        let other = mint(&tickets, 8, NOW);
        let first = mint(&tickets, 7, NOW);
        let second = mint(&tickets, 7, NOW);
        for _ in 2..MAX_PER_USER {
            mint(&tickets, 7, NOW);
        }
        assert!(tickets.find(&first, "s", NOW).is_some());
        mint(&tickets, 7, NOW);
        assert!(tickets.find(&first, "s", NOW).is_none());
        assert!(tickets.find(&second, "s", NOW).is_some());
        assert!(tickets.find(&other, "s", NOW).is_some());
        assert_eq!(lock(&tickets.state).held_by(7), MAX_PER_USER);
    }

    #[test]
    fn a_full_table_refuses_and_takes_tickets_again_once_they_expire() {
        let tickets = Tickets::new();
        let mut minted = 0;
        let mut user = 0;
        while minted < MAX_TOTAL {
            user += 1;
            for _ in 0..MAX_PER_USER.min(MAX_TOTAL - minted) {
                mint(&tickets, user, NOW);
                minted += 1;
            }
        }
        assert!(tickets.mint(ticket(user + 1), NOW + 1).is_none());
        assert!(tickets.mint(ticket(user), NOW + 599).is_none());
        // A user at their own cap still swaps their oldest for a new one.
        assert!(tickets.mint(ticket(1), NOW + 599).is_some());
        assert!(tickets.mint(ticket(user + 1), NOW + 600).is_some());
        assert_eq!(lock(&tickets.state).table.len(), 2);
    }

    #[test]
    fn the_caller_value_is_43_characters_per_user_and_server_and_new_in_each_process() {
        let tickets = Tickets::new();
        let value = tickets.caller_value(7, 1);
        assert_eq!(value.len(), 43);
        assert_eq!(tickets.caller_value(7, 1), value);
        assert_ne!(tickets.caller_value(8, 1), value);
        assert_ne!(tickets.caller_value(7, 2), value);
        assert_ne!(tickets.caller_value(71, 1), tickets.caller_value(7, 11));
        assert_ne!(Tickets::new().caller_value(7, 1), value);
    }

    #[test]
    fn no_debug_output_holds_a_ticket_an_address_or_a_header_value() {
        let tickets = Tickets::new();
        let text = mint(&tickets, 7, NOW);
        let found = tickets.find(&text, "s", NOW).expect("live");
        let offer =
            Offer::new(&format!("https://example.com/{text}"), "value-1234").expect("offer");
        let printed = format!("{tickets:?} {found:?} {offer:?}");
        for needle in [
            &text[PREFIX.len()..],
            "127.0.0.1",
            "example.com",
            "value-1234",
        ] {
            assert!(!printed.contains(needle), "{printed}");
        }
    }
}
