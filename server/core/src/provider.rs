//! Window providers (design §6.4): the app's backend ranks a feed when a device subscribes to it.
//!
//! A stream's window comes from what the backend published for the subscriber ([`Server::publish_window`]), and
//! otherwise from the provider, when one ranks the stream: the server asks it who is asking, for which stream and
//! parameters and which page, and it answers with the space and the records in order, and the cursor of its next
//! page. The server then delivers that list as any window: the records the device doesn't hold, the existence
//! filter and the checksum. The answer is the grant, as a published window is: it may list records of any readable
//! or server space of the tenant, never of a private one. Pull to refresh and a reconnect ask again; a window the
//! backend publishes for the stream later reaches subscribed devices live and comes first from then on, without
//! asking the provider (its list version, [`PROVIDED_VERSION`], is below any published one).
//!
//! [`Server::publish_window`]: crate::Server::publish_window

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;

use teisync_foundation::{AccountId, SpaceId, TenantId, Value};
use teisync_storage::RecordKey;

/// The most bytes of a provider's cursor.
pub const MAX_PROVIDER_CURSOR: usize = 1024;
/// The most records a provider's answer lists, as a published window (and at most the page size a paged
/// subscription asked for).
pub const MAX_PROVIDER_IDS: usize = crate::MAX_WINDOW;
/// The list version of every window a provider ranks: each answer replaces the one before, and any window the
/// backend publishes (its version is a time in Unix milliseconds) replaces them. Never the other way: a device that
/// showed a published window ignores the provider's answers for that subscription, also once that window is gone.
pub const PROVIDED_VERSION: u64 = 1;

/// What a provider is asked.
#[derive(Clone, Copy, Debug)]
pub struct WindowAsk<'a> {
    /// The tenant.
    pub tenant: TenantId,
    /// The account subscribing.
    pub account: AccountId,
    /// The stream.
    pub stream: &'a str,
    /// The subscription's parameters, without the protocol's own (`@limit`, `@cursor`).
    pub params: &'a BTreeMap<String, Value>,
    /// The page size the device asked for, if it pages.
    pub limit: Option<u32>,
    /// Where the page starts: the `next_cursor` the provider gave for the page before.
    pub cursor: Option<&'a [u8]>,
}

/// A provider's answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProvidedWindow {
    /// The space the records are in.
    pub space: SpaceId,
    /// The records, in order (at most [`MAX_PROVIDER_IDS`]).
    pub ids: Vec<RecordKey>,
    /// The next page's cursor (at most [`MAX_PROVIDER_CURSOR`] bytes); empty when there is none.
    pub next_cursor: Vec<u8>,
}

/// What a provider's call comes to: `None` when the provider ranks no such stream for this subscriber (the device
/// is told the stream doesn't exist), an error when it couldn't answer (the device is told to try again later).
pub type Provided<'a> = Pin<Box<dyn Future<Output = Result<Option<ProvidedWindow>, String>> + Send + 'a>>;

/// Ranks feeds for the app (design §6.4): a webhook to the app's backend, or code in the same process.
pub trait WindowProvider: Send + Sync {
    /// Whether it ranks `stream`.
    fn ranks(&self, stream: &str) -> bool;

    /// The window for `ask`. The error is logged and shown to the device, so it must not hold private values.
    fn window<'a>(&'a self, ask: WindowAsk<'a>) -> Provided<'a>;
}
