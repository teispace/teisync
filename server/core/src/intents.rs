//! Intents (design §6.4): a device names a mutation (`post.like@1`) and the server decides what it does.
//!
//! The device applies its own guess at once and queues the call in its outbox. The server runs the registered
//! handler, logs the handler's ops under the device's change id and answers `Rewritten(seq, ops)`; the device
//! swaps its guess for those ops. A retry gets `Duplicate`, so nothing is counted twice.
//!
//! In readable spaces a registered handler replaces the device's ops (the server re-runs the mutation); calls
//! without a handler keep their ops. Server spaces take only calls that have a handler, or that are queued.
//!
//! **Queued (async) intents** are for work that needs the backend's I/O (a payment, stock, an SMS): the server
//! accepts the call at once (`accepted`, so the device's guess stays) and writes an `intent.queued` event with its
//! arguments; the app's backend does the work and finishes it ([`crate::Server::finish_intent`]) with ops written as
//! the server device, which reach the device like any change. The intent's id is the call's change id. In a server
//! space a queued call may only create new records in the collections it names ([`Queued::creates`]); in a readable
//! space it is checked like any member's write. Its arguments are left out of the event (`args_withheld`) when its
//! ops touch what events never carry in clear (a private, restricted or encrypted collection, a c3 or c4 field).

use std::collections::HashMap;

use teisync_foundation::{AccountId, ChangeId, DeviceId, ErrorKind, SpaceId, TenantId, Value};
use teisync_merge::{MutationCall, Op};
use teisync_storage::SpaceInfo;

/// Who called, where.
#[derive(Clone, Copy, Debug)]
pub struct IntentCtx<'a> {
    /// The tenant.
    pub tenant: TenantId,
    /// The calling account.
    pub account: AccountId,
    /// The calling device.
    pub device: DeviceId,
    /// The space.
    pub space: SpaceId,
    /// The space's settings.
    pub info: &'a SpaceInfo,
    /// The call's change id (stable across retries; use it for idempotent side effects).
    pub change: ChangeId,
}

/// What a handler returns: the ops to log, or a refusal sent back to the device.
///
/// The refusal's message (cut to [`MAX_REFUSAL_MESSAGE`](teisync_storage::MAX_REFUSAL_MESSAGE) bytes) is stored, so a
/// device that asks again gets the same words. A schema with `server_encrypt` fields keeps the code alone, since the
/// message may quote such a value.
pub type IntentResult = Result<Vec<Op>, (ErrorKind, String)>;

/// Runs mutation calls.
pub trait Intents: Send + Sync {
    /// The ops for `call`, or `None` when no handler is registered for its name and version.
    fn run(&self, ctx: &IntentCtx<'_>, call: &MutationCall) -> Option<IntentResult>;

    /// How `call` is queued, when it is an async intent the app's backend finishes (a registered handler runs
    /// instead).
    fn queued(&self, call: &MutationCall) -> Option<&Queued> {
        let _ = call;
        None
    }
}

/// An async intent: accepted as queued, finished later by the app's backend.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Queued {
    /// The collections (by schema name) in which the call's own ops may create new records in a server space: the
    /// device's guess, such as the order in state `queued`. Nothing else is taken from the device there.
    pub creates: Vec<String>,
    /// The fields (`collection.field`) those creates may set; empty: any field of the collection. The values are the
    /// caller's claims: list here only fields the backend doesn't trust (an item, a note), never a status or a price.
    pub fields: Vec<String>,
}

type Handler = Box<dyn Fn(&IntentCtx<'_>, &Value) -> IntentResult + Send + Sync>;

/// Handlers by name and version.
#[derive(Default)]
pub struct IntentMap {
    handlers: HashMap<(String, u32), Handler>,
    queued: HashMap<(String, u32), Queued>,
}

impl std::fmt::Debug for IntentMap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_set().entries(self.handlers.keys()).entries(self.queued.keys()).finish()
    }
}

impl IntentMap {
    /// No handlers.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers `handler` for `name@version` (an older version keeps its own handler, as an upcaster).
    #[must_use]
    pub fn on(
        mut self,
        name: impl Into<String>,
        version: u32,
        handler: impl Fn(&IntentCtx<'_>, &Value) -> IntentResult + Send + Sync + 'static,
    ) -> Self {
        self.handlers.insert((name.into(), version), Box::new(handler));
        self
    }

    /// Registers `name@version` as an async intent the app's backend finishes; in server spaces its calls may create
    /// records as `queued` allows.
    #[must_use]
    pub fn queue(mut self, name: impl Into<String>, version: u32, queued: Queued) -> Self {
        self.queued.insert((name.into(), version), queued);
        self
    }
}

impl Intents for IntentMap {
    fn run(&self, ctx: &IntentCtx<'_>, call: &MutationCall) -> Option<IntentResult> {
        self.handlers.get(&(call.name.clone(), call.version)).map(|h| h(ctx, &call.args))
    }

    fn queued(&self, call: &MutationCall) -> Option<&Queued> {
        self.queued.get(&(call.name.clone(), call.version))
    }
}
