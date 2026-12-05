//! Intents (design §6.4): a device names a mutation (`post.like@1`) and the server decides what it does.
//!
//! The device applies its own guess at once and queues the call in its outbox. The server runs the registered
//! handler, logs the handler's ops under the device's change id and answers `Rewritten(seq, ops)`; the device
//! swaps its guess for those ops. A retry gets `Duplicate`, so nothing is counted twice.
//!
//! In readable spaces a registered handler replaces the device's ops (the server re-runs the mutation); calls
//! without a handler keep their ops. Server spaces take only calls that have a handler.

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
pub type IntentResult = Result<Vec<Op>, (ErrorKind, String)>;

/// Runs mutation calls.
pub trait Intents: Send + Sync {
    /// The ops for `call`, or `None` when no handler is registered for its name and version.
    fn run(&self, ctx: &IntentCtx<'_>, call: &MutationCall) -> Option<IntentResult>;
}

type Handler = Box<dyn Fn(&IntentCtx<'_>, &Value) -> IntentResult + Send + Sync>;

/// Handlers by name and version.
#[derive(Default)]
pub struct IntentMap {
    handlers: HashMap<(String, u32), Handler>,
}

impl std::fmt::Debug for IntentMap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_set().entries(self.handlers.keys()).finish()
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
}

impl Intents for IntentMap {
    fn run(&self, ctx: &IntentCtx<'_>, call: &MutationCall) -> Option<IntentResult> {
        self.handlers.get(&(call.name.clone(), call.version)).map(|h| h(ctx, &call.args))
    }
}
