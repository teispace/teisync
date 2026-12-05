//! Host callbacks. A [`Completer`] fires exactly once; a [`StreamSink`] fires for each item and then exactly once
//! with `END`, `ERROR` or `CANCELLED`. Dropping either without finishing (a cancelled task, a runtime shutting
//! down) fires `CANCELLED`, so the host never waits forever. [`Callback::disarm`] is the one way to let go of a
//! callback without firing it: for a call or stream that never started, whose callback the host was promised
//! never fires.

use std::ffi::c_void;

use prost::Message;
use teisync_client_proto::pb;

use crate::{TsyncCallback, TsyncStatus};

/// The host's callback and its context pointer.
#[derive(Debug)]
struct Target {
    cb: unsafe extern "C" fn(*mut c_void, TsyncStatus, *const u8, usize),
    ctx: *mut c_void,
}

// SAFETY: the C contract (teisync.h) requires `ctx` to be usable from any thread and the callback to be
// thread-safe; the engine calls it from its own threads.
unsafe impl Send for Target {}

impl Target {
    fn fire(&self, status: TsyncStatus, bytes: &[u8]) {
        let ptr = if bytes.is_empty() { std::ptr::null() } else { bytes.as_ptr() };
        // SAFETY: `cb` is a non-null function pointer the host gave us with this `ctx`; `ptr` and `len` describe
        // `bytes`, which lives until after the call returns (the library frees it, never the host).
        unsafe { (self.cb)(self.ctx, status, ptr, bytes.len()) };
    }
}

/// A host callback that fires its last status at most once.
pub(crate) trait Callback {
    /// Lets the callback go unfired. Only for a call or stream that never started (its function returns 0).
    fn disarm(self);
}

/// Fires a unary call's callback exactly once.
#[derive(Debug)]
pub(crate) struct Completer(Option<Target>);

impl Completer {
    /// `None` when the host passed no callback.
    pub(crate) fn new(cb: TsyncCallback, ctx: *mut c_void) -> Option<Self> {
        cb.map(|cb| Self(Some(Target { cb, ctx })))
    }

    /// Delivers how the call ended: the reply (`OK`), the error (`ERROR`), or `None` for `CANCELLED`.
    pub(crate) fn settle(self, outcome: Option<Result<Vec<u8>, pb::Error>>) {
        match outcome {
            Some(reply) => self.finish(reply),
            // Dropping fires CANCELLED.
            None => drop(self),
        }
    }

    /// Delivers the reply (`OK`) or the error (`ERROR`).
    pub(crate) fn finish(mut self, reply: Result<Vec<u8>, pb::Error>) {
        if let Some(t) = self.0.take() {
            match reply {
                Ok(bytes) => t.fire(TsyncStatus::Ok, &bytes),
                Err(e) => t.fire(TsyncStatus::Error, &e.encode_to_vec()),
            }
        }
    }
}

impl Callback for Completer {
    fn disarm(mut self) {
        self.0 = None;
    }
}

impl Drop for Completer {
    fn drop(&mut self) {
        if let Some(t) = self.0.take() {
            t.fire(TsyncStatus::Cancelled, &[]);
        }
    }
}

/// Fires a stream's item callbacks, then its last one.
#[derive(Debug)]
pub(crate) struct StreamSink(Option<Target>);

impl StreamSink {
    /// `None` when the host passed no callback.
    pub(crate) fn new(cb: TsyncCallback, ctx: *mut c_void) -> Option<Self> {
        cb.map(|cb| Self(Some(Target { cb, ctx })))
    }

    /// Delivers one item (`ITEM`).
    pub(crate) fn item(&mut self, bytes: &[u8]) {
        if let Some(t) = &self.0 {
            t.fire(TsyncStatus::Item, bytes);
        }
    }

    /// Ends the stream (`END`, or `ERROR` with the error).
    pub(crate) fn finish(mut self, end: Result<(), pb::Error>) {
        if let Some(t) = self.0.take() {
            match end {
                Ok(()) => t.fire(TsyncStatus::End, &[]),
                Err(e) => t.fire(TsyncStatus::Error, &e.encode_to_vec()),
            }
        }
    }
}

impl Callback for StreamSink {
    fn disarm(mut self) {
        self.0 = None;
    }
}

impl Drop for StreamSink {
    fn drop(&mut self) {
        if let Some(t) = self.0.take() {
            t.fire(TsyncStatus::Cancelled, &[]);
        }
    }
}
