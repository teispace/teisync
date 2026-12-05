//! teisync's C ABI (design §11.1): one local RPC boundary for every language SDK.
//!
//! A handful of `tsync_v1_*` functions carry `teisync.client.v1` protobuf messages (`teisync-client-proto`):
//!
//! - [`tsync_v1_open`] opens an engine (a database, a sync task and a multi-thread Tokio runtime of its own) and
//!   returns an opaque handle; [`tsync_v1_close`] shuts it down.
//! - [`tsync_v1_call`] runs a unary method; its callback fires **exactly once**, on an engine thread, with `OK`
//!   and the reply, `ERROR` and a `client.v1.Error`, or `CANCELLED`.
//! - [`tsync_v1_stream_open`] opens a stream; items arrive one callback each (`ITEM`) while the host grants
//!   credit with [`tsync_v1_stream_credit`], and the last callback is `END`, `ERROR` or `CANCELLED`.
//! - [`tsync_v1_cancel`] cancels a call or stream.
//!
//! **Rules:** every entry point catches panics; nothing unwinds into the host. Callback bytes belong to the
//! library and are valid only during the callback (copy them). Bytes returned through a [`TsyncBytes`] are freed
//! with [`tsync_v1_free_bytes`]. Callbacks never fire inside the call that registered them. Every function is
//! thread-safe, except that `tsync_v1_close` must be the last use of a handle. Symbols carry the ABI version
//! (`v1`); [`tsync_v1_abi_version`] changes only if a C signature does, never when the API grows (the protos do).
//!
//! `include/teisync.h` is generated from this file with cbindgen (`cbindgen.toml`) and committed.

mod convert;
mod engine;
mod methods;
mod sink;

use std::ffi::{c_char, c_void};
use std::panic::{AssertUnwindSafe, catch_unwind};

use prost::Message;
use teisync_client_proto::pb;
use teisync_foundation::ErrorKind;

use crate::engine::Engine;
use crate::sink::{Callback, Completer, StreamSink};

/// The C ABI version. It changes only when a `tsync_*` signature or struct layout changes.
pub const TSYNC_ABI_VERSION: u32 = 1;

/// How a call, a stream item or an open ended. Hosts must treat values they don't know like `UNKNOWN`.
#[repr(i32)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TsyncStatus {
    /// A value this host doesn't know (from a newer library).
    Unknown = -1,
    /// Success; the bytes are the reply message.
    Ok = 0,
    /// Failure; the bytes are a `teisync.client.v1.Error`.
    Error = 1,
    /// Cancelled by `tsync_v1_cancel` or `tsync_v1_close`; no bytes. Last callback of a call or stream.
    Cancelled = 2,
    /// One stream item; the bytes are the stream's item message.
    Item = 3,
    /// The stream ended normally; no bytes. Last callback of a stream.
    End = 4,
}

/// A host callback: `ctx` as given, the status, and bytes owned by the library (valid only during the call; may be
/// null when `len` is 0). Called from engine threads; `ctx` must be usable from any thread.
pub type TsyncCallback =
    Option<unsafe extern "C" fn(ctx: *mut c_void, status: TsyncStatus, data: *const u8, len: usize)>;

/// Bytes the library allocated and the host frees with [`tsync_v1_free_bytes`].
#[repr(C)]
#[derive(Debug)]
pub struct TsyncBytes {
    /// The bytes (null when empty).
    pub data: *mut u8,
    /// How many.
    pub len: usize,
    /// The allocation's capacity (for the library; don't change it).
    pub cap: usize,
}

impl TsyncBytes {
    fn from_vec(v: Vec<u8>) -> Self {
        if v.capacity() == 0 {
            return Self { data: std::ptr::null_mut(), len: 0, cap: 0 };
        }
        let mut v = std::mem::ManuallyDrop::new(v);
        Self { data: v.as_mut_ptr(), len: v.len(), cap: v.capacity() }
    }
}

/// An open engine. Opaque to the host.
#[derive(Debug)]
pub struct TsyncHandle {
    engine: Engine,
}

/// Runs `f`, turning a panic into `fallback`.
fn guard<T>(fallback: T, f: impl FnOnce() -> T) -> T {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(fallback)
}

/// Starts call or stream `id`: `f` takes the callback out of its slot when it hands it to the engine. Returns `id`
/// once the engine holds the callback (it then fires exactly once, even if `f` panicked afterwards), or 0 when it
/// never got it, in which case the callback is let go unfired: the header promises a host that frees its context
/// on 0 that nothing calls back.
fn start<T: Callback>(id: u64, callback: T, f: impl FnOnce(u64, &mut Option<T>)) -> u64 {
    let mut slot = Some(callback);
    guard((), || f(id, &mut slot));
    match slot {
        Some(unused) => {
            unused.disarm();
            0
        }
        None => id,
    }
}

/// The bytes at `ptr`, or `None` when `ptr` is null and `len` isn't 0.
///
/// # Safety
/// `ptr` must be null or point to `len` readable bytes that stay valid for `'a`.
unsafe fn slice<'a>(ptr: *const u8, len: usize) -> Option<&'a [u8]> {
    if len == 0 {
        Some(&[])
    } else if ptr.is_null() {
        None
    } else {
        // SAFETY: the caller guarantees `len` readable bytes at the non-null `ptr`.
        Some(unsafe { std::slice::from_raw_parts(ptr, len) })
    }
}

/// The library version, such as `0.1.0` (a static, NUL-terminated string; never free it).
#[unsafe(no_mangle)]
pub extern "C" fn tsync_v1_version() -> *const c_char {
    concat!(env!("CARGO_PKG_VERSION"), "\0").as_ptr().cast()
}

/// The C ABI version ([`TSYNC_ABI_VERSION`]); SDKs check it when they load the library.
#[unsafe(no_mangle)]
pub extern "C" fn tsync_v1_abi_version() -> u32 {
    TSYNC_ABI_VERSION
}

/// Opens an engine from an encoded `teisync.client.v1.OpenRequest`.
///
/// On `OK`, `*out` holds the new handle and `*reply` (if not null) an `OpenReply`; on `ERROR`, `*out` is null and
/// `*reply` (if not null) an `Error`. Free `*reply` with [`tsync_v1_free_bytes`].
///
/// # Safety
/// `req` must point to `len` readable bytes (or be null when `len` is 0); `out` must be a valid pointer to write a
/// handle to; `reply` must be null or a valid pointer to write a [`TsyncBytes`] to.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tsync_v1_open(
    req: *const u8,
    len: usize,
    out: *mut *mut TsyncHandle,
    reply: *mut TsyncBytes,
) -> TsyncStatus {
    if out.is_null() {
        return TsyncStatus::Error;
    }
    // SAFETY: `out` is non-null and valid for writes (caller contract).
    unsafe { out.write(std::ptr::null_mut()) };
    // SAFETY: caller contract on `req` and `len`.
    let req = unsafe { slice(req, len) };
    let result = guard(Err(pb::Error::new(ErrorKind::Internal, "the engine panicked while opening")), || {
        let req = req.ok_or_else(|| pb::Error::new(ErrorKind::Invalid, "request is null"))?;
        Engine::open(req)
    });
    let (status, bytes) = match result {
        Ok((engine, open)) => {
            let handle = Box::into_raw(Box::new(TsyncHandle { engine }));
            // SAFETY: `out` is non-null and valid for writes (caller contract).
            unsafe { out.write(handle) };
            (TsyncStatus::Ok, open.encode_to_vec())
        }
        Err(e) => (TsyncStatus::Error, e.encode_to_vec()),
    };
    if !reply.is_null() {
        // SAFETY: `reply` is non-null and valid for writes (caller contract).
        unsafe { reply.write(TsyncBytes::from_vec(bytes)) };
    }
    status
}

/// Starts a unary call: `method` is a `teisync.client.v1.Method` and `req` its encoded request. Returns the call
/// id (for [`tsync_v1_cancel`]), or 0 when the call couldn't start (null handle, callback or request), in which
/// case `cb` never fires. Otherwise `cb` fires exactly once, on an engine thread.
///
/// # Safety
/// `handle` must be null or a live handle from [`tsync_v1_open`]; `req` must point to `len` readable bytes (or be
/// null when `len` is 0); the bytes are copied before this returns. `cb` and `ctx` must be callable from any thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tsync_v1_call(
    handle: *const TsyncHandle,
    method: u32,
    req: *const u8,
    len: usize,
    cb: TsyncCallback,
    ctx: *mut c_void,
) -> u64 {
    // SAFETY: caller contract: null or a live handle.
    let Some(h) = (unsafe { handle.as_ref() }) else { return 0 };
    // SAFETY: caller contract on `req` and `len`.
    let Some(req) = (unsafe { slice(req, len) }) else { return 0 };
    let Some(done) = Completer::new(cb, ctx) else { return 0 };
    start(h.engine.id(), done, |id, done| h.engine.call(id, method, req.to_vec(), done))
}

/// Opens a stream (`METHOD_STATUS`, `METHOD_CHANGES`, `METHOD_EPHEMERAL`). Returns the stream id, or 0 when it
/// couldn't open (then `cb` never fires). No item is delivered until the host grants credit with
/// [`tsync_v1_stream_credit`].
///
/// # Safety
/// As [`tsync_v1_call`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tsync_v1_stream_open(
    handle: *const TsyncHandle,
    method: u32,
    req: *const u8,
    len: usize,
    cb: TsyncCallback,
    ctx: *mut c_void,
) -> u64 {
    // SAFETY: caller contract: null or a live handle.
    let Some(h) = (unsafe { handle.as_ref() }) else { return 0 };
    // SAFETY: caller contract on `req` and `len`.
    let Some(req) = (unsafe { slice(req, len) }) else { return 0 };
    let Some(sink) = StreamSink::new(cb, ctx) else { return 0 };
    start(h.engine.id(), sink, |id, sink| h.engine.stream(id, method, req, sink))
}

/// Lets stream `stream` deliver `n` more items (credit-based backpressure). Unknown or finished ids are ignored.
///
/// # Safety
/// `handle` must be null or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tsync_v1_stream_credit(handle: *const TsyncHandle, stream: u64, n: u32) {
    // SAFETY: caller contract: null or a live handle.
    if let Some(h) = unsafe { handle.as_ref() } {
        guard((), || h.engine.credit(stream, n));
    }
}

/// Cancels a call or stream. Its callback fires with `CANCELLED` unless it has already finished. Unknown or
/// finished ids are ignored.
///
/// # Safety
/// `handle` must be null or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tsync_v1_cancel(handle: *const TsyncHandle, id: u64) {
    // SAFETY: caller contract: null or a live handle.
    if let Some(h) = unsafe { handle.as_ref() } {
        guard((), || h.engine.cancel(id));
    }
}

/// Closes an engine: cancels calls and streams in flight (their callbacks fire `CANCELLED`), stops syncing, waits
/// briefly for the engine's threads and frees the handle. Null is a no-op.
///
/// # Safety
/// `handle` must be null or a live handle, and no other thread may use it during or after this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tsync_v1_close(handle: *mut TsyncHandle) {
    if handle.is_null() {
        return;
    }
    // SAFETY: a live handle came from `Box::into_raw` in `tsync_v1_open`, and the caller gives up its last use.
    let h = unsafe { Box::from_raw(handle) };
    guard((), move || h.engine.close());
}

/// Frees bytes the library returned and zeroes the struct, so freeing twice is a no-op. Null is a no-op.
///
/// # Safety
/// `bytes` must be null or point to a [`TsyncBytes`] filled by this library (or zeroed).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tsync_v1_free_bytes(bytes: *mut TsyncBytes) {
    // SAFETY: caller contract: null or a valid TsyncBytes.
    let Some(b) = (unsafe { bytes.as_mut() }) else { return };
    if !b.data.is_null() {
        let (data, len, cap) = (b.data, b.len, b.cap);
        // SAFETY: `data`, `len` and `cap` came from a `Vec<u8>` leaked by `TsyncBytes::from_vec` and not yet freed.
        guard((), || drop(unsafe { Vec::from_raw_parts(data, len, cap) }));
    }
    *b = TsyncBytes { data: std::ptr::null_mut(), len: 0, cap: 0 };
}

#[cfg(test)]
#[allow(clippy::panic, clippy::undocumented_unsafe_blocks)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    unsafe extern "C" fn count(ctx: *mut c_void, _: TsyncStatus, _: *const u8, _: usize) {
        unsafe { &*ctx.cast::<AtomicUsize>() }.fetch_add(1, Ordering::SeqCst);
    }

    fn completer(fired: &AtomicUsize) -> Completer {
        let ctx = std::ptr::from_ref(fired).cast_mut().cast();
        Completer::new(Some(count), ctx).unwrap_or_else(|| panic!("a callback"))
    }

    #[test]
    fn a_panic_before_the_engine_takes_the_callback_returns_0_and_never_fires() {
        let fired = AtomicUsize::new(0);
        let id = start(7, completer(&fired), |_, _: &mut Option<Completer>| panic!("before"));
        assert_eq!(id, 0);
        assert_eq!(fired.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn a_panic_after_the_engine_took_the_callback_returns_the_id_and_fires_once() {
        let fired = AtomicUsize::new(0);
        let id = start(7, completer(&fired), |_, slot| {
            let _held = slot.take();
            panic!("after");
        });
        assert_eq!(id, 7, "the callback fired, so the call must not report 0");
        assert_eq!(fired.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_callback_the_engine_never_took_is_not_fired() {
        let fired = AtomicUsize::new(0);
        assert_eq!(start(7, completer(&fired), |_, _| {}), 0);
        let mut kept = None;
        assert_eq!(start(8, completer(&fired), |_, slot| kept = slot.take()), 8);
        assert_eq!(fired.load(Ordering::SeqCst), 0);
        drop(kept);
        assert_eq!(fired.load(Ordering::SeqCst), 1, "dropped unfinished: CANCELLED");
    }
}
