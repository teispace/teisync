//! The C ABI side of the shim, free of JNI: calls and streams whose callbacks go to a [`Receiver`].
//!
//! Each call or stream boxes its receiver and hands the box to the C ABI as the callback context. The C ABI fires
//! the callback once per stream item and exactly once with a last status (`OK`, `ERROR`, `CANCELLED` or `END`);
//! the box is freed after that last callback, or right away when the call or stream could not start (id 0, after
//! which the C ABI never fires the callback).

use std::ffi::c_void;
use std::panic::{AssertUnwindSafe, catch_unwind};

use teisync_capi::{
    TsyncBytes, TsyncHandle, TsyncStatus, tsync_v1_call, tsync_v1_cancel, tsync_v1_close, tsync_v1_free_bytes,
    tsync_v1_open, tsync_v1_stream_credit, tsync_v1_stream_open,
};

/// Where a call's or stream's callbacks go. Called from engine threads.
pub(crate) trait Receiver: Send + 'static {
    /// One callback: the status and the bytes (empty when there are none).
    fn receive(&self, status: TsyncStatus, bytes: &[u8]);
}

/// The C callback for a receiver of type `R`; `ctx` is a `Box<R>` leaked by [`call`] or [`stream_open`].
unsafe extern "C" fn trampoline<R: Receiver>(ctx: *mut c_void, status: TsyncStatus, data: *const u8, len: usize) {
    if ctx.is_null() {
        return;
    }
    let receiver = ctx.cast::<R>();
    let bytes: &[u8] = if data.is_null() || len == 0 {
        &[]
    } else {
        // SAFETY: the C ABI passes `len` readable bytes at `data`, valid for the duration of this callback.
        unsafe { std::slice::from_raw_parts(data, len) }
    };
    // Every status but ITEM is the last callback of a call or stream (calls never get ITEM).
    let last = status != TsyncStatus::Item;
    // Nothing may unwind into the engine's threads.
    let _ = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: `receiver` is the live box leaked by `call` or `stream_open`; it is freed only below, after the
        // last callback, and the C ABI fires callbacks for one id one at a time.
        unsafe { &*receiver }.receive(status, bytes);
    }));
    if last {
        // SAFETY: this is the last callback for this context, so nothing uses the box after this.
        let _ = catch_unwind(AssertUnwindSafe(|| drop(unsafe { Box::from_raw(receiver) })));
    }
}

/// Opens an engine from an encoded `OpenRequest`: the handle (null on failure) and the reply bytes (an `OpenReply`
/// on success, an `Error` on failure).
pub(crate) fn open(req: &[u8]) -> (*mut TsyncHandle, Vec<u8>) {
    let mut handle = std::ptr::null_mut();
    let mut reply = TsyncBytes { data: std::ptr::null_mut(), len: 0, cap: 0 };
    // SAFETY: `req` is a live slice; `handle` and `reply` are valid places to write to.
    let status = unsafe { tsync_v1_open(req.as_ptr(), req.len(), &raw mut handle, &raw mut reply) };
    let bytes = if reply.data.is_null() || reply.len == 0 {
        Vec::new()
    } else {
        // SAFETY: the library filled `reply` with `len` readable bytes, freed just below.
        unsafe { std::slice::from_raw_parts(reply.data, reply.len) }.to_vec()
    };
    // SAFETY: `reply` was filled by this library and is freed once.
    unsafe { tsync_v1_free_bytes(&raw mut reply) };
    if status != TsyncStatus::Ok {
        handle = std::ptr::null_mut();
    }
    (handle, bytes)
}

/// Starts a unary call. Returns its id, or 0 when it could not start (then `receiver` is dropped unused).
///
/// # Safety
/// `handle` must be null or a live handle from [`open`].
pub(crate) unsafe fn call<R: Receiver>(handle: *const TsyncHandle, method: u32, req: &[u8], receiver: R) -> u64 {
    let ctx = Box::into_raw(Box::new(receiver));
    // SAFETY: caller contract on `handle`; `req` is a live slice the C ABI copies; `ctx` is a leaked `Box<R>`
    // matching `trampoline::<R>`, which frees it after the last callback.
    let id = unsafe { tsync_v1_call(handle, method, req.as_ptr(), req.len(), Some(trampoline::<R>), ctx.cast()) };
    if id == 0 {
        // SAFETY: the call didn't start, so the callback never fires and the box is still ours.
        drop(unsafe { Box::from_raw(ctx) });
    }
    id
}

/// Opens a stream. Returns its id, or 0 when it could not open (then `receiver` is dropped unused).
///
/// # Safety
/// `handle` must be null or a live handle from [`open`].
pub(crate) unsafe fn stream_open<R: Receiver>(handle: *const TsyncHandle, method: u32, req: &[u8], receiver: R) -> u64 {
    let ctx = Box::into_raw(Box::new(receiver));
    // SAFETY: as in `call`.
    let id =
        unsafe { tsync_v1_stream_open(handle, method, req.as_ptr(), req.len(), Some(trampoline::<R>), ctx.cast()) };
    if id == 0 {
        // SAFETY: the stream didn't open, so the callback never fires and the box is still ours.
        drop(unsafe { Box::from_raw(ctx) });
    }
    id
}

/// Grants stream `stream` `n` more items.
///
/// # Safety
/// `handle` must be null or a live handle from [`open`].
pub(crate) unsafe fn credit(handle: *const TsyncHandle, stream: u64, n: u32) {
    // SAFETY: caller contract on `handle`.
    unsafe { tsync_v1_stream_credit(handle, stream, n) };
}

/// Cancels a call or stream.
///
/// # Safety
/// `handle` must be null or a live handle from [`open`].
pub(crate) unsafe fn cancel(handle: *const TsyncHandle, id: u64) {
    // SAFETY: caller contract on `handle`.
    unsafe { tsync_v1_cancel(handle, id) };
}

/// Closes an engine.
///
/// # Safety
/// `handle` must be null or a live handle from [`open`], and this must be its last use.
pub(crate) unsafe fn close(handle: *mut TsyncHandle) {
    // SAFETY: caller contract on `handle`.
    unsafe { tsync_v1_close(handle) };
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::undocumented_unsafe_blocks)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc::{self, Receiver as Rx, Sender};
    use std::time::Duration;

    use prost::Message;
    use teisync_client_proto::ValueMsg;
    use teisync_client_proto::pb::{self, ErrorCode, Method, write_op};
    use teisync_proto::pb::value_msg;

    use super::*;

    const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
"#;
    const WAIT: Duration = Duration::from_secs(10);

    type Event = (TsyncStatus, Vec<u8>);

    /// Sends every callback to the test thread and counts its own drops, so tests see each box freed once.
    struct Probe {
        tx: Sender<Event>,
        drops: Arc<AtomicUsize>,
    }

    impl Receiver for Probe {
        fn receive(&self, status: TsyncStatus, bytes: &[u8]) {
            let _ = self.tx.send((status, bytes.to_vec()));
        }
    }

    impl Drop for Probe {
        fn drop(&mut self) {
            self.drops.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn probe() -> (Probe, Rx<Event>, Arc<AtomicUsize>) {
        let (tx, rx) = mpsc::channel();
        let drops = Arc::new(AtomicUsize::new(0));
        (Probe { tx, drops: drops.clone() }, rx, drops)
    }

    /// Waits until the receiver box has been freed (after the last callback returns).
    fn freed(drops: &AtomicUsize) {
        for _ in 0..1000 {
            if drops.load(Ordering::SeqCst) == 1 {
                return;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        panic!("the receiver was dropped {} times, expected once", drops.load(Ordering::SeqCst));
    }

    struct Engine(*mut TsyncHandle);

    impl Engine {
        fn open() -> Self {
            let req = pb::OpenRequest { schema: SCHEMA.into(), ..Default::default() }.encode_to_vec();
            let (handle, reply) = super::open(&req);
            assert!(!handle.is_null());
            assert_eq!(pb::OpenReply::decode(reply.as_slice()).unwrap().device_id.len(), 16);
            Self(handle)
        }
    }

    impl Drop for Engine {
        fn drop(&mut self) {
            unsafe { close(self.0) };
        }
    }

    fn create(body: &str) -> Vec<u8> {
        let op = write_op::Create {
            collection: "note".into(),
            id: Vec::new(),
            fields: [("body".to_string(), ValueMsg { kind: Some(value_msg::Kind::TextValue(body.into())) })].into(),
        };
        pb::WriteRequest {
            space: vec![7; 16],
            ops: vec![pb::WriteOp { op: Some(write_op::Op::Create(op)) }],
            mutation: None,
        }
        .encode_to_vec()
    }

    #[test]
    fn open_failure_returns_an_error() {
        let req = pb::OpenRequest { schema: "not = [valid".into(), ..Default::default() }.encode_to_vec();
        let (handle, reply) = super::open(&req);
        assert!(handle.is_null());
        assert_eq!(pb::Error::decode(reply.as_slice()).unwrap().code(), ErrorCode::Invalid);
    }

    #[test]
    fn a_call_replies_once_and_frees_its_receiver() {
        let engine = Engine::open();
        let (p, rx, drops) = probe();
        let id = unsafe { call(engine.0, Method::Write as u32, &create("hi"), p) };
        assert_ne!(id, 0);
        let (status, bytes) = rx.recv_timeout(WAIT).unwrap();
        assert_eq!(status, TsyncStatus::Ok);
        assert_eq!(pb::WriteReply::decode(bytes.as_slice()).unwrap().created.len(), 1);
        freed(&drops);
        assert!(rx.try_recv().is_err(), "exactly one callback");
    }

    #[test]
    fn a_failed_call_carries_the_error() {
        let engine = Engine::open();
        let (p, rx, drops) = probe();
        let req = pb::ListRequest { space: vec![1; 16], collection: "missing".into(), trash: false }.encode_to_vec();
        let id = unsafe { call(engine.0, Method::List as u32, &req, p) };
        assert_ne!(id, 0);
        let (status, bytes) = rx.recv_timeout(WAIT).unwrap();
        assert_eq!(status, TsyncStatus::Error);
        assert_eq!(pb::Error::decode(bytes.as_slice()).unwrap().code(), ErrorCode::NotFound);
        freed(&drops);
    }

    #[test]
    fn a_call_that_cannot_start_drops_its_receiver_at_once() {
        let (p, rx, drops) = probe();
        let id = unsafe { call(std::ptr::null(), Method::Start as u32, &[], p) };
        assert_eq!(id, 0);
        assert_eq!(drops.load(Ordering::SeqCst), 1);
        assert!(rx.try_recv().is_err());

        let (p, _rx, drops) = probe();
        assert_eq!(unsafe { stream_open(std::ptr::null(), Method::Status as u32, &[], p) }, 0);
        assert_eq!(drops.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn streams_deliver_one_item_per_credit_and_end_cancelled() {
        let engine = Engine::open();
        let (p, rx, drops) = probe();
        let id = unsafe { stream_open(engine.0, Method::Changes as u32, &[], p) };
        assert_ne!(id, 0);

        // No credit, no item.
        let (w, wrx, _) = probe();
        unsafe { call(engine.0, Method::Write as u32, &create("one"), w) };
        assert_eq!(wrx.recv_timeout(WAIT).unwrap().0, TsyncStatus::Ok);
        assert!(rx.recv_timeout(Duration::from_millis(200)).is_err());

        unsafe { credit(engine.0, id, 1) };
        let (status, bytes) = rx.recv_timeout(WAIT).unwrap();
        assert_eq!(status, TsyncStatus::Item);
        let item = pb::ChangesItem::decode(bytes.as_slice()).unwrap();
        assert_eq!(item.records[0].collection, "note");
        assert_eq!(drops.load(Ordering::SeqCst), 0, "items keep the receiver alive");

        unsafe { cancel(engine.0, id) };
        assert_eq!(rx.recv_timeout(WAIT).unwrap().0, TsyncStatus::Cancelled);
        freed(&drops);
    }

    #[test]
    fn closing_the_engine_cancels_its_streams() {
        let engine = Engine::open();
        let (p, rx, drops) = probe();
        let id = unsafe { stream_open(engine.0, Method::Status as u32, &[], p) };
        unsafe { credit(engine.0, id, 1) };
        let (status, bytes) = rx.recv_timeout(WAIT).unwrap();
        assert_eq!(status, TsyncStatus::Item);
        assert_eq!(pb::StatusItem::decode(bytes.as_slice()).unwrap().status(), pb::SyncStatus::Stopped);
        drop(engine);
        assert_eq!(rx.recv_timeout(WAIT).unwrap().0, TsyncStatus::Cancelled);
        freed(&drops);
    }

    #[test]
    fn a_panicking_receiver_is_contained() {
        struct Boom(Arc<AtomicUsize>);
        impl Receiver for Boom {
            fn receive(&self, _: TsyncStatus, _: &[u8]) {
                panic!("receiver panicked");
            }
        }
        impl Drop for Boom {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
        let engine = Engine::open();
        let drops = Arc::new(AtomicUsize::new(0));
        let id = unsafe { call(engine.0, Method::Start as u32, &[], Boom(drops.clone())) };
        assert_ne!(id, 0);
        freed(&drops);
        // The engine still answers.
        let (p, rx, _) = probe();
        unsafe { call(engine.0, Method::Stop as u32, &[], p) };
        assert_eq!(rx.recv_timeout(WAIT).unwrap().0, TsyncStatus::Ok);
    }
}
