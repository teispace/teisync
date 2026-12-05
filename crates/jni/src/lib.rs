//! teisync's JNI shim (design §11.3): the `tsync_v1_*` C ABI as the native methods of the Kotlin SDK's
//! `com.teispace.teisync.NativeBridge` (`sdk/kotlin`).
//!
//! The shim adds no API of its own. Requests and replies stay `teisync.client.v1` protobuf bytes, carried as Java
//! `byte[]`; a handle is the engine pointer as a `long`; and every callback of a call or stream becomes one call to
//! `NativeCallback.onResult(int status, byte[] data)` on the Kotlin object the caller passed, from an engine thread
//! (attached to the JVM on first use and detached when it exits). The Kotlin layer turns those into suspend
//! functions and `Flow`s, and is responsible for never using a handle after `close`.
//!
//! JNI errors (such as running out of memory while copying bytes) are thrown into Kotlin as `RuntimeException`s;
//! nothing panics or unwinds into the JVM.

mod bridge;

use std::ffi::CStr;

use jni::errors::ThrowRuntimeExAndDefault;
use jni::objects::{JByteArray, JClass, JLongArray, JObject, JString};
use jni::refs::Global;
use jni::sys::{jint, jlong};
use jni::{Env, EnvUnowned, JValue, JavaVM, jni_sig, jni_str};
use teisync_capi::{TsyncHandle, TsyncStatus, tsync_v1_abi_version, tsync_v1_version};

use crate::bridge::Receiver;

/// A Kotlin `NativeCallback` and the VM to reach it from engine threads.
#[derive(Debug)]
struct JavaReceiver {
    vm: JavaVM,
    callback: Global<JObject<'static>>,
}

impl JavaReceiver {
    fn new(env: &Env<'_>, callback: &JObject<'_>) -> jni::errors::Result<Self> {
        if callback.is_null() {
            return Err(jni::errors::Error::NullPtr("callback"));
        }
        Ok(Self { vm: env.get_java_vm()?, callback: env.new_global_ref(callback)? })
    }
}

impl Receiver for JavaReceiver {
    fn receive(&self, status: TsyncStatus, bytes: &[u8]) {
        // Attaches the engine thread on first use; local references live in a frame popped on return. An exception
        // thrown by the callback is caught and dropped here: the Kotlin side never throws from `onResult`.
        let _ = self.vm.attach_current_thread(|env| -> jni::errors::Result<()> {
            let data = env.byte_array_from_slice(bytes)?;
            env.call_method(
                &self.callback,
                jni_str!("onResult"),
                jni_sig!("(I[B)V"),
                &[JValue::Int(status as jint), JValue::Object(&data)],
            )?;
            Ok(())
        });
    }
}

/// The engine pointer behind a Kotlin handle.
fn handle(h: jlong) -> *mut TsyncHandle {
    std::ptr::with_exposed_provenance_mut(h as usize)
}

/// `NativeBridge.version(): String`: the engine library's version.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_teispace_teisync_NativeBridge_version<'l>(
    mut env: EnvUnowned<'l>,
    _class: JClass<'l>,
) -> JString<'l> {
    env.with_env(|env| -> jni::errors::Result<_> {
        // SAFETY: tsync_v1_version returns a static NUL-terminated string.
        let v = unsafe { CStr::from_ptr(tsync_v1_version()) };
        JString::from_str(env, v.to_string_lossy())
    })
    .resolve::<ThrowRuntimeExAndDefault>()
}

/// `NativeBridge.abiVersion(): Int`: the C ABI version the library was built with.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_teispace_teisync_NativeBridge_abiVersion<'l>(
    _env: EnvUnowned<'l>,
    _class: JClass<'l>,
) -> jint {
    tsync_v1_abi_version() as jint
}

/// `NativeBridge.open(request: ByteArray, handleOut: LongArray): ByteArray`: opens an engine from an encoded
/// `OpenRequest`. On success `handleOut[0]` is the handle and the reply an `OpenReply`; on failure `handleOut[0]`
/// is 0 and the reply an `Error`.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_teispace_teisync_NativeBridge_open<'l>(
    mut env: EnvUnowned<'l>,
    _class: JClass<'l>,
    request: JByteArray<'l>,
    handle_out: JLongArray<'l>,
) -> JByteArray<'l> {
    env.with_env(|env| -> jni::errors::Result<_> {
        let req = env.convert_byte_array(&request)?;
        let (h, reply) = bridge::open(&req);
        let reply = env.byte_array_from_slice(&reply)?;
        let raw = h.expose_provenance() as jlong;
        if let Err(e) = handle_out.set_region(env, 0, &[raw]) {
            // SAFETY: `h` is null or the handle just opened, which nothing else has seen.
            unsafe { bridge::close(h) };
            return Err(e);
        }
        Ok(reply)
    })
    .resolve::<ThrowRuntimeExAndDefault>()
}

/// `NativeBridge.call(handle, method, request, callback): Long`: starts a unary call; the call id, or 0 when it
/// could not start (then `callback` is never called).
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_teispace_teisync_NativeBridge_call<'l>(
    mut env: EnvUnowned<'l>,
    _class: JClass<'l>,
    h: jlong,
    method: jint,
    request: JByteArray<'l>,
    callback: JObject<'l>,
) -> jlong {
    env.with_env(|env| -> jni::errors::Result<_> {
        let req = env.convert_byte_array(&request)?;
        let receiver = JavaReceiver::new(env, &callback)?;
        // SAFETY: the Kotlin client passes only live handles (it holds a read lock that `close` waits for).
        Ok(unsafe { bridge::call(handle(h), method as u32, &req, receiver) } as jlong)
    })
    .resolve::<ThrowRuntimeExAndDefault>()
}

/// `NativeBridge.streamOpen(handle, method, request, callback): Long`: opens a stream; the stream id, or 0 when it
/// could not open (then `callback` is never called).
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_teispace_teisync_NativeBridge_streamOpen<'l>(
    mut env: EnvUnowned<'l>,
    _class: JClass<'l>,
    h: jlong,
    method: jint,
    request: JByteArray<'l>,
    callback: JObject<'l>,
) -> jlong {
    env.with_env(|env| -> jni::errors::Result<_> {
        let req = env.convert_byte_array(&request)?;
        let receiver = JavaReceiver::new(env, &callback)?;
        // SAFETY: as in `call`.
        Ok(unsafe { bridge::stream_open(handle(h), method as u32, &req, receiver) } as jlong)
    })
    .resolve::<ThrowRuntimeExAndDefault>()
}

/// `NativeBridge.streamCredit(handle, stream, n)`: lets a stream deliver `n` more items.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_teispace_teisync_NativeBridge_streamCredit<'l>(
    _env: EnvUnowned<'l>,
    _class: JClass<'l>,
    h: jlong,
    stream: jlong,
    n: jint,
) {
    // SAFETY: as in `call`.
    unsafe { bridge::credit(handle(h), stream as u64, n.max(0) as u32) };
}

/// `NativeBridge.cancel(handle, id)`: cancels a call or stream.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_teispace_teisync_NativeBridge_cancel<'l>(
    _env: EnvUnowned<'l>,
    _class: JClass<'l>,
    h: jlong,
    id: jlong,
) {
    // SAFETY: as in `call`.
    unsafe { bridge::cancel(handle(h), id as u64) };
}

/// `NativeBridge.close(handle)`: closes an engine; calls and streams in flight end `CANCELLED`.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_teispace_teisync_NativeBridge_close<'l>(
    _env: EnvUnowned<'l>,
    _class: JClass<'l>,
    h: jlong,
) {
    // SAFETY: the Kotlin client calls this once per handle, after every other use (it holds the write lock).
    unsafe { bridge::close(handle(h)) };
}
