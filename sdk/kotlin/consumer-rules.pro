# The JNI shim (crates/jni) binds NativeBridge's native methods by name and calls NativeCallback.onResult.
-keep class com.teispace.teisync.NativeBridge { native <methods>; }
-keep interface com.teispace.teisync.NativeCallback { void onResult(int, byte[]); }
-keep class * implements com.teispace.teisync.NativeCallback { void onResult(int, byte[]); }
