// Teisync for Kotlin: an Android library (com.teispace.teisync) over the teisync engine.
//
// The engine is libteisync_jni.so (crates/jni, which links crates/capi). scripts/build-android.sh builds it for
// arm64-v8a and x86_64 into src/main/jniLibs with cargo-ndk. The protobuf-kotlin-lite code for the client API is
// committed (scripts/gen.sh).
//
// `./gradlew test` runs the JVM unit tests against the real engine: the `cargoBuildHost` task builds the shim for
// this machine (target/debug/libteisync_jni.{dylib,so}) and the tests load it through JNI. Pass
// -Pteisync.hostLibrary=/path/to/lib to use a library built elsewhere (the cargo build is then skipped).
import org.gradle.internal.os.OperatingSystem

plugins {
    alias(libs.plugins.android.library)
}

val repoRoot: File = rootDir.resolve("../..").canonicalFile
val hostLibraryProperty = providers.gradleProperty("teisync.hostLibrary")
val hostLibrary: File = hostLibraryProperty.map { File(it) }.getOrElse(
    repoRoot.resolve(
        "target/debug/" + when {
            OperatingSystem.current().isMacOsX -> "libteisync_jni.dylib"
            OperatingSystem.current().isWindows -> "teisync_jni.dll"
            else -> "libteisync_jni.so"
        },
    ),
)

android {
    namespace = "com.teispace.teisync"
    compileSdk = 36

    defaultConfig {
        minSdk = 24
        consumerProguardFiles("consumer-rules.pro")
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    testOptions {
        unitTests.all {
            it.systemProperty("teisync.library.path", hostLibrary.absolutePath)
            it.inputs.file(hostLibrary).withPropertyName("hostLibrary").optional()
        }
    }
}

kotlin {
    explicitApi()
}

dependencies {
    api(libs.coroutines.core)
    api(libs.protobuf.kotlin.lite)
    testImplementation(libs.junit)
    testImplementation(libs.coroutines.test)
}

// Builds the JNI shim for this machine, for the JVM unit tests.
val cargoBuildHost = tasks.register<Exec>("cargoBuildHost") {
    description = "Builds libteisync_jni for this machine (target/debug) for the JVM unit tests."
    workingDir = repoRoot
    commandLine("cargo", "build", "-p", "teisync-jni", "--lib")
    onlyIf { !hostLibraryProperty.isPresent }
}

tasks.withType<Test>().configureEach {
    dependsOn(cargoBuildHost)
    testLogging {
        events("passed", "skipped", "failed")
        exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
    }
}
