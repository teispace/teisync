// Teisync for Kotlin: an Android library (com.teispace.teisync) over the teisync engine.
//
// The engine is libteisync_jni.so (crates/jni, which links crates/capi). scripts/build-android.sh builds it for
// arm64-v8a and x86_64 into src/main/jniLibs with cargo-ndk. The protobuf-kotlin-lite code for the client API is
// committed (scripts/gen.sh).
//
// `./gradlew test` runs the JVM unit tests against the real engine: the `cargoBuildHost` task builds the shim for
// this machine (target/debug/libteisync_jni.{dylib,so}) and the tests load it through JNI. Like the Android
// libraries, it links SQLite3 Multiple Ciphers (teisync-sqlite-sys's `cipher` feature), so `storeKey` works. Pass
// -Pteisync.hostLibrary=/path/to/lib to use a library built elsewhere (the cargo build is then skipped).
//
// Releases: scripts/release.sh builds the Android libraries and publishes the AAR, its sources, javadoc and POM as
// com.teispace:teisync:<version> into a Maven repository under build/ (nothing leaves the machine). The version is
// -Pteisync.version, else the workspace version in Cargo.toml.
import org.gradle.internal.os.OperatingSystem

plugins {
    alias(libs.plugins.android.library)
    `maven-publish`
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

// The SDK's version: -Pteisync.version, else the workspace version in Cargo.toml (one version for every SDK).
val sdkVersion: String = providers.gradleProperty("teisync.version").orElse(
    providers.fileContents(rootProject.layout.projectDirectory.file("../../Cargo.toml")).asText.map { toml ->
        Regex("""(?ms)^\[workspace\.package].*?^version = "([^"]+)"""").find(toml)?.groupValues?.get(1)
            ?: error("no [workspace.package] version in Cargo.toml")
    },
).get()
group = "com.teispace"
version = sdkVersion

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
    publishing {
        singleVariant("release") {
            withSourcesJar()
            withJavadocJar()
        }
    }
    testOptions {
        // Robolectric (the WorkManager scheduling tests) reads the merged manifest and resources.
        unitTests.isIncludeAndroidResources = true
        unitTests.all {
            it.systemProperty("teisync.library.path", hostLibrary.absolutePath)
            it.inputs.file(hostLibrary).withPropertyName("hostLibrary").optional()
            // Where Robolectric fetches its Android jar from; CI sets a mirror (#403).
            System.getenv("ROBOLECTRIC_REPO_URL")?.let { url ->
                it.systemProperty("robolectric.dependency.repo.url", url)
                it.systemProperty("robolectric.dependency.repo.id", "mirror")
            }
        }
    }
}

kotlin {
    explicitApi()
}

dependencies {
    api(libs.coroutines.core)
    api(libs.protobuf.kotlin.lite)
    // Background transfers (BackgroundTransfers.kt): TransferWorker and its scheduling.
    api(libs.work.runtime)
    testImplementation(libs.junit)
    testImplementation(libs.coroutines.test)
    testImplementation(libs.work.testing)
    testImplementation(libs.robolectric)
    testImplementation(libs.androidx.test.core)
    testImplementation(libs.mockwebserver)
}

// Builds the JNI shim for this machine, for the JVM unit tests.
val cargoBuildHost = tasks.register<Exec>("cargoBuildHost") {
    description = "Builds libteisync_jni for this machine (target/debug) for the JVM unit tests."
    workingDir = repoRoot
    commandLine(
        "cargo", "build", "-p", "teisync-jni", "-p", "teisync-sqlite-sys", "--features", "teisync-sqlite-sys/cipher",
        "--lib",
    )
    onlyIf { !hostLibraryProperty.isPresent }
}

tasks.withType<Test>().configureEach {
    dependsOn(cargoBuildHost)
    testLogging {
        events("passed", "skipped", "failed")
        exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
    }
}

// The release AAR must carry the engine for every ABI it ships; an AAR without them would fail only at run time.
val releaseAbis = listOf("arm64-v8a", "x86_64")
val checkJniLibs = tasks.register("checkJniLibs") {
    description = "Fails when src/main/jniLibs lacks libteisync_jni.so for an ABI the release AAR ships."
    val dir = layout.projectDirectory.dir("src/main/jniLibs")
    inputs.files(fileTree(dir) { include("*/libteisync_jni.so") }).withPropertyName("jniLibs")
    doLast {
        val missing = releaseAbis.filterNot { dir.file("$it/libteisync_jni.so").asFile.isFile }
        check(missing.isEmpty()) { "no libteisync_jni.so for ${missing.joinToString()}: run scripts/build-android.sh" }
    }
}
tasks.matching { it.name == "bundleReleaseAar" }.configureEach { dependsOn(checkJniLibs) }

publishing {
    publications {
        register<MavenPublication>("release") {
            artifactId = "teisync"
            afterEvaluate { from(components["release"]) }
            pom {
                name = "Teisync"
                description = "Kotlin coroutines client for the teisync local-first sync engine (Android)."
                url = "https://github.com/teispace/teisync"
                licenses {
                    license {
                        name = "Apache-2.0"
                        url = "https://www.apache.org/licenses/LICENSE-2.0"
                    }
                    license {
                        name = "MIT"
                        url = "https://opensource.org/license/mit"
                    }
                }
                developers {
                    developer {
                        id = "teispace"
                        name = "Teispace"
                        url = "https://github.com/teispace"
                    }
                }
                scm {
                    url = "https://github.com/teispace/teisync"
                    connection = "scm:git:https://github.com/teispace/teisync.git"
                    developerConnection = "scm:git:ssh://git@github.com/teispace/teisync.git"
                }
            }
        }
    }
    repositories {
        // A staging repository on disk; publishing to Maven Central (signing, the upload) is a separate, manual step.
        maven {
            name = "staging"
            url = uri(layout.buildDirectory.dir("staging-repo"))
        }
    }
}
