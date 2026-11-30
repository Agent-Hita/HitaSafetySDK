plugins {
    kotlin("multiplatform") version "2.2.10"
    id("com.android.library") version "9.1.0"
}

group = "com.agenthita.sdk"
version = "0.1.0"

kotlin {
    androidTarget {
        compilerOptions {
            jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
        }
    }

    // Full iOS device + simulator matrix so the SDK can be consumed from
    // Xcode on Apple Silicon (iosSimulatorArm64), Intel Macs (iosX64), and
    // real devices (iosArm64). Built here structurally; full compile/link
    // verification requires a machine with Xcode installed, not just the
    // Command Line Tools.
    listOf(
        iosX64(),
        iosArm64(),
        iosSimulatorArm64()
    ).forEach { iosTarget ->
        iosTarget.binaries.framework {
            baseName = "HitaSafetySDK"
            isStatic = true
        }
    }

    // The default hierarchy template already creates and wires the intermediate
    // "iosMain" source set (dependsOn commonMain, depended on by iosX64Main/
    // iosArm64Main/iosSimulatorArm64Main) automatically for this exact target
    // set — no manual dependsOn wiring needed or wanted here.
    sourceSets {
        // The keyboards' word lists live in the private ModelHints repo (mounted at
        // android-gemma-classifier/, like the tests). Without it — a public clone —
        // the build stops unless the empty stand-in is explicitly allowed with the
        // env var AGENTHITA_ALLOW_WORDLIST_STUB=true or the Gradle property
        // agenthita.allowWordListStub=true, so a real build can never quietly ship
        // without the lists.
        val privateWordLists = file("android-gemma-classifier/commonMain-wordlists")
        val stubAllowed = System.getenv("AGENTHITA_ALLOW_WORDLIST_STUB") == "true" ||
            (findProperty("agenthita.allowWordListStub") as String?) == "true"
        if (!privateWordLists.isDirectory && !stubAllowed) {
            throw GradleException(
                "Private word lists not found at ${privateWordLists.path}. Check out the ModelHints " +
                    "submodule (git submodule update --init), or set AGENTHITA_ALLOW_WORDLIST_STUB=true " +
                    "to build with empty word lists."
            )
        }
        val commonMain by getting {
            kotlin.srcDir(if (privateWordLists.isDirectory) privateWordLists else file("src/wordlistsStub/kotlin"))
        }
        val commonTest by getting {
            dependencies {
                implementation(kotlin("test"))
            }
        }
        val androidUnitTest by getting {
            dependencies {
                implementation(kotlin("test"))
            }
        }
    }
}

android {
    namespace = "com.agenthita.sdk.detection"
    compileSdk = 36

    defaultConfig {
        minSdk = 26
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}
