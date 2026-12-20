plugins {
    id("com.android.application")
    kotlin("android")
}

// Top-level literal resolved into defaultConfig below (tests variable resolution).
val releaseVersionName = "9.9"

android {
    namespace = "com.releasegate.insecure.fixture"
    compileSdk = 33

    defaultConfig {
        applicationId = "com.releasegate.insecure.fixture"
        minSdk = 21
        targetSdk = 36
        versionCode = 7
        versionName = releaseVersionName
    }

    buildTypes {
        debug {
            isMinifyEnabled = false
        }
        release {
            isMinifyEnabled = false
            isDebuggable = true
            signingConfig = signingConfigs.getByName("debug")
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

dependencies {
    implementation("com.squareup.okhttp3:okhttp:4.+")
    implementation("com.example:blocked-lib:1.0.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.9.0-SNAPSHOT")
    // debug-only dynamic dependency must NOT trigger RG-SRC-004 (not shipped in release)
    debugImplementation("com.example:debug-only-tool:2.+")
    testImplementation("junit:junit:4.13.2")
}
