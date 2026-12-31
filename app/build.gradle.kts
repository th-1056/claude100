import java.io.File

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

val keystorePath = System.getenv("CLAUDE100_KEYSTORE")
    ?: rootProject.file(".tools/release.keystore").absolutePath
val localKeystore = File(keystorePath)

android {
    namespace = "com.th1056.claude100"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.th1056.claude100"
        minSdk = 26
        targetSdk = 35
        versionCode = 210
        versionName = "2.1.0"
    }

    signingConfigs {
        if (localKeystore.exists()) {
            create("localRelease") {
                storeFile = localKeystore
                storePassword = "android"
                keyAlias = "claudeenvcheck"
                keyPassword = "android"
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
            signingConfig = if (localKeystore.exists()) {
                signingConfigs.getByName("localRelease")
            } else {
                signingConfigs.getByName("debug")
            }
        }
        debug {
            if (localKeystore.exists()) {
                signingConfig = signingConfigs.getByName("localRelease")
            }
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    buildFeatures {
        compose = true
    }

    packaging {
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
        }
    }
}

dependencies {
    compileOnly(project(":xposed-api"))

    val composeBom = platform("androidx.compose:compose-bom:2025.04.01")
    implementation(composeBom)
    implementation("androidx.activity:activity-compose:1.10.1")
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-graphics")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")
}
