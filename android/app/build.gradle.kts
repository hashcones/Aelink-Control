plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

android {
    namespace = "dev.ayelink.app"
    compileSdk = 35

    defaultConfig {
        applicationId = "dev.ayelink.app"
        minSdk = 29 // Android 10+ (TLS 1.3 native, StrongBox/TEE, modern Foreground Services)
        targetSdk = 35
        versionCode = 2
        versionName = "0.2.0-beta.1"
    }

    signingConfigs {
        create("release") {
            val keystorePath = System.getenv("AYELINK_KEYSTORE_PATH")
            if (!keystorePath.isNullOrBlank()) {
                storeFile = file(keystorePath)
                storePassword = System.getenv("AYELINK_KEYSTORE_PASSWORD")
                keyAlias = System.getenv("AYELINK_KEY_ALIAS")
                keyPassword = System.getenv("AYELINK_KEY_PASSWORD")
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            if (!System.getenv("AYELINK_KEYSTORE_PATH").isNullOrBlank()) {
                signingConfig = signingConfigs.getByName("release")
            }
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
    kotlinOptions {
        jvmTarget = "17"
    }
    buildFeatures {
        compose = true
    }
    packaging {
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
            excludes += "META-INF/versions/9/OSGI-INF/MANIFEST.MF"
        }
    }
}

dependencies {
    val composeBom = platform("androidx.compose:compose-bom:2024.10.01")
    implementation(composeBom)
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.7")
    implementation("androidx.activity:activity-compose:1.9.3")
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-graphics")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")

    // Coroutines
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")

    // Hardware-backed encrypted storage & BiometricPrompt
    implementation("androidx.security:security-crypto:1.1.0-alpha06")
    implementation("androidx.biometric:biometric:1.1.0")

    // BouncyCastle for standards-compliant ECDSA P-256 PKCS#10 CSR generation
    implementation("org.bouncycastle:bcprov-jdk18on:1.79")
    implementation("org.bouncycastle:bcpkix-jdk18on:1.79")

    // FragmentActivity / Activity Result API compatibility required by release lint.
    implementation("androidx.fragment:fragment-ktx:1.8.5")

    // Annotation types referenced by the Tink dependency during R8 shrinking.
    implementation("com.google.errorprone:error_prone_annotations:2.36.0")
    implementation("com.google.code.findbugs:jsr305:3.0.2")

    // Native QR code scanner for one-tap pairing
    implementation("com.google.android.gms:play-services-code-scanner:16.1.0")
}
