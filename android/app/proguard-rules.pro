# Keep BouncyCastle ECDSA/CSR & AndroidX Security classes intact in release builds
-keep class org.bouncycastle.** { *; }
-dontwarn org.bouncycastle.**
-keep class androidx.security.crypto.** { *; }
