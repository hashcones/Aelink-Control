package dev.aegislink.app.crypto

import android.content.Context
import android.content.SharedPreferences
import android.os.Build
import android.util.Base64
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.openssl.jcajce.JcaPEMWriter
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder
import java.io.ByteArrayInputStream
import java.io.StringWriter
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.security.spec.PKCS8EncodedKeySpec
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

data class PairedProfile(
    val pcName: String,
    val host: String,
    val port: Int,
    val caCertPem: String,
    val clientCertPem: String,
    val serverFingerprint: String,
    val clientFingerprint: String,
)

/**
 * Hardware-backed EncryptedSharedPreferences vault for mTLS client identity, pinned CA,
 * and TLS 1.3 SSLContext construction.
 *
 * Uses Device-Protected storage context when Direct Boot is active so the tunnel can
 * auto-start after reboot even before the first unlock (if opted in by the user).
 */
class SecureVault(context: Context) {

    private val prefs: SharedPreferences = createEncryptedPrefs(context)

    private fun createEncryptedPrefs(context: Context): SharedPreferences {
        val storageCtx = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            context.createDeviceProtectedStorageContext()
        } else {
            context.applicationContext
        }
        val masterKey = MasterKey.Builder(storageCtx)
            .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
            .build()
        return EncryptedSharedPreferences.create(
            storageCtx,
            "aegislink_vault_v1",
            masterKey,
            EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
            EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM,
        )
    }

    fun isPaired(): Boolean = loadProfile() != null && prefs.contains(KEY_PRIVATE_KEY_PKCS8)

    fun loadProfile(): PairedProfile? {
        val host = prefs.getString(KEY_HOST, null) ?: return null
        val caPem = prefs.getString(KEY_CA_PEM, null) ?: return null
        val clientCertPem = prefs.getString(KEY_CLIENT_CERT_PEM, null) ?: return null
        val serverFp = prefs.getString(KEY_SERVER_FP, null) ?: return null
        val clientFp = prefs.getString(KEY_CLIENT_FP, null) ?: return null
        return PairedProfile(
            pcName = prefs.getString(KEY_PC_NAME, "My PC") ?: "My PC",
            host = host,
            port = prefs.getInt(KEY_PORT, 8443),
            caCertPem = caPem,
            clientCertPem = clientCertPem,
            serverFingerprint = serverFp,
            clientFingerprint = clientFp,
        )
    }

    fun savePairing(
        profile: PairedProfile,
        privateKey: PrivateKey,
    ) {
        val pkcs8B64 = Base64.encodeToString(privateKey.encoded, Base64.NO_WRAP)
        prefs.edit()
            .putString(KEY_PC_NAME, profile.pcName)
            .putString(KEY_HOST, profile.host)
            .putInt(KEY_PORT, profile.port)
            .putString(KEY_CA_PEM, profile.caCertPem)
            .putString(KEY_CLIENT_CERT_PEM, profile.clientCertPem)
            .putString(KEY_SERVER_FP, profile.serverFingerprint.lowercase())
            .putString(KEY_CLIENT_FP, profile.clientFingerprint.lowercase())
            .putString(KEY_PRIVATE_KEY_PKCS8, pkcs8B64)
            .apply()
    }

    fun wipeAll() {
        prefs.edit().clear().apply()
    }

    var allowRemoteScrcpy: Boolean
        get() = prefs.getBoolean(KEY_ALLOW_SCRCPY, true)
        set(value) = prefs.edit().putBoolean(KEY_ALLOW_SCRCPY, value).apply()

    var autoStartOnBoot: Boolean
        get() = prefs.getBoolean(KEY_AUTO_BOOT, false)
        set(value) = prefs.edit().putBoolean(KEY_AUTO_BOOT, value).apply()

    var configuredAdbPort: Int
        get() = prefs.getInt(KEY_ADB_PORT, 5555)
        set(value) = prefs.edit().putInt(KEY_ADB_PORT, value.coerceIn(1024, 65535)).apply()

    var requireBiometricForControl: Boolean
        get() = prefs.getBoolean(KEY_BIOMETRIC_GATE, false)
        set(value) = prefs.edit().putBoolean(KEY_BIOMETRIC_GATE, value).apply()

    /**
     * Generates a fresh ECDSA P-256 keypair and PKCS#10 PEM CSR for one-time pairing.
     */
    fun generateKeyPairAndCsr(deviceName: String): Pair<KeyPair, String> {
        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(ECGenParameterSpec("secp256r1"), SecureRandom())
        val keyPair = kpg.generateKeyPair()

        val safeCn = deviceName.replace(Regex("[^A-Za-z0-9 _.-]"), "").take(48).ifBlank { "Android" }
        val subject = X500Name("CN=$safeCn")
        val csrBuilder = JcaPKCS10CertificationRequestBuilder(subject, keyPair.public)
        val signer = JcaContentSignerBuilder("SHA256withECDSA").build(keyPair.private)
        val csr = csrBuilder.build(signer)

        val sw = StringWriter()
        JcaPEMWriter(sw).use { it.writeObject(csr) }
        return keyPair to sw.toString()
    }

    /**
     * Builds a TLS 1.3 SSLContext pinned strictly to the expected server SHA-256 fingerprint
     * (used ONLY during the one-time QR pairing handshake).
     */
    fun createPairingSslContext(expectedServerSha256: String): SSLContext {
        val expected = expectedServerSha256.lowercase()
        val trustManager = object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) = Unit
            override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {
                if (chain.isEmpty()) throw CertificateException("Empty server certificate chain")
                val actual = sha256Hex(chain[0].encoded)
                if (actual != expected) {
                    throw CertificateException("Server fingerprint mismatch! Expected $expected, got $actual")
                }
            }

            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
        }
        return SSLContext.getInstance("TLSv1.3").apply {
            init(null, arrayOf<TrustManager>(trustManager), SecureRandom())
        }
    }

    /**
     * Builds a hardened TLS 1.3 Mutual TLS (mTLS) SSLContext pinning BOTH the local CA
     * certificate and the PC server's SHA-256 fingerprint.
     */
    fun createMtlsSslContext(): SSLContext {
        val profile = loadProfile() ?: throw IllegalStateException("Device is not paired")
        val pkcs8Bytes = Base64.decode(
            prefs.getString(KEY_PRIVATE_KEY_PKCS8, null)
                ?: throw IllegalStateException("Missing client private key"),
            Base64.NO_WRAP,
        )
        val privateKey = KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(pkcs8Bytes))
        val caCert = parsePemCertificate(profile.caCertPem)
        val clientCert = parsePemCertificate(profile.clientCertPem)

        // Client identity keystore (mTLS client cert + private key)
        val keyStore = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
            load(null, null)
            setKeyEntry("client", privateKey, CharArray(0), arrayOf(clientCert, caCert))
        }
        val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply {
            init(keyStore, CharArray(0))
        }

        // Local CA truststore + exact server certificate fingerprint pin
        val trustStore = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
            load(null, null)
            setCertificateEntry("aegis_ca", caCert)
        }
        val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply {
            init(trustStore)
        }
        val caTrustManager = tmf.trustManagers.filterIsInstance<X509TrustManager>().first()
        val pinnedServerFp = profile.serverFingerprint.lowercase()

        val pinnedTrustManager = object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) =
                caTrustManager.checkClientTrusted(chain, authType)

            override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {
                caTrustManager.checkServerTrusted(chain, authType)
                val leafFp = sha256Hex(chain[0].encoded)
                if (leafFp != pinnedServerFp) {
                    throw CertificateException("Pinned PC certificate mismatch: $leafFp")
                }
            }

            override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf(caCert)
        }

        return SSLContext.getInstance("TLSv1.3").apply {
            init(kmf.keyManagers, arrayOf<TrustManager>(pinnedTrustManager), SecureRandom())
        }
    }

    companion object {
        private const val KEY_PC_NAME = "pc_name"
        private const val KEY_HOST = "host"
        private const val KEY_PORT = "port"
        private const val KEY_CA_PEM = "ca_pem"
        private const val KEY_CLIENT_CERT_PEM = "client_cert_pem"
        private const val KEY_SERVER_FP = "server_fp"
        private const val KEY_CLIENT_FP = "client_fp"
        private const val KEY_PRIVATE_KEY_PKCS8 = "client_key_pkcs8"
        private const val KEY_ALLOW_SCRCPY = "allow_scrcpy"
        private const val KEY_AUTO_BOOT = "auto_boot"
        private const val KEY_ADB_PORT = "adb_port"
        private const val KEY_BIOMETRIC_GATE = "biometric_gate"

        fun parsePemCertificate(pem: String): X509Certificate {
            val cf = CertificateFactory.getInstance("X.509")
            return cf.generateCertificate(ByteArrayInputStream(pem.toByteArray(Charsets.US_ASCII))) as X509Certificate
        }

        fun sha256Hex(bytes: ByteArray): String =
            MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

        fun enforceTls13(socket: SSLSocket) {
            socket.enabledProtocols = arrayOf("TLSv1.3")
        }
    }
}
