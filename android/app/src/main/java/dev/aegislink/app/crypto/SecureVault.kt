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
 * Complete snapshot of all user-configurable Android settings stored encrypted in SecureVault.
 */
data class AppConfig(
    // Connection & transport
    val host: String = "",
    val port: Int = 8443,
    val useRelay: Boolean = false,
    val relayHost: String = "",
    val relayPort: Int = 8445,
    val relayRoom: String = "",
    val heartbeatIntervalSec: Int = 20,
    val reconnectMinSec: Int = 2,
    val reconnectMaxSec: Int = 30,
    val holdWakeLock: Boolean = true,
    val holdWifiLock: Boolean = true,
    // Remote scrcpy & ADB
    val allowRemoteScrcpy: Boolean = true,
    val configuredAdbPort: Int = 5555,
    val autoDiscoverWirelessAdb: Boolean = true,
    val rootAutoStartAdb: Boolean = false,
    // Touchpad & input
    val touchpadSensitivity: Float = 1.4f,
    val scrollSensitivity: Int = 3,
    val invertScroll: Boolean = false,
    val hapticFeedback: Boolean = true,
    // Security & boot
    val autoStartOnBoot: Boolean = false,
    val requireBiometricForControl: Boolean = false,
    // File access (opt-in)
    val allowFileAccess: Boolean = false,
    // Dual-direction direct LAN (PC -> Phone outbound for VPN split-tunnel setups)
    val acceptDirectPcConnections: Boolean = true,
    val directListenPort: Int = 8443,
)

/**
 * Hardware-backed EncryptedSharedPreferences vault for mTLS client identity, pinned CA,
 * full Android app configuration, and TLS 1.3 SSLContext construction.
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

    fun loadAppConfig(): AppConfig = AppConfig(
        host = prefs.getString(KEY_HOST, "") ?: "",
        port = prefs.getInt(KEY_PORT, 8443),
        useRelay = prefs.getBoolean(KEY_USE_RELAY, false),
        relayHost = prefs.getString(KEY_RELAY_HOST, "") ?: "",
        relayPort = prefs.getInt(KEY_RELAY_PORT, 8445),
        relayRoom = prefs.getString(KEY_RELAY_ROOM, "") ?: "",
        heartbeatIntervalSec = prefs.getInt(KEY_HEARTBEAT_SEC, 20).coerceIn(5, 120),
        reconnectMinSec = prefs.getInt(KEY_RECONNECT_MIN_SEC, 2).coerceIn(1, 30),
        reconnectMaxSec = prefs.getInt(KEY_RECONNECT_MAX_SEC, 30).coerceIn(5, 300),
        holdWakeLock = prefs.getBoolean(KEY_HOLD_WAKE_LOCK, true),
        holdWifiLock = prefs.getBoolean(KEY_HOLD_WIFI_LOCK, true),
        allowRemoteScrcpy = prefs.getBoolean(KEY_ALLOW_SCRCPY, true),
        configuredAdbPort = prefs.getInt(KEY_ADB_PORT, 5555).coerceIn(1024, 65535),
        autoDiscoverWirelessAdb = prefs.getBoolean(KEY_AUTO_DISCOVER_ADB, true),
        rootAutoStartAdb = prefs.getBoolean(KEY_ROOT_AUTO_ADB, false),
        touchpadSensitivity = prefs.getFloat(KEY_TOUCHPAD_SENS, 1.4f).coerceIn(0.5f, 3.5f),
        scrollSensitivity = prefs.getInt(KEY_SCROLL_SENS, 3).coerceIn(1, 10),
        invertScroll = prefs.getBoolean(KEY_INVERT_SCROLL, false),
        hapticFeedback = prefs.getBoolean(KEY_HAPTIC_FEEDBACK, true),
        autoStartOnBoot = prefs.getBoolean(KEY_AUTO_BOOT, false),
        requireBiometricForControl = prefs.getBoolean(KEY_BIOMETRIC_GATE, false),
        allowFileAccess = prefs.getBoolean(KEY_ALLOW_FILE_ACCESS, false),
        acceptDirectPcConnections = prefs.getBoolean(KEY_ACCEPT_DIRECT_PC, true),
        directListenPort = prefs.getInt(KEY_DIRECT_LISTEN_PORT, 8443).coerceIn(1024, 65535),
    )

    fun saveAppConfig(cfg: AppConfig) {
        val safeMin = cfg.reconnectMinSec.coerceIn(1, 30)
        val safeMax = cfg.reconnectMaxSec.coerceIn(maxOf(5, safeMin), 300)
        prefs.edit()
            .apply {
                if (cfg.host.isNotBlank()) putString(KEY_HOST, cfg.host.trim())
            }
            .putInt(KEY_PORT, cfg.port.coerceIn(1, 65535))
            .putBoolean(KEY_USE_RELAY, cfg.useRelay)
            .putString(KEY_RELAY_HOST, cfg.relayHost.trim())
            .putInt(KEY_RELAY_PORT, cfg.relayPort.coerceIn(1, 65535))
            .putString(KEY_RELAY_ROOM, cfg.relayRoom.trim())
            .putInt(KEY_HEARTBEAT_SEC, cfg.heartbeatIntervalSec.coerceIn(5, 120))
            .putInt(KEY_RECONNECT_MIN_SEC, safeMin)
            .putInt(KEY_RECONNECT_MAX_SEC, safeMax)
            .putBoolean(KEY_HOLD_WAKE_LOCK, cfg.holdWakeLock)
            .putBoolean(KEY_HOLD_WIFI_LOCK, cfg.holdWifiLock)
            .putBoolean(KEY_ALLOW_SCRCPY, cfg.allowRemoteScrcpy)
            .putInt(KEY_ADB_PORT, cfg.configuredAdbPort.coerceIn(1024, 65535))
            .putBoolean(KEY_AUTO_DISCOVER_ADB, cfg.autoDiscoverWirelessAdb)
            .putBoolean(KEY_ROOT_AUTO_ADB, cfg.rootAutoStartAdb)
            .putFloat(KEY_TOUCHPAD_SENS, cfg.touchpadSensitivity.coerceIn(0.5f, 3.5f))
            .putInt(KEY_SCROLL_SENS, cfg.scrollSensitivity.coerceIn(1, 10))
            .putBoolean(KEY_INVERT_SCROLL, cfg.invertScroll)
            .putBoolean(KEY_HAPTIC_FEEDBACK, cfg.hapticFeedback)
            .putBoolean(KEY_AUTO_BOOT, cfg.autoStartOnBoot)
            .putBoolean(KEY_BIOMETRIC_GATE, cfg.requireBiometricForControl)
            .putBoolean(KEY_ALLOW_FILE_ACCESS, cfg.allowFileAccess)
            .putBoolean(KEY_ACCEPT_DIRECT_PC, cfg.acceptDirectPcConnections)
            .putInt(KEY_DIRECT_LISTEN_PORT, cfg.directListenPort.coerceIn(1024, 65535))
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

        val keyStore = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
            load(null, null)
            setKeyEntry("client", privateKey, CharArray(0), arrayOf(clientCert, caCert))
        }
        val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply {
            init(keyStore, CharArray(0))
        }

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

        // Extended configurable options
        private const val KEY_USE_RELAY = "use_relay"
        private const val KEY_RELAY_HOST = "relay_host"
        private const val KEY_RELAY_PORT = "relay_port"
        private const val KEY_RELAY_ROOM = "relay_room"
        private const val KEY_HEARTBEAT_SEC = "heartbeat_sec"
        private const val KEY_RECONNECT_MIN_SEC = "reconnect_min_sec"
        private const val KEY_RECONNECT_MAX_SEC = "reconnect_max_sec"
        private const val KEY_HOLD_WAKE_LOCK = "hold_wake_lock"
        private const val KEY_HOLD_WIFI_LOCK = "hold_wifi_lock"
        private const val KEY_AUTO_DISCOVER_ADB = "auto_discover_adb"
        private const val KEY_ROOT_AUTO_ADB = "root_auto_adb"
        private const val KEY_TOUCHPAD_SENS = "touchpad_sens"
        private const val KEY_SCROLL_SENS = "scroll_sens"
        private const val KEY_INVERT_SCROLL = "invert_scroll"
        private const val KEY_HAPTIC_FEEDBACK = "haptic_feedback"
        private const val KEY_ALLOW_FILE_ACCESS = "allow_file_access"
        private const val KEY_ACCEPT_DIRECT_PC = "accept_direct_pc"
        private const val KEY_DIRECT_LISTEN_PORT = "direct_listen_port"

        fun generateRelayRoomToken(): String {
            val bytes = ByteArray(24) // 48 hex chars (>32 min requirement)
            SecureRandom().nextBytes(bytes)
            return bytes.joinToString("") { "%02x".format(it) }
        }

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
