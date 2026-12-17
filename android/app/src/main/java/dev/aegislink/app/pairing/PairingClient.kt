package dev.aegislink.app.pairing

import android.net.Uri
import android.os.Build
import dev.aegislink.app.crypto.PairedProfile
import dev.aegislink.app.crypto.SecureVault
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.InetSocketAddress
import javax.net.ssl.SSLSocket

data class PairingUriPayload(
    val host: String,
    val tunnelPort: Int,
    val pairPort: Int,
    val serverFingerprint: String,
    val caFingerprint: String,
    val token: String,
    val pcName: String,
)

object PairingClient {

    fun parseUri(rawUri: String): PairingUriPayload {
        val uri = Uri.parse(rawUri.trim())
        require(uri.scheme == "aegislink" && uri.host == "pair") {
            "Expected URI starting with aegislink://pair?..."
        }
        val host = uri.getQueryParameter("host")?.takeIf { it.isNotBlank() }
            ?: throw IllegalArgumentException("Missing 'host' in pairing URI")
        val port = uri.getQueryParameter("port")?.toIntOrNull() ?: 8443
        val pairPort = uri.getQueryParameter("pair_port")?.toIntOrNull() ?: 8444
        val fp = uri.getQueryParameter("fp")?.takeIf { it.length == 64 }
            ?: throw IllegalArgumentException("Missing or invalid 'fp' SHA-256 pin")
        val ca = uri.getQueryParameter("ca")?.takeIf { it.length == 64 }
            ?: throw IllegalArgumentException("Missing or invalid 'ca' SHA-256 pin")
        val token = uri.getQueryParameter("token")?.takeIf { it.length >= 32 }
            ?: throw IllegalArgumentException("Missing or invalid one-time 'token'")
        val pcName = uri.getQueryParameter("name")?.ifBlank { "My PC" } ?: "My PC"
        return PairingUriPayload(host, port, pairPort, fp.lowercase(), ca.lowercase(), token, pcName)
    }

    /**
     * Executes the TLS 1.3 pinned one-time CSR enrollment with the PC companion and saves
     * the signed mTLS identity into the encrypted vault.
     */
    suspend fun enroll(
        vault: SecureVault,
        rawUri: String,
        deviceName: String = "${Build.MANUFACTURER} ${Build.MODEL}".trim(),
        passphrase: String = "",
    ): PairedProfile = withContext(Dispatchers.IO) {
        val payload = parseUri(rawUri)
        val (keyPair, csrPem) = vault.generateKeyPairAndCsr(deviceName)
        val sslCtx = vault.createPairingSslContext(payload.serverFingerprint)

        val socket = sslCtx.socketFactory.createSocket() as SSLSocket
        socket.use { tls ->
            SecureVault.enforceTls13(tls)
            tls.connect(InetSocketAddress(payload.host, payload.pairPort), 10_000)
            tls.soTimeout = 15_000
            tls.startHandshake()

            val req = JSONObject()
                .put("token", payload.token)
                .put("device_name", deviceName)
                .put("csr_pem", csrPem)
            if (passphrase.isNotEmpty()) {
                req.put("passphrase", passphrase)
            }
            tls.outputStream.write((req.toString() + "\n").toByteArray(Charsets.UTF_8))
            tls.outputStream.flush()

            val respLine = BufferedReader(InputStreamReader(tls.inputStream, Charsets.UTF_8)).readLine()
                ?: throw IllegalStateException("PC closed connection without enrollment response")
            val resp = JSONObject(respLine)
            if (!resp.optBoolean("ok", false)) {
                throw IllegalStateException(resp.optString("error", "Enrollment rejected by PC"))
            }

            val caPem = resp.getString("ca_cert_pem")
            val clientCertPem = resp.getString("client_cert_pem")

            // Double-check CA certificate SHA-256 matches the QR code's pinned CA hash!
            val actualCaFp = SecureVault.sha256Hex(SecureVault.parsePemCertificate(caPem).encoded)
            if (actualCaFp != payload.caFingerprint) {
                throw SecurityException("CA certificate fingerprint mismatch after enrollment!")
            }
            val actualClientFp =
                SecureVault.sha256Hex(SecureVault.parsePemCertificate(clientCertPem).encoded)

            val profile = PairedProfile(
                pcName = resp.optString("pc_name", payload.pcName),
                host = payload.host,
                port = payload.tunnelPort,
                caCertPem = caPem,
                clientCertPem = clientCertPem,
                serverFingerprint = payload.serverFingerprint,
                clientFingerprint = actualClientFp,
            )
            vault.savePairing(profile, keyPair.private)
            profile
        }
    }
}
