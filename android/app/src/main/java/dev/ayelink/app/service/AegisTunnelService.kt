package dev.ayelink.app.service

import android.app.KeyguardManager
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.ContentValues
import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.net.Uri
import android.net.wifi.WifiManager
import android.os.BatteryManager
import android.os.Build
import android.os.Environment
import android.os.IBinder
import android.os.PowerManager
import android.provider.MediaStore
import androidx.core.app.NotificationCompat
import dev.ayelink.app.adb.AdbPortDiscoverer
import dev.ayelink.app.crypto.AppConfig
import dev.ayelink.app.crypto.SecureVault
import dev.ayelink.app.protocol.AegisMux
import dev.ayelink.app.ui.MainActivity
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedReader
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStreamReader
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.SSLSocket

enum class ConnectionState {
    STOPPED,
    CONNECTING,
    CONNECTED,
    RECONNECTING,
    ERROR,
}

data class RemotePcConfig(
    val pcName: String = "",
    val inputEnabled: Boolean = true,
    val clipboardSyncEnabled: Boolean = true,
    val screenShareEnabled: Boolean = true,
    val fileAccessEnabled: Boolean = false,
    val fileAccessRoot: String = "",
    val dryRun: Boolean = false,
    val auditLoggingEnabled: Boolean = true,
    val scrcpyTurnScreenOff: Boolean = true,
    val scrcpyStayAwake: Boolean = true,
    val scrcpyMaxSize: Int = 1280,
    val scrcpyBitRate: String = "4M",
    val scrcpyMaxFps: Int = 60,
    val relayEnabled: Boolean = false,
    val relayHost: String = "",
    val relayPort: Int = 8445,
    val relayRoom: String = "",
    val allowedActions: List<String> = emptyList(),
) {
    companion object {
        fun fromJson(obj: JSONObject): RemotePcConfig {
            val sc = obj.optJSONObject("scrcpy_defaults") ?: JSONObject()
            val rel = obj.optJSONObject("relay") ?: JSONObject()
            val actions = mutableListOf<String>()
            val arr = obj.optJSONArray("allowed_actions")
            if (arr != null) {
                for (i in 0 until arr.length()) actions.add(arr.optString(i))
            }
            return RemotePcConfig(
                pcName = obj.optString("pc_name", ""),
                inputEnabled = obj.optBoolean("input_enabled", true),
                clipboardSyncEnabled = obj.optBoolean("clipboard_sync_enabled", true),
                screenShareEnabled = obj.optBoolean("screen_share_enabled", true),
                fileAccessEnabled = obj.optBoolean("file_access_enabled", false),
                fileAccessRoot = obj.optString("file_access_root", ""),
                dryRun = obj.optBoolean("dry_run", false),
                auditLoggingEnabled = obj.optBoolean("audit_logging_enabled", true),
                scrcpyTurnScreenOff = sc.optBoolean("turn_screen_off", true),
                scrcpyStayAwake = sc.optBoolean("stay_awake", true),
                scrcpyMaxSize = sc.optInt("max_size", 1280),
                scrcpyBitRate = sc.optString("bit_rate", "4M"),
                scrcpyMaxFps = sc.optInt("max_fps", 60),
                relayEnabled = rel.optBoolean("enabled", false),
                relayHost = rel.optString("host", ""),
                relayPort = rel.optInt("port", 8445),
                relayRoom = rel.optString("room", ""),
                allowedActions = actions,
            )
        }
    }
}

data class ScreenShareState(
    val isActive: Boolean = false,
    val isConnecting: Boolean = false,
    val frame: Bitmap? = null,
    val frameSeq: Long = 0L,
    val width: Int = 0,
    val height: Int = 0,
    val monitorIndex: Int = 0,
    val monitorCount: Int = 1,
    val fps: Int = 12,
    val quality: Int = 65,
    val error: String? = null,
)

data class FileEntry(
    val name: String,
    val isDir: Boolean,
    val size: Long,
    val mtime: Long,
)

data class FileBrowserState(
    val currentPath: String = "",
    val rootLabel: String = "",
    val entries: List<FileEntry> = emptyList(),
    val isLoading: Boolean = false,
    val transferStatus: String? = null,
    val error: String? = null,
)

data class TunnelUiState(
    val connectionState: ConnectionState = ConnectionState.STOPPED,
    val pcName: String = "",
    val statusDetail: String = "Tunnel stopped",
    val transportLabel: String = "Direct TLS 1.3 mTLS",
    val adbPort: Int = 5555,
    val adbReady: Boolean = false,
    val activeScrcpyStreams: Int = 0,
    val allowedPcActions: List<String> = emptyList(),
    val pcConfig: RemotePcConfig? = null,
    val lastConfigStatus: String? = null,
    val lastError: String? = null,
)

/**
 * Persistent Foreground Service maintaining a TLS 1.3 mTLS session to the PC companion
 * (either directly over LAN/Tailscale/WireGuard or through the optional zero-knowledge relay).
 *
 * Respects all user-configurable options from SecureVault and syncs safe PC configuration
 * bidirectionally over encrypted Channel 0 JSON-RPC.
 */
class AegisTunnelService : Service() {

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private lateinit var vault: SecureVault
    private lateinit var adbDiscoverer: AdbPortDiscoverer

    private var wakeLock: PowerManager.WakeLock? = null
    private var wifiLock: WifiManager.WifiLock? = null
    private var tunnelJob: Job? = null
    private var reverseListenJob: Job? = null
    @Volatile private var reverseServerSocket: ServerSocket? = null
    private val incomingDirectChannel = Channel<SSLSocket>(Channel.CONFLATED)
    private var currentSocket: SSLSocket? = null
    private var currentWriter: AegisMux.SynchronizedWriter? = null

    private val activeStreams = ConcurrentHashMap<Int, Socket>()
    private val nextPhoneStreamId = AtomicInteger(2) // Even stream IDs are phone-initiated

    // Active PC-to-Android screenshare stream state
    @Volatile private var activeScreenStreamId: Int? = null
    private val screenBuffer = ByteArrayOutputStream()
    private var screenFrameSeq = 0L

    // Phone downloading a file from PC (phone-initiated file_get)
    private data class ActiveDownload(
        val fileName: String,
        val output: OutputStream,
        val uri: Uri?,
        val fallbackFile: File?,
        var bytesWritten: Long = 0L,
        val doneDeferred: CompletableDeferred<Boolean>? = null,
    )
    private val activeDownloads = ConcurrentHashMap<Int, ActiveDownload>()
    private val pendingStreamAcks = ConcurrentHashMap<Int, CompletableDeferred<JSONObject>>()
    private val pendingFsListRequests = ConcurrentHashMap<String, CompletableDeferred<List<FileEntry>>>()

    // PC pushing a file to phone's shared folder (PC-initiated file_put)
    private data class IncomingPcUpload(
        val destFile: File,
        val tmpFile: File,
        val output: FileOutputStream,
        var bytesWritten: Long = 0L,
    )
    private val incomingPcUploads = ConcurrentHashMap<Int, IncomingPcUpload>()

    private fun allocatePhoneStreamId(): Int = nextPhoneStreamId.getAndAdd(2)

    private fun getPhoneSharedRoot(): File {
        val base = getExternalFilesDir(null) ?: filesDir
        val dir = File(base, "shared")
        if (!dir.exists()) dir.mkdirs()
        return dir
    }

    private fun resolveSafePhonePath(relPath: String): File {
        val root = getPhoneSharedRoot().canonicalFile
        val cleaned = relPath.replace('\\', '/').trimStart('/')
        if (cleaned.isEmpty() || cleaned == ".") return root
        val candidate = File(root, cleaned).canonicalFile
        val rootPath = root.path
        if (candidate.path != rootPath && !candidate.path.startsWith(rootPath + File.separator)) {
            throw IOException("Path escapes phone shared folder")
        }
        return candidate
    }

    override fun onCreate() {
        super.onCreate()
        vault = SecureVault(this)
        adbDiscoverer = AdbPortDiscoverer(this)
        activeInstance = this
        ensureNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopTunnelAndSelf()
                return START_NOT_STICKY
            }
            ACTION_RECONNECT -> {
                startForeground(NOTIFICATION_ID, buildNotification("Reconnecting with new settings..."))
                val cfg = vault.loadAppConfig()
                syncLocks(cfg)
                tunnelJob?.cancel()
                stopReverseListener()
                closeActiveConnection()
                startReverseListener(cfg)
                startTunnelLoop()
            }
            ACTION_START, null -> {
                startForeground(NOTIFICATION_ID, buildNotification("Connecting via TLS 1.3 mTLS..."))
                val cfg = vault.loadAppConfig()
                syncLocks(cfg)
                startReverseListener(cfg)
                startTunnelLoop()
            }
        }
        return START_STICKY
    }

    override fun onDestroy() {
        activeInstance = null
        stopReverseListener()
        closeActiveConnection()
        releaseLocks()
        serviceScope.cancel()
        _state.update {
            it.copy(
                connectionState = ConnectionState.STOPPED,
                statusDetail = "Tunnel stopped",
                activeScrcpyStreams = 0,
            )
        }
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    private fun stopTunnelAndSelf() {
        tunnelJob?.cancel()
        stopReverseListener()
        closeActiveConnection()
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun startReverseListener(cfg: AppConfig) {
        if (!cfg.acceptDirectPcConnections) return
        if (reverseListenJob?.isActive == true) return
        val listenPort = cfg.directListenPort.coerceIn(1024, 65535)
        reverseListenJob = serviceScope.launch {
            while (isActive) {
                var srv: ServerSocket? = null
                try {
                    srv = ServerSocket().apply {
                        reuseAddress = true
                        bind(InetSocketAddress("0.0.0.0", listenPort))
                    }
                    reverseServerSocket = srv
                    while (isActive) {
                        val raw = srv.accept()
                        val profile = vault.loadProfile()
                        if (profile == null || currentSocket != null) {
                            runCatching { raw.close() }
                            continue
                        }
                        // Authenticate the PC with pinned CA + server SHA-256 fingerprint over TLS 1.3 mTLS
                        serviceScope.launch {
                            try {
                                raw.keepAlive = true
                                raw.soTimeout = 10_000
                                val sslCtx = vault.createMtlsSslContext()
                                val tls = sslCtx.socketFactory.createSocket(
                                    raw, profile.host, profile.port, true
                                ) as SSLSocket
                                tls.useClientMode = true
                                SecureVault.enforceTls13(tls)
                                tls.startHandshake()
                                tls.soTimeout = 0
                                if (currentSocket != null) {
                                    runCatching { tls.close() }
                                } else {
                                    incomingDirectChannel.trySend(tls)
                                }
                            } catch (_: Exception) {
                                runCatching { raw.close() }
                            }
                        }
                    }
                } catch (_: Exception) {
                    if (!isActive) break
                    delay(3_000)
                } finally {
                    runCatching { srv?.close() }
                    if (reverseServerSocket === srv) reverseServerSocket = null
                }
            }
        }
    }

    private fun stopReverseListener() {
        reverseListenJob?.cancel()
        reverseListenJob = null
        runCatching { reverseServerSocket?.close() }
        reverseServerSocket = null
        while (true) {
            val stale = incomingDirectChannel.tryReceive().getOrNull() ?: break
            runCatching { stale.close() }
        }
    }

    private fun startTunnelLoop() {
        if (tunnelJob?.isActive == true) return
        tunnelJob = serviceScope.launch {
            var backoffMs = vault.loadAppConfig().reconnectMinSec * 1000L
            var pendingDirectSocket: SSLSocket? = null
            while (isActive) {
                val profile = vault.loadProfile()
                val cfg = vault.loadAppConfig()
                syncLocks(cfg)

                if (profile == null) {
                    _state.update {
                        it.copy(
                            connectionState = ConnectionState.ERROR,
                            statusDetail = "Not paired with a PC",
                            lastError = "Pair with your PC first.",
                        )
                    }
                    break
                }

                val acceptedSocket = pendingDirectSocket ?: incomingDirectChannel.tryReceive().getOrNull()
                pendingDirectSocket = null

                val transportLabel = when {
                    acceptedSocket != null -> "Direct PC\u2192Phone mTLS"
                    cfg.useRelay && cfg.relayHost.isNotBlank() && cfg.relayRoom.length >= 32 ->
                        "Zero-Knowledge Relay (mTLS)"
                    else -> "Direct TLS 1.3 mTLS"
                }

                _state.update {
                    it.copy(
                        connectionState = ConnectionState.CONNECTING,
                        pcName = profile.pcName,
                        transportLabel = transportLabel,
                        statusDetail = "Connecting via $transportLabel...",
                        lastError = null,
                    )
                }
                updateNotification("Connecting to ${profile.pcName}...")

                try {
                    val tlsSocket = acceptedSocket ?: openTlsSocket(profile.host, profile.port, cfg)
                    runSingleSession(tlsSocket, profile.pcName, cfg, transportLabel)
                    backoffMs = cfg.reconnectMinSec * 1000L
                } catch (e: Exception) {
                    val msg = e.message ?: e.javaClass.simpleName
                    val listenNote = if (cfg.acceptDirectPcConnections) {
                        " • Listening on :${cfg.directListenPort}"
                    } else {
                        ""
                    }
                    _state.update {
                        it.copy(
                            connectionState = ConnectionState.RECONNECTING,
                            statusDetail = "Reconnecting in ${backoffMs / 1000}s ($msg)$listenNote",
                            lastError = msg,
                            activeScrcpyStreams = 0,
                        )
                    }
                    updateNotification("Reconnecting to ${profile.pcName}...")
                } finally {
                    closeActiveConnection()
                }

                if (!isActive) break
                // Wake up immediately if the PC connects outbound to our direct listener during backoff
                pendingDirectSocket = withTimeoutOrNull(backoffMs) { incomingDirectChannel.receive() }
                if (pendingDirectSocket != null) {
                    backoffMs = cfg.reconnectMinSec * 1000L
                } else {
                    val maxBackoffMs = cfg.reconnectMaxSec * 1000L
                    backoffMs = (backoffMs * 2).coerceAtMost(maxBackoffMs)
                }
            }
        }
    }

    private fun openTlsSocket(host: String, port: Int, cfg: AppConfig): SSLSocket {
        val sslCtx = vault.createMtlsSslContext()
        if (cfg.useRelay && cfg.relayHost.isNotBlank() && cfg.relayRoom.length >= 32) {
            // 1. Connect plain TCP to zero-knowledge relay and match room
            val raw = Socket()
            raw.keepAlive = true
            raw.connect(InetSocketAddress(cfg.relayHost, cfg.relayPort), 10_000)
            raw.soTimeout = 30_000
            val joinJson = JSONObject()
                .put("role", "phone")
                .put("room", cfg.relayRoom)
                .toString() + "\n"
            raw.outputStream.write(joinJson.toByteArray(Charsets.UTF_8))
            raw.outputStream.flush()
            val respLine = BufferedReader(InputStreamReader(raw.inputStream, Charsets.UTF_8)).readLine()
                ?: throw IOException("Relay closed before pairing")
            val resp = JSONObject(respLine)
            if (!resp.optBoolean("ok", false)) {
                raw.close()
                throw IOException(resp.optString("error", "Relay pairing rejected"))
            }
            raw.soTimeout = 0
            // 2. Upgrade the opaque relayed TCP pipe to end-to-end TLS 1.3 mTLS!
            val tlsSocket = sslCtx.socketFactory.createSocket(raw, host, port, true) as SSLSocket
            SecureVault.enforceTls13(tlsSocket)
            tlsSocket.startHandshake()
            return tlsSocket
        } else {
            val tlsSocket = sslCtx.socketFactory.createSocket() as SSLSocket
            SecureVault.enforceTls13(tlsSocket)
            tlsSocket.keepAlive = true
            val connectTimeout = if (cfg.acceptDirectPcConnections) 4_000 else 10_000
            tlsSocket.connect(InetSocketAddress(host, port), connectTimeout)
            tlsSocket.startHandshake()
            return tlsSocket
        }
    }

    private suspend fun runSingleSession(
        tlsSocket: SSLSocket,
        pcName: String,
        cfg: AppConfig,
        transportLabel: String,
    ) {
        currentSocket = tlsSocket
        val writer = AegisMux.SynchronizedWriter(tlsSocket.outputStream)
        currentWriter = writer
        val reader = DataInputStream(tlsSocket.inputStream)

        val adbPort = cfg.configuredAdbPort
        val adbReady = adbDiscoverer.isLoopbackPortOpen(adbPort)
        _state.update {
            it.copy(
                connectionState = ConnectionState.CONNECTED,
                pcName = pcName,
                transportLabel = transportLabel,
                statusDetail = "Connected ($transportLabel)",
                adbPort = adbPort,
                adbReady = adbReady,
                lastError = null,
            )
        }
        updateNotification("Connected to $pcName (mTLS active)")

        // Send initial HELLO with device lock & ADB readiness telemetry
        writer.writeFrame(AegisMux.Frame.ctrlJson(buildStatusJson("hello", adbPort, adbReady)))

        // Configurable heartbeat & status sync
        val heartbeatJob = serviceScope.launch {
            while (isActive) {
                val intervalMs = vault.loadAppConfig().heartbeatIntervalSec * 1000L
                delay(intervalMs)
                runCatching {
                    writer.writeFrame(AegisMux.Frame.ping())
                    val curPort = vault.configuredAdbPort
                    val ready = adbDiscoverer.isLoopbackPortOpen(curPort)
                    _state.update { it.copy(adbPort = curPort, adbReady = ready) }
                    writer.writeFrame(
                        AegisMux.Frame.ctrlJson(buildStatusJson("status_update", curPort, ready))
                    )
                }.onFailure {
                    closeActiveConnection()
                }
            }
        }

        try {
            while (serviceScope.isActive) {
                val frame = AegisMux.readFrame(reader) ?: break
                handleIncomingFrame(frame, writer)
            }
        } finally {
            heartbeatJob.cancel()
        }
    }

    private fun handleIncomingFrame(
        frame: AegisMux.Frame,
        writer: AegisMux.SynchronizedWriter,
    ) {
        when (frame.type) {
            AegisMux.FrameType.PING -> writer.writeFrame(AegisMux.Frame.pong(frame.payload))
            AegisMux.FrameType.PONG -> Unit
            AegisMux.FrameType.CTRL_JSON -> handleControlMessage(frame.jsonPayload(), writer)
            AegisMux.FrameType.STREAM_OPEN -> handleStreamOpen(frame, writer)
            AegisMux.FrameType.STREAM_OPEN_ACK -> handleStreamOpenAck(frame)
            AegisMux.FrameType.STREAM_DATA -> handleStreamData(frame, writer)
            AegisMux.FrameType.STREAM_CLOSE -> handleStreamClose(frame)
        }
    }

    private fun handleStreamOpenAck(frame: AegisMux.Frame) {
        val sid = frame.streamId
        val body = runCatching { frame.jsonPayload() }.getOrElse { JSONObject() }
        val ok = body.optBoolean("ok", false)

        if (sid == activeScreenStreamId) {
            if (ok) {
                synchronized(screenBuffer) { screenBuffer.reset() }
                _screenState.update {
                    it.copy(
                        isActive = true,
                        isConnecting = false,
                        width = body.optInt("width", it.width),
                        height = body.optInt("height", it.height),
                        monitorCount = body.optInt("monitors", it.monitorCount).coerceAtLeast(1),
                        error = null,
                    )
                }
            } else {
                activeScreenStreamId = null
                _screenState.update {
                    it.copy(
                        isActive = false,
                        isConnecting = false,
                        error = body.optString("error", "PC rejected screenshare"),
                    )
                }
            }
            return
        }

        val deferred = pendingStreamAcks.remove(sid)
        if (deferred != null) {
            deferred.complete(body)
            return
        }

        // Download ACK
        val dl = activeDownloads[sid]
        if (dl != null && !ok) {
            finishDownload(sid, ok = false, error = body.optString("error", "Download rejected"))
        }
    }

    private fun handleStreamData(
        frame: AegisMux.Frame,
        writer: AegisMux.SynchronizedWriter,
    ) {
        val sid = frame.streamId
        // 1. PC screenshare JPEG packet stream
        if (sid == activeScreenStreamId) {
            processScreenData(frame.payload)
            return
        }

        // 2. Phone downloading a file from PC
        val dl = activeDownloads[sid]
        if (dl != null) {
            runCatching {
                dl.output.write(frame.payload)
                dl.bytesWritten += frame.payload.size
            }.onFailure { err ->
                finishDownload(sid, ok = false, error = err.message ?: "Write failed")
                runCatching { writer.writeFrame(AegisMux.Frame.streamClose(sid, "error")) }
            }
            return
        }

        // 3. PC pushing a file to phone's shared folder
        val up = incomingPcUploads[sid]
        if (up != null) {
            runCatching {
                up.output.write(frame.payload)
                up.bytesWritten += frame.payload.size
            }.onFailure {
                abortIncomingPcUpload(sid)
                runCatching { writer.writeFrame(AegisMux.Frame.streamClose(sid, "error")) }
            }
            return
        }

        // 4. Local ADB / scrcpy loopback stream
        val localSock = activeStreams[sid] ?: return
        runCatching {
            localSock.outputStream.write(frame.payload)
            localSock.outputStream.flush()
        }.onFailure {
            closeStream(sid, writer, notifyPeer = true)
        }
    }

    private fun handleStreamClose(frame: AegisMux.Frame) {
        val sid = frame.streamId
        val reason = frame.payload.toString(Charsets.UTF_8)

        if (sid == activeScreenStreamId) {
            activeScreenStreamId = null
            synchronized(screenBuffer) { screenBuffer.reset() }
            _screenState.update { it.copy(isActive = false, isConnecting = false) }
            return
        }

        if (activeDownloads.containsKey(sid)) {
            val ok = reason.isEmpty() || reason == "eof"
            finishDownload(sid, ok = ok, error = if (ok) null else reason)
            return
        }

        if (incomingPcUploads.containsKey(sid)) {
            finishIncomingPcUpload(sid, reason)
            return
        }

        closeStream(sid, null, notifyPeer = false)
    }

    private fun processScreenData(chunk: ByteArray) {
        var latestJpeg: ByteArray? = null
        var latestW = 0
        var latestH = 0
        synchronized(screenBuffer) {
            screenBuffer.write(chunk)
            val all = screenBuffer.toByteArray()
            var offset = 0
            while (all.size - offset >= 8) {
                val hdr = ByteBuffer.wrap(all, offset, 8).order(ByteOrder.BIG_ENDIAN)
                val payloadLen = hdr.int
                val w = hdr.short.toInt() and 0xFFFF
                val h = hdr.short.toInt() and 0xFFFF
                if (payloadLen <= 0 || payloadLen > 8 * 1024 * 1024) {
                    // Corrupt frame; resync by clearing buffer
                    screenBuffer.reset()
                    return
                }
                if (all.size - offset - 8 < payloadLen) break
                latestJpeg = all.copyOfRange(offset + 8, offset + 8 + payloadLen)
                latestW = w
                latestH = h
                offset += 8 + payloadLen
            }
            if (offset > 0) {
                val remaining = all.size - offset
                screenBuffer.reset()
                if (remaining > 0) {
                    screenBuffer.write(all, offset, remaining)
                }
            }
        }
        val jpeg = latestJpeg ?: return
        val bmp = BitmapFactory.decodeByteArray(jpeg, 0, jpeg.size) ?: return
        screenFrameSeq += 1
        _screenState.update {
            it.copy(
                isActive = true,
                isConnecting = false,
                frame = bmp,
                frameSeq = screenFrameSeq,
                width = if (latestW > 0) latestW else bmp.width,
                height = if (latestH > 0) latestH else bmp.height,
                error = null,
            )
        }
    }

    private fun handleControlMessage(json: JSONObject, writer: AegisMux.SynchronizedWriter) {
        when (json.optString("type")) {
            "hello_ack" -> {
                val actions = mutableListOf<String>()
                val arr: JSONArray? = json.optJSONArray("allowed_actions")
                if (arr != null) {
                    for (i in 0 until arr.length()) actions.add(arr.optString(i))
                }
                val pcCfgObj = json.optJSONObject("pc_config")
                val parsedPcCfg = pcCfgObj?.let { RemotePcConfig.fromJson(it) }
                _state.update {
                    it.copy(
                        pcName = json.optString("pc_name", it.pcName),
                        allowedPcActions = actions,
                        pcConfig = parsedPcCfg ?: it.pcConfig,
                    )
                }
            }
            "pc_config" -> {
                val ok = json.optBoolean("ok", false)
                if (ok) {
                    val cfgObj = json.optJSONObject("config")
                    val parsed = cfgObj?.let { RemotePcConfig.fromJson(it) }
                    _state.update {
                        it.copy(
                            pcName = parsed?.pcName?.ifBlank { it.pcName } ?: it.pcName,
                            allowedPcActions = parsed?.allowedActions ?: it.allowedPcActions,
                            pcConfig = parsed ?: it.pcConfig,
                            lastConfigStatus = "PC configuration synced",
                        )
                    }
                } else {
                    _state.update {
                        it.copy(lastConfigStatus = "PC rejected config: ${json.optString("error", "unknown")}")
                    }
                }
            }
            "fs_list_result" -> {
                val reqId = json.optString("id", "")
                val ok = json.optBoolean("ok", false)
                if (ok) {
                    val entries = mutableListOf<FileEntry>()
                    val arr = json.optJSONArray("entries")
                    if (arr != null) {
                        for (i in 0 until arr.length()) {
                            val e = arr.optJSONObject(i) ?: continue
                            entries.add(
                                FileEntry(
                                    name = e.optString("name", ""),
                                    isDir = e.optBoolean("is_dir", false),
                                    size = e.optLong("size", 0L),
                                    mtime = e.optLong("mtime", 0L),
                                )
                            )
                        }
                    }
                    pendingFsListRequests.remove(reqId)?.complete(entries)
                    _fileState.update {
                        it.copy(
                            currentPath = json.optString("path", ""),
                            rootLabel = json.optString("root", it.rootLabel),
                            entries = entries,
                            isLoading = false,
                            error = null,
                        )
                    }
                } else {
                    pendingFsListRequests.remove(reqId)?.complete(emptyList())
                    _fileState.update {
                        it.copy(
                            isLoading = false,
                            error = json.optString("error", "Unable to list PC files"),
                        )
                    }
                }
            }
            "phone_fs_list" -> {
                val reqId = json.optString("id", "")
                val relPath = json.optString("path", "")
                serviceScope.launch {
                    val resp = handlePhoneFsList(reqId, relPath)
                    runCatching { writer.writeFrame(AegisMux.Frame.ctrlJson(resp)) }
                }
            }
        }
    }

    private fun handlePhoneFsList(reqId: String, relPath: String): JSONObject {
        val cfg = vault.loadAppConfig()
        if (!cfg.allowFileAccess) {
            return JSONObject()
                .put("type", "phone_fs_list_result")
                .put("id", reqId)
                .put("ok", false)
                .put("error", "Phone file access is disabled. Enable it in Aye-Link Settings on the phone.")
        }
        return try {
            val root = getPhoneSharedRoot().canonicalFile
            val dir = resolveSafePhonePath(relPath)
            if (!dir.exists() || !dir.isDirectory) {
                throw IOException("Directory not found: ${relPath.ifEmpty { "/" }}")
            }
            val files = dir.listFiles()?.sortedWith(compareBy<File>({ !it.isDirectory }, { it.name.lowercase() }))
                ?: emptyList()
            val arr = JSONArray()
            for (f in files.take(1000)) {
                arr.put(
                    JSONObject()
                        .put("name", f.name)
                        .put("is_dir", f.isDirectory)
                        .put("size", if (f.isDirectory) 0L else f.length())
                        .put("mtime", f.lastModified() / 1000L)
                )
            }
            val relDisplay = if (dir.path == root.path) "" else dir.path.removePrefix(root.path + File.separator).replace('\\', '/')
            JSONObject()
                .put("type", "phone_fs_list_result")
                .put("id", reqId)
                .put("ok", true)
                .put("path", relDisplay)
                .put("entries", arr)
        } catch (e: Exception) {
            JSONObject()
                .put("type", "phone_fs_list_result")
                .put("id", reqId)
                .put("ok", false)
                .put("error", e.message ?: "Failed to list phone files")
        }
    }

    private fun handleStreamOpen(
        frame: AegisMux.Frame,
        writer: AegisMux.SynchronizedWriter,
    ) {
        val streamId = frame.streamId
        val req = runCatching { frame.jsonPayload() }.getOrNull()
        val target = req?.optString("target", "") ?: ""
        val cfg = vault.loadAppConfig()

        // PC pulling a file from the phone's shared folder
        if (target == "file_get") {
            if (!cfg.allowFileAccess) {
                writer.writeFrame(
                    AegisMux.Frame.streamOpenAck(streamId, ok = false, error = "Phone file access disabled")
                )
                return
            }
            val relPath = req?.optString("path", "") ?: ""
            serviceScope.launch {
                try {
                    val file = resolveSafePhonePath(relPath)
                    if (!file.isFile) {
                        writer.writeFrame(AegisMux.Frame.streamOpenAck(streamId, ok = false, error = "File not found: $relPath"))
                        return@launch
                    }
                    writer.writeFrame(
                        AegisMux.Frame.streamOpenAck(
                            streamId,
                            ok = true,
                            extra = JSONObject().put("size", file.length()).put("name", file.name),
                        )
                    )
                    file.inputStream().use { input ->
                        val buf = ByteArray(49152)
                        while (isActive) {
                            val n = input.read(buf)
                            if (n <= 0) break
                            writer.writeStreamChunks(streamId, buf, n)
                        }
                    }
                    writer.writeFrame(AegisMux.Frame.streamClose(streamId, "eof"))
                } catch (e: Exception) {
                    runCatching {
                        writer.writeFrame(AegisMux.Frame.streamOpenAck(streamId, ok = false, error = e.message ?: "Read error"))
                    }
                }
            }
            return
        }

        // PC pushing a file into the phone's shared folder
        if (target == "file_put") {
            if (!cfg.allowFileAccess) {
                writer.writeFrame(
                    AegisMux.Frame.streamOpenAck(streamId, ok = false, error = "Phone file access disabled")
                )
                return
            }
            val relPath = req?.optString("path", "") ?: ""
            try {
                val dest = resolveSafePhonePath(relPath)
                if (dest.isDirectory || dest.path == getPhoneSharedRoot().canonicalPath) {
                    throw IOException("Destination must be a file path")
                }
                dest.parentFile?.mkdirs()
                val tmp = File(dest.parentFile, ".${dest.name}.part")
                incomingPcUploads[streamId] = IncomingPcUpload(dest, tmp, FileOutputStream(tmp))
                writer.writeFrame(AegisMux.Frame.streamOpenAck(streamId, ok = true))
            } catch (e: Exception) {
                writer.writeFrame(AegisMux.Frame.streamOpenAck(streamId, ok = false, error = e.message ?: "Upload rejected"))
            }
            return
        }

        // Security invariant #1: User must explicitly permit remote scrcpy
        if (!cfg.allowRemoteScrcpy) {
            writer.writeFrame(
                AegisMux.Frame.streamOpenAck(streamId, ok = false, error = "Remote scrcpy disabled on phone")
            )
            return
        }

        // Security invariant #2: Only "adb" target is allowed for TCP forwarding (no SSRF)
        if (target != "adb") {
            writer.writeFrame(
                AegisMux.Frame.streamOpenAck(streamId, ok = false, error = "Unsupported tunnel target: $target")
            )
            return
        }

        val requestedPort = req?.optInt("port", cfg.configuredAdbPort) ?: cfg.configuredAdbPort
        val initialPort = if (requestedPort in 1024..65535) requestedPort else cfg.configuredAdbPort

        serviceScope.launch {
            try {
                var targetPort = initialPort
                if (!adbDiscoverer.isLoopbackPortOpen(targetPort)) {
                    // Optional rooted auto-start if explicitly opted in
                    if (cfg.rootAutoStartAdb) {
                        runCatching {
                            Runtime.getRuntime().exec(
                                arrayOf("su", "-c", "setprop service.adb.tcp.port 5555 && stop adbd && start adbd")
                            ).waitFor()
                            delay(500)
                            targetPort = 5555
                        }
                    }
                    // Optional Android 11+ Wireless Debugging NSD fallback
                    if (!adbDiscoverer.isLoopbackPortOpen(targetPort) && cfg.autoDiscoverWirelessAdb) {
                        adbDiscoverer.discoverWirelessDebugPort()?.let { discovered ->
                            targetPort = discovered
                            vault.configuredAdbPort = discovered
                        }
                    }
                }

                // Security invariant #3: Hardcoded loopback 127.0.0.1 ONLY!
                val localAdbSocket = Socket()
                localAdbSocket.tcpNoDelay = true
                localAdbSocket.connect(InetSocketAddress("127.0.0.1", targetPort), 5_000)

                activeStreams[streamId] = localAdbSocket
                _state.update { it.copy(activeScrcpyStreams = activeStreams.size, adbPort = targetPort, adbReady = true) }
                updateNotification("Remote scrcpy session active (mTLS)")
                writer.writeFrame(AegisMux.Frame.streamOpenAck(streamId, ok = true))

                val buf = ByteArray(32768)
                val input = localAdbSocket.inputStream
                while (isActive) {
                    val read = input.read(buf)
                    if (read <= 0) break
                    writer.writeStreamChunks(streamId, buf, read)
                }
            } catch (e: IOException) {
                if (!activeStreams.containsKey(streamId)) {
                    runCatching {
                        writer.writeFrame(
                            AegisMux.Frame.streamOpenAck(
                                streamId,
                                ok = false,
                                error = "Local ADB 127.0.0.1:$initialPort unreachable: ${e.message}",
                            )
                        )
                    }
                }
            } finally {
                closeStream(streamId, writer, notifyPeer = true)
            }
        }
    }

    private fun finishDownload(sid: Int, ok: Boolean, error: String?) {
        val dl = activeDownloads.remove(sid) ?: return
        runCatching { dl.output.flush(); dl.output.close() }
        dl.doneDeferred?.complete(ok)
        if (!ok) {
            dl.uri?.let { runCatching { contentResolver.delete(it, null, null) } }
            dl.fallbackFile?.let { runCatching { it.delete() } }
            if (dl.doneDeferred == null) {
                _fileState.update { it.copy(transferStatus = null, error = error ?: "Download failed") }
            }
        } else if (dl.doneDeferred == null) {
            val destDesc = if (dl.uri != null) "Downloads/Aye-Link/${dl.fileName}" else dl.fallbackFile?.name ?: dl.fileName
            _fileState.update {
                it.copy(
                    transferStatus = "Saved $destDesc (${formatBytes(dl.bytesWritten)})",
                    error = null,
                )
            }
        }
    }

    private fun finishIncomingPcUpload(sid: Int, reason: String) {
        val up = incomingPcUploads.remove(sid) ?: return
        runCatching { up.output.flush(); up.output.close() }
        if (reason.isEmpty() || reason == "eof") {
            if (up.destFile.exists()) up.destFile.delete()
            up.tmpFile.renameTo(up.destFile)
        } else {
            up.tmpFile.delete()
        }
    }

    private fun abortIncomingPcUpload(sid: Int) {
        val up = incomingPcUploads.remove(sid) ?: return
        runCatching { up.output.close() }
        up.tmpFile.delete()
    }

    private fun createDownloadSink(fileName: String): Triple<OutputStream, Uri?, File?> {
        val safeName = fileName.replace(Regex("[/\\\\:*?\"<>|]"), "_").ifBlank { "ayelink_download" }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val values = ContentValues().apply {
                put(MediaStore.Downloads.DISPLAY_NAME, safeName)
                put(MediaStore.Downloads.RELATIVE_PATH, "${Environment.DIRECTORY_DOWNLOADS}/Aye-Link")
            }
            val uri = contentResolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
            if (uri != null) {
                val out = contentResolver.openOutputStream(uri)
                if (out != null) return Triple(out, uri, null)
            }
        }
        val dest = File(getPhoneSharedRoot(), safeName)
        return Triple(FileOutputStream(dest), null, dest)
    }

    private fun closeStream(
        streamId: Int,
        writer: AegisMux.SynchronizedWriter?,
        notifyPeer: Boolean,
    ) {
        val sock = activeStreams.remove(streamId)
        if (sock != null) {
            runCatching { sock.close() }
        }
        _state.update { it.copy(activeScrcpyStreams = activeStreams.size) }
        if (activeStreams.isEmpty() && _state.value.connectionState == ConnectionState.CONNECTED) {
            updateNotification("Connected to ${_state.value.pcName} (mTLS active)")
        }
        if (notifyPeer && writer != null) {
            runCatching { writer.writeFrame(AegisMux.Frame.streamClose(streamId)) }
        }
    }

    private fun closeActiveConnection() {
        activeScreenStreamId = null
        synchronized(screenBuffer) { screenBuffer.reset() }
        _screenState.update { it.copy(isActive = false, isConnecting = false) }
        for (sid in activeDownloads.keys.toList()) {
            finishDownload(sid, ok = false, error = "Disconnected during download")
        }
        for (sid in incomingPcUploads.keys.toList()) {
            abortIncomingPcUpload(sid)
        }
        for ((_, def) in pendingStreamAcks) {
            def.complete(JSONObject().put("ok", false).put("error", "Disconnected"))
        }
        pendingStreamAcks.clear()
        for (sid in activeStreams.keys.toList()) {
            closeStream(sid, null, notifyPeer = false)
        }
        currentWriter = null
        runCatching { currentSocket?.close() }
        currentSocket = null
    }

    private fun sendControl(payload: JSONObject) {
        val writer = currentWriter ?: return
        serviceScope.launch {
            runCatching { writer.writeFrame(AegisMux.Frame.ctrlJson(payload)) }
        }
    }

    private fun buildStatusJson(type: String, adbPort: Int, adbReady: Boolean): JSONObject {
        val km = getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager
        val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager
        val bm = getSystemService(Context.BATTERY_SERVICE) as? BatteryManager
        val battery = bm?.getIntProperty(BatteryManager.BATTERY_PROPERTY_CAPACITY) ?: -1
        return JSONObject()
            .put("type", type)
            .put("device_name", "${Build.MANUFACTURER} ${Build.MODEL}".trim())
            .put("android_sdk", Build.VERSION.SDK_INT)
            .put("adb_port", adbPort)
            .put("adb_ready", adbReady)
            .put("locked", km?.isDeviceLocked ?: false)
            .put("screen_on", pm?.isInteractive ?: false)
            .put("battery", battery)
    }

    private fun syncLocks(cfg: AppConfig) {
        if (cfg.holdWakeLock) {
            val pm = getSystemService(Context.POWER_SERVICE) as PowerManager
            if (wakeLock?.isHeld != true) {
                wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "Aye-Link::TunnelWakeLock").apply {
                    setReferenceCounted(false)
                    acquire()
                }
            }
        } else {
            runCatching { if (wakeLock?.isHeld == true) wakeLock?.release() }
            wakeLock = null
        }

        if (cfg.holdWifiLock) {
            val wm = applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
            if (wifiLock?.isHeld != true) {
                @Suppress("DEPRECATION")
                wifiLock = wm?.createWifiLock(WifiManager.WIFI_MODE_FULL_HIGH_PERF, "Aye-Link::WifiLock")?.apply {
                    setReferenceCounted(false)
                    acquire()
                }
            }
        } else {
            runCatching { if (wifiLock?.isHeld == true) wifiLock?.release() }
            wifiLock = null
        }
    }

    private fun releaseLocks() {
        runCatching { if (wakeLock?.isHeld == true) wakeLock?.release() }
        runCatching { if (wifiLock?.isHeld == true) wifiLock?.release() }
        wakeLock = null
        wifiLock = null
    }

    private fun ensureNotificationChannel() {
        val nm = getSystemService(NotificationManager::class.java)
        val channel = NotificationChannel(
            CHANNEL_ID,
            "Aye-Link Encrypted Tunnel",
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            description = "Keeps the encrypted PC remote & scrcpy tunnel active when locked"
        }
        nm.createNotificationChannel(channel)
    }

    private fun buildNotification(text: String): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val killIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, AegisTunnelService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle("Aye-Link")
            .setContentText(text)
            .setOngoing(true)
            .setContentIntent(openIntent)
            .addAction(android.R.drawable.ic_menu_close_clear_cancel, "Kill Switch", killIntent)
            .build()
    }

    private fun updateNotification(text: String) {
        val nm = getSystemService(NotificationManager::class.java)
        nm.notify(NOTIFICATION_ID, buildNotification(text))
    }

    private fun startScreenShareImpl(fps: Int, maxWidth: Int, quality: Int, monitor: Int) {
        val writer = currentWriter ?: return
        stopScreenShareImpl()
        val sid = allocatePhoneStreamId()
        activeScreenStreamId = sid
        synchronized(screenBuffer) { screenBuffer.reset() }
        _screenState.update {
            it.copy(
                isConnecting = true,
                isActive = false,
                fps = fps,
                quality = quality,
                monitorIndex = monitor,
                error = null,
            )
        }
        serviceScope.launch {
            val req = JSONObject()
                .put("target", "screen")
                .put("fps", fps)
                .put("max_width", maxWidth)
                .put("quality", quality)
                .put("monitor", monitor)
            runCatching { writer.writeFrame(AegisMux.Frame.streamOpen(sid, req)) }
                .onFailure { err ->
                    activeScreenStreamId = null
                    _screenState.update { it.copy(isConnecting = false, isActive = false, error = err.message) }
                }
        }
    }

    private fun stopScreenShareImpl() {
        val sid = activeScreenStreamId ?: return
        activeScreenStreamId = null
        synchronized(screenBuffer) { screenBuffer.reset() }
        _screenState.update { it.copy(isActive = false, isConnecting = false) }
        val writer = currentWriter ?: return
        serviceScope.launch {
            runCatching { writer.writeFrame(AegisMux.Frame.streamClose(sid, "stopped")) }
        }
    }

    private fun requestPcFileListImpl(path: String) {
        val writer = currentWriter ?: return
        _fileState.update { it.copy(isLoading = true, error = null) }
        serviceScope.launch {
            val req = JSONObject()
                .put("type", "fs_list")
                .put("id", "fs_${System.currentTimeMillis()}")
                .put("path", path)
            runCatching { writer.writeFrame(AegisMux.Frame.ctrlJson(req)) }
                .onFailure { err ->
                    _fileState.update { it.copy(isLoading = false, error = err.message) }
                }
        }
    }

    private fun downloadPcFileImpl(remotePath: String, fileName: String) {
        val writer = currentWriter ?: return
        _fileState.update { it.copy(transferStatus = "Downloading $fileName...", error = null) }
        serviceScope.launch {
            try {
                val (out, uri, fallbackFile) = createDownloadSink(fileName)
                val sid = allocatePhoneStreamId()
                activeDownloads[sid] = ActiveDownload(fileName, out, uri, fallbackFile)
                val req = JSONObject()
                    .put("target", "file_get")
                    .put("path", remotePath)
                writer.writeFrame(AegisMux.Frame.streamOpen(sid, req))
            } catch (e: Exception) {
                _fileState.update { it.copy(transferStatus = null, error = e.message ?: "Download failed") }
            }
        }
    }

    private fun uploadFileToPcImpl(contentUri: Uri, targetDir: String, fileName: String) {
        val writer = currentWriter ?: return
        val remotePath = if (targetDir.isBlank()) fileName else "$targetDir/$fileName"
        _fileState.update { it.copy(transferStatus = "Uploading $fileName...", error = null) }
        serviceScope.launch {
            val sid = allocatePhoneStreamId()
            val ackDef = CompletableDeferred<JSONObject>()
            pendingStreamAcks[sid] = ackDef
            try {
                val size = contentResolver.openAssetFileDescriptor(contentUri, "r")?.use { it.length } ?: 0L
                val req = JSONObject()
                    .put("target", "file_put")
                    .put("path", remotePath)
                    .put("size", if (size >= 0L) size else 0L)
                writer.writeFrame(AegisMux.Frame.streamOpen(sid, req))
                val ack = withTimeoutOrNull(15_000) { ackDef.await() }
                if (ack == null || !ack.optBoolean("ok", false)) {
                    throw IOException(ack?.optString("error", "Upload rejected") ?: "Upload timed out")
                }
                var sent = 0L
                contentResolver.openInputStream(contentUri)?.use { input ->
                    val buf = ByteArray(49152)
                    while (isActive) {
                        val n = input.read(buf)
                        if (n <= 0) break
                        writer.writeStreamChunks(sid, buf, n)
                        sent += n
                    }
                } ?: throw IOException("Unable to read selected file")
                writer.writeFrame(AegisMux.Frame.streamClose(sid, "eof"))
                _fileState.update {
                    it.copy(transferStatus = "Uploaded $fileName (${formatBytes(sent)})", error = null)
                }
                delay(150)
                requestPcFileListImpl(targetDir)
            } catch (e: Exception) {
                pendingStreamAcks.remove(sid)
                runCatching { writer.writeFrame(AegisMux.Frame.streamClose(sid, "error")) }
                _fileState.update { it.copy(transferStatus = null, error = e.message ?: "Upload failed") }
            }
        }
    }

    companion object {
        const val ACTION_START = "dev.ayelink.app.action.START"
        const val ACTION_STOP = "dev.ayelink.app.action.STOP"
        const val ACTION_RECONNECT = "dev.ayelink.app.action.RECONNECT"
        private const val CHANNEL_ID = "ayelink_tunnel"
        private const val NOTIFICATION_ID = 4201

        private val _state = MutableStateFlow(TunnelUiState())
        val state: StateFlow<TunnelUiState> = _state.asStateFlow()

        private val _screenState = MutableStateFlow(ScreenShareState())
        val screenState: StateFlow<ScreenShareState> = _screenState.asStateFlow()

        private val _fileState = MutableStateFlow(FileBrowserState())
        val fileState: StateFlow<FileBrowserState> = _fileState.asStateFlow()

        @Volatile
        private var activeInstance: AegisTunnelService? = null

        fun start(context: Context) {
            val intent = Intent(context, AegisTunnelService::class.java).setAction(ACTION_START)
            context.startForegroundService(intent)
        }

        fun reconnect(context: Context) {
            val intent = Intent(context, AegisTunnelService::class.java).setAction(ACTION_RECONNECT)
            context.startForegroundService(intent)
        }

        fun stop(context: Context) {
            val intent = Intent(context, AegisTunnelService::class.java).setAction(ACTION_STOP)
            context.startService(intent)
        }

        fun requestPcConfig() {
            activeInstance?.sendControl(JSONObject().put("type", "get_pc_config"))
        }

        fun updatePcConfig(patch: JSONObject) {
            activeInstance?.sendControl(
                JSONObject()
                    .put("type", "update_pc_config")
                    .put("config", patch)
            )
        }

        fun sendMouseMove(dx: Int, dy: Int) {
            activeInstance?.sendControl(JSONObject().put("type", "mouse_move").put("dx", dx).put("dy", dy))
        }

        fun sendMouseMoveAbs(xNorm: Float, yNorm: Float) {
            activeInstance?.sendControl(
                JSONObject()
                    .put("type", "mouse_move_abs")
                    .put("x", xNorm.coerceIn(0f, 1f).toDouble())
                    .put("y", yNorm.coerceIn(0f, 1f).toDouble())
            )
        }

        fun sendMouseClick(button: String = "left", action: String = "click") {
            activeInstance?.sendControl(
                JSONObject().put("type", "mouse_click").put("button", button).put("action", action)
            )
        }

        fun sendMouseScroll(dx: Int, dy: Int) {
            activeInstance?.sendControl(JSONObject().put("type", "mouse_scroll").put("dx", dx).put("dy", dy))
        }

        fun sendKeyEvent(key: String, modifiers: List<String> = emptyList()) {
            activeInstance?.sendControl(
                JSONObject()
                    .put("type", "key_event")
                    .put("key", key)
                    .put("modifiers", JSONArray(modifiers))
            )
        }

        fun sendTextInput(text: String) {
            activeInstance?.sendControl(JSONObject().put("type", "text_input").put("text", text))
        }

        fun sendPcAction(action: String) {
            activeInstance?.sendControl(JSONObject().put("type", "pc_action").put("action", action))
        }

        fun sendClipboard(text: String) {
            activeInstance?.sendControl(JSONObject().put("type", "clipboard_set").put("text", text))
        }

        fun startScreenShare(fps: Int = 12, maxWidth: Int = 1280, quality: Int = 65, monitor: Int = 0) {
            activeInstance?.startScreenShareImpl(fps, maxWidth, quality, monitor)
        }

        fun stopScreenShare() {
            activeInstance?.stopScreenShareImpl()
        }

        fun requestPcFileList(path: String = "") {
            activeInstance?.requestPcFileListImpl(path)
        }

        fun downloadPcFile(remotePath: String, fileName: String) {
            activeInstance?.downloadPcFileImpl(remotePath, fileName)
        }

        fun uploadFileToPc(uri: Uri, targetDir: String, fileName: String) {
            activeInstance?.uploadFileToPcImpl(uri, targetDir, fileName)
        }

        fun sharedFolderPath(context: Context): String {
            val base = context.getExternalFilesDir(null) ?: context.filesDir
            return File(base, "shared").absolutePath
        }

        fun listPcFilesBlocking(path: String, timeoutMs: Long = 10_000L): List<FileEntry> {
            val inst = activeInstance ?: return emptyList()
            val writer = inst.currentWriter ?: return emptyList()
            val reqId = "saf_${System.nanoTime()}"
            val def = CompletableDeferred<List<FileEntry>>()
            inst.pendingFsListRequests[reqId] = def
            inst.serviceScope.launch {
                val req = JSONObject()
                    .put("type", "fs_list")
                    .put("id", reqId)
                    .put("path", path)
                runCatching { writer.writeFrame(AegisMux.Frame.ctrlJson(req)) }
                    .onFailure { def.complete(emptyList()) }
            }
            return kotlinx.coroutines.runBlocking {
                withTimeoutOrNull(timeoutMs) { def.await() } ?: run {
                    inst.pendingFsListRequests.remove(reqId)
                    emptyList()
                }
            }
        }

        fun downloadPcFileToFileBlocking(remotePath: String, destFile: File, timeoutMs: Long = 60_000L): Boolean {
            val inst = activeInstance ?: return false
            val writer = inst.currentWriter ?: return false
            val def = CompletableDeferred<Boolean>()
            val sid = inst.allocatePhoneStreamId()
            return try {
                val out = FileOutputStream(destFile)
                inst.activeDownloads[sid] = ActiveDownload(
                    fileName = destFile.name,
                    output = out,
                    uri = null,
                    fallbackFile = destFile,
                    doneDeferred = def,
                )
                inst.serviceScope.launch {
                    val req = JSONObject()
                        .put("target", "file_get")
                        .put("path", remotePath)
                    runCatching { writer.writeFrame(AegisMux.Frame.streamOpen(sid, req)) }
                        .onFailure { inst.finishDownload(sid, ok = false, error = it.message) }
                }
                kotlinx.coroutines.runBlocking {
                    withTimeoutOrNull(timeoutMs) { def.await() } ?: false
                }
            } catch (_: Exception) {
                false
            }
        }

        fun uploadFileFromFileBlocking(localFile: File, remotePath: String, timeoutMs: Long = 60_000L): Boolean {
            val inst = activeInstance ?: return false
            val writer = inst.currentWriter ?: return false
            val sid = inst.allocatePhoneStreamId()
            val ackDef = CompletableDeferred<JSONObject>()
            inst.pendingStreamAcks[sid] = ackDef
            return kotlinx.coroutines.runBlocking {
                try {
                    val req = JSONObject()
                        .put("target", "file_put")
                        .put("path", remotePath)
                        .put("size", localFile.length())
                    writer.writeFrame(AegisMux.Frame.streamOpen(sid, req))
                    val ack = withTimeoutOrNull(15_000L) { ackDef.await() }
                    if (ack == null || !ack.optBoolean("ok", false)) return@runBlocking false
                    localFile.inputStream().use { input ->
                        val buf = ByteArray(49152)
                        while (true) {
                            val n = input.read(buf)
                            if (n <= 0) break
                            writer.writeStreamChunks(sid, buf, n)
                        }
                    }
                    writer.writeFrame(AegisMux.Frame.streamClose(sid, "eof"))
                    true
                } catch (_: Exception) {
                    inst.pendingStreamAcks.remove(sid)
                    runCatching { writer.writeFrame(AegisMux.Frame.streamClose(sid, "error")) }
                    false
                }
            }
        }

        private fun formatBytes(bytes: Long): String = when {
            bytes < 1024L -> "$bytes B"
            bytes < 1024L * 1024L -> "%.1f KB".format(bytes / 1024.0)
            else -> "%.1f MB".format(bytes / (1024.0 * 1024.0))
        }
    }
}
