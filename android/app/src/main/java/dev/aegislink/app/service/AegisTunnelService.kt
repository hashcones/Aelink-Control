package dev.aegislink.app.service

import android.app.KeyguardManager
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.net.wifi.WifiManager
import android.os.BatteryManager
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import androidx.core.app.NotificationCompat
import dev.aegislink.app.adb.AdbPortDiscoverer
import dev.aegislink.app.crypto.AppConfig
import dev.aegislink.app.crypto.SecureVault
import dev.aegislink.app.protocol.AegisMux
import dev.aegislink.app.ui.MainActivity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedReader
import java.io.DataInputStream
import java.io.IOException
import java.io.InputStreamReader
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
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
    private var currentSocket: SSLSocket? = null
    private var currentWriter: AegisMux.SynchronizedWriter? = null

    private val activeStreams = ConcurrentHashMap<Int, Socket>()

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
                syncLocks(vault.loadAppConfig())
                tunnelJob?.cancel()
                closeActiveConnection()
                startTunnelLoop()
            }
            ACTION_START, null -> {
                startForeground(NOTIFICATION_ID, buildNotification("Connecting via TLS 1.3 mTLS..."))
                syncLocks(vault.loadAppConfig())
                startTunnelLoop()
            }
        }
        return START_STICKY
    }

    override fun onDestroy() {
        activeInstance = null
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
        closeActiveConnection()
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun startTunnelLoop() {
        if (tunnelJob?.isActive == true) return
        tunnelJob = serviceScope.launch {
            var backoffMs = vault.loadAppConfig().reconnectMinSec * 1000L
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

                val transportLabel = if (cfg.useRelay && cfg.relayHost.isNotBlank() && cfg.relayRoom.length >= 32) {
                    "Zero-Knowledge Relay (mTLS)"
                } else {
                    "Direct TLS 1.3 mTLS"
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
                    runSingleSession(profile.host, profile.port, profile.pcName, cfg, transportLabel)
                    backoffMs = cfg.reconnectMinSec * 1000L
                } catch (e: Exception) {
                    val msg = e.message ?: e.javaClass.simpleName
                    _state.update {
                        it.copy(
                            connectionState = ConnectionState.RECONNECTING,
                            statusDetail = "Reconnecting in ${backoffMs / 1000}s ($msg)",
                            lastError = msg,
                            activeScrcpyStreams = 0,
                        )
                    }
                    updateNotification("Reconnecting to ${profile.pcName}...")
                } finally {
                    closeActiveConnection()
                }

                if (!isActive) break
                delay(backoffMs)
                val maxBackoffMs = cfg.reconnectMaxSec * 1000L
                backoffMs = (backoffMs * 2).coerceAtMost(maxBackoffMs)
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
            tlsSocket.connect(InetSocketAddress(host, port), 10_000)
            tlsSocket.startHandshake()
            return tlsSocket
        }
    }

    private suspend fun runSingleSession(
        host: String,
        port: Int,
        pcName: String,
        cfg: AppConfig,
        transportLabel: String,
    ) {
        val tlsSocket = openTlsSocket(host, port, cfg)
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
            AegisMux.FrameType.CTRL_JSON -> handleControlMessage(frame.jsonPayload())
            AegisMux.FrameType.STREAM_OPEN -> handleStreamOpen(frame, writer)
            AegisMux.FrameType.STREAM_DATA -> {
                val localSock = activeStreams[frame.streamId] ?: return
                runCatching {
                    localSock.outputStream.write(frame.payload)
                    localSock.outputStream.flush()
                }.onFailure {
                    closeStream(frame.streamId, writer, notifyPeer = true)
                }
            }
            AegisMux.FrameType.STREAM_CLOSE -> closeStream(frame.streamId, writer, notifyPeer = false)
            AegisMux.FrameType.STREAM_OPEN_ACK -> Unit
        }
    }

    private fun handleControlMessage(json: JSONObject) {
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

        // Security invariant #1: User must explicitly permit remote scrcpy
        if (!cfg.allowRemoteScrcpy) {
            writer.writeFrame(
                AegisMux.Frame.streamOpenAck(streamId, ok = false, error = "Remote scrcpy disabled on phone")
            )
            return
        }

        // Security invariant #2: Only "adb" target is allowed — never arbitrary hosts/ports (no SSRF)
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
                wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "AegisLink::TunnelWakeLock").apply {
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
                wifiLock = wm?.createWifiLock(WifiManager.WIFI_MODE_FULL_HIGH_PERF, "AegisLink::WifiLock")?.apply {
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
            "AegisLink Encrypted Tunnel",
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
            .setContentTitle("AegisLink")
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

    companion object {
        const val ACTION_START = "dev.aegislink.app.action.START"
        const val ACTION_STOP = "dev.aegislink.app.action.STOP"
        const val ACTION_RECONNECT = "dev.aegislink.app.action.RECONNECT"
        private const val CHANNEL_ID = "aegislink_tunnel"
        private const val NOTIFICATION_ID = 4201

        private val _state = MutableStateFlow(TunnelUiState())
        val state: StateFlow<TunnelUiState> = _state.asStateFlow()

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
    }
}
