package dev.ayelink.app.ui

import android.Manifest
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.PowerManager
import android.provider.Settings
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.gestures.detectDragGestures
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.DesktopWindows
import androidx.compose.material.icons.filled.Folder
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Mouse
import androidx.compose.material.icons.filled.PhoneAndroid
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.SkipNext
import androidx.compose.material.icons.filled.SkipPrevious
import androidx.compose.material.icons.filled.VolumeDown
import androidx.compose.material.icons.filled.VolumeOff
import androidx.compose.material.icons.filled.VolumeUp
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Slider
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import com.google.mlkit.vision.barcode.common.Barcode
import com.google.mlkit.vision.codescanner.GmsBarcodeScannerOptions
import com.google.mlkit.vision.codescanner.GmsBarcodeScanning
import dev.ayelink.app.R
import dev.ayelink.app.adb.AdbPortDiscoverer
import dev.ayelink.app.crypto.AppConfig
import dev.ayelink.app.crypto.SecureVault
import dev.ayelink.app.pairing.PairingClient
import dev.ayelink.app.service.AegisTunnelService
import dev.ayelink.app.service.ConnectionState
import dev.ayelink.app.service.RemotePcConfig
import dev.ayelink.app.service.TunnelUiState
import kotlinx.coroutines.launch
import org.json.JSONObject
import kotlin.math.roundToInt

class MainActivity : FragmentActivity() {

    private lateinit var vault: SecureVault
    private var incomingPairingUri by mutableStateOf<String?>(null)
    private var unlocked by mutableStateOf(true)

    private val notifPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { /* optional */ }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        vault = SecureVault(this)
        incomingPairingUri = intent?.dataString

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            notifPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }

        if (vault.requireBiometricForControl) {
            unlocked = false
            promptBiometricUnlock()
        }

        setContent {
            AegisTheme {
                Box(modifier = Modifier.fillMaxSize()) {
                    if (!unlocked) {
                        LockedGateScreen(onUnlockClick = { promptBiometricUnlock() })
                    } else {
                        AyeLinkAppScreen(
                            vault = vault,
                            initialPairingUri = incomingPairingUri,
                        )
                    }
                    // Cold-start launch animation (skipped when resuming from background)
                    AyeLinkSplashOverlay()
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        intent.dataString?.let { incomingPairingUri = it }
    }

    private fun promptBiometricUnlock() {
        val executor = ContextCompat.getMainExecutor(this)
        val prompt = BiometricPrompt(
            this,
            executor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    unlocked = true
                }
            },
        )
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle("Unlock Aye-Link")
            .setSubtitle("Verify your identity to control your PC or manage mTLS keys")
            .setAllowedAuthenticators(
                BiometricManager.Authenticators.BIOMETRIC_STRONG or
                    BiometricManager.Authenticators.DEVICE_CREDENTIAL
            )
            .build()
        prompt.authenticate(info)
    }
}

@Composable
private fun LockedGateScreen(onUnlockClick: () -> Unit) {
    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
        contentAlignment = Alignment.Center,
    ) {
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            Icon(
                Icons.Default.Lock,
                contentDescription = "Locked",
                tint = MaterialTheme.colorScheme.primary,
                modifier = Modifier.size(56.dp),
            )
            Spacer(Modifier.height(16.dp))
            Text("Aye-Link Vault Locked", style = MaterialTheme.typography.headlineSmall)
            Spacer(Modifier.height(12.dp))
            Button(onClick = onUnlockClick) { Text("Unlock with Biometrics") }
        }
    }
}

@Composable
private fun AyeLinkAppScreen(
    vault: SecureVault,
    initialPairingUri: String?,
) {
    val tunnelState by AegisTunnelService.state.collectAsState()
    var isPaired by remember { mutableStateOf(vault.isPaired()) }
    var selectedTab by remember { mutableIntStateOf(if (vault.isPaired()) 0 else 4) }
    var showPairingSubTab by remember { mutableStateOf(!vault.isPaired() || initialPairingUri != null) }
    var appConfig by remember { mutableStateOf(vault.loadAppConfig()) }

    fun persistConfig(updated: AppConfig) {
        vault.saveAppConfig(updated)
        appConfig = vault.loadAppConfig()
    }

    Scaffold(
        bottomBar = {
            NavigationBar {
                NavigationBarItem(
                    selected = selectedTab == 0,
                    onClick = { selectedTab = 0 },
                    icon = { Icon(Icons.Default.Mouse, contentDescription = "PC Remote") },
                    label = { Text("Remote") },
                )
                NavigationBarItem(
                    selected = selectedTab == 1,
                    onClick = { selectedTab = 1 },
                    icon = { Icon(Icons.Default.DesktopWindows, contentDescription = "PC Screen") },
                    label = { Text("Screen") },
                )
                NavigationBarItem(
                    selected = selectedTab == 2,
                    onClick = {
                        selectedTab = 2
                        if (tunnelState.connectionState == ConnectionState.CONNECTED) {
                            AegisTunnelService.requestPcConfig()
                        }
                    },
                    icon = { Icon(Icons.Default.Folder, contentDescription = "Files") },
                    label = { Text("Files") },
                )
                NavigationBarItem(
                    selected = selectedTab == 3,
                    onClick = { selectedTab = 3 },
                    icon = { Icon(Icons.Default.PhoneAndroid, contentDescription = "scrcpy") },
                    label = { Text("scrcpy") },
                )
                NavigationBarItem(
                    selected = selectedTab == 4,
                    onClick = {
                        selectedTab = 4
                        if (tunnelState.connectionState == ConnectionState.CONNECTED) {
                            AegisTunnelService.requestPcConfig()
                        }
                    },
                    icon = { Icon(Icons.Default.Settings, contentDescription = "Settings") },
                    label = { Text("Settings") },
                )
            }
        },
    ) { padding ->
        Box(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding),
        ) {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(horizontal = 16.dp, vertical = 12.dp)
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                TunnelStatusHeader(state = tunnelState, isPaired = isPaired)

                when (selectedTab) {
                    0 -> PcRemoteTab(state = tunnelState, appConfig = appConfig)
                    1 -> PcScreenShareTab(state = tunnelState, appConfig = appConfig)
                    2 -> FileAccessTab(
                        state = tunnelState,
                        appConfig = appConfig,
                        onConfigChange = ::persistConfig,
                    )
                    3 -> RemoteScrcpyTab(
                        vault = vault,
                        state = tunnelState,
                        appConfig = appConfig,
                        onConfigChange = ::persistConfig,
                    )
                    4 -> {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            FilterChip(
                                selected = !showPairingSubTab,
                                onClick = { showPairingSubTab = false },
                                label = { Text("Settings") },
                            )
                            FilterChip(
                                selected = showPairingSubTab,
                                onClick = { showPairingSubTab = true },
                                leadingIcon = { Icon(Icons.Default.Security, contentDescription = null, modifier = Modifier.size(16.dp)) },
                                label = { Text("Pairing & Keys") },
                            )
                        }
                        if (showPairingSubTab) {
                            PairingSecurityTab(
                                vault = vault,
                                initialUri = initialPairingUri,
                                onPairingChanged = { paired ->
                                    isPaired = paired
                                    appConfig = vault.loadAppConfig()
                                    if (paired) {
                                        showPairingSubTab = false
                                        selectedTab = 0
                                    }
                                },
                            )
                        } else {
                            AllSettingsTab(
                                state = tunnelState,
                                appConfig = appConfig,
                                isPaired = isPaired,
                                onConfigChange = ::persistConfig,
                            )
                        }
                    }
                }
            }

            // Gesture-invoked, auto-hiding Windows shortcuts tray on Remote & Screen tabs
            if (selectedTab == 0 || selectedTab == 1) {
                WindowsShortcutsOverlay(
                    enabled = tunnelState.connectionState == ConnectionState.CONNECTED,
                    hapticEnabled = appConfig.hapticFeedback,
                )
            }
        }
    }
}

@Composable
private fun TunnelStatusHeader(
    state: TunnelUiState,
    isPaired: Boolean,
) {
    val context = LocalContext.current
    val statusColor = when (state.connectionState) {
        ConnectionState.CONNECTED -> MaterialTheme.colorScheme.secondary
        ConnectionState.CONNECTING, ConnectionState.RECONNECTING -> MaterialTheme.colorScheme.tertiary
        ConnectionState.ERROR -> MaterialTheme.colorScheme.error
        ConnectionState.STOPPED -> Color(0xFF64748B)
    }
    val running = state.connectionState != ConnectionState.STOPPED

    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        shape = RoundedCornerShape(20.dp),
    ) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(modifier = Modifier.size(40.dp)) {
                    Image(
                        painter = painterResource(id = R.drawable.ayelink_icon),
                        contentDescription = "Aye-Link",
                        modifier = Modifier
                            .size(38.dp)
                            .clip(RoundedCornerShape(10.dp)),
                    )
                    Box(
                        modifier = Modifier
                            .align(Alignment.BottomEnd)
                            .size(12.dp)
                            .clip(CircleShape)
                            .background(MaterialTheme.colorScheme.surface)
                            .padding(2.dp)
                            .clip(CircleShape)
                            .background(statusColor),
                    )
                }
                Spacer(Modifier.width(12.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = if (state.pcName.isNotBlank()) "Aye-Link • ${state.pcName}" else "Aye-Link",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold,
                    )
                    Text(
                        text = state.statusDetail,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.75f),
                    )
                }
                Button(
                    enabled = isPaired,
                    onClick = {
                        if (running) AegisTunnelService.stop(context)
                        else AegisTunnelService.start(context)
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = if (running) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary
                    ),
                ) {
                    Text(if (running) "Stop" else "Connect")
                }
            }

            if (state.activeScrcpyStreams > 0) {
                Text(
                    text = "Encrypted scrcpy tunnel active (${state.activeScrcpyStreams} stream)",
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.secondary,
                )
            }
        }
    }
}

@Composable
private fun PcRemoteTab(state: TunnelUiState, appConfig: AppConfig) {
    val connected = state.connectionState == ConnectionState.CONNECTED
    val haptic = LocalHapticFeedback.current
    var textToSend by remember { mutableStateOf("") }

    fun maybeHaptic() {
        if (appConfig.hapticFeedback) {
            haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
        }
    }

    val scrollStep = if (appConfig.invertScroll) -appConfig.scrollSensitivity else appConfig.scrollSensitivity

    // Interactive Touchpad driven by configurable sensitivity & haptics
    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
        shape = RoundedCornerShape(16.dp),
    ) {
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .height(220.dp)
                .border(1.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.35f), RoundedCornerShape(16.dp))
                .pointerInput(connected, appConfig.hapticFeedback) {
                    detectTapGestures(
                        onTap = {
                            if (connected) {
                                maybeHaptic()
                                AegisTunnelService.sendMouseClick("left", "click")
                            }
                        },
                        onDoubleTap = {
                            if (connected) {
                                maybeHaptic()
                                AegisTunnelService.sendMouseClick("left", "double")
                            }
                        },
                        onLongPress = {
                            if (connected) {
                                maybeHaptic()
                                AegisTunnelService.sendMouseClick("right", "click")
                            }
                        },
                    )
                }
                .pointerInput(connected, appConfig.touchpadSensitivity) {
                    detectDragGestures { change, dragAmount ->
                        change.consume()
                        if (connected) {
                            AegisTunnelService.sendMouseMove(
                                (dragAmount.x * appConfig.touchpadSensitivity).roundToInt(),
                                (dragAmount.y * appConfig.touchpadSensitivity).roundToInt(),
                            )
                        }
                    }
                },
            contentAlignment = Alignment.Center,
        ) {
            Text(
                text = if (connected) {
                    "Touchpad (${"%.1f".format(appConfig.touchpadSensitivity)}x)\nDrag to move • Tap = Left • Long-press = Right"
                } else {
                    "Connect tunnel to control PC"
                },
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.65f),
            )
        }
    }

    // Mouse buttons & configurable scroll
    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        OutlinedButton(
            enabled = connected,
            onClick = { maybeHaptic(); AegisTunnelService.sendMouseClick("left", "click") },
            modifier = Modifier.weight(1f),
        ) { Text("Left") }
        OutlinedButton(
            enabled = connected,
            onClick = { maybeHaptic(); AegisTunnelService.sendMouseScroll(0, scrollStep) },
            modifier = Modifier.weight(1f),
        ) { Text("Scroll ▲") }
        OutlinedButton(
            enabled = connected,
            onClick = { maybeHaptic(); AegisTunnelService.sendMouseScroll(0, -scrollStep) },
            modifier = Modifier.weight(1f),
        ) { Text("Scroll ▼") }
        OutlinedButton(
            enabled = connected,
            onClick = { maybeHaptic(); AegisTunnelService.sendMouseClick("right", "click") },
            modifier = Modifier.weight(1f),
        ) { Text("Right") }
    }

    // Text input & clipboard push
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        OutlinedTextField(
            value = textToSend,
            onValueChange = { textToSend = it },
            label = { Text("Type or send clipboard to PC") },
            singleLine = true,
            modifier = Modifier.weight(1f),
        )
        Button(
            enabled = connected && textToSend.isNotEmpty(),
            onClick = {
                maybeHaptic()
                AegisTunnelService.sendTextInput(textToSend)
                textToSend = ""
            },
        ) { Text("Type") }
    }

    // Media & Safe PC Actions
    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text("Media & Quick Keys", style = MaterialTheme.typography.titleSmall)
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceEvenly) {
                IconButton(enabled = connected, onClick = { maybeHaptic(); AegisTunnelService.sendKeyEvent("volume_down") }) {
                    Icon(Icons.Default.VolumeDown, contentDescription = "Vol-")
                }
                IconButton(enabled = connected, onClick = { maybeHaptic(); AegisTunnelService.sendKeyEvent("volume_mute") }) {
                    Icon(Icons.Default.VolumeOff, contentDescription = "Mute")
                }
                IconButton(enabled = connected, onClick = { maybeHaptic(); AegisTunnelService.sendKeyEvent("volume_up") }) {
                    Icon(Icons.Default.VolumeUp, contentDescription = "Vol+")
                }
                IconButton(enabled = connected, onClick = { maybeHaptic(); AegisTunnelService.sendKeyEvent("media_prev") }) {
                    Icon(Icons.Default.SkipPrevious, contentDescription = "Prev")
                }
                IconButton(enabled = connected, onClick = { maybeHaptic(); AegisTunnelService.sendKeyEvent("media_play_pause") }) {
                    Icon(Icons.Default.PlayArrow, contentDescription = "Play/Pause")
                }
                IconButton(enabled = connected, onClick = { maybeHaptic(); AegisTunnelService.sendKeyEvent("media_next") }) {
                    Icon(Icons.Default.SkipNext, contentDescription = "Next")
                }
            }

            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(
                    enabled = connected,
                    onClick = { maybeHaptic(); AegisTunnelService.sendPcAction("lock_screen") },
                    modifier = Modifier.weight(1f),
                ) {
                    Icon(Icons.Default.Lock, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("Lock PC")
                }
                OutlinedButton(
                    enabled = connected,
                    onClick = { maybeHaptic(); AegisTunnelService.sendKeyEvent("enter") },
                    modifier = Modifier.weight(1f),
                ) { Text("Enter") }
                OutlinedButton(
                    enabled = connected,
                    onClick = { maybeHaptic(); AegisTunnelService.sendKeyEvent("escape") },
                    modifier = Modifier.weight(1f),
                ) { Text("Esc") }
            }

            if (state.allowedPcActions.isNotEmpty()) {
                Text("PC Allowlisted Actions", style = MaterialTheme.typography.labelLarge)
                state.allowedPcActions.forEach { actionId ->
                    OutlinedButton(
                        enabled = connected,
                        onClick = { maybeHaptic(); AegisTunnelService.sendPcAction("custom:$actionId") },
                        modifier = Modifier.fillMaxWidth(),
                    ) { Text("Run: $actionId") }
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun RemoteScrcpyTab(
    vault: SecureVault,
    state: TunnelUiState,
    appConfig: AppConfig,
    onConfigChange: (AppConfig) -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val discoverer = remember { AdbPortDiscoverer(context) }

    var adbPortText by remember(appConfig.configuredAdbPort) { mutableStateOf(appConfig.configuredAdbPort.toString()) }
    var probeMessage by remember { mutableStateOf<String?>(null) }

    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            SettingSwitchRow(
                title = "Allow Remote scrcpy While Locked",
                subtitle = "Tunnels strictly to 127.0.0.1 loopback over pinned TLS 1.3 mTLS.",
                checked = appConfig.allowRemoteScrcpy,
                onCheckedChange = { onConfigChange(appConfig.copy(allowRemoteScrcpy = it)) },
            )

            Text(
                text = "Local ADB 127.0.0.1:${state.adbPort} — " +
                    if (state.adbReady) "READY" else "Not listening yet",
                color = if (state.adbReady) MaterialTheme.colorScheme.secondary else MaterialTheme.colorScheme.tertiary,
                style = MaterialTheme.typography.labelLarge,
            )

            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    value = adbPortText,
                    onValueChange = { adbPortText = it.filter(Char::isDigit).take(5) },
                    label = { Text("Local ADB Port") },
                    singleLine = true,
                    modifier = Modifier.weight(1f),
                )
                Button(onClick = {
                    val p = adbPortText.toIntOrNull()
                    if (p != null && p in 1024..65535) {
                        onConfigChange(appConfig.copy(configuredAdbPort = p))
                        scope.launch {
                            val ok = discoverer.isLoopbackPortOpen(p)
                            probeMessage = if (ok) "127.0.0.1:$p is reachable!" else "Saved port $p (not open yet)"
                        }
                    }
                }) { Text("Save") }
            }

            OutlinedButton(
                onClick = {
                    scope.launch {
                        probeMessage = "Scanning local Wireless Debugging port..."
                        val found = discoverer.discoverWirelessDebugPort()
                        if (found != null) {
                            adbPortText = found.toString()
                            onConfigChange(appConfig.copy(configuredAdbPort = found))
                            probeMessage = "Auto-detected Wireless Debugging on 127.0.0.1:$found"
                        } else {
                            probeMessage = "No Wireless Debugging port detected. Enable Wireless Debugging or run `adb tcpip 5555` once over USB."
                        }
                    }
                },
                modifier = Modifier.fillMaxWidth(),
            ) { Text("Auto-Detect Android 11+ Wireless Debugging Port") }

            probeMessage?.let {
                Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.primary)
            }

            SettingSwitchRow(
                title = "Auto-Fallback to Wireless Debugging",
                subtitle = "Automatically probe mDNS Wireless Debugging if fixed port 5555 is closed.",
                checked = appConfig.autoDiscoverWirelessAdb,
                onCheckedChange = { onConfigChange(appConfig.copy(autoDiscoverWirelessAdb = it)) },
            )

            SettingSwitchRow(
                title = "Rooted Device: Auto-Start adbd on 5555",
                subtitle = "Optional: uses `su` if ADB loopback is closed after reboot.",
                checked = appConfig.rootAutoStartAdb,
                onCheckedChange = { onConfigChange(appConfig.copy(rootAutoStartAdb = it)) },
            )

            val pm = context.getSystemService(PowerManager::class.java)
            val ignoringBattery = pm?.isIgnoringBatteryOptimizations(context.packageName) == true
            if (!ignoringBattery) {
                Button(
                    onClick = {
                        val intent = Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS).apply {
                            data = Uri.parse("package:${context.packageName}")
                        }
                        context.startActivity(intent)
                    },
                    modifier = Modifier.fillMaxWidth(),
                ) { Text("Exempt from Battery Optimization (For Locked Mode)") }
            } else {
                Text(
                    "Battery optimization exempted — tunnel stays alive when locked.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.secondary,
                )
            }
        }
    }

    // Synced scrcpy Quality & Privacy Defaults (stored on PC config.json over mTLS)
    ScrcpyQualityCard(state = state)
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ScrcpyQualityCard(state: TunnelUiState) {
    val connected = state.connectionState == ConnectionState.CONNECTED
    val pcCfg = state.pcConfig ?: RemotePcConfig()

    fun pushScrcpyPatch(patch: JSONObject) {
        AegisTunnelService.updatePcConfig(JSONObject().put("scrcpy_defaults", patch))
    }

    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text("scrcpy Session Defaults (Synced to PC)", style = MaterialTheme.typography.titleSmall)
            if (!connected) {
                Text(
                    "Connect to your PC to edit and sync scrcpy defaults live.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.65f),
                )
            }

            SettingSwitchRow(
                title = "Privacy Mode (--turn-screen-off)",
                subtitle = "Keep phone physical screen dark while mirroring remotely.",
                checked = pcCfg.scrcpyTurnScreenOff,
                enabled = connected,
                onCheckedChange = { pushScrcpyPatch(JSONObject().put("turn_screen_off", it)) },
            )
            SettingSwitchRow(
                title = "Stay Awake (--stay-awake)",
                subtitle = "Prevent device sleep during active scrcpy sessions.",
                checked = pcCfg.scrcpyStayAwake,
                enabled = connected,
                onCheckedChange = { pushScrcpyPatch(JSONObject().put("stay_awake", it)) },
            )

            Text("Max Resolution", style = MaterialTheme.typography.labelMedium)
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                listOf(720 to "720p", 1080 to "1080p", 1280 to "1280p", 1920 to "1920p", 0 to "Native").forEach { (size, label) ->
                    FilterChip(
                        selected = pcCfg.scrcpyMaxSize == size,
                        enabled = connected,
                        onClick = { pushScrcpyPatch(JSONObject().put("max_size", size)) },
                        label = { Text(label) },
                    )
                }
            }

            Text("Video Bitrate", style = MaterialTheme.typography.labelMedium)
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                listOf("2M", "4M", "8M", "16M").forEach { rate ->
                    FilterChip(
                        selected = pcCfg.scrcpyBitRate == rate,
                        enabled = connected,
                        onClick = { pushScrcpyPatch(JSONObject().put("bit_rate", rate)) },
                        label = { Text(rate) },
                    )
                }
            }

            Text("Max FPS", style = MaterialTheme.typography.labelMedium)
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                listOf(30 to "30", 60 to "60", 90 to "90", 0 to "Unlimited").forEach { (fps, label) ->
                    FilterChip(
                        selected = pcCfg.scrcpyMaxFps == fps,
                        enabled = connected,
                        onClick = { pushScrcpyPatch(JSONObject().put("max_fps", fps)) },
                        label = { Text(label) },
                    )
                }
            }
        }
    }
}

@Composable
private fun AllSettingsTab(
    state: TunnelUiState,
    appConfig: AppConfig,
    isPaired: Boolean,
    onConfigChange: (AppConfig) -> Unit,
) {
    val context = LocalContext.current
    val connected = state.connectionState == ConnectionState.CONNECTED
    val pcCfg = state.pcConfig

    var hostText by remember(appConfig.host) { mutableStateOf(appConfig.host) }
    var portText by remember(appConfig.port) { mutableStateOf(appConfig.port.toString()) }
    var directListenPortText by remember(appConfig.directListenPort) { mutableStateOf(appConfig.directListenPort.toString()) }
    var relayHostText by remember(appConfig.relayHost) { mutableStateOf(appConfig.relayHost) }
    var relayPortText by remember(appConfig.relayPort) { mutableStateOf(appConfig.relayPort.toString()) }
    var relayRoomText by remember(appConfig.relayRoom) { mutableStateOf(appConfig.relayRoom) }
    var pcNameText by remember(pcCfg?.pcName) { mutableStateOf(pcCfg?.pcName ?: state.pcName) }
    var savedBanner by remember { mutableStateOf<String?>(null) }

    // 1. Connection & Transport Settings
    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text("Connection & Transport", style = MaterialTheme.typography.titleMedium)

            OutlinedTextField(
                value = hostText,
                onValueChange = { hostText = it },
                label = { Text("PC Host / LAN / Tailscale IP") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedTextField(
                value = portText,
                onValueChange = { portText = it.filter(Char::isDigit).take(5) },
                label = { Text("PC mTLS Port (default 8443)") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )

            SettingSwitchRow(
                title = "Accept Direct PC Connections (VPN Split-Tunnel)",
                subtitle = "Also listen on LAN so your PC can connect outbound (`ayelink serve --connect <phone_ip>:8443`) while keeping PIA Kill Switch & Allow LAN OFF.",
                checked = appConfig.acceptDirectPcConnections,
                onCheckedChange = { onConfigChange(appConfig.copy(acceptDirectPcConnections = it)) },
            )
            if (appConfig.acceptDirectPcConnections) {
                OutlinedTextField(
                    value = directListenPortText,
                    onValueChange = { directListenPortText = it.filter(Char::isDigit).take(5) },
                    label = { Text("Phone Direct Listen Port (default 8443)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
            }

            SettingSwitchRow(
                title = "Use Zero-Knowledge Relay Mode",
                subtitle = "Connect via a self-hosted TCP relay for CGNAT/cellular without VPN (mTLS stays end-to-end encrypted).",
                checked = appConfig.useRelay,
                onCheckedChange = { onConfigChange(appConfig.copy(useRelay = it)) },
            )

            if (appConfig.useRelay) {
                OutlinedTextField(
                    value = relayHostText,
                    onValueChange = { relayHostText = it },
                    label = { Text("Relay Hostname / IP") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = relayPortText,
                    onValueChange = { relayPortText = it.filter(Char::isDigit).take(5) },
                    label = { Text("Relay Port (default 8445)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = relayRoomText,
                    onValueChange = { relayRoomText = it },
                    label = { Text("Relay Room Secret (32+ chars)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(
                        onClick = { relayRoomText = SecureVault.generateRelayRoomToken() },
                        modifier = Modifier.weight(1f),
                    ) { Text("Generate Token") }
                    if (connected) {
                        Button(
                            onClick = {
                                val rp = relayPortText.toIntOrNull() ?: 8445
                                AegisTunnelService.updatePcConfig(
                                    JSONObject().put(
                                        "relay",
                                        JSONObject()
                                            .put("enabled", true)
                                            .put("host", relayHostText.trim())
                                            .put("port", rp)
                                            .put("room", relayRoomText.trim()),
                                    )
                                )
                                savedBanner = "Relay settings pushed to PC!"
                            },
                            modifier = Modifier.weight(1f),
                        ) { Text("Sync Relay to PC") }
                    }
                }
            }

            Text(
                "Heartbeat Keepalive: ${appConfig.heartbeatIntervalSec}s",
                style = MaterialTheme.typography.labelMedium,
            )
            Slider(
                value = appConfig.heartbeatIntervalSec.toFloat(),
                onValueChange = { onConfigChange(appConfig.copy(heartbeatIntervalSec = it.roundToInt())) },
                valueRange = 5f..120f,
            )

            Text(
                "Reconnect Backoff: ${appConfig.reconnectMinSec}s – ${appConfig.reconnectMaxSec}s",
                style = MaterialTheme.typography.labelMedium,
            )
            Slider(
                value = appConfig.reconnectMaxSec.toFloat(),
                onValueChange = { onConfigChange(appConfig.copy(reconnectMaxSec = it.roundToInt())) },
                valueRange = 10f..180f,
            )

            SettingSwitchRow(
                title = "Hold Partial WakeLock",
                subtitle = "Keeps CPU awake for instant remote scrcpy & heartbeat while locked.",
                checked = appConfig.holdWakeLock,
                onCheckedChange = { onConfigChange(appConfig.copy(holdWakeLock = it)) },
            )
            SettingSwitchRow(
                title = "Hold High-Perf Wi-Fi Lock",
                subtitle = "Prevents Wi-Fi sleep drop-outs when screen is off.",
                checked = appConfig.holdWifiLock,
                onCheckedChange = { onConfigChange(appConfig.copy(holdWifiLock = it)) },
            )

            Button(
                onClick = {
                    val updated = appConfig.copy(
                        host = hostText.trim(),
                        port = portText.toIntOrNull() ?: 8443,
                        directListenPort = directListenPortText.toIntOrNull() ?: 8443,
                        relayHost = relayHostText.trim(),
                        relayPort = relayPortText.toIntOrNull() ?: 8445,
                        relayRoom = relayRoomText.trim(),
                    )
                    onConfigChange(updated)
                    savedBanner = "Connection settings saved."
                    if (isPaired && state.connectionState != ConnectionState.STOPPED) {
                        AegisTunnelService.reconnect(context)
                    }
                },
                modifier = Modifier.fillMaxWidth(),
            ) { Text("Save & Reconnect Tunnel") }

            savedBanner?.let {
                Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.secondary)
            }
        }
    }

    // 2. Touchpad & Input Settings
    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text("Touchpad & Remote Input", style = MaterialTheme.typography.titleMedium)

            Text(
                "Touchpad Sensitivity: ${"%.1f".format(appConfig.touchpadSensitivity)}x",
                style = MaterialTheme.typography.labelMedium,
            )
            Slider(
                value = appConfig.touchpadSensitivity,
                onValueChange = { onConfigChange(appConfig.copy(touchpadSensitivity = it)) },
                valueRange = 0.5f..3.5f,
            )

            Text(
                "Scroll Speed: ${appConfig.scrollSensitivity}",
                style = MaterialTheme.typography.labelMedium,
            )
            Slider(
                value = appConfig.scrollSensitivity.toFloat(),
                onValueChange = { onConfigChange(appConfig.copy(scrollSensitivity = it.roundToInt())) },
                valueRange = 1f..10f,
                steps = 8,
            )

            SettingSwitchRow(
                title = "Invert Scroll Direction",
                subtitle = "Swap natural vs classic scroll wheel direction.",
                checked = appConfig.invertScroll,
                onCheckedChange = { onConfigChange(appConfig.copy(invertScroll = it)) },
            )
            SettingSwitchRow(
                title = "Haptic Feedback",
                subtitle = "Subtle vibration on mouse clicks and key presses.",
                checked = appConfig.hapticFeedback,
                onCheckedChange = { onConfigChange(appConfig.copy(hapticFeedback = it)) },
            )
        }
    }

    // 3. Live PC Companion Configuration (Synced over mTLS)
    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("PC Companion Settings (Live mTLS)", style = MaterialTheme.typography.titleMedium, modifier = Modifier.weight(1f))
                if (connected) {
                    OutlinedButton(onClick = { AegisTunnelService.requestPcConfig() }) { Text("Refresh") }
                }
            }
            if (!connected) {
                Text(
                    "Connect to your PC to view and edit PC Companion runtime settings.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.65f),
                )
            } else {
                val cfg = pcCfg ?: RemotePcConfig()
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = pcNameText,
                        onValueChange = { pcNameText = it },
                        label = { Text("PC Display Name") },
                        singleLine = true,
                        modifier = Modifier.weight(1f),
                    )
                    Button(onClick = {
                        if (pcNameText.isNotBlank()) {
                            AegisTunnelService.updatePcConfig(JSONObject().put("pc_name", pcNameText.trim()))
                        }
                    }) { Text("Save") }
                }

                SettingSwitchRow(
                    title = "Allow PC Remote Control Input",
                    subtitle = "Master switch on PC to accept or pause mouse/keyboard events.",
                    checked = cfg.inputEnabled,
                    onCheckedChange = { AegisTunnelService.updatePcConfig(JSONObject().put("input_enabled", it)) },
                )
                SettingSwitchRow(
                    title = "Allow PC Clipboard Sync",
                    subtitle = "Enable reading/writing the PC clipboard over mTLS.",
                    checked = cfg.clipboardSyncEnabled,
                    onCheckedChange = { AegisTunnelService.updatePcConfig(JSONObject().put("clipboard_sync_enabled", it)) },
                )
                SettingSwitchRow(
                    title = "Allow PC Screen Share",
                    subtitle = "Permit streaming the PC display to this Android device over mTLS.",
                    checked = cfg.screenShareEnabled,
                    onCheckedChange = { AegisTunnelService.updatePcConfig(JSONObject().put("screen_share_enabled", it)) },
                )
                SettingSwitchRow(
                    title = "Allow PC File Access (Opt-In)",
                    subtitle = "Permit browsing, downloading, and uploading PC files under the configured root.",
                    checked = cfg.fileAccessEnabled,
                    onCheckedChange = { AegisTunnelService.updatePcConfig(JSONObject().put("file_access_enabled", it)) },
                )
                SettingSwitchRow(
                    title = "PC Security Audit Logging",
                    subtitle = "Record connections, actions, and scrcpy sessions in ~/.ayelink/audit.jsonl.",
                    checked = cfg.auditLoggingEnabled,
                    onCheckedChange = { AegisTunnelService.updatePcConfig(JSONObject().put("audit_logging_enabled", it)) },
                )
                SettingSwitchRow(
                    title = "PC Dry-Run Mode (Next Restart)",
                    subtitle = "Log incoming remote commands without injecting OS input events.",
                    checked = cfg.dryRun,
                    onCheckedChange = { AegisTunnelService.updatePcConfig(JSONObject().put("dry_run", it)) },
                )

                HorizontalDivider()
                Text(
                    "PC Allowlisted Custom Actions (Read-Only for Security)",
                    style = MaterialTheme.typography.labelLarge,
                )
                Text(
                    text = if (cfg.allowedActions.isEmpty()) {
                        "None configured in ~/.ayelink/config.json"
                    } else {
                        cfg.allowedActions.joinToString(", ")
                    },
                    fontFamily = FontFamily.Monospace,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.8f),
                )
                state.lastConfigStatus?.let {
                    Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.primary)
                }
            }
        }
    }

    // 4. Device Security & Boot
    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text("App Security & Boot", style = MaterialTheme.typography.titleMedium)
            SettingSwitchRow(
                title = "Auto-Start Tunnel on Boot (Direct Boot)",
                subtitle = "Reconnect automatically after phone restart even before first unlock.",
                checked = appConfig.autoStartOnBoot,
                onCheckedChange = { onConfigChange(appConfig.copy(autoStartOnBoot = it)) },
            )
            SettingSwitchRow(
                title = "Require Biometrics to Open Aye-Link",
                subtitle = "Gate PC remote control & settings behind fingerprint/PIN.",
                checked = appConfig.requireBiometricForControl,
                onCheckedChange = { onConfigChange(appConfig.copy(requireBiometricForControl = it)) },
            )
        }
    }
}

@Composable
private fun SettingSwitchRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    enabled: Boolean = true,
    onCheckedChange: (Boolean) -> Unit,
) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Column(modifier = Modifier.weight(1f).padding(end = 12.dp)) {
            Text(title, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
            Text(
                subtitle,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.7f),
            )
        }
        Switch(checked = checked, enabled = enabled, onCheckedChange = onCheckedChange)
    }
}

@Composable
private fun PairingSecurityTab(
    vault: SecureVault,
    initialUri: String?,
    onPairingChanged: (Boolean) -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var uriInput by remember { mutableStateOf(initialUri ?: "") }
    var passphraseInput by remember { mutableStateOf("") }
    var statusMsg by remember { mutableStateOf<String?>(null) }
    var pairingBusy by remember { mutableStateOf(false) }
    var profile by remember { mutableStateOf(vault.loadProfile()) }

    fun startQrScan() {
        val options = GmsBarcodeScannerOptions.Builder()
            .setBarcodeFormats(Barcode.FORMAT_QR_CODE)
            .enableAutoZoom()
            .build()
        val scanner = GmsBarcodeScanning.getClient(context, options)
        scanner.startScan()
            .addOnSuccessListener { barcode ->
                val raw = barcode.rawValue?.trim()
                if (!raw.isNullOrBlank()) {
                    uriInput = raw
                    statusMsg = "QR scanned! Tap 'Pair with PC' to enroll."
                }
            }
            .addOnFailureListener { err ->
                statusMsg = "QR scan failed: ${err.message}"
            }
    }

    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Text("One-Time mTLS Pairing", style = MaterialTheme.typography.titleMedium)
            Text(
                "Run `ayelink pair` or `ayelink serve --ngrok --ngrok-pair` on your PC, then scan the QR code or paste the URI below.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.75f),
            )
            OutlinedButton(
                enabled = !pairingBusy,
                onClick = { startQrScan() },
                modifier = Modifier.fillMaxWidth(),
            ) {
                Icon(Icons.Default.QrCodeScanner, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(8.dp))
                Text("Scan Pairing QR Code")
            }
            OutlinedTextField(
                value = uriInput,
                onValueChange = { uriInput = it },
                label = { Text("ayelink://pair?...") },
                modifier = Modifier.fillMaxWidth(),
                maxLines = 4,
            )
            OutlinedTextField(
                value = passphraseInput,
                onValueChange = { passphraseInput = it },
                label = { Text("PC Key Passphrase (only if set on PC)") },
                visualTransformation = PasswordVisualTransformation(),
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            Text(
                "If your PC keys are encrypted with `ayelink passwd`, enter the passphrase once here. Once paired, you will never need to enter it on this phone again.",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.65f),
            )
            Button(
                enabled = !pairingBusy && uriInput.isNotBlank(),
                onClick = {
                    pairingBusy = true
                    statusMsg = "Performing TLS 1.3 pinned CSR enrollment..."
                    scope.launch {
                        runCatching {
                            PairingClient.enroll(
                                vault = vault,
                                rawUri = uriInput,
                                passphrase = passphraseInput,
                            )
                        }
                            .onSuccess { enrolled ->
                                profile = enrolled
                                passphraseInput = ""
                                statusMsg = "Paired securely with ${enrolled.pcName}!"
                                onPairingChanged(true)
                                AegisTunnelService.start(context)
                            }
                            .onFailure { err ->
                                statusMsg = "Pairing failed: ${err.message}"
                            }
                        pairingBusy = false
                    }
                },
                modifier = Modifier.fillMaxWidth(),
            ) { Text(if (pairingBusy) "Enrolling..." else "Pair with PC") }

            statusMsg?.let {
                Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.primary)
            }
        }
    }

    profile?.let { p ->
        Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Pinned Cryptographic Identity", style = MaterialTheme.typography.titleSmall)
                Text("PC Host: ${p.host}:${p.port}", fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                Text("PC Cert SHA-256: ${p.serverFingerprint.take(24)}...", fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                Text("Phone Cert SHA-256: ${p.clientFingerprint.take(24)}...", fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)

                OutlinedButton(
                    onClick = {
                        AegisTunnelService.stop(context)
                        vault.wipeAll()
                        profile = null
                        onPairingChanged(false)
                        statusMsg = "Keys wiped and device unpaired."
                    },
                    modifier = Modifier.fillMaxWidth(),
                    colors = ButtonDefaults.outlinedButtonColors(contentColor = MaterialTheme.colorScheme.error),
                ) { Text("Unpair & Wipe Private Keys") }
            }
        }
    }
}
