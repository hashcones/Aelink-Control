package dev.aegislink.app.ui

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
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.gestures.detectDragGestures
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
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
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Mouse
import androidx.compose.material.icons.filled.PhoneAndroid
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.SkipNext
import androidx.compose.material.icons.filled.SkipPrevious
import androidx.compose.material.icons.filled.VolumeDown
import androidx.compose.material.icons.filled.VolumeOff
import androidx.compose.material.icons.filled.VolumeUp
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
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
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import dev.aegislink.app.adb.AdbPortDiscoverer
import dev.aegislink.app.crypto.SecureVault
import dev.aegislink.app.pairing.PairingClient
import dev.aegislink.app.service.AegisTunnelService
import dev.aegislink.app.service.ConnectionState
import dev.aegislink.app.service.TunnelUiState
import kotlinx.coroutines.launch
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
                if (!unlocked) {
                    LockedGateScreen(onUnlockClick = { promptBiometricUnlock() })
                } else {
                    AegisLinkAppScreen(
                        vault = vault,
                        initialPairingUri = incomingPairingUri,
                    )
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
            .setTitle("Unlock AegisLink")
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
            Text("AegisLink Vault Locked", style = MaterialTheme.typography.headlineSmall)
            Spacer(Modifier.height(12.dp))
            Button(onClick = onUnlockClick) { Text("Unlock with Biometrics") }
        }
    }
}

@Composable
private fun AegisLinkAppScreen(
    vault: SecureVault,
    initialPairingUri: String?,
) {
    val tunnelState by AegisTunnelService.state.collectAsState()
    var selectedTab by remember { mutableIntStateOf(if (vault.isPaired()) 0 else 2) }
    var isPaired by remember { mutableStateOf(vault.isPaired()) }

    Scaffold(
        bottomBar = {
            NavigationBar {
                NavigationBarItem(
                    selected = selectedTab == 0,
                    onClick = { selectedTab = 0 },
                    icon = { Icon(Icons.Default.Mouse, contentDescription = "PC Remote") },
                    label = { Text("PC Remote") },
                )
                NavigationBarItem(
                    selected = selectedTab == 1,
                    onClick = { selectedTab = 1 },
                    icon = { Icon(Icons.Default.PhoneAndroid, contentDescription = "scrcpy") },
                    label = { Text("scrcpy") },
                )
                NavigationBarItem(
                    selected = selectedTab == 2,
                    onClick = { selectedTab = 2 },
                    icon = { Icon(Icons.Default.Security, contentDescription = "Security") },
                    label = { Text("Pairing") },
                )
            }
        },
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(horizontal = 16.dp, vertical = 12.dp)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            TunnelStatusHeader(
                state = tunnelState,
                isPaired = isPaired,
                vault = vault,
            )

            when (selectedTab) {
                0 -> PcRemoteTab(state = tunnelState)
                1 -> RemoteScrcpyTab(vault = vault, state = tunnelState)
                2 -> PairingSecurityTab(
                    vault = vault,
                    initialUri = initialPairingUri,
                    onPairingChanged = { paired ->
                        isPaired = paired
                        if (paired) selectedTab = 0
                    },
                )
            }
        }
    }
}

@Composable
private fun TunnelStatusHeader(
    state: TunnelUiState,
    isPaired: Boolean,
    vault: SecureVault,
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
        shape = RoundedCornerShape(16.dp),
    ) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(
                    modifier = Modifier
                        .size(12.dp)
                        .clip(CircleShape)
                        .background(statusColor)
                )
                Spacer(Modifier.width(10.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = if (state.pcName.isNotBlank()) "AegisLink • ${state.pcName}" else "AegisLink",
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
private fun PcRemoteTab(state: TunnelUiState) {
    val connected = state.connectionState == ConnectionState.CONNECTED
    var textToSend by remember { mutableStateOf("") }

    // Interactive Touchpad
    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
        shape = RoundedCornerShape(16.dp),
    ) {
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .height(220.dp)
                .border(1.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.35f), RoundedCornerShape(16.dp))
                .pointerInput(connected) {
                    detectTapGestures(
                        onTap = { if (connected) AegisTunnelService.sendMouseClick("left", "click") },
                        onDoubleTap = { if (connected) AegisTunnelService.sendMouseClick("left", "double") },
                        onLongPress = { if (connected) AegisTunnelService.sendMouseClick("right", "click") },
                    )
                }
                .pointerInput(connected) {
                    detectDragGestures { change, dragAmount ->
                        change.consume()
                        if (connected) {
                            AegisTunnelService.sendMouseMove(
                                (dragAmount.x * 1.4f).roundToInt(),
                                (dragAmount.y * 1.4f).roundToInt(),
                            )
                        }
                    }
                },
            contentAlignment = Alignment.Center,
        ) {
            Text(
                text = if (connected) "Touchpad\nDrag to move • Tap = Left • Long-press = Right" else "Connect tunnel to control PC",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.65f),
            )
        }
    }

    // Mouse buttons & scroll
    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        OutlinedButton(
            enabled = connected,
            onClick = { AegisTunnelService.sendMouseClick("left", "click") },
            modifier = Modifier.weight(1f),
        ) { Text("Left") }
        OutlinedButton(
            enabled = connected,
            onClick = { AegisTunnelService.sendMouseScroll(0, 3) },
            modifier = Modifier.weight(1f),
        ) { Text("Scroll ▲") }
        OutlinedButton(
            enabled = connected,
            onClick = { AegisTunnelService.sendMouseScroll(0, -3) },
            modifier = Modifier.weight(1f),
        ) { Text("Scroll ▼") }
        OutlinedButton(
            enabled = connected,
            onClick = { AegisTunnelService.sendMouseClick("right", "click") },
            modifier = Modifier.weight(1f),
        ) { Text("Right") }
    }

    // Text input & clipboard
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        OutlinedTextField(
            value = textToSend,
            onValueChange = { textToSend = it },
            label = { Text("Type or paste to PC") },
            singleLine = true,
            modifier = Modifier.weight(1f),
        )
        Button(
            enabled = connected && textToSend.isNotEmpty(),
            onClick = {
                AegisTunnelService.sendTextInput(textToSend)
                textToSend = ""
            },
        ) { Text("Send") }
    }

    // Media & Safe PC Actions
    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text("Media & Quick Keys", style = MaterialTheme.typography.titleSmall)
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceEvenly) {
                IconButton(enabled = connected, onClick = { AegisTunnelService.sendKeyEvent("volume_down") }) {
                    Icon(Icons.Default.VolumeDown, contentDescription = "Vol-")
                }
                IconButton(enabled = connected, onClick = { AegisTunnelService.sendKeyEvent("volume_mute") }) {
                    Icon(Icons.Default.VolumeOff, contentDescription = "Mute")
                }
                IconButton(enabled = connected, onClick = { AegisTunnelService.sendKeyEvent("volume_up") }) {
                    Icon(Icons.Default.VolumeUp, contentDescription = "Vol+")
                }
                IconButton(enabled = connected, onClick = { AegisTunnelService.sendKeyEvent("media_prev") }) {
                    Icon(Icons.Default.SkipPrevious, contentDescription = "Prev")
                }
                IconButton(enabled = connected, onClick = { AegisTunnelService.sendKeyEvent("media_play_pause") }) {
                    Icon(Icons.Default.PlayArrow, contentDescription = "Play/Pause")
                }
                IconButton(enabled = connected, onClick = { AegisTunnelService.sendKeyEvent("media_next") }) {
                    Icon(Icons.Default.SkipNext, contentDescription = "Next")
                }
            }

            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(
                    enabled = connected,
                    onClick = { AegisTunnelService.sendPcAction("lock_screen") },
                    modifier = Modifier.weight(1f),
                ) {
                    Icon(Icons.Default.Lock, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("Lock PC")
                }
                OutlinedButton(
                    enabled = connected,
                    onClick = { AegisTunnelService.sendKeyEvent("enter") },
                    modifier = Modifier.weight(1f),
                ) { Text("Enter") }
                OutlinedButton(
                    enabled = connected,
                    onClick = { AegisTunnelService.sendKeyEvent("escape") },
                    modifier = Modifier.weight(1f),
                ) { Text("Esc") }
            }

            if (state.allowedPcActions.isNotEmpty()) {
                Text("PC Allowlisted Actions", style = MaterialTheme.typography.labelLarge)
                state.allowedPcActions.forEach { actionId ->
                    OutlinedButton(
                        enabled = connected,
                        onClick = { AegisTunnelService.sendPcAction("custom:$actionId") },
                        modifier = Modifier.fillMaxWidth(),
                    ) { Text("Run: $actionId") }
                }
            }
        }
    }
}

@Composable
private fun RemoteScrcpyTab(vault: SecureVault, state: TunnelUiState) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val discoverer = remember { AdbPortDiscoverer(context) }

    var allowScrcpy by remember { mutableStateOf(vault.allowRemoteScrcpy) }
    var adbPortText by remember { mutableStateOf(vault.configuredAdbPort.toString()) }
    var probeMessage by remember { mutableStateOf<String?>(null) }

    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(modifier = Modifier.weight(1f)) {
                    Text("Allow Remote scrcpy While Locked", style = MaterialTheme.typography.titleSmall)
                    Text(
                        "Tunnels ONLY to 127.0.0.1 loopback over your pinned TLS 1.3 mTLS session.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.7f),
                    )
                }
                Switch(
                    checked = allowScrcpy,
                    onCheckedChange = {
                        allowScrcpy = it
                        vault.allowRemoteScrcpy = it
                    },
                )
            }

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
                        vault.configuredAdbPort = p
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
                            vault.configuredAdbPort = found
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

            // Battery optimization exemption (critical for locked-screen Doze survival)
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
    var statusMsg by remember { mutableStateOf<String?>(null) }
    var pairingBusy by remember { mutableStateOf(false) }
    var autoBoot by remember { mutableStateOf(vault.autoStartOnBoot) }
    var biometricGate by remember { mutableStateOf(vault.requireBiometricForControl) }
    var profile by remember { mutableStateOf(vault.loadProfile()) }

    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Text("One-Time mTLS Pairing", style = MaterialTheme.typography.titleMedium)
            Text(
                "Run `aegislink pair` on your PC, then paste or open the `aegislink://pair?...` URI below.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.75f),
            )
            OutlinedTextField(
                value = uriInput,
                onValueChange = { uriInput = it },
                label = { Text("aegislink://pair?...") },
                modifier = Modifier.fillMaxWidth(),
                maxLines = 4,
            )
            Button(
                enabled = !pairingBusy && uriInput.isNotBlank(),
                onClick = {
                    pairingBusy = true
                    statusMsg = "Performing TLS 1.3 pinned CSR enrollment..."
                    scope.launch {
                        runCatching { PairingClient.enroll(vault, uriInput) }
                            .onSuccess { enrolled ->
                                profile = enrolled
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

                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("Auto-start tunnel after reboot (Direct Boot)", modifier = Modifier.weight(1f), style = MaterialTheme.typography.bodySmall)
                    Switch(checked = autoBoot, onCheckedChange = {
                        autoBoot = it
                        vault.autoStartOnBoot = it
                    })
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("Require biometrics to open AegisLink", modifier = Modifier.weight(1f), style = MaterialTheme.typography.bodySmall)
                    Switch(checked = biometricGate, onCheckedChange = {
                        biometricGate = it
                        vault.requireBiometricForControl = it
                    })
                }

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
