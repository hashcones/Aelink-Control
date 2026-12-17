package dev.aegislink.app.ui

import android.net.Uri
import android.provider.OpenableColumns
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectDragGestures
import androidx.compose.foundation.gestures.detectHorizontalDragGestures
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.gestures.detectTransformGestures
import androidx.compose.foundation.interaction.MutableInteractionSource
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowUpward
import androidx.compose.material.icons.filled.Description
import androidx.compose.material.icons.filled.Download
import androidx.compose.material.icons.filled.Folder
import androidx.compose.material.icons.filled.Monitor
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.UploadFile
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import dev.aegislink.app.crypto.AppConfig
import dev.aegislink.app.service.AegisTunnelService
import dev.aegislink.app.service.ConnectionState
import dev.aegislink.app.service.ScreenShareState
import dev.aegislink.app.service.TunnelUiState
import kotlinx.coroutines.delay
import org.json.JSONObject
import kotlin.math.roundToInt

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun PcScreenShareTab(
    state: TunnelUiState,
    appConfig: AppConfig,
) {
    val connected = state.connectionState == ConnectionState.CONNECTED
    val screenState by AegisTunnelService.screenState.collectAsState()
    var selectedFps by remember { mutableIntStateOf(30) }
    var selectedMaxWidth by remember { mutableIntStateOf(0) } // 0 = Native resolution
    var selectedQuality by remember { mutableIntStateOf(75) }
    var selectedMonitor by remember { mutableIntStateOf(0) }
    var directTouchMode by remember { mutableStateOf(true) }
    var fullscreen by remember { mutableStateOf(false) }

    fun launchStream() {
        fullscreen = true
        AegisTunnelService.startScreenShare(
            fps = selectedFps,
            maxWidth = selectedMaxWidth,
            quality = selectedQuality,
            monitor = selectedMonitor,
        )
    }

    // Automatically enter fullscreen as soon as stream is active or connecting
    LaunchedEffect(screenState.isActive, screenState.isConnecting) {
        if (screenState.isActive || screenState.isConnecting) {
            fullscreen = true
        }
    }

    DisposableEffect(Unit) {
        onDispose {
            if (AegisTunnelService.screenState.value.isActive) {
                AegisTunnelService.stopScreenShare()
            }
        }
    }

    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Text("PC Screen Share", style = MaterialTheme.typography.titleMedium)
            Text(
                text = if (connected) {
                    "Launches straight into clean fullscreen with pinch-to-zoom. Swipe left from the right edge for config & Windows shortcuts."
                } else {
                    "Connect to your PC first to start screensharing."
                },
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.72f),
            )

            screenState.error?.let { err ->
                Text(err, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
            }

            Button(
                enabled = connected && !screenState.isConnecting,
                onClick = { launchStream() },
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(if (screenState.isActive) "Resume Fullscreen" else "Start Fullscreen Screen Share")
            }
        }
    }

    if (fullscreen) {
        FullscreenScreenShareDialog(
            screenState = screenState,
            connected = connected,
            appConfig = appConfig,
            selectedFps = selectedFps,
            selectedMaxWidth = selectedMaxWidth,
            selectedQuality = selectedQuality,
            selectedMonitor = selectedMonitor,
            directTouchMode = directTouchMode,
            onFpsChange = { fps ->
                selectedFps = fps
                AegisTunnelService.startScreenShare(fps, selectedMaxWidth, selectedQuality, selectedMonitor)
            },
            onMaxWidthChange = { mw ->
                selectedMaxWidth = mw
                AegisTunnelService.startScreenShare(selectedFps, mw, selectedQuality, selectedMonitor)
            },
            onQualityChange = { q ->
                selectedQuality = q
                AegisTunnelService.startScreenShare(selectedFps, selectedMaxWidth, q, selectedMonitor)
            },
            onMonitorCycle = {
                selectedMonitor = (selectedMonitor + 1) % screenState.monitorCount.coerceAtLeast(1)
                AegisTunnelService.startScreenShare(selectedFps, selectedMaxWidth, selectedQuality, selectedMonitor)
            },
            onTouchModeChange = { directTouchMode = it },
            onExitAndStop = {
                fullscreen = false
                AegisTunnelService.stopScreenShare()
            },
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun FullscreenScreenShareDialog(
    screenState: ScreenShareState,
    connected: Boolean,
    appConfig: AppConfig,
    selectedFps: Int,
    selectedMaxWidth: Int,
    selectedQuality: Int,
    selectedMonitor: Int,
    directTouchMode: Boolean,
    onFpsChange: (Int) -> Unit,
    onMaxWidthChange: (Int) -> Unit,
    onQualityChange: (Int) -> Unit,
    onMonitorCycle: () -> Unit,
    onTouchModeChange: (Boolean) -> Unit,
    onExitAndStop: () -> Unit,
) {
    var scale by remember { mutableFloatStateOf(1f) }
    var panOffset by remember { mutableStateOf(Offset.Zero) }
    var trayVisible by remember { mutableStateOf(false) }
    var trayTab by remember { mutableIntStateOf(0) } // 0 = Config, 1 = Windows Shortcuts
    var trayTick by remember { mutableIntStateOf(0) }
    var quickText by remember { mutableStateOf("") }

    LaunchedEffect(trayVisible, trayTick) {
        if (trayVisible) {
            delay(8_000L)
            trayVisible = false
        }
    }

    Dialog(
        onDismissRequest = onExitAndStop,
        properties = DialogProperties(
            usePlatformDefaultWidth = false,
            decorFitsSystemWindows = false,
        ),
    ) {
        Box(
            modifier = Modifier
                .fillMaxSize()
                .background(Color.Black),
        ) {
            // Pure, clean PC video canvas with pinch-to-zoom & pan (zero persistent overlays)
            ScreenViewport(
                screenState = screenState,
                connected = connected,
                directTouchMode = directTouchMode,
                appConfig = appConfig,
                scale = scale,
                panOffset = panOffset,
                onTransform = { zoomChange, panChange ->
                    val newScale = (scale * zoomChange).coerceIn(1f, 5f)
                    scale = newScale
                    panOffset = if (newScale <= 1.01f) {
                        Offset.Zero
                    } else {
                        panOffset + panChange
                    }
                },
                modifier = Modifier.fillMaxSize(),
            )

            // Scrim to dismiss sidetray when tapping outside
            if (trayVisible) {
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .background(Color.Black.copy(alpha = 0.25f))
                        .clickable(
                            interactionSource = remember { MutableInteractionSource() },
                            indication = null,
                        ) { trayVisible = false }
                )
            }

            // Invisible right-edge swipe zone (pull left to open sidetray; zero visual clutter)
            if (!trayVisible) {
                Box(
                    modifier = Modifier
                        .align(Alignment.CenterEnd)
                        .width(24.dp)
                        .fillMaxSize()
                        .pointerInput(Unit) {
                            var totalDrag = 0f
                            detectHorizontalDragGestures(
                                onDragStart = { totalDrag = 0f },
                                onHorizontalDrag = { _, dragAmount ->
                                    totalDrag += dragAmount
                                    if (totalDrag < -28f) {
                                        trayVisible = true
                                        trayTick++
                                    }
                                },
                            )
                        }
                )
            }

            // Pull-out Sidetray: Screenshare Config + Windows Shortcuts context menu
            AnimatedVisibility(
                visible = trayVisible,
                enter = slideInHorizontally(initialOffsetX = { it }) + fadeIn(),
                exit = slideOutHorizontally(targetOffsetX = { it }) + fadeOut(),
                modifier = Modifier
                    .align(Alignment.CenterEnd)
                    .padding(end = 8.dp, top = 20.dp, bottom = 20.dp),
            ) {
                Surface(
                    shape = RoundedCornerShape(18.dp),
                    color = MaterialTheme.colorScheme.surface.copy(alpha = 0.96f),
                    shadowElevation = 12.dp,
                    modifier = Modifier
                        .width(268.dp)
                        .border(
                            1.dp,
                            MaterialTheme.colorScheme.primary.copy(alpha = 0.45f),
                            RoundedCornerShape(18.dp),
                        )
                        .pointerInput(Unit) {
                            var dragSum = 0f
                            detectHorizontalDragGestures(
                                onDragStart = { dragSum = 0f },
                                onHorizontalDrag = { _, dragAmount ->
                                    dragSum += dragAmount
                                    if (dragSum > 48f) {
                                        trayVisible = false
                                    }
                                },
                            )
                        },
                ) {
                    Column(
                        modifier = Modifier
                            .padding(12.dp)
                            .verticalScroll(rememberScrollState()),
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        // Top switcher: Config vs Windows Shortcuts
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            FilterChip(
                                selected = trayTab == 0,
                                onClick = { trayTab = 0; trayTick++ },
                                label = { Text("Screen") },
                                modifier = Modifier.weight(1f),
                            )
                            FilterChip(
                                selected = trayTab == 1,
                                onClick = { trayTab = 1; trayTick++ },
                                label = { Text("Shortcuts") },
                                modifier = Modifier.weight(1f),
                            )
                        }

                        if (trayTab == 0) {
                            Text(
                                text = if (screenState.width > 0) {
                                    "${screenState.width}x${screenState.height} • M${selectedMonitor + 1}/${screenState.monitorCount}"
                                } else {
                                    "Connecting..."
                                },
                                style = MaterialTheme.typography.labelMedium,
                                color = MaterialTheme.colorScheme.primary,
                            )

                            // FPS
                            Text("FPS", style = MaterialTheme.typography.labelSmall)
                            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                listOf(15, 30, 60).forEach { fps ->
                                    FilterChip(
                                        selected = selectedFps == fps,
                                        onClick = { trayTick++; onFpsChange(fps) },
                                        label = { Text("$fps") },
                                    )
                                }
                            }

                            // Resolution / Max Width
                            Text("Resolution", style = MaterialTheme.typography.labelSmall)
                            FlowRow(
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                                verticalArrangement = Arrangement.spacedBy(4.dp),
                            ) {
                                listOf(
                                    0 to "Native",
                                    2560 to "1440p",
                                    1920 to "1080p",
                                    1280 to "720p",
                                ).forEach { (mw, label) ->
                                    FilterChip(
                                        selected = selectedMaxWidth == mw,
                                        onClick = { trayTick++; onMaxWidthChange(mw) },
                                        label = { Text(label) },
                                    )
                                }
                            }

                            // Quality
                            Text("JPEG Quality", style = MaterialTheme.typography.labelSmall)
                            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                listOf(50, 70, 85, 95).forEach { q ->
                                    FilterChip(
                                        selected = selectedQuality == q,
                                        onClick = { trayTick++; onQualityChange(q) },
                                        label = { Text("$q") },
                                    )
                                }
                            }

                            // Touch mode & Display & Zoom reset
                            FlowRow(
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                                verticalArrangement = Arrangement.spacedBy(4.dp),
                            ) {
                                FilterChip(
                                    selected = directTouchMode,
                                    onClick = { trayTick++; onTouchModeChange(true) },
                                    label = { Text("Direct Tap") },
                                )
                                FilterChip(
                                    selected = !directTouchMode,
                                    onClick = { trayTick++; onTouchModeChange(false) },
                                    label = { Text("Trackpad") },
                                )
                                if (screenState.monitorCount > 1) {
                                    FilterChip(
                                        selected = false,
                                        onClick = { trayTick++; onMonitorCycle() },
                                        leadingIcon = { Icon(Icons.Default.Monitor, contentDescription = null, modifier = Modifier.size(16.dp)) },
                                        label = { Text("Display ${selectedMonitor + 1}") },
                                    )
                                }
                                if (scale > 1.05f) {
                                    FilterChip(
                                        selected = false,
                                        onClick = {
                                            trayTick++
                                            scale = 1f
                                            panOffset = Offset.Zero
                                        },
                                        label = { Text("Reset Zoom (${"%.1f".format(scale)}x)") },
                                    )
                                }
                            }

                            // Quick Type
                            Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                                OutlinedTextField(
                                    value = quickText,
                                    onValueChange = { quickText = it; trayTick++ },
                                    label = { Text("Type") },
                                    singleLine = true,
                                    modifier = Modifier.weight(1f),
                                )
                                Button(
                                    enabled = connected && quickText.isNotEmpty(),
                                    onClick = {
                                        trayTick++
                                        AegisTunnelService.sendTextInput(quickText)
                                        quickText = ""
                                    },
                                ) { Text("Send") }
                            }

                            Button(
                                onClick = onExitAndStop,
                                colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error),
                                modifier = Modifier.fillMaxWidth(),
                            ) { Text("Stop & Exit Fullscreen") }
                        } else {
                            WindowsShortcutsGrid(
                                enabled = connected,
                                hapticEnabled = appConfig.hapticFeedback,
                                onShortcutTriggered = { trayTick++ },
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun ScreenViewport(
    screenState: ScreenShareState,
    connected: Boolean,
    directTouchMode: Boolean,
    appConfig: AppConfig,
    scale: Float,
    panOffset: Offset,
    onTransform: (zoomChange: Float, panChange: Offset) -> Unit,
    modifier: Modifier = Modifier,
) {
    val haptic = LocalHapticFeedback.current
    var containerSize by remember { mutableStateOf(IntSize.Zero) }
    val bmp = screenState.frame

    fun mapOffsetToNormalized(offset: Offset): Pair<Float, Float>? {
        val cw = containerSize.width.toFloat()
        val ch = containerSize.height.toFloat()
        if (cw <= 0f || ch <= 0f) return null
        // Invert center-anchored graphicsLayer scale + translation
        val cx = cw / 2f
        val cy = ch / 2f
        val unscaledX = (offset.x - cx - panOffset.x) / scale + cx
        val unscaledY = (offset.y - cy - panOffset.y) / scale + cy

        val bw = (bmp?.width ?: screenState.width).toFloat()
        val bh = (bmp?.height ?: screenState.height).toFloat()
        if (bw <= 0f || bh <= 0f) {
            return Pair((unscaledX / cw).coerceIn(0f, 1f), (unscaledY / ch).coerceIn(0f, 1f))
        }
        val fitScale = minOf(cw / bw, ch / bh)
        val drawW = bw * fitScale
        val drawH = bh * fitScale
        val left = (cw - drawW) / 2f
        val top = (ch - drawH) / 2f
        val xn = ((unscaledX - left) / drawW).coerceIn(0f, 1f)
        val yn = ((unscaledY - top) / drawH).coerceIn(0f, 1f)
        return Pair(xn, yn)
    }

    Box(
        modifier = modifier
            .background(Color.Black)
            .onSizeChanged { containerSize = it }
            .pointerInput(Unit) {
                detectTransformGestures { _, pan, zoom, _ ->
                    if (zoom != 1f || scale > 1.01f) {
                        onTransform(zoom, pan)
                    }
                }
            }
            .pointerInput(connected, directTouchMode, bmp?.width, bmp?.height, scale, panOffset) {
                if (!connected) return@pointerInput
                detectTapGestures(
                    onTap = { pos ->
                        if (directTouchMode) {
                            mapOffsetToNormalized(pos)?.let { (x, y) ->
                                AegisTunnelService.sendMouseMoveAbs(x, y)
                            }
                        }
                        if (appConfig.hapticFeedback) {
                            haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                        }
                        AegisTunnelService.sendMouseClick("left", "click")
                    },
                    onDoubleTap = { pos ->
                        if (directTouchMode) {
                            mapOffsetToNormalized(pos)?.let { (x, y) ->
                                AegisTunnelService.sendMouseMoveAbs(x, y)
                            }
                        }
                        AegisTunnelService.sendMouseClick("left", "double")
                    },
                    onLongPress = { pos ->
                        if (directTouchMode) {
                            mapOffsetToNormalized(pos)?.let { (x, y) ->
                                AegisTunnelService.sendMouseMoveAbs(x, y)
                            }
                        }
                        if (appConfig.hapticFeedback) {
                            haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                        }
                        AegisTunnelService.sendMouseClick("right", "click")
                    },
                )
            }
            .pointerInput(connected, directTouchMode, appConfig.touchpadSensitivity, scale) {
                if (!connected || directTouchMode || scale > 1.05f) return@pointerInput
                detectDragGestures { change, dragAmount ->
                    change.consume()
                    val dx = (dragAmount.x * appConfig.touchpadSensitivity).roundToInt()
                    val dy = (dragAmount.y * appConfig.touchpadSensitivity).roundToInt()
                    if (dx != 0 || dy != 0) {
                        AegisTunnelService.sendMouseMove(dx, dy)
                    }
                }
            },
        contentAlignment = Alignment.Center,
    ) {
        if (bmp != null) {
            Image(
                bitmap = bmp.asImageBitmap(),
                contentDescription = "PC Screen",
                contentScale = ContentScale.Fit,
                modifier = Modifier
                    .fillMaxSize()
                    .graphicsLayer(
                        scaleX = scale,
                        scaleY = scale,
                        translationX = panOffset.x,
                        translationY = panOffset.y,
                    ),
            )
        } else {
            Text(
                text = if (screenState.isConnecting) "Connecting to PC display..." else "Waiting for PC display...",
                style = MaterialTheme.typography.bodyMedium,
                color = Color.White.copy(alpha = 0.65f),
            )
        }
    }
}

@Composable
fun FileAccessTab(
    state: TunnelUiState,
    appConfig: AppConfig,
    onConfigChange: (AppConfig) -> Unit,
) {
    val context = LocalContext.current
    val connected = state.connectionState == ConnectionState.CONNECTED
    val pcCfg = state.pcConfig
    val pcFilesEnabled = pcCfg?.fileAccessEnabled == true
    val fileState by AegisTunnelService.fileState.collectAsState()
    val sharedDir = remember { AegisTunnelService.sharedFolderPath(context) }

    val filePicker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        if (uri != null) {
            val name = queryDisplayName(context, uri) ?: "upload_${System.currentTimeMillis()}"
            AegisTunnelService.uploadFileToPc(uri, fileState.currentPath, name)
        }
    }

    LaunchedEffect(connected, pcFilesEnabled) {
        if (connected && pcFilesEnabled) {
            AegisTunnelService.requestPcFileList(fileState.currentPath)
        }
    }

    // 1. Bidirectional File Access Opt-In Controls
    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text("Bidirectional File Access (Opt-In)", style = MaterialTheme.typography.titleMedium)

            // PC -> Phone (browse/download/upload PC files from phone)
            Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Column(modifier = Modifier.weight(1f).padding(end = 12.dp)) {
                    Text("Allow Phone to Access PC Files", style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
                    Text(
                        text = if (pcFilesEnabled) {
                            "Enabled (root: ${pcCfg?.fileAccessRoot?.ifBlank { "PC Home Folder" }})"
                        } else {
                            "Disabled by default. Toggle on to browse, download, and upload PC files."
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.7f),
                    )
                }
                Switch(
                    checked = pcFilesEnabled,
                    enabled = connected,
                    onCheckedChange = { enabled ->
                        AegisTunnelService.updatePcConfig(JSONObject().put("file_access_enabled", enabled))
                    },
                )
            }

            HorizontalDivider()

            // Phone -> PC (allow PC CLI to ls/pull/push phone's shared folder)
            Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Column(modifier = Modifier.weight(1f).padding(end = 12.dp)) {
                    Text("Allow PC to Access Phone Shared Folder", style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
                    Text(
                        text = if (appConfig.allowFileAccess) {
                            "Enabled — on PC run: aegislink files ls / pull / push"
                        } else {
                            "Disabled by default. Toggle on so your PC can pull/push files to this phone."
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.7f),
                    )
                }
                Switch(
                    checked = appConfig.allowFileAccess,
                    onCheckedChange = { onConfigChange(appConfig.copy(allowFileAccess = it)) },
                )
            }

            if (appConfig.allowFileAccess) {
                Text(
                    text = "Phone shared folder:\n$sharedDir",
                    style = MaterialTheme.typography.labelSmall,
                    fontFamily = FontFamily.Monospace,
                    color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.7f),
                )
            }
        }
    }

    // 2. PC File Browser
    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text("PC Files", style = MaterialTheme.typography.titleMedium)
                    Text(
                        text = if (fileState.currentPath.isBlank()) "/" else "/${fileState.currentPath}",
                        style = MaterialTheme.typography.bodySmall,
                        fontFamily = FontFamily.Monospace,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        color = MaterialTheme.colorScheme.primary,
                    )
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    if (fileState.currentPath.isNotBlank()) {
                        IconButton(
                            enabled = connected && pcFilesEnabled,
                            onClick = {
                                val parent = fileState.currentPath.substringBeforeLast('/', "")
                                AegisTunnelService.requestPcFileList(parent)
                            },
                        ) {
                            Icon(Icons.Default.ArrowUpward, contentDescription = "Parent folder")
                        }
                    }
                    IconButton(
                        enabled = connected && pcFilesEnabled,
                        onClick = { AegisTunnelService.requestPcFileList(fileState.currentPath) },
                    ) {
                        Icon(Icons.Default.Refresh, contentDescription = "Refresh")
                    }
                }
            }

            OutlinedButton(
                enabled = connected && pcFilesEnabled,
                onClick = { filePicker.launch(arrayOf("*/*")) },
                modifier = Modifier.fillMaxWidth(),
            ) {
                Icon(Icons.Default.UploadFile, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(8.dp))
                Text("Upload File from Phone to This PC Folder")
            }

            fileState.transferStatus?.let { status ->
                Text(status, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.secondary)
            }
            fileState.error?.let { err ->
                Text(err, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
            }

            when {
                !connected -> Text(
                    "Connect to your PC to browse files.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.7f),
                )
                !pcFilesEnabled -> Text(
                    "Turn on 'Allow Phone to Access PC Files' above to browse your PC.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.7f),
                )
                fileState.isLoading -> Text("Loading folder...", style = MaterialTheme.typography.bodySmall)
                fileState.entries.isEmpty() -> Text("Empty folder.", style = MaterialTheme.typography.bodySmall)
                else -> {
                    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        fileState.entries.forEach { entry ->
                            val fullRel = if (fileState.currentPath.isBlank()) entry.name else "${fileState.currentPath}/${entry.name}"
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(10.dp))
                                    .background(MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f))
                                    .clickable {
                                        if (entry.isDir) {
                                            AegisTunnelService.requestPcFileList(fullRel)
                                        } else {
                                            AegisTunnelService.downloadPcFile(fullRel, entry.name)
                                        }
                                    }
                                    .padding(horizontal = 12.dp, vertical = 10.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Icon(
                                    imageVector = if (entry.isDir) Icons.Default.Folder else Icons.Default.Description,
                                    contentDescription = null,
                                    tint = if (entry.isDir) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurface.copy(alpha = 0.75f),
                                    modifier = Modifier.size(20.dp),
                                )
                                Spacer(Modifier.width(10.dp))
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = entry.name,
                                        style = MaterialTheme.typography.bodyMedium,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                    if (!entry.isDir) {
                                        Text(
                                            text = formatFileSize(entry.size),
                                            style = MaterialTheme.typography.labelSmall,
                                            color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.65f),
                                        )
                                    }
                                }
                                if (!entry.isDir) {
                                    Icon(
                                        Icons.Default.Download,
                                        contentDescription = "Download",
                                        tint = MaterialTheme.colorScheme.secondary,
                                        modifier = Modifier.size(18.dp),
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

private fun queryDisplayName(context: android.content.Context, uri: Uri): String? {
    context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { cursor ->
        if (cursor.moveToFirst()) {
            val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
            if (idx >= 0) return cursor.getString(idx)
        }
    }
    return uri.lastPathSegment?.substringAfterLast('/')
}

private fun formatFileSize(bytes: Long): String = when {
    bytes < 1024L -> "$bytes B"
    bytes < 1024L * 1024L -> "%.1f KB".format(bytes / 1024.0)
    else -> "%.1f MB".format(bytes / (1024.0 * 1024.0))
}
