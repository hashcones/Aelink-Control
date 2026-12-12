package dev.aegislink.app.ui

import android.net.Uri
import android.provider.OpenableColumns
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectDragGestures
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowUpward
import androidx.compose.material.icons.filled.CloseFullscreen
import androidx.compose.material.icons.filled.Description
import androidx.compose.material.icons.filled.Download
import androidx.compose.material.icons.filled.Folder
import androidx.compose.material.icons.filled.Fullscreen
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
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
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
    var selectedFps by remember { mutableIntStateOf(12) }
    var selectedQuality by remember { mutableIntStateOf(65) }
    var selectedMonitor by remember { mutableIntStateOf(0) }
    var directTouchMode by remember { mutableStateOf(true) }
    var fullscreen by remember { mutableStateOf(false) }
    var quickText by remember { mutableStateOf("") }

    DisposableEffect(Unit) {
        onDispose {
            // Stop stream when leaving the screen tab to save bandwidth & battery
            if (AegisTunnelService.screenState.value.isActive) {
                AegisTunnelService.stopScreenShare()
            }
        }
    }

    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text("PC Screen Share", style = MaterialTheme.typography.titleMedium)
                    Text(
                        text = when {
                            !connected -> "Connect to your PC first"
                            screenState.isActive -> "${screenState.width}x${screenState.height} • Monitor ${screenState.monitorIndex + 1}/${screenState.monitorCount}"
                            screenState.isConnecting -> "Starting stream..."
                            else -> "View & control your PC screen over mTLS"
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.7f),
                    )
                }
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                    if (screenState.isActive) {
                        IconButton(onClick = { fullscreen = true }) {
                            Icon(Icons.Default.Fullscreen, contentDescription = "Fullscreen")
                        }
                    }
                    Button(
                        enabled = connected && !screenState.isConnecting,
                        onClick = {
                            if (screenState.isActive) {
                                AegisTunnelService.stopScreenShare()
                            } else {
                                AegisTunnelService.startScreenShare(
                                    fps = selectedFps,
                                    maxWidth = 1280,
                                    quality = selectedQuality,
                                    monitor = selectedMonitor,
                                )
                            }
                        },
                        colors = ButtonDefaults.buttonColors(
                            containerColor = if (screenState.isActive) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary
                        ),
                    ) {
                        Text(if (screenState.isActive) "Stop" else "Start")
                    }
                }
            }

            // Live PC video viewport
            ScreenViewport(
                screenState = screenState,
                connected = connected,
                directTouchMode = directTouchMode,
                appConfig = appConfig,
                modifier = Modifier
                    .fillMaxWidth()
                    .aspectRatio(
                        if (screenState.width > 0 && screenState.height > 0) {
                            (screenState.width.toFloat() / screenState.height.toFloat()).coerceIn(0.6f, 2.4f)
                        } else {
                            16f / 9f
                        }
                    )
                    .clip(RoundedCornerShape(12.dp))
                    .border(1.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.35f), RoundedCornerShape(12.dp)),
            )

            screenState.error?.let { err ->
                Text(err, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
            }

            // Touch interaction mode + quick controls
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                FilterChip(
                    selected = directTouchMode,
                    onClick = { directTouchMode = true },
                    label = { Text("Direct Tap") },
                )
                FilterChip(
                    selected = !directTouchMode,
                    onClick = { directTouchMode = false },
                    label = { Text("Trackpad") },
                )
                if (screenState.monitorCount > 1) {
                    FilterChip(
                        selected = false,
                        onClick = {
                            selectedMonitor = (selectedMonitor + 1) % screenState.monitorCount
                            if (screenState.isActive) {
                                AegisTunnelService.startScreenShare(selectedFps, 1280, selectedQuality, selectedMonitor)
                            }
                        },
                        leadingIcon = { Icon(Icons.Default.Monitor, contentDescription = null, modifier = Modifier.size(16.dp)) },
                        label = { Text("Display ${selectedMonitor + 1}/${screenState.monitorCount}") },
                    )
                }
            }

            // FPS & Quality chips
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                Text("FPS:", style = MaterialTheme.typography.labelMedium)
                listOf(8, 12, 20).forEach { fps ->
                    FilterChip(
                        selected = selectedFps == fps,
                        onClick = {
                            selectedFps = fps
                            if (screenState.isActive) {
                                AegisTunnelService.startScreenShare(fps, 1280, selectedQuality, selectedMonitor)
                            }
                        },
                        label = { Text("$fps") },
                    )
                }
                Spacer(Modifier.width(4.dp))
                Text("Q:", style = MaterialTheme.typography.labelMedium)
                listOf(50, 65, 85).forEach { q ->
                    FilterChip(
                        selected = selectedQuality == q,
                        onClick = {
                            selectedQuality = q
                            if (screenState.isActive) {
                                AegisTunnelService.startScreenShare(selectedFps, 1280, q, selectedMonitor)
                            }
                        },
                        label = { Text("$q") },
                    )
                }
            }

            Text(
                text = "Tap = Left Click • Double-tap = Double Click • Long-press = Right Click • Swipe left from right edge for Windows shortcuts.",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.65f),
            )

            // Quick keyboard input while viewing screen
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                OutlinedTextField(
                    value = quickText,
                    onValueChange = { quickText = it },
                    label = { Text("Type to PC") },
                    singleLine = true,
                    modifier = Modifier.weight(1f),
                )
                Button(
                    enabled = connected && quickText.isNotEmpty(),
                    onClick = {
                        AegisTunnelService.sendTextInput(quickText)
                        quickText = ""
                    },
                ) { Text("Send") }
            }
        }
    }

    // Fullscreen modal viewer (with gesture-invoked Windows shortcuts tray!)
    if (fullscreen) {
        Dialog(
            onDismissRequest = { fullscreen = false },
            properties = DialogProperties(usePlatformDefaultWidth = false),
        ) {
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .background(Color.Black),
            ) {
                ScreenViewport(
                    screenState = screenState,
                    connected = connected,
                    directTouchMode = directTouchMode,
                    appConfig = appConfig,
                    modifier = Modifier.fillMaxSize(),
                )

                // Top-left compact control pill
                Row(
                    modifier = Modifier
                        .align(Alignment.TopStart)
                        .padding(10.dp)
                        .clip(RoundedCornerShape(12.dp))
                        .background(Color.Black.copy(alpha = 0.6f))
                        .padding(horizontal = 6.dp, vertical = 2.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    IconButton(onClick = { fullscreen = false }) {
                        Icon(Icons.Default.CloseFullscreen, contentDescription = "Exit fullscreen", tint = Color.White)
                    }
                    Text(
                        text = if (directTouchMode) "Tap" else "Pad",
                        color = Color.White,
                        style = MaterialTheme.typography.labelMedium,
                        modifier = Modifier
                            .clickable { directTouchMode = !directTouchMode }
                            .padding(horizontal = 6.dp, vertical = 4.dp),
                    )
                    if (screenState.monitorCount > 1) {
                        Text(
                            text = "M${selectedMonitor + 1}",
                            color = Color.White,
                            style = MaterialTheme.typography.labelMedium,
                            modifier = Modifier
                                .clickable {
                                    selectedMonitor = (selectedMonitor + 1) % screenState.monitorCount
                                    AegisTunnelService.startScreenShare(selectedFps, 1280, selectedQuality, selectedMonitor)
                                }
                                .padding(horizontal = 6.dp, vertical = 4.dp),
                        )
                    }
                }

                // Gesture-invoked Windows shortcuts tray available inside fullscreen too!
                WindowsShortcutsOverlay(
                    enabled = connected,
                    hapticEnabled = appConfig.hapticFeedback,
                )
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
    modifier: Modifier = Modifier,
) {
    val haptic = LocalHapticFeedback.current
    var containerSize by remember { mutableStateOf(IntSize.Zero) }
    val bmp = screenState.frame

    fun mapOffsetToNormalized(offset: Offset): Pair<Float, Float>? {
        val cw = containerSize.width.toFloat()
        val ch = containerSize.height.toFloat()
        if (cw <= 0f || ch <= 0f) return null
        val bw = (bmp?.width ?: screenState.width).toFloat()
        val bh = (bmp?.height ?: screenState.height).toFloat()
        if (bw <= 0f || bh <= 0f) {
            return Pair((offset.x / cw).coerceIn(0f, 1f), (offset.y / ch).coerceIn(0f, 1f))
        }
        // Account for ContentScale.Fit letterboxing
        val scale = minOf(cw / bw, ch / bh)
        val drawW = bw * scale
        val drawH = bh * scale
        val left = (cw - drawW) / 2f
        val top = (ch - drawH) / 2f
        val xn = ((offset.x - left) / drawW).coerceIn(0f, 1f)
        val yn = ((offset.y - top) / drawH).coerceIn(0f, 1f)
        return Pair(xn, yn)
    }

    Box(
        modifier = modifier
            .background(Color(0xFF0A0F1A))
            .onSizeChanged { containerSize = it }
            .pointerInput(connected, directTouchMode, bmp?.width, bmp?.height) {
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
            .pointerInput(connected, directTouchMode, appConfig.touchpadSensitivity) {
                if (!connected || directTouchMode) return@pointerInput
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
                modifier = Modifier.fillMaxSize(),
            )
        } else {
            Text(
                text = if (screenState.isConnecting) "Connecting to PC display..." else "Tap Start to stream PC screen",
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
