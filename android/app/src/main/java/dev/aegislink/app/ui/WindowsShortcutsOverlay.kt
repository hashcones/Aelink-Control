package dev.aegislink.app.ui

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectHorizontalDragGestures
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import dev.aegislink.app.service.AegisTunnelService
import kotlinx.coroutines.delay

private data class WinShortcut(
    val label: String,
    val chord: String,
    val onTrigger: () -> Unit,
)

private val WINDOWS_SHORTCUTS = listOf(
    WinShortcut("Start", "Win") { AegisTunnelService.sendKeyEvent("meta") },
    WinShortcut("Switch App", "Alt+Tab") { AegisTunnelService.sendKeyEvent("tab", listOf("alt")) },
    WinShortcut("Task View", "Win+Tab") { AegisTunnelService.sendKeyEvent("tab", listOf("meta")) },
    WinShortcut("Desktop", "Win+D") { AegisTunnelService.sendKeyEvent("d", listOf("meta")) },
    WinShortcut("Explorer", "Win+E") { AegisTunnelService.sendKeyEvent("e", listOf("meta")) },
    WinShortcut("Snip", "Win+Shift+S") { AegisTunnelService.sendKeyEvent("s", listOf("meta", "shift")) },
    WinShortcut("Task Mgr", "Ctrl+Shift+Esc") { AegisTunnelService.sendKeyEvent("escape", listOf("ctrl", "shift")) },
    WinShortcut("Settings", "Win+I") { AegisTunnelService.sendKeyEvent("i", listOf("meta")) },
    WinShortcut("Run", "Win+R") { AegisTunnelService.sendKeyEvent("r", listOf("meta")) },
    WinShortcut("Close", "Alt+F4") { AegisTunnelService.sendKeyEvent("f4", listOf("alt")) },
    WinShortcut("Desk \u2190", "Win+Ctrl+\u2190") { AegisTunnelService.sendKeyEvent("left", listOf("meta", "ctrl")) },
    WinShortcut("Desk \u2192", "Win+Ctrl+\u2192") { AegisTunnelService.sendKeyEvent("right", listOf("meta", "ctrl")) },
    WinShortcut("Snap \u2190", "Win+\u2190") { AegisTunnelService.sendKeyEvent("left", listOf("meta")) },
    WinShortcut("Snap \u2192", "Win+\u2192") { AegisTunnelService.sendKeyEvent("right", listOf("meta")) },
    WinShortcut("Copy", "Ctrl+C") { AegisTunnelService.sendKeyEvent("c", listOf("ctrl")) },
    WinShortcut("Paste", "Ctrl+V") { AegisTunnelService.sendKeyEvent("v", listOf("ctrl")) },
    WinShortcut("Undo", "Ctrl+Z") { AegisTunnelService.sendKeyEvent("z", listOf("ctrl")) },
    WinShortcut("Lock PC", "Win+L") { AegisTunnelService.sendPcAction("lock_screen") },
)

/**
 * Edge-gesture invoked Windows shortcuts tray that automatically hides after inactivity.
 * Swipe left from the right-edge handle (or tap the handle) to open; swipe right or tap
 * outside to dismiss.
 */
@Composable
fun WindowsShortcutsOverlay(
    enabled: Boolean,
    hapticEnabled: Boolean,
    modifier: Modifier = Modifier,
    autoHideMs: Long = 4500L,
) {
    var visible by remember { mutableStateOf(false) }
    var interactionTick by remember { mutableIntStateOf(0) }
    val haptic = LocalHapticFeedback.current

    // Auto-hide after inactivity whenever the tray is visible
    LaunchedEffect(visible, interactionTick) {
        if (visible) {
            delay(autoHideMs)
            visible = false
        }
    }

    Box(modifier = modifier.fillMaxSize()) {
        // Scrim to dismiss tray when tapping outside
        if (visible) {
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .background(Color.Black.copy(alpha = 0.25f))
                    .clickable(
                        interactionSource = remember { MutableInteractionSource() },
                        indication = null,
                    ) { visible = false }
            )
        }

        // Right-edge gesture handle (always available when tray is hidden)
        if (!visible) {
            Box(
                modifier = Modifier
                    .align(Alignment.CenterEnd)
                    .width(26.dp)
                    .height(110.dp)
                    .pointerInput(Unit) {
                        var totalDrag = 0f
                        detectHorizontalDragGestures(
                            onDragStart = { totalDrag = 0f },
                            onHorizontalDrag = { _, dragAmount ->
                                totalDrag += dragAmount
                                if (totalDrag < -28f) {
                                    visible = true
                                    interactionTick++
                                }
                            },
                        )
                    }
                    .clickable(
                        interactionSource = remember { MutableInteractionSource() },
                        indication = null,
                    ) {
                        visible = true
                        interactionTick++
                    },
                contentAlignment = Alignment.CenterEnd,
            ) {
                Box(
                    modifier = Modifier
                        .width(6.dp)
                        .height(56.dp)
                        .clip(RoundedCornerShape(topStart = 8.dp, bottomStart = 8.dp))
                        .background(MaterialTheme.colorScheme.primary.copy(alpha = 0.65f))
                )
            }
        }

        // Auto-hiding sliding Windows Shortcuts Tray
        AnimatedVisibility(
            visible = visible,
            enter = slideInHorizontally(initialOffsetX = { it }) + fadeIn(),
            exit = slideOutHorizontally(targetOffsetX = { it }) + fadeOut(),
            modifier = Modifier
                .align(Alignment.CenterEnd)
                .padding(end = 8.dp, top = 24.dp, bottom = 24.dp),
        ) {
            Surface(
                shape = RoundedCornerShape(18.dp),
                color = MaterialTheme.colorScheme.surface.copy(alpha = 0.96f),
                shadowElevation = 10.dp,
                modifier = Modifier
                    .width(236.dp)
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
                                    visible = false
                                }
                            },
                        )
                    },
            ) {
                Column(
                    modifier = Modifier
                        .padding(12.dp)
                        .verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            "Windows Shortcuts",
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.SemiBold,
                        )
                        Text(
                            "Swipe \u2192",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.6f),
                        )
                    }

                    WINDOWS_SHORTCUTS.chunked(2).forEach { pair ->
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            pair.forEach { sc ->
                                Surface(
                                    shape = RoundedCornerShape(10.dp),
                                    color = MaterialTheme.colorScheme.surfaceVariant.copy(
                                        alpha = if (enabled) 0.9f else 0.4f
                                    ),
                                    modifier = Modifier
                                        .weight(1f)
                                        .clip(RoundedCornerShape(10.dp))
                                        .clickable(enabled = enabled) {
                                            interactionTick++
                                            if (hapticEnabled) {
                                                haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                                            }
                                            sc.onTrigger()
                                        },
                                ) {
                                    Column(
                                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 8.dp),
                                        horizontalAlignment = Alignment.CenterHorizontally,
                                    ) {
                                        Text(
                                            text = sc.label,
                                            style = MaterialTheme.typography.labelMedium,
                                            fontWeight = FontWeight.Medium,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                        )
                                        Spacer(Modifier.height(2.dp))
                                        Text(
                                            text = sc.chord,
                                            style = MaterialTheme.typography.labelSmall,
                                            color = MaterialTheme.colorScheme.primary,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                        )
                                    }
                                }
                            }
                            if (pair.size == 1) {
                                Spacer(Modifier.weight(1f))
                            }
                        }
                    }

                    Text(
                        text = if (enabled) "Auto-hides after 4.5s" else "Connect to PC to send shortcuts",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.55f),
                    )
                }
            }
        }
    }
}
