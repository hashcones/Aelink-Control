package dev.aegislink.app.ui

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

private val AegisDarkColors = darkColorScheme(
    primary = Color(0xFF38BDF8),        // Cyan security accent
    onPrimary = Color(0xFF06202B),
    secondary = Color(0xFF34D399),      // Emerald connected status
    onSecondary = Color(0xFF052E1E),
    tertiary = Color(0xFFF59E0B),       // Amber warning/reconnecting
    background = Color(0xFF0B1120),     // Deep slate
    surface = Color(0xFF111827),
    surfaceVariant = Color(0xFF1E293B),
    onBackground = Color(0xFFF1F5F9),
    onSurface = Color(0xFFE2E8F0),
    error = Color(0xFFF87171),
)

@Composable
fun AegisTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = AegisDarkColors,
        content = content,
    )
}
