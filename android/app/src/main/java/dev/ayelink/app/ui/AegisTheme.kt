package dev.ayelink.app.ui

import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp

// Outback Sunset palette inspired by the Aye-Link icon
val OutbackNightNavy = Color(0xFF0E1621)
val OutbackCanyonSurface = Color(0xFF182332)
val OutbackCanyonElevated = Color(0xFF223042)
val OutbackSunsetOchre = Color(0xFFE07A33)
val OutbackSunsetGlow = Color(0xFFF2A65A)
val OutbackSkyTeal = Color(0xFF4A8FB0)
val OutbackCreamSand = Color(0xFFF6EDD9)
val OutbackMutedSand = Color(0xFFC9BEA8)
val OutbackRustRed = Color(0xFFC9462C)

private val AyeLinkOutbackColors = darkColorScheme(
    primary = OutbackSunsetOchre,           // Sunset ochre / terracotta orange
    onPrimary = Color(0xFF1A0D04),
    primaryContainer = Color(0xFF3E2311),
    onPrimaryContainer = OutbackCreamSand,
    secondary = OutbackSkyTeal,             // Outback sky teal-blue
    onSecondary = Color(0xFF071A24),
    secondaryContainer = Color(0xFF163242),
    onSecondaryContainer = OutbackCreamSand,
    tertiary = OutbackSunsetGlow,           // Warm sunset amber
    onTertiary = Color(0xFF221305),
    background = OutbackNightNavy,          // Deep outback night navy
    onBackground = OutbackCreamSand,        // Warm cream sand
    surface = OutbackCanyonSurface,         // Warm canyon slate
    onSurface = OutbackCreamSand,
    surfaceVariant = OutbackCanyonElevated, // Elevated canyon card
    onSurfaceVariant = OutbackMutedSand,
    outline = Color(0xFF3B4C62),
    outlineVariant = Color(0xFF273649),
    error = OutbackRustRed,                 // Outback rust red
    onError = OutbackCreamSand,
)

private val AyeLinkCasualShapes = Shapes(
    small = RoundedCornerShape(12.dp),
    medium = RoundedCornerShape(18.dp),
    large = RoundedCornerShape(24.dp),
    extraLarge = RoundedCornerShape(28.dp),
)

@Composable
fun AegisTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = AyeLinkOutbackColors,
        shapes = AyeLinkCasualShapes,
        content = content,
    )
}
