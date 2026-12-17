package dev.ayelink.app.ui

import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.scale
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.ayelink.app.R
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/**
 * Process-scoped guard so the launch animation plays ONLY on a cold start
 * (when the app process is freshly launched, not when resumed from background
 * or recreated on configuration changes).
 */
internal object LaunchAnimationState {
    @Volatile
    var hasPlayed: Boolean = false
}

@Composable
fun AyeLinkSplashOverlay() {
    var visible by remember { mutableStateOf(!LaunchAnimationState.hasPlayed) }
    if (!visible) return

    val iconScale = remember { Animatable(0.42f) }
    val iconRotation = remember { Animatable(-24f) }
    val iconAlpha = remember { Animatable(0f) }
    val glowProgress = remember { Animatable(0f) }
    val ringProgress = remember { Animatable(0f) }
    val textAlpha = remember { Animatable(0f) }
    val overlayAlpha = remember { Animatable(1f) }

    LaunchedEffect(Unit) {
        LaunchAnimationState.hasPlayed = true

        // Phase 1: Outback sun glow rises + boomerang-inspired spring sweep of the icon
        launch {
            glowProgress.animateTo(
                targetValue = 1f,
                animationSpec = tween(durationMillis = 650, easing = FastOutSlowInEasing),
            )
        }
        launch {
            iconAlpha.animateTo(
                targetValue = 1f,
                animationSpec = tween(durationMillis = 360),
            )
        }
        launch {
            iconScale.animateTo(
                targetValue = 1f,
                animationSpec = spring(
                    dampingRatio = Spring.DampingRatioMediumBouncy,
                    stiffness = Spring.StiffnessLow,
                ),
            )
        }
        launch {
            iconRotation.animateTo(
                targetValue = 0f,
                animationSpec = spring(
                    dampingRatio = Spring.DampingRatioMediumBouncy,
                    stiffness = Spring.StiffnessLow,
                ),
            )
        }

        // Phase 2: Network link pulse ring + title fade in
        delay(220)
        launch {
            ringProgress.animateTo(
                targetValue = 1f,
                animationSpec = tween(durationMillis = 750, easing = FastOutSlowInEasing),
            )
        }
        launch {
            textAlpha.animateTo(
                targetValue = 1f,
                animationSpec = tween(durationMillis = 380),
            )
        }

        // Hold briefly so the user enjoys the artwork, then smoothly dissolve into the app
        delay(820)
        overlayAlpha.animateTo(
            targetValue = 0f,
            animationSpec = tween(durationMillis = 360, easing = FastOutSlowInEasing),
        )
        visible = false
    }

    Box(
        modifier = Modifier
            .fillMaxSize()
            .alpha(overlayAlpha.value)
            .background(
                Brush.verticalGradient(
                    colors = listOf(
                        OutbackNightNavy,
                        Color(0xFF142030),
                        Color(0xFF1C2736),
                    ),
                ),
            ),
        contentAlignment = Alignment.Center,
    ) {
        // Warm Outback sun radial glow + expanding teal network link ring
        Canvas(modifier = Modifier.fillMaxSize()) {
            val center = Offset(size.width / 2f, size.height * 0.44f)
            val glowRadius = size.minDimension * (0.28f + 0.34f * glowProgress.value)
            drawCircle(
                brush = Brush.radialGradient(
                    colors = listOf(
                        OutbackSunsetOchre.copy(alpha = 0.32f * glowProgress.value),
                        OutbackSunsetGlow.copy(alpha = 0.14f * glowProgress.value),
                        Color.Transparent,
                    ),
                    center = center,
                    radius = glowRadius,
                ),
                radius = glowRadius,
                center = center,
            )

            if (ringProgress.value > 0f && ringProgress.value < 1f) {
                val ringRadius = size.minDimension * (0.18f + 0.30f * ringProgress.value)
                drawCircle(
                    color = OutbackSkyTeal.copy(alpha = (1f - ringProgress.value) * 0.65f),
                    radius = ringRadius,
                    center = center,
                    style = Stroke(width = 4.dp.toPx()),
                )
            }
        }

        Column(
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.Center,
        ) {
            Image(
                painter = painterResource(id = R.drawable.ayelink_icon),
                contentDescription = "Aye-Link",
                modifier = Modifier
                    .size(168.dp)
                    .scale(iconScale.value)
                    .graphicsLayer {
                        rotationZ = iconRotation.value
                        alpha = iconAlpha.value
                    }
                    .clip(RoundedCornerShape(36.dp)),
            )

            Spacer(modifier = Modifier.height(22.dp))

            Text(
                text = "AYE-LINK",
                color = OutbackCreamSand,
                fontSize = 26.sp,
                fontWeight = FontWeight.ExtraBold,
                letterSpacing = 4.sp,
                modifier = Modifier.alpha(textAlpha.value),
            )

            Spacer(modifier = Modifier.height(6.dp))

            Text(
                text = "Outback-tough private PC link",
                color = OutbackMutedSand,
                fontSize = 13.sp,
                letterSpacing = 0.6.sp,
                modifier = Modifier.alpha(textAlpha.value),
            )
        }
    }
}
