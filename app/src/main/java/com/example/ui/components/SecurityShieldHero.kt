package com.example.ui.components

import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.GppBad
import androidx.compose.material.icons.rounded.GppMaybe
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ButtonShapes
import androidx.compose.material3.CircularWavyProgressIndicator
import androidx.compose.material3.ContainedLoadingIndicator
import androidx.compose.material3.ExperimentalMaterial3ExpressiveApi
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialShapes
import androidx.compose.material3.toShape
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.sin

enum class HeroShieldStatus {
    PROTECTED,
    WARNING,
    THREAT,
    SCANNING
}

/**
 * Official Google Material 3 Expressive button morph:
 * rests as a full rounded pill and springs cleanly into a rounded square/rectangle when pressed.
 */
@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
fun expressiveButtonShapes(): ButtonShapes = ButtonDefaults.shapes(
    shape = RoundedCornerShape(percent = 50),
    pressedShape = RoundedCornerShape(10.dp)
)

@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
fun expressiveCompactShapes(): ButtonShapes = ButtonDefaults.shapes(
    shape = RoundedCornerShape(percent = 50),
    pressedShape = RoundedCornerShape(8.dp)
)

@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
fun SecurityShieldHero(
    status: HeroShieldStatus,
    accentColor: Color,
    secondaryColor: Color,
    scanProgress: Float = 0f,
    size: Dp = 204.dp,
    modifier: Modifier = Modifier
) {
    val transition = rememberInfiniteTransition(label = "expressive_shield")
    val slowRotate by transition.animateFloat(
        initialValue = 0f,
        targetValue = 360f,
        animationSpec = infiniteRepeatable(
            animation = tween(
                durationMillis = if (status == HeroShieldStatus.SCANNING) 6000 else 26000,
                easing = LinearEasing
            ),
            repeatMode = RepeatMode.Restart
        ),
        label = "rotate"
    )
    val radarSweep by transition.animateFloat(
        initialValue = 0f,
        targetValue = 360f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 2100, easing = LinearEasing),
            repeatMode = RepeatMode.Restart
        ),
        label = "radar_sweep"
    )
    val ripple1 by transition.animateFloat(
        initialValue = 0f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 2000, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Restart
        ),
        label = "ripple1"
    )
    val ripple2 by transition.animateFloat(
        initialValue = 0.33f,
        targetValue = 1.33f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 2000, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Restart
        ),
        label = "ripple2"
    )
    val ripple3 by transition.animateFloat(
        initialValue = 0.66f,
        targetValue = 1.66f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 2000, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Restart
        ),
        label = "ripple3"
    )
    val breathe by transition.animateFloat(
        initialValue = 0.93f,
        targetValue = 1.06f,
        animationSpec = infiniteRepeatable(
            animation = tween(
                durationMillis = if (status == HeroShieldStatus.SCANNING) 850 else 2300,
                easing = FastOutSlowInEasing
            ),
            repeatMode = RepeatMode.Reverse
        ),
        label = "breathe"
    )

    val outerPolygon = when (status) {
        HeroShieldStatus.PROTECTED -> MaterialShapes.Cookie9Sided
        HeroShieldStatus.WARNING -> MaterialShapes.SoftBurst
        HeroShieldStatus.THREAT -> MaterialShapes.Cookie6Sided
        HeroShieldStatus.SCANNING -> MaterialShapes.Sunny
    }
    val innerPolygon = when (status) {
        HeroShieldStatus.PROTECTED -> MaterialShapes.Clover4Leaf
        HeroShieldStatus.WARNING -> MaterialShapes.Pill
        HeroShieldStatus.THREAT -> MaterialShapes.SoftBurst
        HeroShieldStatus.SCANNING -> MaterialShapes.Cookie9Sided
    }

    Box(
        modifier = modifier.size(size),
        contentAlignment = Alignment.Center
    ) {
        // Multi-ring radar sonar ripples + rotating sweep beam during scanning (or soft ambient rings when idle)
        Canvas(modifier = Modifier.fillMaxSize()) {
            val center = Offset(this.size.width / 2f, this.size.height / 2f)
            val maxR = minOf(this.size.width, this.size.height) / 2f

            val ripples = if (status == HeroShieldStatus.SCANNING) {
                listOf(ripple1 % 1f, ripple2 % 1f, ripple3 % 1f)
            } else {
                listOf(ripple1 % 1f)
            }
            for (phase in ripples) {
                val r = maxR * (0.42f + phase * 0.56f)
                val alpha = (1f - phase) * if (status == HeroShieldStatus.SCANNING) 0.42f else 0.16f
                drawCircle(
                    color = accentColor.copy(alpha = alpha),
                    radius = r,
                    center = center,
                    style = Stroke(width = if (status == HeroShieldStatus.SCANNING) 3.5f else 2f)
                )
            }

            if (status == HeroShieldStatus.SCANNING) {
                // Radial precision tick marks around outer perimeter
                val tickCount = 24
                for (i in 0 until tickCount) {
                    val angleRad = (i * (360f / tickCount)) * (PI / 180.0)
                    val innerR = maxR * if (i % 3 == 0) 0.85f else 0.90f
                    val outerR = maxR * 0.96f
                    val start = Offset(
                        center.x + (cos(angleRad) * innerR).toFloat(),
                        center.y + (sin(angleRad) * innerR).toFloat()
                    )
                    val end = Offset(
                        center.x + (cos(angleRad) * outerR).toFloat(),
                        center.y + (sin(angleRad) * outerR).toFloat()
                    )
                    drawLine(
                        color = accentColor.copy(alpha = if (i % 3 == 0) 0.55f else 0.24f),
                        start = start,
                        end = end,
                        strokeWidth = if (i % 3 == 0) 3.5f else 2f,
                        cap = StrokeCap.Round
                    )
                }

                // Luminous rotating radar sweep wedge
                rotate(degrees = radarSweep, pivot = center) {
                    drawArc(
                        brush = Brush.sweepGradient(
                            0f to Color.Transparent,
                            0.72f to Color.Transparent,
                            0.94f to accentColor.copy(alpha = 0.22f),
                            1f to secondaryColor.copy(alpha = 0.55f),
                            center = center
                        ),
                        startAngle = 0f,
                        sweepAngle = 360f,
                        useCenter = true,
                        topLeft = Offset(center.x - maxR * 0.88f, center.y - maxR * 0.88f),
                        size = Size(maxR * 1.76f, maxR * 1.76f)
                    )
                    // Leading sweep beam line
                    drawLine(
                        color = Color.White.copy(alpha = 0.65f),
                        start = center,
                        end = Offset(center.x + maxR * 0.88f, center.y),
                        strokeWidth = 3f,
                        cap = StrokeCap.Round
                    )
                }
            }
        }

        // Outer morphing Material 3 Expressive aura shape
        Box(
            modifier = Modifier
                .size(size * 0.86f)
                .graphicsLayer {
                    rotationZ = slowRotate
                    scaleX = breathe
                    scaleY = breathe
                }
                .clip(outerPolygon.toShape())
                .background(
                    Brush.sweepGradient(
                        colors = listOf(
                            accentColor.copy(alpha = if (status == HeroShieldStatus.SCANNING) 0.28f else 0.24f),
                            secondaryColor.copy(alpha = 0.16f),
                            accentColor.copy(alpha = if (status == HeroShieldStatus.SCANNING) 0.28f else 0.24f)
                        )
                    )
                )
        )

        // Counter-rotating mid expressive shape
        Box(
            modifier = Modifier
                .size(size * 0.68f)
                .graphicsLayer {
                    rotationZ = -slowRotate * 0.8f
                }
                .clip(innerPolygon.toShape())
                .background(accentColor.copy(alpha = 0.22f))
        )

        if (status == HeroShieldStatus.SCANNING) {
            // Official Material 3 Expressive Wavy Circular Progress ring orbiting the loading core
            if (scanProgress > 0.01f) {
                CircularWavyProgressIndicator(
                    progress = { scanProgress.coerceIn(0f, 1f) },
                    modifier = Modifier.size(size * 0.66f),
                    color = accentColor,
                    trackColor = accentColor.copy(alpha = 0.18f)
                )
            } else {
                CircularWavyProgressIndicator(
                    modifier = Modifier.size(size * 0.66f),
                    color = accentColor,
                    trackColor = accentColor.copy(alpha = 0.18f)
                )
            }

            ContainedLoadingIndicator(
                modifier = Modifier.size(size * 0.44f),
                containerColor = accentColor.copy(alpha = 0.26f),
                indicatorColor = accentColor
            )
        } else {
            // Core medallion using expressive Cookie12Sided shape
            Box(
                modifier = Modifier
                    .size(size * 0.52f)
                    .clip(MaterialShapes.Cookie12Sided.toShape())
                    .background(
                        Brush.linearGradient(
                            colors = listOf(accentColor, secondaryColor)
                        )
                    ),
                contentAlignment = Alignment.Center
            ) {
                val icon = when (status) {
                    HeroShieldStatus.PROTECTED -> Icons.Rounded.VerifiedUser
                    HeroShieldStatus.WARNING -> Icons.Rounded.GppMaybe
                    HeroShieldStatus.THREAT -> Icons.Rounded.GppBad
                    HeroShieldStatus.SCANNING -> Icons.Rounded.VerifiedUser
                }
                val contentDesc = when (status) {
                    HeroShieldStatus.PROTECTED -> "Device protected"
                    HeroShieldStatus.WARNING -> "Attention recommended"
                    HeroShieldStatus.THREAT -> "Threats detected"
                    HeroShieldStatus.SCANNING -> "Scanning in progress"
                }
                Icon(
                    imageVector = icon,
                    contentDescription = contentDesc,
                    tint = Color.White,
                    modifier = Modifier.size(size * 0.25f)
                )
            }
        }
    }
}
