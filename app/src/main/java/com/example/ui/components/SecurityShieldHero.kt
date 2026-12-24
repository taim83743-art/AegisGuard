package com.example.ui.components

import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.GppBad
import androidx.compose.material.icons.rounded.GppMaybe
import androidx.compose.material.icons.rounded.VerifiedUser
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
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp

enum class HeroShieldStatus {
    PROTECTED,
    WARNING,
    THREAT,
    SCANNING
}

@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
fun SecurityShieldHero(
    status: HeroShieldStatus,
    accentColor: Color,
    secondaryColor: Color,
    size: Dp = 196.dp,
    modifier: Modifier = Modifier
) {
    val transition = rememberInfiniteTransition(label = "expressive_shield")
    val slowRotate by transition.animateFloat(
        initialValue = 0f,
        targetValue = 360f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = if (status == HeroShieldStatus.SCANNING) 9000 else 28000, easing = LinearEasing),
            repeatMode = RepeatMode.Restart
        ),
        label = "rotate"
    )
    val breathe by transition.animateFloat(
        initialValue = 0.94f,
        targetValue = 1.05f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = if (status == HeroShieldStatus.SCANNING) 950 else 2400, easing = FastOutSlowInEasing),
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
        // Outer morphing Material 3 Expressive aura shape
        Box(
            modifier = Modifier
                .size(size)
                .graphicsLayer {
                    rotationZ = slowRotate
                    scaleX = breathe
                    scaleY = breathe
                }
                .clip(outerPolygon.toShape())
                .background(
                    Brush.sweepGradient(
                        colors = listOf(
                            accentColor.copy(alpha = 0.24f),
                            secondaryColor.copy(alpha = 0.16f),
                            accentColor.copy(alpha = 0.24f)
                        )
                    )
                )
        )

        // Counter-rotating mid expressive shape
        Box(
            modifier = Modifier
                .size(size * 0.78f)
                .graphicsLayer {
                    rotationZ = -slowRotate * 0.6f
                }
                .clip(innerPolygon.toShape())
                .background(accentColor.copy(alpha = 0.20f))
        )

        if (status == HeroShieldStatus.SCANNING) {
            ContainedLoadingIndicator(
                modifier = Modifier.size(size * 0.56f),
                containerColor = accentColor.copy(alpha = 0.22f),
                indicatorColor = accentColor
            )
        } else {
            // Core medallion using expressive Cookie shape
            Box(
                modifier = Modifier
                    .size(size * 0.56f)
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
                    modifier = Modifier.size(size * 0.27f)
                )
            }
        }
    }
}
