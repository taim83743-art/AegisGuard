package com.example.ui.screens

import androidx.compose.animation.core.EaseInOutSine
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.CloudDownload
import androidx.compose.material.icons.rounded.FolderZip
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material3.ExperimentalMaterial3ExpressiveApi
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearWavyProgressIndicator
import androidx.compose.material3.MaterialShapes
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.toShape
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.draw.scale
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.example.engine.DbUpdateProgress
import com.example.ui.AntivirusUiState
import com.example.ui.components.FormatUtils
import com.example.ui.theme.LocalSecurityColors

@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
fun RulesDownloadingScreen(
    uiState: AntivirusUiState,
    onCancelToManualImport: () -> Unit,
    modifier: Modifier = Modifier
) {
    val sec = LocalSecurityColors.current
    val progress = uiState.dbUpdateProgress

    val infiniteTransition = rememberInfiniteTransition(label = "download_pulse")
    val pulseScale by infiniteTransition.animateFloat(
        initialValue = 0.94f,
        targetValue = 1.08f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 1400, easing = EaseInOutSine),
            repeatMode = RepeatMode.Reverse
        ),
        label = "shield_pulse_scale"
    )
    val glowAlpha by infiniteTransition.animateFloat(
        initialValue = 0.25f,
        targetValue = 0.65f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 1100, easing = EaseInOutSine),
            repeatMode = RepeatMode.Reverse
        ),
        label = "glow_alpha"
    )
    val ringRotation by infiniteTransition.animateFloat(
        initialValue = 0f,
        targetValue = 360f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 8000, easing = LinearEasing),
            repeatMode = RepeatMode.Restart
        ),
        label = "ring_rotation"
    )

    val currentPercent = when (progress) {
        is DbUpdateProgress.Downloading -> progress.percent.coerceIn(0, 100)
        is DbUpdateProgress.Verifying -> 98
        is DbUpdateProgress.Checking -> 5
        DbUpdateProgress.Idle -> 0
    }

    val primaryStatusText = when (progress) {
        is DbUpdateProgress.Downloading -> "Downloading YARA-Forge Core rules…"
        is DbUpdateProgress.Verifying -> "Validating & compiling with VirusTotal YARA-X…"
        is DbUpdateProgress.Checking -> "Connecting to YARA-Forge release server…"
        DbUpdateProgress.Idle -> "Preparing download…"
    }

    val detailStatusText = when (progress) {
        is DbUpdateProgress.Downloading -> {
            "${FormatUtils.formatBytes(progress.bytesDownloaded)} of ${FormatUtils.formatBytes(progress.totalBytes)}"
        }
        is DbUpdateProgress.Verifying -> "Compiling binary cache into /files/customrules/compiled.yarc"
        is DbUpdateProgress.Checking -> "Fetching latest yara-forge-rules-core.zip archive"
        DbUpdateProgress.Idle -> "Initializing connection"
    }

    Box(
        modifier = modifier
            .fillMaxSize()
            .background(
                Brush.verticalGradient(
                    colors = listOf(
                        sec.scanningContainer.copy(alpha = 0.35f),
                        MaterialTheme.colorScheme.background,
                        MaterialTheme.colorScheme.background
                    )
                )
            )
            .windowInsetsPadding(WindowInsets.safeDrawing),
        contentAlignment = Alignment.Center
    ) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .widthIn(max = 560.dp)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 24.dp, vertical = 24.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.Center
        ) {
            Spacer(modifier = Modifier.height(16.dp))

            // Animated pulsing hero container
            Box(
                modifier = Modifier
                    .size(200.dp)
                    .testTag("rules_download_animation_hero"),
                contentAlignment = Alignment.Center
            ) {
                // Outer rotating decorative glow
                Box(
                    modifier = Modifier
                        .size(190.dp)
                        .scale(pulseScale)
                        .rotate(ringRotation)
                        .clip(MaterialShapes.Cookie9Sided.toShape())
                        .background(
                            Brush.sweepGradient(
                                colors = listOf(
                                    sec.scanning.copy(alpha = glowAlpha),
                                    sec.safe.copy(alpha = glowAlpha * 0.5f),
                                    sec.scanning.copy(alpha = glowAlpha)
                                )
                            )
                        )
                )

                // Middle container
                Box(
                    modifier = Modifier
                        .size(150.dp)
                        .clip(CircleShape)
                        .background(MaterialTheme.colorScheme.surfaceContainerHigh),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(
                        imageVector = when (progress) {
                            is DbUpdateProgress.Verifying -> Icons.Rounded.Security
                            is DbUpdateProgress.Downloading -> Icons.Rounded.CloudDownload
                            else -> Icons.Rounded.Shield
                        },
                        contentDescription = "Downloading rules",
                        tint = sec.scanning,
                        modifier = Modifier.size(68.dp)
                    )
                }
            }

            Spacer(modifier = Modifier.height(28.dp))

            // Large percentage counter
            Text(
                text = "$currentPercent%",
                style = MaterialTheme.typography.displayLarge.copy(
                    fontSize = 52.sp,
                    fontWeight = FontWeight.Black
                ),
                color = MaterialTheme.colorScheme.onBackground,
                modifier = Modifier.testTag("download_percentage_text")
            )

            Spacer(modifier = Modifier.height(8.dp))

            // Primary status label
            Text(
                text = primaryStatusText,
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.Bold,
                color = MaterialTheme.colorScheme.onBackground,
                textAlign = TextAlign.Center
            )

            Spacer(modifier = Modifier.height(4.dp))

            // Detail bytes text
            Text(
                text = detailStatusText,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                textAlign = TextAlign.Center
            )

            Spacer(modifier = Modifier.height(24.dp))

            // Expressive wavy progress indicator
            LinearWavyProgressIndicator(
                progress = { (currentPercent / 100f).coerceIn(0f, 1f) },
                modifier = Modifier
                    .fillMaxWidth()
                    .height(10.dp)
                    .testTag("download_wavy_progress_bar"),
                color = sec.scanning,
                trackColor = MaterialTheme.colorScheme.surfaceContainerHighest
            )

            Spacer(modifier = Modifier.height(32.dp))

            // Automatic destination badge
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(24.dp),
                color = MaterialTheme.colorScheme.surfaceContainer
            ) {
                Column(
                    modifier = Modifier.padding(18.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Box(
                            modifier = Modifier
                                .size(36.dp)
                                .clip(MaterialShapes.Clover4Leaf.toShape())
                                .background(sec.safe.copy(alpha = 0.2f)),
                            contentAlignment = Alignment.Center
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.CheckCircle,
                                contentDescription = null,
                                tint = sec.safe,
                                modifier = Modifier.size(20.dp)
                            )
                        }
                        Spacer(modifier = Modifier.width(12.dp))
                        Column {
                            Text(
                                text = "AUTOMATIC PLACEMENT",
                                style = MaterialTheme.typography.labelSmall,
                                fontWeight = FontWeight.Bold,
                                color = sec.safe
                            )
                            Text(
                                text = "Puts itself in internal storage",
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.SemiBold
                            )
                        }
                    }

                    Text(
                        text = "The core rules are automatically saved and compiled into:",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )

                    Surface(
                        shape = RoundedCornerShape(12.dp),
                        color = MaterialTheme.colorScheme.surfaceContainerHighest
                    ) {
                        Text(
                            text = "/files/customrules/custom_rules.yar\n/files/customrules/compiled.yarc",
                            style = MaterialTheme.typography.labelSmall.copy(
                                fontFamily = FontFamily.Monospace,
                                fontWeight = FontWeight.Medium
                            ),
                            color = MaterialTheme.colorScheme.onSurface,
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(10.dp)
                        )
                    }

                    Text(
                        text = "Once finished, the app unlocks automatically without any manual steps.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }

            Spacer(modifier = Modifier.height(20.dp))

            TextButton(
                onClick = onCancelToManualImport,
                modifier = Modifier.testTag("switch_to_manual_import_button")
            ) {
                Text(
                    text = "Manual Rule Import Options",
                    style = MaterialTheme.typography.labelLarge
                )
            }

            Spacer(modifier = Modifier.height(16.dp))
        }
    }
}
