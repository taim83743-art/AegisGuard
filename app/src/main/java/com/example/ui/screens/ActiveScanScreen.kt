package com.example.ui.screens

import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.foundation.background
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
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Stop
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3ExpressiveApi
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearWavyProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.engine.ScanProgressState
import com.example.ui.components.FormatUtils
import com.example.ui.components.HeroShieldStatus
import com.example.ui.components.SecurityShieldHero
import com.example.ui.theme.LocalSecurityColors
import kotlinx.coroutines.delay

@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
fun ActiveScanScreen(
    state: ScanProgressState,
    onStopScan: () -> Unit,
    modifier: Modifier = Modifier
) {
    val sec = LocalSecurityColors.current
    var elapsedMs by remember { mutableLongStateOf(0L) }

    val startedAt = (state as? ScanProgressState.Scanning)?.startedAtMs ?: System.currentTimeMillis()
    LaunchedEffect(startedAt) {
        while (true) {
            elapsedMs = (System.currentTimeMillis() - startedAt).coerceAtLeast(0L)
            delay(500L)
        }
    }

    val targetFraction = when (state) {
        is ScanProgressState.Scanning -> {
            val totalItems = (state.totalFiles + state.totalApps).coerceAtLeast(1)
            val doneItems = state.scannedFiles + state.appsScanned
            if (state.totalBytes > 0L && state.scannedBytes > 0L) {
                (state.scannedBytes.toFloat() / state.totalBytes.toFloat()).coerceIn(0.02f, 1f)
            } else {
                (doneItems.toFloat() / totalItems.toFloat()).coerceIn(0.02f, 1f)
            }
        }
        else -> 0f
    }
    val smoothProgress by animateFloatAsState(targetValue = targetFraction, label = "scan_progress")

    Box(
        modifier = modifier
            .fillMaxSize()
            .background(
                Brush.verticalGradient(
                    colors = listOf(
                        MaterialTheme.colorScheme.secondary.copy(alpha = if (sec.isDark) 0.16f else 0.10f),
                        MaterialTheme.colorScheme.background
                    )
                )
            )
            .padding(horizontal = 24.dp, vertical = 24.dp),
        contentAlignment = Alignment.Center
    ) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .widthIn(max = 560.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.SpaceBetween
        ) {
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                Text(
                    text = when (state) {
                        is ScanProgressState.Preparing -> state.mode.label
                        is ScanProgressState.Scanning -> state.mode.label
                        ScanProgressState.Idle -> "Scanning"
                    },
                    style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.secondary
                )
                Spacer(modifier = Modifier.height(6.dp))
                Text(
                    text = when (state) {
                        is ScanProgressState.Preparing -> state.message
                        is ScanProgressState.Scanning -> state.phaseLabel
                        ScanProgressState.Idle -> ""
                    },
                    style = MaterialTheme.typography.headlineMedium,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onBackground,
                    textAlign = TextAlign.Center
                )
            }

            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                SecurityShieldHero(
                    status = HeroShieldStatus.SCANNING,
                    accentColor = if ((state as? ScanProgressState.Scanning)?.threatsFound ?: 0 > 0) sec.threat else MaterialTheme.colorScheme.secondary,
                    secondaryColor = MaterialTheme.colorScheme.primary,
                    scanProgress = smoothProgress,
                    size = 248.dp
                )
                Spacer(modifier = Modifier.height(18.dp))
                if (state is ScanProgressState.Scanning) {
                    androidx.compose.animation.AnimatedContent(
                        targetState = (smoothProgress * 100).toInt(),
                        label = "scan_percent"
                    ) { pct ->
                        Text(
                            text = "$pct%",
                            style = MaterialTheme.typography.displayLarge,
                            fontWeight = FontWeight.Bold,
                            color = MaterialTheme.colorScheme.onBackground
                        )
                    }
                    Text(
                        text = "Elapsed ${FormatUtils.formatDuration(elapsedMs)} · Live radar active",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                } else {
                    Text(
                        text = "Initializing…",
                        style = MaterialTheme.typography.headlineMedium,
                        color = MaterialTheme.colorScheme.onBackground
                    )
                }
            }

            Column(
                modifier = Modifier.fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(14.dp)
            ) {
                if (state is ScanProgressState.Scanning) {
                    LinearWavyProgressIndicator(
                        progress = { smoothProgress },
                        modifier = Modifier.fillMaxWidth(),
                        color = if (state.threatsFound > 0) sec.threat else MaterialTheme.colorScheme.primary
                    )

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        ScanCounterPill(Modifier.weight(1f), "Files", "${state.scannedFiles}/${state.totalFiles}")
                        ScanCounterPill(Modifier.weight(1f), "Apps", "${state.appsScanned}/${state.totalApps}")
                        ScanCounterPill(
                            modifier = Modifier.weight(1f),
                            label = "Threats",
                            value = state.threatsFound.toString(),
                            highlight = state.threatsFound > 0
                        )
                    }

                    Card(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(26.dp),
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)
                    ) {
                        Column(modifier = Modifier.padding(16.dp)) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                Text(
                                    text = "CURRENT TARGET",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.secondary
                                )
                                Text(
                                    text = FormatUtils.formatBytes(state.scannedBytes),
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                            Spacer(modifier = Modifier.height(6.dp))
                            androidx.compose.animation.AnimatedContent(
                                targetState = FormatUtils.shortPath(state.currentPath, 58),
                                label = "current_path"
                            ) { displayPath ->
                                Text(
                                    text = displayPath,
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurface,
                                    maxLines = 2,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                        }
                    }
                } else {
                    LinearWavyProgressIndicator(
                        modifier = Modifier.fillMaxWidth(),
                        color = MaterialTheme.colorScheme.secondary
                    )
                }

                Button(
                    onClick = onStopScan,
                    shapes = com.example.ui.components.expressiveButtonShapes(),
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(64.dp)
                        .testTag("stop_scan_button"),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = sec.threat,
                        contentColor = Color.White
                    )
                ) {
                    Icon(Icons.Rounded.Stop, contentDescription = null, modifier = Modifier.size(22.dp))
                    Spacer(modifier = Modifier.width(8.dp))
                    Text("Stop Scan", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                }
            }
        }
    }
}

@Composable
private fun ScanCounterPill(
    modifier: Modifier = Modifier,
    label: String,
    value: String,
    highlight: Boolean = false
) {
    val sec = LocalSecurityColors.current
    Card(
        modifier = modifier,
        shape = RoundedCornerShape(22.dp),
        colors = CardDefaults.cardColors(
            containerColor = if (highlight) sec.threatContainer else MaterialTheme.colorScheme.surfaceContainerHigh
        )
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 10.dp, vertical = 12.dp),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            Text(
                text = value,
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.Bold,
                color = if (highlight) sec.threat else MaterialTheme.colorScheme.onSurface,
                maxLines = 1
            )
            Text(
                text = label,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1
            )
        }
    }
}
