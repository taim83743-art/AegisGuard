package com.example.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowForward
import androidx.compose.material.icons.rounded.Apps
import androidx.compose.material.icons.rounded.BatteryChargingFull
import androidx.compose.material.icons.rounded.CloudDownload
import androidx.compose.material.icons.rounded.History
import androidx.compose.material.icons.rounded.Layers
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.PlayArrow
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Storage
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3ExpressiveApi
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialShapes
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.toShape
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.data.ProtectionSettings
import com.example.data.ScanHistoryEntity
import com.example.engine.ScanMode
import com.example.ui.ActivitySubTab
import com.example.ui.AntivirusUiState
import com.example.ui.components.FormatUtils
import com.example.ui.components.HeroShieldStatus
import com.example.ui.components.SecurityShieldHero
import com.example.ui.components.expressiveButtonShapes
import com.example.ui.components.expressiveCompactShapes
import com.example.ui.theme.LocalSecurityColors

@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
fun HomeScreen(
    uiState: AntivirusUiState,
    settings: ProtectionSettings,
    latestScan: ScanHistoryEntity?,
    activeThreatsCount: Int,
    quarantineCount: Int,
    onSelectMode: (ScanMode) -> Unit,
    onScanNow: () -> Unit,
    onForceFullRescan: () -> Unit,
    onOpenDatabase: () -> Unit,
    onOpenThreats: () -> Unit,
    onOpenActivityTab: (ActivitySubTab) -> Unit,
    onRequestBatteryExemption: () -> Unit,
    onRequestOverlayPermission: () -> Unit,
    onPickCustomFolder: () -> Unit,
    modifier: Modifier = Modifier
) {
    val sec = LocalSecurityColors.current
    val dbStatus = uiState.dbStatus
    val diag = uiState.diagnostics

    val heroStatus: HeroShieldStatus
    val accentColor: Color
    val secondaryColor: Color
    val statusHeadline: String
    val statusSubtitle: String

    when {
        activeThreatsCount > 0 -> {
            heroStatus = HeroShieldStatus.THREAT
            accentColor = sec.threat
            secondaryColor = sec.warning
            statusHeadline = "$activeThreatsCount Threat${if (activeThreatsCount == 1) "" else "s"} Found"
            statusSubtitle = "Immediate action recommended. Review and safely remove affected items."
        }
        diag != null && !diag.isAbiSupported -> {
            heroStatus = HeroShieldStatus.WARNING
            accentColor = sec.warning
            secondaryColor = sec.scanning
            statusHeadline = "Unsupported CPU"
            statusSubtitle = diag.compatibilityNote
        }
        !dbStatus.isReady -> {
            heroStatus = HeroShieldStatus.WARNING
            accentColor = sec.warning
            secondaryColor = sec.scanning
            statusHeadline = "YARA-X Rules Required"
            statusSubtitle = "Import a .yar or .yara file to /files/customrules/custom_rules.yar to enable scanning."
        }
        else -> {
            heroStatus = HeroShieldStatus.PROTECTED
            accentColor = sec.safe
            secondaryColor = sec.scanning
            statusHeadline = if (latestScan == null) "Ready to Protect" else "Device Protected"
            statusSubtitle = if (latestScan != null) {
                "Last scan ${FormatUtils.formatCompactTimestamp(latestScan.completedAtMs)} · ${FormatUtils.formatCount(latestScan.filesScanned + latestScan.appsScanned)} checked"
            } else {
                "${FormatUtils.formatCount(dbStatus.totalSignatures)} YARA-X rule(s) ready"
            }
        }
    }

    Box(
        modifier = modifier
            .fillMaxSize()
            .background(
                Brush.verticalGradient(
                    colors = listOf(
                        accentColor.copy(alpha = if (sec.isDark) 0.16f else 0.10f),
                        MaterialTheme.colorScheme.background,
                        MaterialTheme.colorScheme.background
                    )
                )
            ),
        contentAlignment = Alignment.TopCenter
    ) {
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .widthIn(max = 680.dp),
            contentPadding = PaddingValues(horizontal = 20.dp, vertical = 16.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp)
        ) {
            // Expressive Brand Header
            item {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Box(
                            modifier = Modifier
                                .size(44.dp)
                                .clip(MaterialShapes.Cookie9Sided.toShape())
                                .background(MaterialTheme.colorScheme.primaryContainer),
                            contentAlignment = Alignment.Center
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.Security,
                                contentDescription = "AegisGuard",
                                tint = MaterialTheme.colorScheme.onPrimaryContainer,
                                modifier = Modifier.size(24.dp)
                            )
                        }
                        Spacer(modifier = Modifier.width(12.dp))
                        Column {
                            Text(
                                text = "AegisGuard",
                                style = MaterialTheme.typography.titleLarge,
                                fontWeight = FontWeight.Bold,
                                color = MaterialTheme.colorScheme.onBackground
                            )
                            Text(
                                text = if (settings.backgroundMonitorEnabled) "Live download & app shield ON" else "On-demand protection",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }

                    Surface(
                        color = if (dbStatus.isReady) sec.safeContainer else sec.warningContainer,
                        shape = RoundedCornerShape(999.dp)
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 7.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Box(
                                modifier = Modifier
                                    .size(8.dp)
                                    .clip(CircleShape)
                                    .background(if (dbStatus.isReady) sec.safe else sec.warning)
                            )
                            Spacer(modifier = Modifier.width(6.dp))
                            Text(
                                text = if (dbStatus.isReady) "Active" else "Setup",
                                style = MaterialTheme.typography.labelMedium,
                                color = MaterialTheme.colorScheme.onSurface
                            )
                        }
                    }
                }
            }

            // Expressive Morphing Hero Shield
            item {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(top = 6.dp),
                    horizontalAlignment = Alignment.CenterHorizontally
                ) {
                    SecurityShieldHero(
                        status = heroStatus,
                        accentColor = accentColor,
                        secondaryColor = secondaryColor,
                        size = 196.dp
                    )
                    Spacer(modifier = Modifier.height(14.dp))
                    Text(
                        text = statusHeadline,
                        style = MaterialTheme.typography.displayLarge,
                        color = MaterialTheme.colorScheme.onBackground,
                        textAlign = TextAlign.Center
                    )
                    Spacer(modifier = Modifier.height(6.dp))
                    Text(
                        text = statusSubtitle,
                        style = MaterialTheme.typography.bodyLarge,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        textAlign = TextAlign.Center,
                        modifier = Modifier.widthIn(max = 360.dp)
                    )
                    Spacer(modifier = Modifier.height(10.dp))
                    Row(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        DefenseStrategyBadge(
                            label = if (settings.honeypotEnabled) "Canary Shield ON" else "Canary OFF",
                            active = settings.honeypotEnabled
                        )
                        DefenseStrategyBadge(
                            label = if (settings.inFlightDownloadGuardEnabled) "In-Flight Guard ON" else "In-Flight OFF",
                            active = settings.inFlightDownloadGuardEnabled
                        )
                    }
                }
            }

            // Scan Mode Chips + Big Expressive Morphing Buttons
            item {
                Column(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    LazyRow(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        contentPadding = PaddingValues(horizontal = 4.dp)
                    ) {
                        items(ScanMode.entries) { mode ->
                            val selected = uiState.selectedScanMode == mode
                            FilterChip(
                                selected = selected,
                                shape = RoundedCornerShape(999.dp),
                                onClick = {
                                    if (mode == ScanMode.CUSTOM) onPickCustomFolder()
                                    else onSelectMode(mode)
                                },
                                label = { Text(mode.label) },
                                colors = FilterChipDefaults.filterChipColors(
                                    selectedContainerColor = MaterialTheme.colorScheme.secondaryContainer,
                                    selectedLabelColor = MaterialTheme.colorScheme.onSecondaryContainer
                                ),
                                modifier = Modifier.testTag("scan_mode_${mode.name.lowercase()}")
                            )
                        }
                    }

                    if (activeThreatsCount > 0) {
                        Button(
                            onClick = onOpenThreats,
                            shapes = expressiveButtonShapes(),
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(64.dp)
                                .testTag("review_threats_button"),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = sec.threat,
                                contentColor = Color.White
                            )
                        ) {
                            Icon(Icons.Rounded.WarningAmber, contentDescription = null, modifier = Modifier.size(24.dp))
                            Spacer(modifier = Modifier.width(10.dp))
                            Text(
                                text = "Review & Remove ($activeThreatsCount)",
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.Bold
                            )
                        }
                    }

                    // BIG Expressive Material 3 Morphing Primary Scan Button (pill -> rounded square on press)
                    Button(
                        onClick = onScanNow,
                        shapes = expressiveButtonShapes(),
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(72.dp)
                            .testTag("scan_now_button"),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = MaterialTheme.colorScheme.primary,
                            contentColor = MaterialTheme.colorScheme.onPrimary
                        )
                    ) {
                        Icon(Icons.Rounded.PlayArrow, contentDescription = null, modifier = Modifier.size(28.dp))
                        Spacer(modifier = Modifier.width(10.dp))
                        Text(
                            text = "Scan Now · ${uiState.selectedScanMode.label}",
                            style = MaterialTheme.typography.titleLarge,
                            fontWeight = FontWeight.Bold
                        )
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        OutlinedButton(
                            onClick = onForceFullRescan,
                            shapes = expressiveCompactShapes(),
                            modifier = Modifier
                                .weight(1f)
                                .height(52.dp)
                        ) {
                            Icon(Icons.Rounded.Refresh, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text("Deep Rescan", maxLines = 1)
                        }
                        OutlinedButton(
                            onClick = onOpenDatabase,
                            shapes = expressiveCompactShapes(),
                            modifier = Modifier
                                .weight(1f)
                                .height(52.dp)
                        ) {
                            Icon(Icons.Rounded.CloudDownload, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text("Rules", maxLines = 1)
                        }
                    }
                }
            }

            // Smart Expressive Setup Cards (only when needed)
            if (!dbStatus.isReady) {
                item {
                    ExpressiveActionCard(
                        icon = Icons.Rounded.CloudDownload,
                        title = "YARA-X Rules File Required",
                        description = "Import or download a .yar / .yara rules file into /files/customrules/custom_rules.yar before scanning.",
                        containerColor = sec.warningContainer,
                        accent = sec.warning,
                        buttonLabel = "Import YARA Rules (.yar)",
                        testTag = "home_download_db_card",
                        onClick = onOpenDatabase
                    )
                }
            }
            if (diag != null && !diag.ignoringBatteryOptimizations) {
                item {
                    ExpressiveActionCard(
                        icon = Icons.Rounded.BatteryChargingFull,
                        title = "Keep Shield Always Running",
                        description = "Disable battery optimization so background download monitoring is never paused.",
                        containerColor = MaterialTheme.colorScheme.secondaryContainer,
                        accent = MaterialTheme.colorScheme.onSecondaryContainer,
                        buttonLabel = "Allow Unrestricted",
                        testTag = "home_battery_card",
                        onClick = onRequestBatteryExemption
                    )
                }
            }
            if (diag != null && !diag.canDrawOverlays) {
                item {
                    ExpressiveActionCard(
                        icon = Icons.Rounded.Layers,
                        title = "Enable Instant Pop-Up Alerts",
                        description = "Allow display over other apps for instant clean & malware pop-up alerts.",
                        containerColor = MaterialTheme.colorScheme.tertiaryContainer,
                        accent = MaterialTheme.colorScheme.onTertiaryContainer,
                        buttonLabel = "Enable Overlay",
                        testTag = "home_overlay_card",
                        onClick = onRequestOverlayPermission
                    )
                }
            }

            // 2x2 Expressive Stat Cards
            item {
                Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        ExpressiveMetricTile(
                            modifier = Modifier.weight(1f),
                            icon = Icons.Rounded.Storage,
                            label = "Files Scanned",
                            value = latestScan?.let { FormatUtils.formatCount(it.filesScanned) } ?: "—",
                            caption = latestScan?.let { FormatUtils.formatBytes(it.totalBytesScanned) } ?: "No scans yet",
                            container = MaterialTheme.colorScheme.surfaceContainerHigh,
                            accent = MaterialTheme.colorScheme.primary,
                            onClick = { onOpenActivityTab(ActivitySubTab.HISTORY) }
                        )
                        ExpressiveMetricTile(
                            modifier = Modifier.weight(1f),
                            icon = Icons.Rounded.Apps,
                            label = "Installed Apps",
                            value = if (latestScan != null) FormatUtils.formatCount(latestScan.appsScanned) else FormatUtils.formatCount(uiState.installedAppsCount),
                            caption = if (latestScan != null) "Checked last scan" else "Ready to scan",
                            container = MaterialTheme.colorScheme.surfaceContainerHigh,
                            accent = MaterialTheme.colorScheme.secondary,
                            onClick = { onOpenActivityTab(ActivitySubTab.HISTORY) }
                        )
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        ExpressiveMetricTile(
                            modifier = Modifier.weight(1f),
                            icon = Icons.Rounded.CloudDownload,
                            label = "Definitions",
                            value = if (dbStatus.isReady) FormatUtils.formatCount(dbStatus.totalSignatures) else "0",
                            caption = if (dbStatus.isReady) dbStatus.versionSummary else "Not downloaded",
                            container = MaterialTheme.colorScheme.surfaceContainerHigh,
                            accent = if (dbStatus.isReady) sec.safe else sec.warning,
                            onClick = onOpenDatabase
                        )
                        ExpressiveMetricTile(
                            modifier = Modifier.weight(1f),
                            icon = Icons.Rounded.Lock,
                            label = "Quarantine",
                            value = FormatUtils.formatCount(quarantineCount),
                            caption = if (quarantineCount == 0) "Vault empty" else "Isolated items",
                            container = MaterialTheme.colorScheme.surfaceContainerHigh,
                            accent = if (quarantineCount > 0) sec.warning else MaterialTheme.colorScheme.tertiary,
                            onClick = { onOpenActivityTab(ActivitySubTab.QUARANTINE) }
                        )
                    }
                }
            }

            // Last Scan Card
            item {
                Card(
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("last_scan_summary_card")
                        .clickable { onOpenActivityTab(ActivitySubTab.HISTORY) },
                    shape = RoundedCornerShape(28.dp),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(18.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Box(
                            modifier = Modifier
                                .size(48.dp)
                                .clip(MaterialShapes.Clover4Leaf.toShape())
                                .background(MaterialTheme.colorScheme.primaryContainer),
                            contentAlignment = Alignment.Center
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.History,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.onPrimaryContainer,
                                modifier = Modifier.size(22.dp)
                            )
                        }
                        Spacer(modifier = Modifier.width(14.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = if (latestScan != null) "Last Scan Summary" else "No Scan History Yet",
                                style = MaterialTheme.typography.titleMedium,
                                color = MaterialTheme.colorScheme.onSurface
                            )
                            Text(
                                text = if (latestScan != null) {
                                    "${latestScan.mode.lowercase().replaceFirstChar(Char::uppercase)} · ${FormatUtils.formatDuration(latestScan.completedAtMs - latestScan.startedAtMs)} · ${latestScan.threatsFoundCount} threat(s)"
                                } else {
                                    "Tap Scan Now to run your first genuine malware scan."
                                },
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                        Icon(
                            imageVector = Icons.AutoMirrored.Rounded.ArrowForward,
                            contentDescription = "Open history",
                            tint = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }

            item { Spacer(modifier = Modifier.height(12.dp)) }
        }
    }
}

@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
private fun ExpressiveMetricTile(
    modifier: Modifier = Modifier,
    icon: ImageVector,
    label: String,
    value: String,
    caption: String,
    container: Color,
    accent: Color,
    onClick: () -> Unit
) {
    Card(
        modifier = modifier.clickable(onClick = onClick),
        shape = RoundedCornerShape(26.dp),
        colors = CardDefaults.cardColors(containerColor = container)
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            Box(
                modifier = Modifier
                    .size(38.dp)
                    .clip(MaterialShapes.Pill.toShape())
                    .background(accent.copy(alpha = 0.16f)),
                contentAlignment = Alignment.Center
            ) {
                Icon(icon, contentDescription = null, tint = accent, modifier = Modifier.size(20.dp))
            }
            Spacer(modifier = Modifier.height(12.dp))
            Text(
                text = value,
                style = MaterialTheme.typography.headlineMedium,
                fontWeight = FontWeight.Bold,
                color = MaterialTheme.colorScheme.onSurface,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Text(
                text = label,
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1
            )
            Text(
                text = caption,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
private fun ExpressiveActionCard(
    icon: ImageVector,
    title: String,
    description: String,
    containerColor: Color,
    accent: Color,
    buttonLabel: String,
    testTag: String,
    onClick: () -> Unit
) {
    Card(
        modifier = Modifier
            .fillMaxWidth()
            .testTag(testTag),
        shape = RoundedCornerShape(28.dp),
        colors = CardDefaults.cardColors(containerColor = containerColor)
    ) {
        Column(modifier = Modifier.padding(18.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(icon, contentDescription = null, tint = accent, modifier = Modifier.size(24.dp))
                Spacer(modifier = Modifier.width(10.dp))
                Text(title, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
            }
            Spacer(modifier = Modifier.height(6.dp))
            Text(description, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Spacer(modifier = Modifier.height(12.dp))
            Button(
                onClick = onClick,
                shapes = expressiveButtonShapes(),
                modifier = Modifier.height(50.dp)
            ) {
                Text(buttonLabel)
            }
        }
    }
}

@Composable
private fun DefenseStrategyBadge(label: String, active: Boolean) {
    val sec = LocalSecurityColors.current
    Surface(
        color = if (active) sec.safeContainer else MaterialTheme.colorScheme.surfaceContainerHighest,
        shape = RoundedCornerShape(999.dp)
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Box(
                modifier = Modifier
                    .size(7.dp)
                    .clip(CircleShape)
                    .background(if (active) sec.safe else MaterialTheme.colorScheme.onSurfaceVariant)
            )
            Spacer(modifier = Modifier.width(6.dp))
            Text(
                text = label,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurface,
                maxLines = 1
            )
        }
    }
}
