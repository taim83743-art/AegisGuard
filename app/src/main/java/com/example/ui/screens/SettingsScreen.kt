package com.example.ui.screens

import android.os.Build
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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.KeyboardArrowRight
import androidx.compose.material.icons.rounded.AdminPanelSettings
import androidx.compose.material.icons.rounded.BatteryChargingFull
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Description
import androidx.compose.material.icons.rounded.FolderOpen
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Layers
import androidx.compose.material.icons.rounded.Notifications
import androidx.compose.material.icons.rounded.Palette
import androidx.compose.material.icons.rounded.Speed
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3ExpressiveApi
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.example.BuildConfig
import com.example.data.ProtectionSettings
import com.example.data.ThemeMode
import com.example.ui.AntivirusUiState
import com.example.ui.theme.LocalSecurityColors

@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
fun SettingsScreen(
    uiState: AntivirusUiState,
    settings: ProtectionSettings,
    cachedCleanCount: Int,
    hasNotificationPermission: Boolean,
    onToggleBackgroundMonitor: (Boolean) -> Unit,
    onToggleOverlayAlerts: (Boolean) -> Unit,
    onToggleScanOnInstall: (Boolean) -> Unit,
    onToggleScanArchives: (Boolean) -> Unit,
    onToggleDetectPua: (Boolean) -> Unit,
    onToggleFastScan: (Boolean) -> Unit,
    onClearCleanCache: () -> Unit,
    onToggleUseShizuku: (Boolean) -> Unit,
    onRequestShizukuPermission: () -> Unit,
    onToggleUseRoot: (Boolean) -> Unit,
    onToggleDynamicColors: (Boolean) -> Unit,
    onSelectTheme: (ThemeMode) -> Unit,
    onRequestBatteryExemption: () -> Unit,
    onRequestOverlayPermission: () -> Unit,
    onRequestStorageAccess: () -> Unit,
    onRequestNotifications: () -> Unit,
    onPreviewCleanPopup: () -> Unit,
    onPreviewMalwareOverlay: () -> Unit,
    onOpenLicenses: () -> Unit,
    onCloseLicenses: () -> Unit,
    modifier: Modifier = Modifier
) {
    val sec = LocalSecurityColors.current
    val diag = uiState.diagnostics

    Box(
        modifier = modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
        contentAlignment = Alignment.TopCenter
    ) {
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .widthIn(max = 680.dp),
            contentPadding = PaddingValues(horizontal = 20.dp, vertical = 16.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            item {
                Text("Settings", style = MaterialTheme.typography.headlineLarge, fontWeight = FontWeight.Bold)
                Spacer(modifier = Modifier.height(4.dp))
                Text(
                    text = "Control live monitoring, overlays, dynamic wallpaper theme, Shizuku, root, and scan speed.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }

            // Real-Time Shield & Alerts
            item {
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(28.dp),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)
                ) {
                    Column(modifier = Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
                        Text("Real-Time Background Shield", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                        TogglePreferenceRow(
                            title = "Always-On Download Monitor",
                            subtitle = "Continuously watches Downloads & Documents and scans every new file automatically",
                            checked = settings.backgroundMonitorEnabled,
                            onCheckedChange = onToggleBackgroundMonitor,
                            testTag = "toggle_bg_monitor"
                        )
                        TogglePreferenceRow(
                            title = "Auto-Scan New Apps & APKs",
                            subtitle = "Scans every newly installed or updated app immediately",
                            checked = settings.scanApksOnInstall,
                            onCheckedChange = onToggleScanOnInstall,
                            testTag = "toggle_app_monitor"
                        )
                        TogglePreferenceRow(
                            title = "Overlay Pop-Up Alerts",
                            subtitle = "Bottom pill when clean · Full warning with Delete button when malicious",
                            checked = settings.overlayAlertsEnabled,
                            onCheckedChange = onToggleOverlayAlerts,
                            testTag = "toggle_overlay_alerts"
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                            OutlinedButton(
                                shapes = ButtonDefaults.shapes(),
                                onClick = onPreviewCleanPopup,
                                modifier = Modifier.weight(1f).height(48.dp)
                            ) {
                                Text("Test Clean Pop-Up", maxLines = 1)
                            }
                            OutlinedButton(
                                shapes = ButtonDefaults.shapes(),
                                onClick = onPreviewMalwareOverlay,
                                modifier = Modifier.weight(1f).height(48.dp)
                            ) {
                                Text("Test Threat Alert", maxLines = 1)
                            }
                        }
                    }
                }
            }

            // Speed & Detection Options
            item {
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(28.dp),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)
                ) {
                    Column(modifier = Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(Icons.Rounded.Speed, contentDescription = null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(22.dp))
                            Spacer(modifier = Modifier.width(8.dp))
                            Text("Scanner Speed & Engine", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                        }
                        TogglePreferenceRow(
                            title = "Fast Scan Optimization",
                            subtitle = "Skips unchanged files already verified clean under the current database & giant media >100 MB",
                            checked = settings.fastScanEnabled,
                            onCheckedChange = onToggleFastScan,
                            testTag = "toggle_fast_scan"
                        )
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Text(
                                text = "$cachedCleanCount verified clean file(s) cached",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            TextButton(onClick = onClearCleanCache) { Text("Clear Cache") }
                        }
                        TogglePreferenceRow(
                            title = "Scan Compressed Archives",
                            subtitle = "Inspect ZIP, APK, and RAR contents for embedded malware",
                            checked = settings.scanArchives,
                            onCheckedChange = onToggleScanArchives,
                            testTag = "toggle_scan_archives"
                        )
                        TogglePreferenceRow(
                            title = "Flag Potentially Unwanted Apps",
                            subtitle = "Detect riskware and aggressive adware signatures",
                            checked = settings.detectPua,
                            onCheckedChange = onToggleDetectPua,
                            testTag = "toggle_detect_pua"
                        )
                    }
                }
            }

            // Elevated Removal (Shizuku & Root)
            item {
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(28.dp),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)
                ) {
                    Column(modifier = Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(Icons.Rounded.AdminPanelSettings, contentDescription = null, tint = MaterialTheme.colorScheme.secondary, modifier = Modifier.size(22.dp))
                            Spacer(modifier = Modifier.width(8.dp))
                            Text("Elevated Removal (Shizuku & Root)", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                        }
                        Text(
                            text = "Grant Shizuku or Root to revoke accidental Device Admin locks and remove or disable malware installed as system apps. Core Android OS packages stay protected.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )

                        PermissionStatusRow(
                            icon = Icons.Rounded.AdminPanelSettings,
                            title = "Shizuku Access",
                            subtitle = when {
                                diag?.shizukuGranted == true -> "Granted · Ready to disable Device Admin & remove system malware for user"
                                diag?.shizukuRunning == true -> "Running · Tap to grant permission"
                                else -> "Not running · Start Shizuku app first, then tap"
                            },
                            granted = diag?.shizukuGranted == true,
                            onClick = onRequestShizukuPermission
                        )
                        if (diag?.shizukuRunning == true && !diag.shizukuGranted) {
                            Button(
                                shapes = ButtonDefaults.shapes(),
                                onClick = onRequestShizukuPermission,
                                modifier = Modifier.fillMaxWidth().height(50.dp).testTag("grant_shizuku_button")
                            ) {
                                Text("Grant Shizuku Permission")
                            }
                        }
                        TogglePreferenceRow(
                            title = "Use Shizuku When Granted",
                            subtitle = "Enable Device Admin revocation & system-app removal via Shizuku",
                            checked = settings.useShizukuIfAvailable,
                            onCheckedChange = onToggleUseShizuku,
                            testTag = "toggle_shizuku"
                        )
                        TogglePreferenceRow(
                            title = "Use Root Access (When Available)",
                            subtitle = if (diag?.rootAvailable == true) "Root detected · Allows removing apps from system partitions" else "No root binary detected on this device",
                            checked = settings.useRootIfAvailable,
                            enabled = diag?.rootAvailable == true,
                            onCheckedChange = onToggleUseRoot,
                            testTag = "toggle_root_mode"
                        )
                    }
                }
            }

            // Permissions & Power
            item {
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(28.dp),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)
                ) {
                    Column(modifier = Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Text("Permissions & Power", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                        PermissionStatusRow(
                            icon = Icons.Rounded.BatteryChargingFull,
                            title = "Disable Battery Optimization",
                            subtitle = if (diag?.ignoringBatteryOptimizations == true) "Unrestricted · Background shield stays alive" else "Tap to allow unrestricted background monitoring",
                            granted = diag?.ignoringBatteryOptimizations == true,
                            onClick = onRequestBatteryExemption
                        )
                        PermissionStatusRow(
                            icon = Icons.Rounded.Layers,
                            title = "Display Over Other Apps",
                            subtitle = if (diag?.canDrawOverlays == true) "Granted · Instant floating clean & threat alerts" else "Tap to enable floating alert pop-ups",
                            granted = diag?.canDrawOverlays == true,
                            onClick = onRequestOverlayPermission
                        )
                        PermissionStatusRow(
                            icon = Icons.Rounded.FolderOpen,
                            title = "All Files Access",
                            subtitle = if (diag?.hasAllFilesAccess == true) "Granted · Full accessible storage scanning" else "Tap to expand shared storage scanning",
                            granted = diag?.hasAllFilesAccess == true,
                            onClick = onRequestStorageAccess
                        )
                        PermissionStatusRow(
                            icon = Icons.Rounded.Notifications,
                            title = "Security Notifications",
                            subtitle = if (hasNotificationPermission) "Granted · Background & alert notifications enabled" else "Tap to allow notifications",
                            granted = hasNotificationPermission,
                            onClick = onRequestNotifications
                        )
                    }
                }
            }

            // Material 3 Expressive Appearance & Wallpaper Theme
            item {
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(28.dp),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)
                ) {
                    Column(modifier = Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(Icons.Rounded.Palette, contentDescription = null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(22.dp))
                            Spacer(modifier = Modifier.width(8.dp))
                            Text("Theme & Wallpaper Colors", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                        }
                        TogglePreferenceRow(
                            title = "Match Wallpaper Colors",
                            subtitle = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) "Material You dynamic palette adapts live when you change wallpaper" else "Requires Android 12+ (uses AegisGuard default palette)",
                            checked = settings.dynamicWallpaperColors,
                            enabled = Build.VERSION.SDK_INT >= Build.VERSION_CODES.S,
                            onCheckedChange = onToggleDynamicColors,
                            testTag = "toggle_dynamic_colors"
                        )
                        SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                            ThemeMode.entries.forEachIndexed { index, mode ->
                                SegmentedButton(
                                    shape = SegmentedButtonDefaults.itemShape(index, ThemeMode.entries.size),
                                    selected = settings.themeMode == mode,
                                    onClick = { onSelectTheme(mode) },
                                    modifier = Modifier.testTag("theme_mode_${mode.name.lowercase()}")
                                ) {
                                    Text(mode.label)
                                }
                            }
                        }
                    }
                }
            }

            // Device Diagnostics
            if (diag != null) {
                item {
                    Card(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(28.dp),
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)
                    ) {
                        Column(modifier = Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Icon(Icons.Rounded.Info, contentDescription = null, tint = MaterialTheme.colorScheme.secondary, modifier = Modifier.size(20.dp))
                                Spacer(modifier = Modifier.width(8.dp))
                                Text("Device Diagnostics", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                            }
                            DiagnosticLine("CPU Architecture", diag.supportedAbis)
                            DiagnosticLine("Native Engine", if (diag.scannerBinaryPresent && diag.isAbiSupported) "Installed (ARM64)" else "Incompatible")
                            DiagnosticLine("Battery Exemption", if (diag.ignoringBatteryOptimizations) "Unrestricted" else "Restricted")
                            DiagnosticLine("Overlay Permission", if (diag.canDrawOverlays) "Granted" else "Off")
                            DiagnosticLine("Shizuku", when { diag.shizukuGranted -> "Granted"; diag.shizukuRunning -> "Running"; else -> "Not Running" })
                            DiagnosticLine("Root Access", if (diag.rootAvailable) "Detected" else "Not Detected")
                            Text(diag.compatibilityNote, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                }
            }

            // About & Open-Source Licenses
            item {
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(28.dp),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)
                ) {
                    Column(modifier = Modifier.padding(18.dp)) {
                        Text("About AegisGuard", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                        Spacer(modifier = Modifier.height(4.dp))
                        Text("Version ${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE})", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        Spacer(modifier = Modifier.height(10.dp))
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable(onClick = onOpenLicenses)
                                .padding(vertical = 8.dp)
                                .testTag("open_source_licenses_row"),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Icon(Icons.Rounded.Description, contentDescription = null, tint = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.size(20.dp))
                            Spacer(modifier = Modifier.width(12.dp))
                            Text("Open-Source Licenses", style = MaterialTheme.typography.bodyLarge, modifier = Modifier.weight(1f))
                            Icon(Icons.AutoMirrored.Rounded.KeyboardArrowRight, contentDescription = null)
                        }
                    }
                }
            }

            item { Spacer(modifier = Modifier.height(16.dp)) }
        }
    }

    if (uiState.showLicenseDialog) {
        AlertDialog(
            onDismissRequest = onCloseLicenses,
            title = { Text("Open-Source Licenses") },
            text = {
                Column(modifier = Modifier.verticalScroll(rememberScrollState())) {
                    Text(uiState.licenseText.take(6000), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            },
            confirmButton = { TextButton(onClick = onCloseLicenses) { Text("Close") } }
        )
    }
}

@Composable
private fun PermissionStatusRow(
    icon: ImageVector,
    title: String,
    subtitle: String,
    granted: Boolean,
    onClick: () -> Unit
) {
    val sec = LocalSecurityColors.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
            .padding(vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Icon(icon, contentDescription = null, tint = if (granted) sec.safe else sec.warning, modifier = Modifier.size(22.dp))
        Spacer(modifier = Modifier.width(12.dp))
        Column(modifier = Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.bodyLarge)
            Text(subtitle, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Icon(
            imageVector = if (granted) Icons.Rounded.CheckCircle else Icons.Rounded.WarningAmber,
            contentDescription = if (granted) "Granted" else "Not granted",
            tint = if (granted) sec.safe else sec.warning,
            modifier = Modifier.size(20.dp)
        )
    }
}

@Composable
private fun DiagnosticLine(label: String, value: String) {
    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
        Text(label, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Text(value, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurface)
    }
}
