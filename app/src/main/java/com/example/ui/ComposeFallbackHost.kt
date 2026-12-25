package com.example.ui

import android.content.Intent
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.History
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material.icons.outlined.Storage
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.History
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Storage
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Badge
import androidx.compose.material3.BadgedBox
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarDuration
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.example.data.ThemeMode
import com.example.engine.ScanProgressState
import com.example.ui.screens.ActiveScanScreen
import com.example.ui.screens.ActivityScreen
import com.example.ui.screens.DatabaseScreen
import com.example.ui.screens.HomeScreen
import com.example.ui.screens.SettingsScreen
import com.example.ui.screens.ThreatRemovalConfirmationDialog
import com.example.ui.theme.AegisGuardTheme
import com.example.ui.theme.LocalSecurityColors

/**
 * Jetpack Compose fallback host rendered when the native Rust `libaegis_ui.so` library
 * is not bundled in the current APK (for example, debug builds produced in environments
 * without the Rust + Android NDK toolchain). Release builds packaged by CI include
 * `libaegis_ui.so` and boot directly into `RustUiSurfaceView`.
 */
@Composable
fun ComposeFallbackHost(
    viewModel: AntivirusViewModel,
    hasNotificationPermission: Boolean,
    onPickCustomFolder: () -> Unit,
    onImportRules: () -> Unit,
    onRequestStorage: () -> Unit,
    onRequestNotifications: () -> Unit,
    onRequestBattery: () -> Unit,
    onRequestOverlay: () -> Unit,
    onLaunchUninstall: (Intent) -> Unit
) {
    val uiState by viewModel.uiState.collectAsStateWithLifecycle()
    val settings by viewModel.settings.collectAsStateWithLifecycle()
    val latestScan by viewModel.latestScan.collectAsStateWithLifecycle()
    val scanHistory by viewModel.scanHistory.collectAsStateWithLifecycle()
    val activeThreats by viewModel.activeThreats.collectAsStateWithLifecycle()
    val quarantineItems by viewModel.quarantineItems.collectAsStateWithLifecycle()
    val honeypotIncidents by viewModel.honeypotIncidents.collectAsStateWithLifecycle()
    val cachedCleanCount by viewModel.cachedCleanCount.collectAsStateWithLifecycle()

    val systemDark = isSystemInDarkTheme()
    val isDark = when (settings.themeMode) {
        ThemeMode.DARK -> true
        ThemeMode.LIGHT -> false
        ThemeMode.SYSTEM -> systemDark
    }

    AegisGuardTheme(
        darkTheme = isDark,
        dynamicColor = settings.dynamicWallpaperColors
    ) {
        val snackbarHostState = remember { SnackbarHostState() }
        val sec = LocalSecurityColors.current

        LaunchedEffect(uiState.statusSnackbar) {
            val message = uiState.statusSnackbar ?: return@LaunchedEffect
            snackbarHostState.showSnackbar(
                message = message,
                duration = SnackbarDuration.Short
            )
            viewModel.consumeSnackbar()
        }

        val isScanning = uiState.scanProgress !is ScanProgressState.Idle

        BackHandler(enabled = uiState.showLicenseDialog) {
            viewModel.closeOpenSourceLicenses()
        }
        BackHandler(enabled = !uiState.showLicenseDialog && uiState.showRemovalConfirmSheet) {
            viewModel.dismissRemovalConfirmation()
        }
        BackHandler(enabled = !uiState.showLicenseDialog && !uiState.showRemovalConfirmSheet && uiState.rulesImportErrorTitle != null) {
            viewModel.dismissRulesImportError()
        }
        BackHandler(enabled = !uiState.showLicenseDialog && !uiState.showRemovalConfirmSheet && uiState.rulesImportErrorTitle == null && isScanning) {
            viewModel.cancelActiveScan()
        }
        BackHandler(
            enabled = !uiState.showLicenseDialog &&
                !uiState.showRemovalConfirmSheet &&
                uiState.rulesImportErrorTitle == null &&
                !isScanning &&
                uiState.currentDestination != AppDestination.PROTECT
        ) {
            viewModel.navigateTo(AppDestination.PROTECT)
        }

        val canElevate = (settings.useRootIfAvailable && uiState.diagnostics?.rootAvailable == true) ||
            (settings.useShizukuIfAvailable && uiState.diagnostics?.shizukuGranted == true)
        val elevatedChannelLabel = if (settings.useRootIfAvailable && uiState.diagnostics?.rootAvailable == true) {
            "Root"
        } else {
            "Shizuku"
        }

        val navItems = remember {
            listOf(
                NavItem(AppDestination.PROTECT, Icons.Rounded.Shield, Icons.Outlined.Shield),
                NavItem(AppDestination.ACTIVITY, Icons.Rounded.History, Icons.Outlined.History),
                NavItem(AppDestination.DATABASE, Icons.Rounded.Storage, Icons.Outlined.Storage),
                NavItem(AppDestination.SETTINGS, Icons.Rounded.Settings, Icons.Outlined.Settings)
            )
        }

        BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
            val useRail = maxWidth >= 600.dp

            Scaffold(
                modifier = Modifier.fillMaxSize(),
                contentWindowInsets = WindowInsets.safeDrawing,
                snackbarHost = { SnackbarHost(hostState = snackbarHostState) },
                bottomBar = {
                    if (!isScanning && !useRail) {
                        NavigationBar(modifier = Modifier.testTag("fallback_bottom_nav")) {
                            navItems.forEach { item ->
                                val selected = uiState.currentDestination == item.destination
                                val badgeCount = if (item.destination == AppDestination.ACTIVITY) activeThreats.size else 0
                                NavigationBarItem(
                                    selected = selected,
                                    onClick = { viewModel.navigateTo(item.destination) },
                                    icon = {
                                        NavIconWithBadge(
                                            icon = if (selected) item.selectedIcon else item.unselectedIcon,
                                            label = item.destination.label,
                                            badgeCount = badgeCount
                                        )
                                    },
                                    label = { Text(item.destination.label) },
                                    modifier = Modifier.testTag("nav_${item.destination.name.lowercase()}")
                                )
                            }
                        }
                    }
                }
            ) { innerPadding ->
                Row(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(innerPadding)
                ) {
                    if (!isScanning && useRail) {
                        NavigationRail(
                            modifier = Modifier
                                .fillMaxHeight()
                                .windowInsetsPadding(WindowInsets(0, 0, 0, 0))
                                .testTag("fallback_nav_rail")
                        ) {
                            Spacer(modifier = Modifier.weight(0.1f))
                            navItems.forEach { item ->
                                val selected = uiState.currentDestination == item.destination
                                val badgeCount = if (item.destination == AppDestination.ACTIVITY) activeThreats.size else 0
                                NavigationRailItem(
                                    selected = selected,
                                    onClick = { viewModel.navigateTo(item.destination) },
                                    icon = {
                                        NavIconWithBadge(
                                            icon = if (selected) item.selectedIcon else item.unselectedIcon,
                                            label = item.destination.label,
                                            badgeCount = badgeCount
                                        )
                                    },
                                    label = { Text(item.destination.label) },
                                    modifier = Modifier.testTag("rail_${item.destination.name.lowercase()}")
                                )
                            }
                            Spacer(modifier = Modifier.weight(1f))
                        }
                    }

                    Box(modifier = Modifier.weight(1f).fillMaxHeight()) {
                        if (isScanning) {
                            ActiveScanScreen(
                                state = uiState.scanProgress,
                                onStopScan = { viewModel.cancelActiveScan() },
                                modifier = Modifier.fillMaxSize()
                            )
                        } else {
                            when (uiState.currentDestination) {
                                AppDestination.PROTECT -> HomeScreen(
                                    uiState = uiState,
                                    settings = settings,
                                    latestScan = latestScan,
                                    activeThreatsCount = activeThreats.size,
                                    quarantineCount = quarantineItems.size,
                                    onSelectMode = { viewModel.selectScanMode(it) },
                                    onScanNow = { viewModel.startScan(forceFullRescan = false) },
                                    onForceFullRescan = { viewModel.startScan(forceFullRescan = true) },
                                    onOpenDatabase = { viewModel.navigateTo(AppDestination.DATABASE) },
                                    onOpenThreats = { viewModel.openActivityTab(ActivitySubTab.THREATS) },
                                    onOpenActivityTab = { viewModel.openActivityTab(it) },
                                    onRequestBatteryExemption = onRequestBattery,
                                    onRequestOverlayPermission = onRequestOverlay,
                                    onPickCustomFolder = onPickCustomFolder,
                                    modifier = Modifier.fillMaxSize()
                                )

                                AppDestination.ACTIVITY -> ActivityScreen(
                                    uiState = uiState,
                                    activeThreats = activeThreats,
                                    scanHistory = scanHistory,
                                    quarantineItems = quarantineItems,
                                    onSelectSubTab = { viewModel.openActivityTab(it) },
                                    onToggleThreat = { viewModel.toggleThreatSelection(it) },
                                    onSelectAllThreats = { viewModel.selectAllThreats(activeThreats) },
                                    onClearSelection = { viewModel.clearThreatSelection() },
                                    onRemoveThreatsClick = { viewModel.openRemovalConfirmation() },
                                    onIgnoreThreat = { viewModel.ignoreThreat(it) },
                                    onRestoreQuarantine = { viewModel.restoreQuarantineItem(it) },
                                    onDeleteQuarantine = { viewModel.deleteQuarantineItem(it) },
                                    onClearHistory = { viewModel.clearScanHistory() },
                                    modifier = Modifier.fillMaxSize()
                                )

                                AppDestination.DATABASE -> DatabaseScreen(
                                    uiState = uiState,
                                    settings = settings,
                                    onUpdateNow = { viewModel.restoreBundledCoreRules() },
                                    onImportLocalDb = onImportRules,
                                    onRemoveCustomRules = { viewModel.removeCustomRules() },
                                    onToggleAutoUpdate = { viewModel.setAutoUpdate(it) },
                                    onToggleWifiOnly = { viewModel.setWifiOnly(it) },
                                    onRunVerificationTest = { viewModel.runEicarVerificationTest() },
                                    onRemoveVerificationSample = { viewModel.cleanupEicarSample() },
                                    modifier = Modifier.fillMaxSize()
                                )

                                AppDestination.SETTINGS -> SettingsScreen(
                                    uiState = uiState,
                                    settings = settings,
                                    cachedCleanCount = cachedCleanCount,
                                    honeypotIncidents = honeypotIncidents,
                                    hasNotificationPermission = hasNotificationPermission,
                                    onToggleBackgroundMonitor = { viewModel.setBackgroundMonitor(it) },
                                    onToggleInFlightGuard = { viewModel.setInFlightDownloadGuard(it) },
                                    onToggleHoneypot = { viewModel.setHoneypotEnabled(it) },
                                    onVerifyRepairHoneypots = { viewModel.verifyAndRepairHoneypots() },
                                    onClearHoneypotIncidents = { viewModel.clearHoneypotIncidents() },
                                    onToggleOverlayAlerts = { viewModel.setOverlayAlerts(it) },
                                    onToggleScanOnInstall = { viewModel.setScanOnInstall(it) },
                                    onToggleScanArchives = { viewModel.setScanArchives(it) },
                                    onToggleDetectPua = { viewModel.setDetectPua(it) },
                                    onToggleFastScan = { viewModel.setFastScan(it) },
                                    onClearCleanCache = { viewModel.clearCleanCache() },
                                    onToggleUseShizuku = { viewModel.setUseShizuku(it) },
                                    onRequestShizukuPermission = { viewModel.requestShizukuPermission() },
                                    onToggleUseRoot = { viewModel.setUseRoot(it) },
                                    onToggleDynamicColors = { viewModel.setDynamicWallpaperColors(it) },
                                    onSelectTheme = { viewModel.setThemeMode(it) },
                                    onRequestBatteryExemption = onRequestBattery,
                                    onRequestOverlayPermission = onRequestOverlay,
                                    onRequestStorageAccess = onRequestStorage,
                                    onRequestNotifications = onRequestNotifications,
                                    onPreviewCleanPopup = { viewModel.previewCleanOverlay() },
                                    onPreviewMalwareOverlay = { viewModel.previewMalwareOverlay() },
                                    onImportLocalRules = onImportRules,
                                    onClearCustomRules = { viewModel.removeCustomRules() },
                                    onOpenLicenses = { viewModel.openOpenSourceLicenses() },
                                    onCloseLicenses = { viewModel.closeOpenSourceLicenses() },
                                    modifier = Modifier.fillMaxSize()
                                )
                            }
                        }
                    }
                }
            }

            if (uiState.showRemovalConfirmSheet) {
                ThreatRemovalConfirmationDialog(
                    threats = activeThreats,
                    selectedIds = uiState.selectedThreatIds,
                    canElevateWithShizukuOrRoot = canElevate,
                    elevatedChannelLabel = elevatedChannelLabel,
                    onToggleThreat = { viewModel.toggleThreatSelection(it) },
                    onSelectAll = { viewModel.selectAllThreats(activeThreats) },
                    onClearSelection = { viewModel.clearThreatSelection() },
                    onDismiss = { viewModel.dismissRemovalConfirmation() },
                    onConfirm = { quarantineFiles, useElevated ->
                        viewModel.confirmRemoveSelected(
                            quarantineFiles = quarantineFiles,
                            useElevatedRemoval = useElevated,
                            launchUninstall = onLaunchUninstall
                        )
                    }
                )
            }

            uiState.removalSummary?.let { summary ->
                AlertDialog(
                    onDismissRequest = { viewModel.dismissRemovalSummary() },
                    icon = {
                        Icon(
                            imageVector = if (summary.allSucceeded) Icons.Rounded.CheckCircle else Icons.Rounded.ErrorOutline,
                            contentDescription = null,
                            tint = if (summary.allSucceeded) sec.safe else sec.warning
                        )
                    },
                    title = { Text(summary.title, fontWeight = FontWeight.SemiBold) },
                    text = {
                        Column(modifier = Modifier.fillMaxWidth()) {
                            summary.messages.forEach { line ->
                                Text(
                                    text = "• $line",
                                    style = MaterialTheme.typography.bodyMedium,
                                    modifier = Modifier.padding(vertical = 2.dp)
                                )
                            }
                        }
                    },
                    confirmButton = {
                        TextButton(
                            onClick = { viewModel.dismissRemovalSummary() },
                            modifier = Modifier.testTag("removal_summary_ok_button")
                        ) {
                            Text("OK")
                        }
                    }
                )
            }

            if (uiState.rulesImportErrorTitle != null) {
                AlertDialog(
                    onDismissRequest = { viewModel.dismissRulesImportError() },
                    icon = {
                        Icon(
                            imageVector = Icons.Rounded.ErrorOutline,
                            contentDescription = null,
                            tint = sec.threat
                        )
                    },
                    title = { Text(uiState.rulesImportErrorTitle ?: "Rules Import Failed") },
                    text = {
                        Text(
                            text = uiState.rulesImportErrorDetail ?: "Could not load the selected rules file.",
                            style = MaterialTheme.typography.bodyMedium
                        )
                    },
                    confirmButton = {
                        TextButton(
                            onClick = { viewModel.dismissRulesImportError() },
                            modifier = Modifier.testTag("rules_import_error_ok_button")
                        ) {
                            Text("Dismiss")
                        }
                    }
                )
            }
        }
    }
}

private data class NavItem(
    val destination: AppDestination,
    val selectedIcon: ImageVector,
    val unselectedIcon: ImageVector
)

@Composable
private fun NavIconWithBadge(
    icon: ImageVector,
    label: String,
    badgeCount: Int
) {
    if (badgeCount > 0) {
        BadgedBox(
            badge = {
                Badge {
                    Text(if (badgeCount > 99) "99+" else badgeCount.toString())
                }
            }
        ) {
            Icon(imageVector = icon, contentDescription = label)
        }
    } else {
        Icon(imageVector = icon, contentDescription = label)
    }
}
