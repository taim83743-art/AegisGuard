package com.example

import android.Manifest
import android.annotation.SuppressLint
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Environment
import android.provider.DocumentsContract
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.animation.AnimatedContent
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.CloudDownload
import androidx.compose.material.icons.outlined.History
import androidx.compose.material.icons.outlined.Security
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.CloudDownload
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.History
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.UploadFile
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Badge
import androidx.compose.material3.BadgedBox
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3ExpressiveApi
import androidx.compose.material3.Icon
import androidx.compose.material3.LoadingIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.example.data.ThemeMode
import com.example.engine.ScanMode
import com.example.engine.ScanProgressState
import com.example.ui.ActivitySubTab
import com.example.ui.AntivirusViewModel
import com.example.ui.AppDestination
import com.example.ui.screens.ActiveScanScreen
import com.example.ui.screens.ActivityScreen
import com.example.ui.screens.DatabaseScreen
import com.example.ui.screens.HomeScreen
import com.example.ui.screens.RulesDownloadingScreen
import com.example.ui.screens.RulesSetupGateScreen
import com.example.ui.screens.SettingsScreen
import com.example.ui.screens.ThreatRemovalConfirmationDialog
import com.example.ui.theme.AegisGuardTheme
import com.example.ui.theme.LocalSecurityColors
import java.io.File

class MainActivity : ComponentActivity() {

    private val viewModel: AntivirusViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            val settings by viewModel.settings.collectAsStateWithLifecycle()
            val darkTheme = when (settings.themeMode) {
                ThemeMode.DARK -> true
                ThemeMode.LIGHT -> false
                ThemeMode.SYSTEM -> isSystemInDarkTheme()
            }
            AegisGuardTheme(
                darkTheme = darkTheme,
                dynamicColor = settings.dynamicWallpaperColors
            ) {
                AegisGuardRoot(viewModel = viewModel)
            }
        }
    }

    override fun onResume() {
        super.onResume()
        viewModel.refreshEnvironmentAndDatabase()
    }
}

@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
private fun AegisGuardRoot(viewModel: AntivirusViewModel) {
    val context = LocalContext.current
    val uiState by viewModel.uiState.collectAsStateWithLifecycle()
    val settings by viewModel.settings.collectAsStateWithLifecycle()
    val latestScan by viewModel.latestScan.collectAsStateWithLifecycle()
    val scanHistory by viewModel.scanHistory.collectAsStateWithLifecycle()
    val activeThreats by viewModel.activeThreats.collectAsStateWithLifecycle()
    val quarantineItems by viewModel.quarantineItems.collectAsStateWithLifecycle()
    val cachedCleanCount by viewModel.cachedCleanCount.collectAsStateWithLifecycle()
    val honeypotIncidents by viewModel.honeypotIncidents.collectAsStateWithLifecycle()

    val snackbarHostState = remember { SnackbarHostState() }

    var hasNotifPermission by remember {
        mutableStateOf(
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED
            } else true
        )
    }

    val notificationPermLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission()
    ) { granted -> hasNotifPermission = granted }

    val dbImportLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri: Uri? -> if (uri != null) viewModel.importLocalDatabase(uri) }

    val customFolderLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocumentTree()
    ) { treeUri: Uri? ->
        if (treeUri != null) {
            val resolved = resolveTreeUriToFile(treeUri)
            if (resolved != null && resolved.exists()) {
                viewModel.selectScanMode(ScanMode.CUSTOM)
                viewModel.startScan(ScanMode.CUSTOM, customDir = resolved)
            } else {
                viewModel.startScan(ScanMode.QUICK)
            }
        }
    }

    val uninstallLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult()
    ) { viewModel.refreshEnvironmentAndDatabase() }

    val requestStorageAccess: () -> Unit = {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            val intent = Intent(
                Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,
                Uri.parse("package:${context.packageName}")
            )
            runCatching { context.startActivity(intent) }.onFailure {
                runCatching { context.startActivity(Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION)) }
            }
        }
    }

    @SuppressLint("BatteryLife")
    val requestBatteryExemption: () -> Unit = {
        val intent = Intent(
            Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
            Uri.parse("package:${context.packageName}")
        )
        runCatching { context.startActivity(intent) }.onFailure {
            runCatching { context.startActivity(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)) }
        }
    }

    val requestOverlayPermission: () -> Unit = {
        val intent = Intent(
            Settings.ACTION_MANAGE_OVERLAY_PERMISSION,
            Uri.parse("package:${context.packageName}")
        )
        runCatching { context.startActivity(intent) }
    }

    LaunchedEffect(uiState.statusSnackbar) {
        val msg = uiState.statusSnackbar ?: return@LaunchedEffect
        snackbarHostState.showSnackbar(msg)
        viewModel.consumeSnackbar()
    }

    val isRulesGateActive = !uiState.dbStatus.isReady
    val isScanning = uiState.scanProgress !is ScanProgressState.Idle

    if (isRulesGateActive) {
        BackHandler(enabled = uiState.rulesImportErrorDetail == null && !uiState.isUpdatingDb) {
            // Mandatory full-screen YARA-X rules gate: block bypassing back into the app.
        }
        if (uiState.isUpdatingDb) {
            RulesDownloadingScreen(
                uiState = uiState,
                onCancelToManualImport = { viewModel.cancelInitialDownloadToManual() },
                modifier = Modifier.fillMaxSize()
            )
        } else if (uiState.isCheckingInitialRules) {
            Surface(
                modifier = Modifier.fillMaxSize(),
                color = MaterialTheme.colorScheme.background
            ) {
                androidx.compose.foundation.layout.Box(
                    modifier = Modifier.fillMaxSize(),
                    contentAlignment = Alignment.Center
                ) {
                    Column(horizontalAlignment = Alignment.CenterHorizontally) {
                        LoadingIndicator()
                        Spacer(modifier = Modifier.height(14.dp))
                        Text(
                            text = "Initializing VirusTotal YARA-X…",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
        } else {
            RulesSetupGateScreen(
                uiState = uiState,
                onDownloadCoreRules = { viewModel.downloadCoreRulesAutomatically(force = true) },
                onImportYarRules = { dbImportLauncher.launch(arrayOf("*/*")) },
                onOpenGitHubRulesSearch = {
                    val searchIntent = Intent(
                        Intent.ACTION_VIEW,
                        Uri.parse("https://github.com/search?q=YARA+custom+rules&type=repositories")
                    )
                    runCatching { context.startActivity(searchIntent) }
                },
                modifier = Modifier.fillMaxSize()
            )
        }
    } else {
        BackHandler(enabled = !isScanning && uiState.currentDestination != AppDestination.PROTECT) {
            viewModel.navigateTo(AppDestination.PROTECT)
        }

        BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
            val useRail = maxWidth >= 600.dp

            Scaffold(
                contentWindowInsets = WindowInsets.safeDrawing,
                snackbarHost = { SnackbarHost(snackbarHostState) },
                bottomBar = {
                    if (!useRail && !isScanning) {
                        NavigationBar {
                            AppDestination.entries.forEach { dest ->
                                val selected = uiState.currentDestination == dest
                                NavigationBarItem(
                                    selected = selected,
                                    onClick = { viewModel.navigateTo(dest) },
                                    icon = { DestinationIcon(dest, selected, activeThreats.size) },
                                    label = { Text(dest.label) },
                                    modifier = Modifier.testTag("nav_${dest.name.lowercase()}")
                                )
                            }
                        }
                    }
                }
            ) { innerPadding ->
                Row(modifier = Modifier.fillMaxSize().padding(innerPadding)) {
                    if (useRail && !isScanning) {
                        NavigationRail {
                            Spacer(modifier = Modifier.weight(0.5f))
                            AppDestination.entries.forEach { dest ->
                                val selected = uiState.currentDestination == dest
                                NavigationRailItem(
                                    selected = selected,
                                    onClick = { viewModel.navigateTo(dest) },
                                    icon = { DestinationIcon(dest, selected, activeThreats.size) },
                                    label = { Text(dest.label) },
                                    modifier = Modifier.testTag("rail_${dest.name.lowercase()}")
                                )
                            }
                            Spacer(modifier = Modifier.weight(1f))
                        }
                    }

                if (isScanning) {
                    ActiveScanScreen(
                        state = uiState.scanProgress,
                        onStopScan = { viewModel.cancelActiveScan() },
                        modifier = Modifier.fillMaxSize()
                    )
                } else {
                    AnimatedContent(
                        targetState = uiState.currentDestination,
                        label = "destination_switch",
                        modifier = Modifier.fillMaxSize()
                    ) { dest ->
                        when (dest) {
                            AppDestination.PROTECT -> HomeScreen(
                                uiState = uiState,
                                settings = settings,
                                latestScan = latestScan,
                                activeThreatsCount = activeThreats.size,
                                quarantineCount = quarantineItems.size,
                                onSelectMode = { viewModel.selectScanMode(it) },
                                onScanNow = { viewModel.startScan() },
                                onForceFullRescan = { viewModel.startScan(forceFullRescan = true) },
                                onOpenDatabase = { viewModel.navigateTo(AppDestination.DATABASE) },
                                onOpenThreats = { viewModel.openActivityTab(ActivitySubTab.THREATS) },
                                onOpenActivityTab = { viewModel.openActivityTab(it) },
                                onRequestBatteryExemption = requestBatteryExemption,
                                onRequestOverlayPermission = requestOverlayPermission,
                                onPickCustomFolder = { customFolderLauncher.launch(null) }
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
                                onClearHistory = { viewModel.clearScanHistory() }
                            )
                            AppDestination.DATABASE -> DatabaseScreen(
                                uiState = uiState,
                                settings = settings,
                                onUpdateNow = { viewModel.updateDatabase() },
                                onImportLocalDb = { dbImportLauncher.launch(arrayOf("*/*")) },
                                onRemoveCustomRules = { viewModel.removeCustomRules() },
                                onToggleAutoUpdate = { viewModel.setAutoUpdate(it) },
                                onToggleWifiOnly = { viewModel.setWifiOnly(it) },
                                onRunVerificationTest = { viewModel.runEicarVerificationTest() },
                                onRemoveVerificationSample = { viewModel.cleanupEicarSample() }
                            )
                            AppDestination.SETTINGS -> SettingsScreen(
                                uiState = uiState,
                                settings = settings,
                                cachedCleanCount = cachedCleanCount,
                                honeypotIncidents = honeypotIncidents,
                                hasNotificationPermission = hasNotifPermission,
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
                                onRequestBatteryExemption = requestBatteryExemption,
                                onRequestOverlayPermission = requestOverlayPermission,
                                onRequestStorageAccess = requestStorageAccess,
                                onRequestNotifications = {
                                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                                        notificationPermLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                                    }
                                },
                                onPreviewCleanPopup = { viewModel.previewCleanOverlay() },
                                onPreviewMalwareOverlay = { viewModel.previewMalwareOverlay() },
                                onImportLocalRules = { dbImportLauncher.launch(arrayOf("*/*")) },
                                onClearCustomRules = { viewModel.removeCustomRules() },
                                onOpenLicenses = { viewModel.openOpenSourceLicenses() },
                                onCloseLicenses = { viewModel.closeOpenSourceLicenses() }
                            )
                        }
                    }
                }
            }
        }
    }
    }

    if (uiState.showRemovalConfirmSheet) {
        val diag = uiState.diagnostics
        val canElevate = (settings.useRootIfAvailable && diag?.rootAvailable == true) ||
            (settings.useShizukuIfAvailable && diag?.shizukuGranted == true)
        val channelLabel = if (settings.useRootIfAvailable && diag?.rootAvailable == true) "Root" else "Shizuku"

        ThreatRemovalConfirmationDialog(
            threats = activeThreats,
            selectedIds = uiState.selectedThreatIds,
            canElevateWithShizukuOrRoot = canElevate,
            elevatedChannelLabel = channelLabel,
            onToggleThreat = { viewModel.toggleThreatSelection(it) },
            onSelectAll = { viewModel.selectAllThreats(activeThreats) },
            onClearSelection = { viewModel.clearThreatSelection() },
            onDismiss = { viewModel.dismissRemovalConfirmation() },
            onConfirm = { quarantine, elevated ->
                viewModel.confirmRemoveSelected(
                    quarantineFiles = quarantine,
                    useElevatedRemoval = elevated,
                    launchUninstall = { intent -> runCatching { uninstallLauncher.launch(intent) } }
                )
            }
        )
    }

    uiState.removalSummary?.let { summary ->
        val sec = LocalSecurityColors.current
        AlertDialog(
            onDismissRequest = { viewModel.dismissRemovalSummary() },
            icon = {
                Icon(
                    imageVector = if (summary.allSucceeded) Icons.Rounded.CheckCircle else Icons.Rounded.WarningAmber,
                    contentDescription = null,
                    tint = if (summary.allSucceeded) sec.safe else sec.warning
                )
            },
            title = { Text(summary.title) },
            text = {
                Text(
                    text = summary.messages.joinToString("\n\n"),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            },
            confirmButton = {
                Button(shapes = com.example.ui.components.expressiveButtonShapes(), onClick = { viewModel.dismissRemovalSummary() }) {
                    Text("Done")
                }
            }
        )
    }



    uiState.rulesImportErrorDetail?.let { errorDetail ->
        val sec = LocalSecurityColors.current
        AlertDialog(
            onDismissRequest = { viewModel.dismissRulesImportError() },
            icon = {
                Icon(
                    imageVector = Icons.Rounded.ErrorOutline,
                    contentDescription = null,
                    tint = sec.threat
                )
            },
            title = { Text(uiState.rulesImportErrorTitle ?: "YARA-X Rules Error") },
            text = {
                Column(verticalArrangement = androidx.compose.foundation.layout.Arrangement.spacedBy(10.dp)) {
                    Text(
                        text = "VirusTotal YARA-X rejected the selected file. Existing rules in /files/customrules/ were left untouched.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Surface(
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = 64.dp, max = 220.dp),
                        shape = RoundedCornerShape(14.dp),
                        color = sec.threatContainer
                    ) {
                        Column(
                            modifier = Modifier
                                .padding(12.dp)
                                .verticalScroll(rememberScrollState())
                        ) {
                            Text(
                                text = errorDetail,
                                style = MaterialTheme.typography.bodySmall.copy(
                                    fontFamily = FontFamily.Monospace,
                                    fontWeight = FontWeight.Medium
                                ),
                                color = MaterialTheme.colorScheme.onSurface,
                                modifier = Modifier.testTag("yara_error_detail_text")
                            )
                        }
                    }
                }
            },
            confirmButton = {
                Button(
                    shapes = com.example.ui.components.expressiveButtonShapes(),
                    onClick = {
                        viewModel.dismissRulesImportError()
                        dbImportLauncher.launch(arrayOf("*/*"))
                    }
                ) {
                    Text("Choose Another File")
                }
            },
            dismissButton = {
                TextButton(onClick = { viewModel.dismissRulesImportError() }) {
                    Text("Close")
                }
            }
        )
    }
}

@Composable
private fun DestinationIcon(destination: AppDestination, selected: Boolean, threatCount: Int) {
    val icon = when (destination) {
        AppDestination.PROTECT -> if (selected) Icons.Rounded.Security else Icons.Outlined.Security
        AppDestination.ACTIVITY -> if (selected) Icons.Rounded.History else Icons.Outlined.History
        AppDestination.DATABASE -> if (selected) Icons.Rounded.CloudDownload else Icons.Outlined.CloudDownload
        AppDestination.SETTINGS -> if (selected) Icons.Rounded.Settings else Icons.Outlined.Settings
    }
    if (destination == AppDestination.ACTIVITY && threatCount > 0) {
        BadgedBox(badge = { Badge { Text(threatCount.coerceAtMost(99).toString()) } }) {
            Icon(icon, contentDescription = destination.label)
        }
    } else {
        Icon(icon, contentDescription = destination.label)
    }
}

private fun resolveTreeUriToFile(treeUri: Uri): File? {
    return runCatching {
        val docId = DocumentsContract.getTreeDocumentId(treeUri)
        val parts = docId.split(":")
        val type = parts.getOrNull(0) ?: return null
        val relPath = parts.getOrNull(1).orEmpty()
        if (type.equals("primary", ignoreCase = true)) {
            val base = Environment.getExternalStorageDirectory()
            if (relPath.isBlank()) base else File(base, relPath)
        } else null
    }.getOrNull()
}
