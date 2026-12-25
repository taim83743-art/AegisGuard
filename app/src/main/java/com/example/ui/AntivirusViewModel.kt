package com.example.ui

import android.app.Application
import android.content.Intent
import android.net.Uri
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.example.data.EngineDatabase
import com.example.data.HoneypotIncidentEntity
import com.example.data.PreferencesManager
import com.example.data.ProtectionSettings
import com.example.data.QuarantineEntity
import com.example.data.ScanHistoryEntity
import com.example.data.ThemeMode
import com.example.data.ThreatEntity
import com.example.engine.DatabaseStatus
import com.example.engine.DatabaseUpdateManager
import com.example.engine.DbUpdateProgress
import com.example.engine.EngineDiagnostics
import com.example.engine.HoneypotManager
import com.example.engine.HoneypotWatcherService
import com.example.engine.MalwareScannerEngine
import com.example.engine.OverlayAlertManager
import com.example.engine.PrivilegedRemovalManager
import com.example.engine.ProtectionScheduler
import com.example.engine.RealtimeMonitorService
import com.example.engine.RuntimeAssetsManager
import com.example.engine.ScanExecutionResult
import com.example.engine.ScanForegroundService
import com.example.engine.ScanMode
import com.example.engine.ScanOutcome
import com.example.engine.ScanPlanner
import com.example.engine.ScanProgressState
import com.example.engine.SignatureDatabaseParser
import com.example.engine.ThreatAction
import com.example.engine.ThreatRemediationManager
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import rikka.shizuku.Shizuku
import java.io.File

enum class AppDestination(val label: String) {
    PROTECT("Protect"),
    ACTIVITY("Activity"),
    DATABASE("Database"),
    SETTINGS("Settings")
}

enum class ActivitySubTab(val label: String) {
    THREATS("Threats"),
    HISTORY("History"),
    QUARANTINE("Quarantine")
}

data class RemovalSummary(
    val title: String,
    val messages: List<String>,
    val allSucceeded: Boolean
)

data class AntivirusUiState(
    val currentDestination: AppDestination = AppDestination.PROTECT,
    val activitySubTab: ActivitySubTab = ActivitySubTab.THREATS,
    val selectedScanMode: ScanMode = ScanMode.QUICK,
    val scanProgress: ScanProgressState = ScanProgressState.Idle,
    val lastCompletedResult: ScanExecutionResult? = null,
    val showingScanResultBanner: Boolean = false,
    val dbStatus: DatabaseStatus = DatabaseStatus(
        isReady = false,
        components = emptyList(),
        customRuleFiles = 0,
        totalSignatures = 0L,
        totalSizeBytes = 0L,
        versionSummary = "Checking...",
        lastModifiedAt = 0L
    ),
    val dbUpdateProgress: DbUpdateProgress = DbUpdateProgress.Idle,
    val isUpdatingDb: Boolean = false,
    val updateFeedbackMessage: String? = null,
    val updateFeedbackIsError: Boolean = false,
    val diagnostics: EngineDiagnostics? = null,
    val selectedThreatIds: Set<Long> = emptySet(),
    val showRemovalConfirmSheet: Boolean = false,
    val removalSummary: RemovalSummary? = null,
    val isRemediating: Boolean = false,
    val installedAppsCount: Int = 0,
    val statusSnackbar: String? = null,
    val showLicenseDialog: Boolean = false,
    val licenseText: String = "",
    val eicarSampleActive: Boolean = false,
    val isCheckingInitialRules: Boolean = true,
    val rulesImportErrorTitle: String? = null,
    val rulesImportErrorDetail: String? = null
)

class AntivirusViewModel(application: Application) : AndroidViewModel(application) {

    private val context = application.applicationContext
    private val dao = EngineDatabase.getInstance(context).dao()
    private val prefsManager = PreferencesManager(context)
    private val scannerEngine = MalwareScannerEngine(context)
    private val dbUpdater = DatabaseUpdateManager(context)
    private val remediationManager = ThreatRemediationManager(context)

    private val _uiState = MutableStateFlow(AntivirusUiState())
    val uiState: StateFlow<AntivirusUiState> = _uiState.asStateFlow()

    val settings: StateFlow<ProtectionSettings> = prefsManager.settingsFlow
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), ProtectionSettings())

    val scanHistory: StateFlow<List<ScanHistoryEntity>> = dao.observeHistory()
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), emptyList())

    val latestScan: StateFlow<ScanHistoryEntity?> = dao.observeLatestScan()
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), null)

    val activeThreats: StateFlow<List<ThreatEntity>> = dao.observeActiveThreats()
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), emptyList())

    val quarantineItems: StateFlow<List<QuarantineEntity>> = dao.observeQuarantine()
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), emptyList())

    val cachedCleanCount: StateFlow<Int> = dao.observeCleanCacheCount()
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), 0)

    val honeypotIncidents: StateFlow<List<HoneypotIncidentEntity>> = dao.observeHoneypotIncidents()
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), emptyList())

    private var scanJob: Job? = null

    private val shizukuPermissionListener = Shizuku.OnRequestPermissionResultListener { _, _ ->
        refreshEnvironmentAndDatabase()
    }

    init {
        runCatching { Shizuku.addRequestPermissionResultListener(shizukuPermissionListener) }
        viewModelScope.launch(Dispatchers.IO) {
            // Fast first-launch copy of bundled sanitized YARA-Forge Core rules into /files/customrules/.
            runCatching { RuntimeAssetsManager.ensureInstalled(context) }
            refreshEnvironmentAndDatabaseInternal()

            val current = prefsManager.settingsFlow.first()
            if (current.backgroundMonitorEnabled) {
                RealtimeMonitorService.start(context)
            }
            if (current.honeypotEnabled) {
                HoneypotWatcherService.start(context)
            }
        }
    }

    override fun onCleared() {
        runCatching { Shizuku.removeRequestPermissionResultListener(shizukuPermissionListener) }
        super.onCleared()
    }

    fun refreshEnvironmentAndDatabase() {
        viewModelScope.launch(Dispatchers.IO) {
            refreshEnvironmentAndDatabaseInternal()
        }
    }

    private suspend fun refreshEnvironmentAndDatabaseInternal() {
        runCatching { RuntimeAssetsManager.ensureInstalled(context) }
        val rulesDir = RuntimeAssetsManager.getYaraRulesDir(context)
        val diag = RuntimeAssetsManager.getDiagnostics(context)
        val dbStatus = SignatureDatabaseParser.inspectLocalDatabase(rulesDir)
        val appsCount = runCatching {
            context.packageManager.getInstalledApplications(0).size
        }.getOrDefault(0)
        val sampleExists = File(RuntimeAssetsManager.getVerificationDir(context), "engine_health_check.txt").exists()

        val pendingUninstalls = dao.getPendingUninstallThreats()
        for (threat in pendingUninstalls) {
            val pkg = threat.packageName
            if (!pkg.isNullOrBlank() && !remediationManager.isPackageStillInstalled(pkg)) {
                dao.updateThreatAction(threat.id, ThreatAction.REMOVED.name)
            }
        }

        _uiState.update {
            it.copy(
                diagnostics = diag,
                dbStatus = dbStatus,
                installedAppsCount = appsCount,
                eicarSampleActive = sampleExists,
                isCheckingInitialRules = false
            )
        }
    }

    fun requestShizukuPermission() {
        val requested = PrivilegedRemovalManager.requestShizukuPermission()
        if (!requested) {
            _uiState.update {
                it.copy(statusSnackbar = "Shizuku service is not running. Start Shizuku first, then tap grant again.")
            }
        }
        refreshEnvironmentAndDatabase()
    }

    fun previewCleanOverlay() {
        OverlayAlertManager.showCleanPopup(context, "Example App", isApp = true)
    }

    fun previewMalwareOverlay() {
        OverlayAlertManager.showMalwareAlert(
            context = context,
            itemName = "Sample Detection Preview",
            malwareType = "Trojan",
            signature = "YaraX.Preview.Test-Only",
            filePath = "",
            packageName = "com.example.preview",
            isPreview = true
        )
    }

    fun navigateTo(destination: AppDestination) {
        _uiState.update { it.copy(currentDestination = destination) }
    }

    fun openActivityTab(tab: ActivitySubTab) {
        _uiState.update {
            it.copy(
                currentDestination = AppDestination.ACTIVITY,
                activitySubTab = tab
            )
        }
    }

    fun selectScanMode(mode: ScanMode) {
        _uiState.update { it.copy(selectedScanMode = mode) }
    }

    fun startScan(
        mode: ScanMode = _uiState.value.selectedScanMode,
        customDir: File? = null,
        forceFullRescan: Boolean = false
    ) {
        if (scanJob?.isActive == true) return
        if (!RuntimeAssetsManager.hasUsableDatabase(context)) {
            _uiState.update {
                it.copy(
                    currentDestination = AppDestination.DATABASE,
                    statusSnackbar = "YARA-X requires a .yar or .yara rules file in files/customrules/custom_rules.yar before scanning."
                )
            }
            return
        }

        scanJob = viewModelScope.launch(Dispatchers.IO) {
            try {
                val currentSettings = prefsManager.settingsFlow.first()
                _uiState.update {
                    it.copy(
                        selectedScanMode = mode,
                        lastCompletedResult = null,
                        showingScanResultBanner = false,
                        scanProgress = ScanProgressState.Preparing(mode, "Indexing accessible files and apps…")
                    )
                }

                ScanForegroundService.ensureChannels(context)
                ScanForegroundService.updateStatus(context, "Preparing ${mode.label.lowercase()}…")

                val plan = ScanPlanner.buildPlan(context, mode, customTargetDir = customDir)
                val ignoredPaths = dao.getIgnoredPaths().toSet()

                var lastNotifMs = 0L
                val result = scannerEngine.scan(
                    mode = mode,
                    plan = plan,
                    ignoredPaths = ignoredPaths,
                    scanArchives = currentSettings.scanArchives,
                    detectPua = currentSettings.detectPua,
                    fastScan = currentSettings.fastScanEnabled && !forceFullRescan,
                    useRootIfAvailable = currentSettings.useRootIfAvailable,
                    onProgress = { progress ->
                        _uiState.update { it.copy(scanProgress = progress) }
                        val now = System.currentTimeMillis()
                        if (progress is ScanProgressState.Scanning && now - lastNotifMs > 1200L) {
                            lastNotifMs = now
                            val done = progress.scannedFiles + progress.appsScanned
                            val total = (progress.totalFiles + progress.totalApps).coerceAtLeast(1)
                            ScanForegroundService.updateStatus(context, "Scanned $done of $total items · ${progress.threatsFound} threat(s)")
                        }
                    }
                )

                persistScanResult(result)

                val speedNote = if (result.cachedCleanCount > 0) " (${result.cachedCleanCount} verified unchanged skipped)" else ""
                _uiState.update {
                    it.copy(
                        scanProgress = ScanProgressState.Idle,
                        lastCompletedResult = result,
                        showingScanResultBanner = true,
                        currentDestination = if (result.threats.isNotEmpty()) AppDestination.ACTIVITY else it.currentDestination,
                        activitySubTab = if (result.threats.isNotEmpty()) ActivitySubTab.THREATS else it.activitySubTab,
                        statusSnackbar = when (result.status) {
                            ScanOutcome.CLEAN -> "Scan complete — clean$speedNote."
                            ScanOutcome.THREATS_FOUND -> "${result.threats.size} threat(s) detected. Review and remove them."
                            ScanOutcome.PARTIAL -> "Scan complete with ${result.inaccessibleCount} inaccessible item(s)."
                            ScanOutcome.CANCELLED -> "Scan cancelled."
                            ScanOutcome.ERROR -> result.errorMessage ?: "Scan could not complete."
                        }
                    )
                }
                refreshEnvironmentAndDatabase()
            } catch (t: Throwable) {
                _uiState.update {
                    it.copy(
                        scanProgress = ScanProgressState.Idle,
                        statusSnackbar = "Scan could not complete: ${t.message ?: t.javaClass.simpleName}"
                    )
                }
            } finally {
                ScanForegroundService.stop(context)
            }
        }
    }

    fun runEicarVerificationTest() {
        if (scanJob?.isActive == true) return
        if (!RuntimeAssetsManager.hasUsableDatabase(context)) {
            _uiState.update {
                it.copy(statusSnackbar = "Import a .yar or .yara rules file into files/customrules/custom_rules.yar first.")
            }
            return
        }
        scanJob = viewModelScope.launch(Dispatchers.IO) {
            try {
                val sample = MalwareScannerEngine.createSelfCheckFile(context)
                _uiState.update {
                    it.copy(
                        eicarSampleActive = true,
                        scanProgress = ScanProgressState.Preparing(ScanMode.CUSTOM, "Running YARA-X engine health check…")
                    )
                }
                val currentSettings = prefsManager.settingsFlow.first()
                val plan = ScanPlanner.buildSingleFilePlan(context, sample)
                val result = scannerEngine.scan(
                    mode = ScanMode.CUSTOM,
                    plan = plan,
                    ignoredPaths = emptySet(),
                    scanArchives = true,
                    detectPua = true,
                    fastScan = false,
                    useRootIfAvailable = currentSettings.useRootIfAvailable,
                    onProgress = { progress -> _uiState.update { it.copy(scanProgress = progress) } }
                )
                persistScanResult(result)
                _uiState.update {
                    it.copy(
                        eicarSampleActive = false,
                        scanProgress = ScanProgressState.Idle,
                        lastCompletedResult = result,
                        showingScanResultBanner = true,
                        statusSnackbar = when (result.status) {
                            ScanOutcome.CLEAN -> "Health check passed: VirusTotal YARA-X engine and bundled rules are working properly."
                            ScanOutcome.ERROR -> result.errorMessage ?: "Health check could not execute."
                            else -> "Health check finished (${result.status.name.lowercase()})."
                        }
                    )
                }
                refreshEnvironmentAndDatabase()
            } catch (t: Throwable) {
                _uiState.update {
                    it.copy(
                        eicarSampleActive = false,
                        scanProgress = ScanProgressState.Idle,
                        statusSnackbar = "Health check failed: ${t.message ?: t.javaClass.simpleName}"
                    )
                }
            } finally {
                MalwareScannerEngine.removeSelfCheckFile(context)
            }
        }
    }

    fun cleanupEicarSample() {
        viewModelScope.launch(Dispatchers.IO) {
            MalwareScannerEngine.removeSelfCheckFile(context)
            val samplePath = File(RuntimeAssetsManager.getVerificationDir(context), "engine_health_check.txt").absolutePath
            dao.deleteActiveThreatByPath(samplePath)
            _uiState.update {
                it.copy(
                    eicarSampleActive = false,
                    statusSnackbar = "Health check file cleaned up."
                )
            }
        }
    }

    fun cancelActiveScan() {
        scannerEngine.cancelScan()
        ScanForegroundService.stop(context)
    }

    private suspend fun persistScanResult(result: ScanExecutionResult) {
        val scanId = dao.insertScan(
            ScanHistoryEntity(
                startedAtMs = result.startedAtMs,
                completedAtMs = result.completedAtMs,
                mode = result.mode.name,
                status = result.status.name,
                filesScanned = result.filesScanned,
                appsScanned = result.appsScanned,
                inaccessibleCount = result.inaccessibleCount,
                totalBytesScanned = result.totalBytesScanned,
                threatsFoundCount = result.threats.size,
                dbVersionSummary = result.dbVersionSummary,
                exitCode = result.exitCode,
                errorMessage = result.errorMessage
            )
        )
        if (result.threats.isNotEmpty()) {
            val entities = result.threats.map { threat ->
                dao.deleteActiveThreatByPath(threat.filePath)
                ThreatEntity(
                    scanId = scanId,
                    filePath = threat.filePath,
                    packageName = threat.packageName,
                    appLabel = threat.appLabel,
                    signature = threat.signature,
                    displayTitle = threat.displayTitle,
                    category = threat.category.name,
                    severity = threat.severity.name,
                    severityRank = threat.severity.rank,
                    detectionReason = threat.detectionReason,
                    sizeBytes = threat.sizeBytes,
                    detectedAtMs = result.completedAtMs,
                    actionTaken = if (threat.isSystemProtected) ThreatAction.SYSTEM_PROTECTED.name else ThreatAction.ACTIVE.name,
                    isSystemProtected = threat.isSystemProtected
                )
            }
            dao.insertThreats(entities)
        }
    }

    fun updateDatabase() {
        if (_uiState.value.isUpdatingDb) return
        viewModelScope.launch(Dispatchers.IO) {
            val currentSettings = prefsManager.settingsFlow.first()
            _uiState.update {
                it.copy(
                    isUpdatingDb = true,
                    updateFeedbackMessage = null,
                    updateFeedbackIsError = false,
                    dbUpdateProgress = DbUpdateProgress.Checking("Preparing connection…")
                )
            }
            val result = dbUpdater.updateFromMirror(
                wifiOnly = currentSettings.wifiOnlyUpdate,
                onProgress = { prog -> _uiState.update { it.copy(dbUpdateProgress = prog) } }
            )
            if (result.updated) {
                dao.clearCleanCache()
            }
            prefsManager.recordUpdateCheck(
                timestamp = System.currentTimeMillis(),
                succeeded = result.success,
                error = result.errorDetail
            )
            val updatedDbStatus = SignatureDatabaseParser.inspectLocalDatabase(RuntimeAssetsManager.getYaraRulesDir(context))
            val diag = RuntimeAssetsManager.getDiagnostics(context)
            _uiState.update {
                it.copy(
                    isUpdatingDb = false,
                    dbUpdateProgress = DbUpdateProgress.Idle,
                    dbStatus = updatedDbStatus,
                    diagnostics = diag,
                    updateFeedbackMessage = if (result.success) result.summary else "${result.summary}: ${result.errorDetail.orEmpty()}",
                    updateFeedbackIsError = !result.success,
                    statusSnackbar = result.summary
                )
            }
        }
    }

    fun downloadCoreRulesAutomatically(force: Boolean = false) {
        if (_uiState.value.isUpdatingDb && !force) return
        viewModelScope.launch(Dispatchers.IO) {
            _uiState.update {
                it.copy(
                    isUpdatingDb = true,
                    updateFeedbackMessage = null,
                    updateFeedbackIsError = false,
                    dbUpdateProgress = DbUpdateProgress.Checking("Connecting to YARA-Forge Core…")
                )
            }
            val result = dbUpdater.updateFromMirror(
                wifiOnly = false,
                onProgress = { prog -> _uiState.update { it.copy(dbUpdateProgress = prog) } }
            )
            if (result.updated) {
                dao.clearCleanCache()
            }
            prefsManager.recordUpdateCheck(
                timestamp = System.currentTimeMillis(),
                succeeded = result.success,
                error = result.errorDetail
            )
            val updatedDbStatus = SignatureDatabaseParser.inspectLocalDatabase(RuntimeAssetsManager.getYaraRulesDir(context))
            val diag = RuntimeAssetsManager.getDiagnostics(context)
            _uiState.update {
                it.copy(
                    isUpdatingDb = false,
                    dbUpdateProgress = DbUpdateProgress.Idle,
                    dbStatus = updatedDbStatus,
                    diagnostics = diag,
                    updateFeedbackMessage = if (result.success) result.summary else "${result.summary}: ${result.errorDetail.orEmpty()}",
                    updateFeedbackIsError = !result.success,
                    statusSnackbar = result.summary
                )
            }
        }
    }

    fun cancelInitialDownloadToManual() {
        _uiState.update { it.copy(isUpdatingDb = false, dbUpdateProgress = DbUpdateProgress.Idle) }
    }

    fun importLocalDatabase(uri: Uri) {
        if (_uiState.value.isUpdatingDb) return
        viewModelScope.launch(Dispatchers.IO) {
            _uiState.update {
                it.copy(
                    isUpdatingDb = true,
                    updateFeedbackMessage = null,
                    updateFeedbackIsError = false,
                    rulesImportErrorTitle = null,
                    rulesImportErrorDetail = null,
                    dbUpdateProgress = DbUpdateProgress.Verifying("Validating with VirusTotal YARA-X")
                )
            }
            val result = dbUpdater.importLocalDatabase(uri)
            if (result.success) {
                dao.clearCleanCache()
                prefsManager.recordUpdateCheck(System.currentTimeMillis(), true, null)
            }
            val updatedDbStatus = SignatureDatabaseParser.inspectLocalDatabase(RuntimeAssetsManager.getYaraRulesDir(context))
            val diag = RuntimeAssetsManager.getDiagnostics(context)
            _uiState.update {
                it.copy(
                    isUpdatingDb = false,
                    dbUpdateProgress = DbUpdateProgress.Idle,
                    dbStatus = updatedDbStatus,
                    diagnostics = diag,
                    isCheckingInitialRules = false,
                    updateFeedbackMessage = if (result.success) result.summary else "${result.summary}: ${result.errorDetail.orEmpty()}",
                    updateFeedbackIsError = !result.success,
                    rulesImportErrorTitle = if (result.success) null else result.summary,
                    rulesImportErrorDetail = if (result.success) null else (result.errorDetail ?: result.summary),
                    statusSnackbar = result.summary
                )
            }
        }
    }

    fun dismissRulesImportError() {
        _uiState.update { it.copy(rulesImportErrorTitle = null, rulesImportErrorDetail = null) }
    }

    fun restoreBundledCoreRules() {
        if (_uiState.value.isUpdatingDb) return
        viewModelScope.launch(Dispatchers.IO) {
            _uiState.update {
                it.copy(
                    isUpdatingDb = true,
                    updateFeedbackMessage = null,
                    updateFeedbackIsError = false,
                    dbUpdateProgress = DbUpdateProgress.Checking("Restoring built-in YARA-Forge Core rules…")
                )
            }
            val result = dbUpdater.restoreBundledCoreRules()
            if (result.updated) {
                dao.clearCleanCache()
            }
            val updatedDbStatus = SignatureDatabaseParser.inspectLocalDatabase(RuntimeAssetsManager.getYaraRulesDir(context))
            val diag = RuntimeAssetsManager.getDiagnostics(context)
            _uiState.update {
                it.copy(
                    isUpdatingDb = false,
                    dbUpdateProgress = DbUpdateProgress.Idle,
                    dbStatus = updatedDbStatus,
                    diagnostics = diag,
                    updateFeedbackMessage = if (result.success) result.summary else "${result.summary}: ${result.errorDetail.orEmpty()}",
                    updateFeedbackIsError = !result.success,
                    statusSnackbar = result.summary
                )
            }
        }
    }

    fun removeCustomRules() {
        if (_uiState.value.isUpdatingDb) return
        viewModelScope.launch(Dispatchers.IO) {
            dbUpdater.removeCustomRules()
            dao.clearCleanCache()
            val updatedDbStatus = SignatureDatabaseParser.inspectLocalDatabase(RuntimeAssetsManager.getYaraRulesDir(context))
            val diag = RuntimeAssetsManager.getDiagnostics(context)
            _uiState.update {
                it.copy(
                    dbStatus = updatedDbStatus,
                    diagnostics = diag,
                    updateFeedbackMessage = "Cleared rules from files/customrules/. Tap Restore Built-in Core Rules to re-enable YARA-Forge Core.",
                    updateFeedbackIsError = false,
                    statusSnackbar = "Rules cleared."
                )
            }
        }
    }

    fun toggleThreatSelection(id: Long) {
        _uiState.update { state ->
            val next = if (id in state.selectedThreatIds) state.selectedThreatIds - id else state.selectedThreatIds + id
            state.copy(selectedThreatIds = next)
        }
    }

    fun selectAllThreats(threats: List<ThreatEntity>) {
        val selectable = threats.filter { !it.isSystemProtected }.map { it.id }.toSet()
        _uiState.update { it.copy(selectedThreatIds = selectable) }
    }

    fun clearThreatSelection() {
        _uiState.update { it.copy(selectedThreatIds = emptySet()) }
    }

    fun openRemovalConfirmation(preselectAll: Boolean = false) {
        val selectableIds = activeThreats.value.filter { !it.isSystemProtected }.map { it.id }.toSet()
        val currentSelected = _uiState.value.selectedThreatIds intersect selectableIds
        val selected = if (preselectAll || currentSelected.isEmpty()) selectableIds else currentSelected
        _uiState.update {
            it.copy(
                selectedThreatIds = selected,
                showRemovalConfirmSheet = true
            )
        }
    }

    fun dismissRemovalConfirmation() {
        _uiState.update { it.copy(showRemovalConfirmSheet = false) }
    }

    fun confirmRemoveSelected(
        quarantineFiles: Boolean,
        useElevatedRemoval: Boolean,
        launchUninstall: (Intent) -> Unit
    ) {
        val ids = _uiState.value.selectedThreatIds
        val targets = activeThreats.value.filter { it.id in ids }
        if (targets.isEmpty()) {
            dismissRemovalConfirmation()
            return
        }

        viewModelScope.launch(Dispatchers.IO) {
            val currentSettings = prefsManager.settingsFlow.first()
            _uiState.update { it.copy(isRemediating = true, showRemovalConfirmSheet = false) }
            val messages = mutableListOf<String>()
            var allOk = true
            var uninstallLaunched = false

            for (threat in targets) {
                when {
                    threat.isSystemProtected && !useElevatedRemoval -> {
                        allOk = false
                        messages.add("${threat.displayTitle}: protected system file — enable Root/Shizuku or remove safely.")
                    }
                    !threat.packageName.isNullOrBlank() -> {
                        val hasAdmin = PrivilegedRemovalManager.getActiveAdminComponents(context, threat.packageName).isNotEmpty()
                        val isSys = PrivilegedRemovalManager.isSystemApp(context, threat.packageName)
                        val canElevate = useElevatedRemoval && (
                            (currentSettings.useRootIfAvailable && RuntimeAssetsManager.isRootAvailable()) ||
                                (currentSettings.useShizukuIfAvailable && PrivilegedRemovalManager.isShizukuGranted())
                            )

                        if (canElevate && (hasAdmin || isSys || useElevatedRemoval)) {
                            val res = PrivilegedRemovalManager.removeAppPrivileged(
                                context = context,
                                packageName = threat.packageName,
                                preferRoot = currentSettings.useRootIfAvailable,
                                preferShizuku = currentSettings.useShizukuIfAvailable
                            )
                            if (res.success) {
                                dao.updateThreatAction(threat.id, ThreatAction.REMOVED.name)
                            } else {
                                allOk = false
                            }
                            messages.add("${threat.appLabel ?: threat.packageName} (${threat.packageName}): ${res.message}")
                        } else {
                            dao.updateThreatAction(threat.id, ThreatAction.UNINSTALL_REQUESTED.name)
                            if (!uninstallLaunched) {
                                uninstallLaunched = true
                                launchUninstall(remediationManager.createOfficialUninstallIntent(threat.packageName))
                            }
                            messages.add("${threat.appLabel ?: threat.packageName} (${threat.packageName}): awaiting Android uninstall confirmation.")
                        }
                    }
                    quarantineFiles -> {
                        val res = remediationManager.quarantineFile(threat.filePath)
                        if (res.success && res.quarantinePath != null) {
                            dao.insertQuarantine(
                                QuarantineEntity(
                                    originalPath = threat.filePath,
                                    quarantinePath = res.quarantinePath,
                                    fileName = File(threat.filePath).name,
                                    signature = threat.signature,
                                    displayTitle = threat.displayTitle,
                                    category = threat.category,
                                    severity = threat.severity,
                                    sizeBytes = threat.sizeBytes,
                                    quarantinedAtMs = System.currentTimeMillis()
                                )
                            )
                            dao.updateThreatAction(threat.id, ThreatAction.QUARANTINED.name)
                            messages.add("${File(threat.filePath).name}: moved safely to quarantine.")
                        } else {
                            allOk = false
                            messages.add("${File(threat.filePath).name}: ${res.message}")
                        }
                    }
                    else -> {
                        val stdRes = remediationManager.deleteFilePermanently(threat.filePath)
                        if (stdRes.success) {
                            dao.updateThreatAction(threat.id, ThreatAction.DELETED.name)
                            messages.add("${File(threat.filePath).name}: permanently deleted and verified.")
                        } else if (useElevatedRemoval) {
                            val privRes = PrivilegedRemovalManager.deleteFilePrivileged(
                                context = context,
                                path = threat.filePath,
                                preferRoot = currentSettings.useRootIfAvailable,
                                preferShizuku = currentSettings.useShizukuIfAvailable
                            )
                            if (privRes.success) {
                                dao.updateThreatAction(threat.id, ThreatAction.DELETED.name)
                            } else {
                                allOk = false
                            }
                            messages.add("${File(threat.filePath).name}: ${privRes.message}")
                        } else {
                            allOk = false
                            messages.add("${File(threat.filePath).name}: ${stdRes.message}")
                        }
                    }
                }
            }

            _uiState.update {
                it.copy(
                    isRemediating = false,
                    selectedThreatIds = emptySet(),
                    removalSummary = RemovalSummary(
                        title = if (allOk) "Removal Complete" else "Action Partially Completed",
                        messages = messages,
                        allSucceeded = allOk
                    )
                )
            }
            refreshEnvironmentAndDatabase()
        }
    }

    fun ignoreThreat(threat: ThreatEntity) {
        viewModelScope.launch(Dispatchers.IO) {
            dao.updateThreatAction(threat.id, ThreatAction.IGNORED.name)
            _uiState.update {
                it.copy(
                    selectedThreatIds = it.selectedThreatIds - threat.id,
                    statusSnackbar = "Marked \"${threat.displayTitle}\" as ignored."
                )
            }
        }
    }

    fun restoreQuarantineItem(item: QuarantineEntity) {
        viewModelScope.launch(Dispatchers.IO) {
            val outcome = remediationManager.restoreFromQuarantine(item.quarantinePath, item.originalPath)
            if (outcome.success) dao.deleteQuarantineById(item.id)
            _uiState.update { it.copy(statusSnackbar = outcome.message) }
        }
    }

    fun deleteQuarantineItem(item: QuarantineEntity) {
        viewModelScope.launch(Dispatchers.IO) {
            val outcome = remediationManager.deleteFilePermanently(item.quarantinePath)
            if (outcome.success) dao.deleteQuarantineById(item.id)
            _uiState.update { it.copy(statusSnackbar = outcome.message) }
        }
    }

    fun clearScanHistory() {
        viewModelScope.launch(Dispatchers.IO) {
            dao.clearHistory()
            _uiState.update { it.copy(statusSnackbar = "Scan history cleared.") }
        }
    }

    fun clearCleanCache() {
        viewModelScope.launch(Dispatchers.IO) {
            dao.clearCleanCache()
            _uiState.update { it.copy(statusSnackbar = "Scan cache cleared. Next scan will re-check all files.") }
        }
    }

    fun dismissRemovalSummary() { _uiState.update { it.copy(removalSummary = null) } }
    fun dismissScanResultBanner() { _uiState.update { it.copy(showingScanResultBanner = false) } }
    fun consumeSnackbar() { _uiState.update { it.copy(statusSnackbar = null) } }
    fun showMessage(message: String) { _uiState.update { it.copy(statusSnackbar = message) } }

    fun setAutoUpdate(enabled: Boolean) {
        viewModelScope.launch {
            prefsManager.setAutoUpdate(enabled)
            if (enabled) ProtectionScheduler.scheduleDailyUpdateCheck(context)
            else ProtectionScheduler.cancelUpdateChecks(context)
        }
    }

    fun setWifiOnly(enabled: Boolean) { viewModelScope.launch { prefsManager.setWifiOnly(enabled) } }
    fun setScanArchives(enabled: Boolean) { viewModelScope.launch { prefsManager.setScanArchives(enabled) } }
    fun setDetectPua(enabled: Boolean) { viewModelScope.launch { prefsManager.setDetectPua(enabled) } }
    fun setScanOnInstall(enabled: Boolean) { viewModelScope.launch { prefsManager.setScanOnInstall(enabled) } }
    fun setOverlayAlerts(enabled: Boolean) { viewModelScope.launch { prefsManager.setOverlayAlerts(enabled) } }
    fun setFastScan(enabled: Boolean) { viewModelScope.launch { prefsManager.setFastScan(enabled) } }
    fun setUseShizuku(enabled: Boolean) { viewModelScope.launch { prefsManager.setUseShizuku(enabled) } }
    fun setUseRoot(enabled: Boolean) { viewModelScope.launch { prefsManager.setUseRoot(enabled) } }
    fun setDynamicWallpaperColors(enabled: Boolean) { viewModelScope.launch { prefsManager.setDynamicWallpaperColors(enabled) } }
    fun setThemeMode(mode: ThemeMode) { viewModelScope.launch { prefsManager.setThemeMode(mode) } }

    fun setBackgroundMonitor(enabled: Boolean) {
        viewModelScope.launch {
            prefsManager.setBackgroundMonitor(enabled)
            if (enabled) RealtimeMonitorService.start(context)
            else RealtimeMonitorService.stop(context)
            _uiState.update {
                it.copy(statusSnackbar = if (enabled) "Background download shield active." else "Background monitor paused.")
            }
        }
    }

    fun setInFlightDownloadGuard(enabled: Boolean) {
        viewModelScope.launch {
            prefsManager.setInFlightDownloadGuard(enabled)
            _uiState.update {
                it.copy(statusSnackbar = if (enabled) "In-flight download blocker enabled." else "In-flight download blocker paused.")
            }
        }
    }

    fun setHoneypotEnabled(enabled: Boolean) {
        viewModelScope.launch {
            prefsManager.setHoneypotEnabled(enabled)
            if (enabled) HoneypotWatcherService.start(context, reload = true)
            else HoneypotWatcherService.stop(context)
            _uiState.update {
                it.copy(statusSnackbar = if (enabled) "Ransomware Canary shield active." else "Ransomware Canary shield paused.")
            }
        }
    }

    fun verifyAndRepairHoneypots() {
        viewModelScope.launch(Dispatchers.IO) {
            val report = HoneypotManager.initializeOrRepairAll(context)
            val modeLabel = if (report.usingSharedStorage) "shared storage" else "app-specific fallback"
            _uiState.update {
                it.copy(
                    statusSnackbar = "Canary check: ${report.healthyCount}/${report.totalCanaryFiles} healthy in $modeLabel (${report.decoyDirectories.size} vaults)."
                )
            }
            if (prefsManager.settingsFlow.first().honeypotEnabled) {
                HoneypotWatcherService.start(context, reload = true)
            }
        }
    }

    fun clearHoneypotIncidents() {
        viewModelScope.launch(Dispatchers.IO) {
            dao.clearHoneypotIncidents()
            _uiState.update { it.copy(statusSnackbar = "Canary incident log cleared.") }
        }
    }

    fun openOpenSourceLicenses() {
        viewModelScope.launch(Dispatchers.IO) {
            val text = runCatching {
                context.assets.open("legal/engine_notices.txt").bufferedReader().use { it.readText() }
            }.getOrDefault("AegisGuard Open-Source Notices\nSee LICENSE in the source repository.")
            _uiState.update { it.copy(showLicenseDialog = true, licenseText = text) }
        }
    }

    fun closeOpenSourceLicenses() { _uiState.update { it.copy(showLicenseDialog = false) } }
}
