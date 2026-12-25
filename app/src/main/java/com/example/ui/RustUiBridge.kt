package com.example.ui

import android.content.Intent
import android.util.Log
import com.example.data.HoneypotIncidentEntity
import com.example.data.ProtectionSettings
import com.example.data.QuarantineEntity
import com.example.data.ScanHistoryEntity
import com.example.data.ThemeMode
import com.example.data.ThreatEntity
import com.example.engine.DbUpdateProgress
import com.example.engine.ScanMode
import com.example.engine.ScanProgressState
import org.json.JSONArray
import org.json.JSONObject
import android.view.Surface

/**
 * Thin JNI bridge to the Rust `egui 0.38` + `MasterKPG/rust-glass` v0.4.0 Liquid Glass UI library (`libaegis_ui.so`).
 * All UI layout, rendering, shaders, and touch interaction run natively in Rust; Kotlin/Java remains solely
 * for Android OS lifecycle, background services, permissions, SAF pickers, Room, and YARA-X invocation.
 */
object RustUiBridge {
    private const val TAG = "RustUiBridge"

    @Volatile
    var isNativeLoaded: Boolean = false
        private set

    init {
        isNativeLoaded = try {
            System.loadLibrary("aegis_ui")
            true
        } catch (t: Throwable) {
            Log.e(TAG, "Failed to load libaegis_ui.so", t)
            false
        }
    }

    external fun nativeCreate(): Long
    external fun nativeSetSurface(handle: Long, surface: Surface?, width: Int, height: Int, density: Float)
    external fun nativeResize(handle: Long, width: Int, height: Int, density: Float)
    external fun nativeClearSurface(handle: Long)
    external fun nativeSetInsets(handle: Long, topPx: Float, bottomPx: Float, leftPx: Float, rightPx: Float)
    external fun nativeUpdateStateJson(handle: Long, json: String)
    external fun nativeTouchEvent(handle: Long, action: Int, xPx: Float, yPx: Float)
    external fun nativeBackPressed(handle: Long): Boolean
    external fun nativeRenderFrame(handle: Long): Boolean
    external fun nativePollAction(handle: Long): String?
    external fun nativeDestroy(handle: Long)

    interface ActionCallbacks {
        fun onPickCustomFolder()
        fun onImportRules()
        fun onRequestStorage()
        fun onRequestNotifications()
        fun onRequestBattery()
        fun onRequestOverlay()
        fun onLaunchUninstall(intent: Intent)
    }

    fun serializeState(
        uiState: AntivirusUiState,
        settings: ProtectionSettings,
        latestScan: ScanHistoryEntity?,
        history: List<ScanHistoryEntity>,
        threats: List<ThreatEntity>,
        quarantine: List<QuarantineEntity>,
        honeypotIncidents: List<HoneypotIncidentEntity>,
        cachedCleanCount: Int,
        hasNotificationPermission: Boolean,
        isDark: Boolean
    ): String {
        val root = JSONObject()
        root.put("is_checking_initial_rules", uiState.isCheckingInitialRules)
        root.put("destination", uiState.currentDestination.name)
        root.put("activity_tab", uiState.activitySubTab.name)
        root.put("selected_scan_mode", uiState.selectedScanMode.name)
        root.put("is_dark", isDark)
        root.put("theme_mode", settings.themeMode.name)
        root.put("dynamic_colors", settings.dynamicWallpaperColors)

        if (uiState.statusSnackbar != null) root.put("status_snackbar", uiState.statusSnackbar)
        root.put("runtime_label", "VirusTotal YARA-X v1.25.0")
        root.put("installed_apps_count", uiState.installedAppsCount)
        root.put("cached_clean_count", cachedCleanCount)
        root.put("eicar_sample_active", uiState.eicarSampleActive)

        root.put("is_updating_db", uiState.isUpdatingDb)
        when (val up = uiState.dbUpdateProgress) {
            is DbUpdateProgress.Idle -> {
                root.put("db_update_phase", "IDLE")
                root.put("db_update_component", "")
                root.put("db_update_percent", 0)
                root.put("db_update_bytes_done", 0L)
                root.put("db_update_bytes_total", 0L)
            }
            is DbUpdateProgress.Checking -> {
                root.put("db_update_phase", "CHECKING")
                root.put("db_update_component", up.componentName)
                root.put("db_update_percent", 10)
            }
            is DbUpdateProgress.Downloading -> {
                root.put("db_update_phase", "DOWNLOADING")
                root.put("db_update_component", up.componentName)
                root.put("db_update_percent", up.percent)
                root.put("db_update_bytes_done", up.bytesDownloaded)
                root.put("db_update_bytes_total", up.totalBytes)
            }
            is DbUpdateProgress.Verifying -> {
                root.put("db_update_phase", "VERIFYING")
                root.put("db_update_component", up.componentName)
                root.put("db_update_percent", 90)
            }
        }
        if (uiState.updateFeedbackMessage != null) {
            root.put("update_feedback", uiState.updateFeedbackMessage)
        }
        root.put("update_feedback_is_error", uiState.updateFeedbackIsError)

        // Database status
        val dbObj = JSONObject()
        val db = uiState.dbStatus
        dbObj.put("is_ready", db.isReady)
        dbObj.put("custom_rule_files", db.customRuleFiles)
        dbObj.put("total_signatures", db.totalSignatures)
        dbObj.put("total_size_bytes", db.totalSizeBytes)
        dbObj.put("version_summary", db.versionSummary)
        dbObj.put("last_modified_at", db.lastModifiedAt)
        val compsArr = JSONArray()
        for (c in db.components) {
            val co = JSONObject()
            co.put("id", c.id)
            co.put("display_name", c.displayName)
            co.put("file_name", c.fileName)
            co.put("installed", c.installed)
            co.put("signature_count", c.signatureCount ?: 0L)
            co.put("build_date", c.buildDate ?: "")
            co.put("size_bytes", c.sizeBytes)
            co.put("hash_prefix", c.md5Prefix ?: "")
            compsArr.put(co)
        }
        dbObj.put("components", compsArr)
        root.put("db_status", dbObj)

        // Diagnostics
        val diagObj = JSONObject()
        val d = uiState.diagnostics
        diagObj.put("is_abi_supported", d?.isAbiSupported ?: false)
        diagObj.put("supported_abis", d?.supportedAbis ?: "")
        diagObj.put("database_ready", d?.databaseReady ?: db.isReady)
        diagObj.put("root_available", d?.rootAvailable ?: false)
        diagObj.put("shizuku_running", d?.shizukuRunning ?: false)
        diagObj.put("shizuku_granted", d?.shizukuGranted ?: false)
        diagObj.put("ignoring_battery", d?.ignoringBatteryOptimizations ?: false)
        diagObj.put("can_draw_overlays", d?.canDrawOverlays ?: false)
        diagObj.put("has_all_files_access", d?.hasAllFilesAccess ?: false)
        diagObj.put("compatibility_note", d?.compatibilityNote ?: "")
        root.put("diagnostics", diagObj)

        // Settings
        val setObj = JSONObject()
        setObj.put("auto_update_enabled", settings.autoUpdateEnabled)
        setObj.put("wifi_only_update", settings.wifiOnlyUpdate)
        setObj.put("scan_archives", settings.scanArchives)
        setObj.put("detect_pua", settings.detectPua)
        setObj.put("scan_on_install", settings.scanApksOnInstall)
        setObj.put("overlay_alerts_enabled", settings.overlayAlertsEnabled)
        setObj.put("fast_scan_enabled", settings.fastScanEnabled)
        setObj.put("background_monitor_enabled", settings.backgroundMonitorEnabled)
        setObj.put("in_flight_download_guard_enabled", settings.inFlightDownloadGuardEnabled)
        setObj.put("honeypot_enabled", settings.honeypotEnabled)
        setObj.put("use_shizuku", settings.useShizukuIfAvailable)
        setObj.put("use_root", settings.useRootIfAvailable)
        setObj.put("last_update_at_ms", settings.lastSuccessfulUpdateAtMs)
        if (settings.lastUpdateError != null) setObj.put("last_update_error", settings.lastUpdateError)
        root.put("settings", setObj)

        // Scan progress
        val spObj = JSONObject()
        when (val sp = uiState.scanProgress) {
            is ScanProgressState.Idle -> spObj.put("active", false)
            is ScanProgressState.Preparing -> {
                spObj.put("active", true)
                spObj.put("preparing", true)
                spObj.put("mode", sp.mode.name)
                spObj.put("phase_label", sp.message)
            }
            is ScanProgressState.Scanning -> {
                spObj.put("active", true)
                spObj.put("preparing", false)
                spObj.put("mode", sp.mode.name)
                spObj.put("phase_label", sp.phaseLabel)
                spObj.put("scanned_files", sp.scannedFiles)
                spObj.put("total_files", sp.totalFiles)
                spObj.put("apps_scanned", sp.appsScanned)
                spObj.put("total_apps", sp.totalApps)
                spObj.put("inaccessible_count", sp.inaccessibleCount)
                spObj.put("scanned_bytes", sp.scannedBytes)
                spObj.put("total_bytes", sp.totalBytes)
                spObj.put("current_path", sp.currentPath)
                spObj.put("threats_found", sp.threatsFound)
                spObj.put("started_at_ms", sp.startedAtMs)
            }
        }
        root.put("scan_progress", spObj)

        if (latestScan != null) {
            root.put("latest_scan", historyToJson(latestScan))
        }

        // Threats
        val threatsArr = JSONArray()
        for (t in threats) {
            val to = JSONObject()
            to.put("id", t.id)
            to.put("file_path", t.filePath)
            if (t.packageName != null) to.put("package_name", t.packageName)
            if (t.appLabel != null) to.put("app_label", t.appLabel)
            to.put("signature", t.signature)
            to.put("display_title", t.displayTitle)
            to.put("category", t.category)
            to.put("severity", t.severity)
            to.put("detection_reason", t.detectionReason)
            to.put("size_bytes", t.sizeBytes)
            to.put("detected_at_ms", t.detectedAtMs)
            to.put("is_system_protected", t.isSystemProtected)
            threatsArr.put(to)
        }
        root.put("threats", threatsArr)

        val selArr = JSONArray()
        for (id in uiState.selectedThreatIds) selArr.put(id)
        root.put("selected_threat_ids", selArr)

        val histArr = JSONArray()
        for (h in history) histArr.put(historyToJson(h))
        root.put("history", histArr)

        val qArr = JSONArray()
        for (q in quarantine) {
            val qo = JSONObject()
            qo.put("id", q.id)
            qo.put("file_name", q.fileName)
            qo.put("original_path", q.originalPath)
            qo.put("display_title", q.displayTitle)
            qo.put("signature", q.signature)
            qo.put("category", q.category)
            qo.put("severity", q.severity)
            qo.put("size_bytes", q.sizeBytes)
            qo.put("quarantined_at_ms", q.quarantinedAtMs)
            qArr.put(qo)
        }
        root.put("quarantine", qArr)

        val hpArr = JSONArray()
        for (hp in honeypotIncidents) {
            val ho = JSONObject()
            ho.put("id", hp.id)
            ho.put("file_path", hp.canaryPath)
            ho.put("event_type", hp.eventType)
            ho.put("detail", hp.detail)
            ho.put("detected_at_ms", hp.timestampMs)
            hpArr.put(ho)
        }
        root.put("honeypot_incidents", hpArr)

        val canElevate = (settings.useRootIfAvailable && d?.rootAvailable == true) ||
            (settings.useShizukuIfAvailable && d?.shizukuGranted == true)
        val channelLabel = if (settings.useRootIfAvailable && d?.rootAvailable == true) "Root" else "Shizuku"

        root.put("show_removal_dialog", uiState.showRemovalConfirmSheet)
        uiState.removalSummary?.let { s ->
            val so = JSONObject()
            so.put("title", s.title)
            val msgs = JSONArray()
            s.messages.forEach { msgs.put(it) }
            so.put("messages", msgs)
            so.put("all_succeeded", s.allSucceeded)
            root.put("removal_summary", so)
        }
        root.put("is_remediating", uiState.isRemediating)
        root.put("can_elevate", canElevate)
        root.put("elevated_channel_label", channelLabel)

        if (uiState.rulesImportErrorTitle != null) root.put("rules_import_error_title", uiState.rulesImportErrorTitle)
        if (uiState.rulesImportErrorDetail != null) root.put("rules_import_error_detail", uiState.rulesImportErrorDetail)
        root.put("show_license_dialog", uiState.showLicenseDialog)
        root.put("license_text", uiState.licenseText)
        root.put("has_notification_permission", hasNotificationPermission)

        return root.toString()
    }

    private fun historyToJson(h: ScanHistoryEntity): JSONObject {
        val o = JSONObject()
        o.put("id", h.id)
        o.put("started_at_ms", h.startedAtMs)
        o.put("completed_at_ms", h.completedAtMs)
        o.put("mode", h.mode)
        o.put("status", h.status)
        o.put("files_scanned", h.filesScanned)
        o.put("apps_scanned", h.appsScanned)
        o.put("inaccessible_count", h.inaccessibleCount)
        o.put("total_bytes_scanned", h.totalBytesScanned)
        o.put("threats_found_count", h.threatsFoundCount)
        o.put("db_version_summary", h.dbVersionSummary)
        if (h.errorMessage != null) o.put("error_message", h.errorMessage)
        return o
    }

    fun dispatchAction(
        jsonText: String,
        viewModel: AntivirusViewModel,
        callbacks: ActionCallbacks
    ) {
        val obj = runCatching { JSONObject(jsonText) }.getOrNull() ?: return
        when (obj.optString("type")) {
            "Navigate" -> {
                val dest = runCatching { AppDestination.valueOf(obj.optString("destination")) }
                    .getOrDefault(AppDestination.PROTECT)
                viewModel.navigateTo(dest)
            }
            "OpenActivityTab" -> {
                val tab = runCatching { ActivitySubTab.valueOf(obj.optString("tab")) }
                    .getOrDefault(ActivitySubTab.THREATS)
                viewModel.openActivityTab(tab)
            }
            "SelectScanMode" -> {
                val mode = runCatching { ScanMode.valueOf(obj.optString("mode")) }
                    .getOrDefault(ScanMode.QUICK)
                viewModel.selectScanMode(mode)
            }
            "StartScan" -> viewModel.startScan(forceFullRescan = obj.optBoolean("force_full", false))
            "PickCustomFolder" -> callbacks.onPickCustomFolder()
            "CancelScan" -> viewModel.cancelActiveScan()
            "RestoreCoreRules" -> viewModel.restoreBundledCoreRules()
            "ImportRules" -> callbacks.onImportRules()
            "ClearRules" -> viewModel.removeCustomRules()
            "RunHealthCheck" -> viewModel.runEicarVerificationTest()
            "RemoveHealthCheck" -> viewModel.cleanupEicarSample()
            "ToggleThreat" -> viewModel.toggleThreatSelection(obj.optLong("id"))
            "SelectAllThreats" -> viewModel.selectAllThreats(viewModel.activeThreats.value)
            "ClearThreatSelection" -> viewModel.clearThreatSelection()
            "OpenRemovalDialog" -> viewModel.openRemovalConfirmation()
            "DismissRemovalDialog" -> viewModel.dismissRemovalConfirmation()
            "ConfirmRemoval" -> viewModel.confirmRemoveSelected(
                quarantineFiles = obj.optBoolean("quarantine", true),
                useElevatedRemoval = obj.optBoolean("elevated", false),
                launchUninstall = callbacks::onLaunchUninstall
            )
            "DismissRemovalSummary" -> viewModel.dismissRemovalSummary()
            "IgnoreThreat" -> {
                val id = obj.optLong("id")
                viewModel.activeThreats.value.firstOrNull { it.id == id }?.let { viewModel.ignoreThreat(it) }
            }
            "RestoreQuarantine" -> {
                val id = obj.optLong("id")
                viewModel.quarantineItems.value.firstOrNull { it.id == id }?.let { viewModel.restoreQuarantineItem(it) }
            }
            "DeleteQuarantine" -> {
                val id = obj.optLong("id")
                viewModel.quarantineItems.value.firstOrNull { it.id == id }?.let { viewModel.deleteQuarantineItem(it) }
            }
            "ClearHistory" -> viewModel.clearScanHistory()
            "ToggleSetting" -> {
                val key = obj.optString("key")
                val v = obj.optBoolean("value", false)
                when (key) {
                    "auto_update" -> viewModel.setAutoUpdate(v)
                    "wifi_only" -> viewModel.setWifiOnly(v)
                    "scan_archives" -> viewModel.setScanArchives(v)
                    "detect_pua" -> viewModel.setDetectPua(v)
                    "scan_on_install" -> viewModel.setScanOnInstall(v)
                    "background_monitor" -> viewModel.setBackgroundMonitor(v)
                    "in_flight_guard" -> viewModel.setInFlightDownloadGuard(v)
                    "honeypot" -> viewModel.setHoneypotEnabled(v)
                    "overlay_alerts" -> viewModel.setOverlayAlerts(v)
                    "fast_scan" -> viewModel.setFastScan(v)
                    "use_shizuku" -> viewModel.setUseShizuku(v)
                    "use_root" -> viewModel.setUseRoot(v)
                    "dynamic_colors" -> viewModel.setDynamicWallpaperColors(v)
                }
            }
            "SetTheme" -> {
                val mode = runCatching { ThemeMode.valueOf(obj.optString("mode")) }
                    .getOrDefault(ThemeMode.SYSTEM)
                viewModel.setThemeMode(mode)
            }
            "ClearCleanCache" -> viewModel.clearCleanCache()
            "VerifyHoneypots" -> viewModel.verifyAndRepairHoneypots()
            "ClearHoneypotIncidents" -> viewModel.clearHoneypotIncidents()
            "RequestStorage" -> callbacks.onRequestStorage()
            "RequestNotifications" -> callbacks.onRequestNotifications()
            "RequestBattery" -> callbacks.onRequestBattery()
            "RequestOverlay" -> callbacks.onRequestOverlay()
            "RequestShizuku" -> viewModel.requestShizukuPermission()
            "PreviewCleanPopup" -> viewModel.previewCleanOverlay()
            "PreviewMalwareOverlay" -> viewModel.previewMalwareOverlay()
            "OpenLicenses" -> viewModel.openOpenSourceLicenses()
            "CloseLicenses" -> viewModel.closeOpenSourceLicenses()
            "DismissImportError" -> viewModel.dismissRulesImportError()
            "ConsumeSnackbar" -> viewModel.consumeSnackbar()
        }
    }
}
