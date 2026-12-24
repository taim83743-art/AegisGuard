package com.example.engine

import android.app.AlarmManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import com.example.data.EngineDatabase
import com.example.data.PreferencesManager
import com.example.data.ThreatEntity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import java.io.File

/**
 * Monitors newly installed/updated applications when Real-Time Protection is enabled,
 * scans their APKs with the real detection engine, and pops up the floating overlay alert:
 * - Bottom clean popup if safe
 * - Malware warning card with malware type and Delete button if malicious
 */
class AppInstallReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        if (action != Intent.ACTION_PACKAGE_ADDED && action != Intent.ACTION_PACKAGE_REPLACED) return
        val pkgName = intent.data?.schemeSpecificPart ?: return
        if (pkgName == context.packageName) return

        val pendingResult = goAsync()
        CoroutineScope(Dispatchers.IO).launch {
            try {
                val prefs = PreferencesManager(context).settingsFlow.first()
                if (!prefs.scanApksOnInstall) return@launch
                if (!RuntimeAssetsManager.hasUsableDatabase(context)) return@launch

                val pm = context.packageManager
                val appInfo = pm.getApplicationInfo(pkgName, 0)
                val apkPath = appInfo.publicSourceDir?.takeIf { it.isNotBlank() } ?: appInfo.sourceDir ?: return@launch
                if (ThreatClassifier.isTrustedSystemApp(context, pkgName, apkPath, false)) {
                    return@launch
                }
                val label = runCatching { pm.getApplicationLabel(appInfo).toString() }.getOrDefault(pkgName)
                val apkFile = File(apkPath)
                if (!apkFile.exists() || !apkFile.canRead()) return@launch

                val plan = ScanPlan(
                    items = listOf(
                        ScanItem(
                            path = apkFile.absolutePath,
                            sizeBytes = apkFile.length().coerceAtLeast(1L),
                            modifiedAt = apkFile.lastModified(),
                            isApp = true,
                            packageName = pkgName,
                            appLabel = label,
                            isSystemApp = false
                        )
                    ),
                    totalBytes = apkFile.length().coerceAtLeast(1L),
                    fileCount = 0,
                    appCount = 1,
                    inaccessibleCount = 0
                )

                val engine = MalwareScannerEngine(context)
                val result = engine.scan(
                    mode = ScanMode.APPS,
                    plan = plan,
                    ignoredPaths = emptySet(),
                    scanArchives = prefs.scanArchives,
                    detectPua = prefs.detectPua,
                    fastScan = false, // Always deeply scan newly installed APKs!
                    useRootIfAvailable = prefs.useRootIfAvailable,
                    onProgress = {}
                )

                if (result.threats.isNotEmpty()) {
                    val primary = result.threats.first()
                    val dao = EngineDatabase.getInstance(context).dao()
                    result.threats.forEach { threat ->
                        dao.deleteActiveThreatByPath(threat.filePath)
                        dao.insertThreats(
                            listOf(
                                ThreatEntity(
                                    scanId = 0L,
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
                                    detectedAtMs = System.currentTimeMillis(),
                                    actionTaken = if (threat.isSystemProtected) ThreatAction.SYSTEM_PROTECTED.name else ThreatAction.ACTIVE.name,
                                    isSystemProtected = threat.isSystemProtected
                                )
                            )
                        )
                    }
                    if (prefs.overlayAlertsEnabled) {
                        OverlayAlertManager.showMalwareAlert(
                            context = context,
                            itemName = label,
                            malwareType = primary.category.label,
                            signature = primary.signature,
                            filePath = primary.filePath,
                            packageName = pkgName
                        )
                    }
                } else if (result.status == ScanOutcome.CLEAN && prefs.overlayAlertsEnabled) {
                    OverlayAlertManager.showCleanPopup(
                        context = context,
                        itemName = label,
                        isApp = true
                    )
                }
            } catch (_: PackageManager.NameNotFoundException) {
            } catch (_: Exception) {
            } finally {
                pendingResult.finish()
            }
        }
    }
}

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        if (intent?.action != Intent.ACTION_BOOT_COMPLETED) return
        val pendingResult = goAsync()
        CoroutineScope(Dispatchers.IO).launch {
            try {
                val prefs = PreferencesManager(context).settingsFlow.first()
                if (prefs.autoUpdateEnabled) {
                    ProtectionScheduler.scheduleDailyUpdateCheck(context)
                }
                if (prefs.backgroundMonitorEnabled) {
                    RealtimeMonitorService.start(context)
                }
                if (prefs.honeypotEnabled) {
                    HoneypotWatcherService.start(context)
                }
            } finally {
                pendingResult.finish()
            }
        }
    }
}

class ScheduledCheckReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val pendingResult = goAsync()
        CoroutineScope(Dispatchers.IO).launch {
            try {
                val prefsManager = PreferencesManager(context)
                val prefs = prefsManager.settingsFlow.first()
                if (!prefs.autoUpdateEnabled) return@launch
                val updater = DatabaseUpdateManager(context)
                val result = updater.updateFromMirror(wifiOnly = prefs.wifiOnlyUpdate) {}
                prefsManager.recordUpdateCheck(
                    timestamp = System.currentTimeMillis(),
                    succeeded = result.success,
                    error = result.errorDetail
                )
            } finally {
                pendingResult.finish()
            }
        }
    }
}

object ProtectionScheduler {
    private const val UPDATE_REQUEST_CODE = 7101
    private const val INTERVAL_MS = AlarmManager.INTERVAL_HALF_DAY

    fun scheduleDailyUpdateCheck(context: Context) {
        val alarm = context.getSystemService(Context.ALARM_SERVICE) as? AlarmManager ?: return
        val pi = PendingIntent.getBroadcast(
            context,
            UPDATE_REQUEST_CODE,
            Intent(context, ScheduledCheckReceiver::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val firstRun = System.currentTimeMillis() + 60_000L * 30L
        alarm.setInexactRepeating(AlarmManager.RTC_WAKEUP, firstRun, INTERVAL_MS, pi)
    }

    fun cancelUpdateChecks(context: Context) {
        val alarm = context.getSystemService(Context.ALARM_SERVICE) as? AlarmManager ?: return
        val pi = PendingIntent.getBroadcast(
            context,
            UPDATE_REQUEST_CODE,
            Intent(context, ScheduledCheckReceiver::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        alarm.cancel(pi)
    }
}
