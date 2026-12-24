package com.example.engine

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.Environment
import android.os.FileObserver
import android.os.IBinder
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import com.example.MainActivity
import com.example.R
import com.example.data.EngineDatabase
import com.example.data.HoneypotIncidentEntity
import com.example.data.PreferencesManager
import com.example.data.ThreatEntity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import java.io.File
import java.util.concurrent.ConcurrentHashMap

/**
 * Lightweight, 100% offline foreground service monitoring all Honeypot decoy directories
 * and canary files with Android FileObserver.
 *
 * When any external process modifies, renames, encrypts, deletes, or alters attributes on
 * a canary file (while HoneypotManager.isAppWriting is false):
 *  1. Fires an immediate PRIORITY_MAX local security alert (+ floating overlay when allowed).
 *  2. Logs the incident timestamp and path to the local Room database.
 *  3. Queues a targeted native engine scan on recently modified APKs in Download/ and
 *     installed third-party packages to identify the suspect app.
 *  4. Automatically regenerates the tampered/deleted canary file under the self-write lock.
 */
class HoneypotWatcherService : Service() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val observers = ConcurrentHashMap<String, FileObserver>()
    private val lastAlertByPath = ConcurrentHashMap<String, Long>()
    private val scanMutex = Mutex()

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        ensureChannels(this)
        startAsForeground()
        scope.launch {
            HoneypotManager.initializeOrRepairAll(this@HoneypotWatcherService)
            attachObservers()
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            detachObservers()
            ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
            stopSelf()
            return START_NOT_STICKY
        }
        startAsForeground()
        scope.launch {
            HoneypotManager.initializeOrRepairAll(this@HoneypotWatcherService)
            if (observers.isEmpty() || intent?.action == ACTION_RELOAD) {
                attachObservers()
            }
        }
        return START_STICKY
    }

    override fun onDestroy() {
        detachObservers()
        scope.cancel()
        super.onDestroy()
    }

    private fun startAsForeground() {
        val openIntent = PendingIntent.getActivity(
            this,
            5201,
            Intent(this, MainActivity::class.java).apply { flags = Intent.FLAG_ACTIVITY_SINGLE_TOP },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val notification: Notification = NotificationCompat.Builder(this, CHANNEL_WATCHER)
            .setSmallIcon(R.drawable.ic_stat_shield)
            .setContentTitle("AegisGuard Canary Shield")
            .setContentText("Watching ransomware decoy vaults offline")
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setContentIntent(openIntent)
            .build()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            ServiceCompat.startForeground(
                this,
                WATCHER_NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            )
        } else {
            startForeground(WATCHER_NOTIFICATION_ID, notification)
        }
    }

    private fun attachObservers() {
        detachObservers()
        val decoyDirs = HoneypotManager.getDecoyDirectories(this)
        val eventMask = FileObserver.MODIFY or
            FileObserver.CLOSE_WRITE or
            FileObserver.DELETE or
            FileObserver.MOVED_FROM or
            FileObserver.ATTRIB

        for (dir in decoyDirs) {
            if (!dir.exists()) dir.mkdirs()
            val observer = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                object : FileObserver(dir, eventMask) {
                    override fun onEvent(event: Int, path: String?) {
                        onCanaryEvent(dir, event, path)
                    }
                }
            } else {
                @Suppress("DEPRECATION")
                object : FileObserver(dir.absolutePath, eventMask) {
                    override fun onEvent(event: Int, path: String?) {
                        onCanaryEvent(dir, event, path)
                    }
                }
            }
            runCatching {
                observer.startWatching()
                observers[dir.absolutePath] = observer
            }
        }
    }

    private fun onCanaryEvent(dir: File, event: Int, relativePath: String?) {
        // Ignore our own initialization/repair writes
        if (HoneypotManager.isAppWriting) return
        if (relativePath.isNullOrBlank()) return
        if (!HoneypotManager.isKnownCanaryName(relativePath)) return

        val affectedFile = File(dir, relativePath)
        val fullPath = affectedFile.absolutePath
        val now = System.currentTimeMillis()
        val prev = lastAlertByPath[fullPath] ?: 0L
        if (now - prev < ALERT_COOLDOWN_MS) return
        lastAlertByPath[fullPath] = now

        val eventName = describeEvent(event)
        scope.launch {
            handleTamperingIncident(dir, relativePath, fullPath, eventName, now)
        }
    }

    private suspend fun handleTamperingIncident(
        dir: File,
        fileName: String,
        fullPath: String,
        eventName: String,
        timestampMs: Long
    ) {
        val prefs = PreferencesManager(this).settingsFlow.first()
        if (!prefs.honeypotEnabled) return

        // 1. Immediate PRIORITY_MAX alert + optional overlay warning
        postMaxPriorityAlert(fileName, fullPath, eventName)
        if (prefs.overlayAlertsEnabled) {
            OverlayAlertManager.showMalwareAlert(
                context = this,
                itemName = fileName,
                malwareType = "Suspected Ransomware ($eventName)",
                signature = "Canary.Tamper.Detected",
                filePath = fullPath,
                packageName = null
            )
        }

        // 2. Automatically regenerate the tampered/deleted canary file under self-write lock
        val repaired = HoneypotManager.regenerateCanary(this, dir, fileName)

        // 3. Log the incident to local Room database
        val dao = EngineDatabase.getInstance(this).dao()
        val scanStarted = RuntimeAssetsManager.hasUsableDatabase(this)
        dao.insertHoneypotIncident(
            HoneypotIncidentEntity(
                timestampMs = timestampMs,
                canaryPath = fullPath,
                eventType = eventName,
                detail = if (repaired) {
                    "External process touched decoy canary; containment scan started & decoy regenerated."
                } else {
                    "External process touched decoy canary; repair failed."
                },
                repaired = repaired,
                scanTriggered = scanStarted
            )
        )

        // 4. Immediately queue targeted VirusTotal YARA-X containment scan
        if (scanStarted) {
            delay(200L)
            triggerTargetedContainmentScan(
                preferRoot = prefs.useRootIfAvailable,
                preferShizuku = prefs.useShizukuIfAvailable,
                showOverlay = prefs.overlayAlertsEnabled
            )
        }
    }

    private suspend fun triggerTargetedContainmentScan(
        preferRoot: Boolean,
        preferShizuku: Boolean,
        showOverlay: Boolean
    ) {
        if (!scanMutex.tryLock()) return
        try {
            val items = ArrayList<ScanItem>()
            val seen = HashSet<String>()
            val cutoffMs = System.currentTimeMillis() - (24 * 60 * 60 * 1000L) // Last 24h in Download/

            val dlDir = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)
            if (dlDir.isDirectory && dlDir.canRead()) {
                dlDir.listFiles()?.forEach { f ->
                    if (f.isFile && f.canRead() &&
                        f.lastModified() >= cutoffMs &&
                        !HoneypotManager.isInsideDecoyDirectory(this, f.absolutePath) &&
                        seen.add(f.absolutePath)
                    ) {
                        val isApk = f.extension.equals("apk", ignoreCase = true)
                        items.add(ScanItem(f.absolutePath, f.length().coerceAtLeast(1L), f.lastModified(), isApp = isApk))
                    }
                }
            }

            // Third-party installed packages (equivalent to pm list packages -3 via PackageManager)
            val pm = packageManager
            val apps = runCatching { pm.getInstalledApplications(PackageManager.GET_META_DATA) }.getOrDefault(emptyList())
            for (app in apps) {
                if (app.packageName == packageName) continue
                val isThirdParty = (app.flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM) == 0
                if (!isThirdParty) continue
                val src = app.publicSourceDir?.takeIf { it.isNotBlank() } ?: app.sourceDir ?: continue
                val f = File(src)
                if (f.isFile && f.canRead() && seen.add(f.absolutePath)) {
                    val label = runCatching { pm.getApplicationLabel(app).toString() }.getOrDefault(app.packageName)
                    items.add(
                        ScanItem(
                            path = f.absolutePath,
                            sizeBytes = f.length().coerceAtLeast(1L),
                            modifiedAt = f.lastModified(),
                            isApp = true,
                            packageName = app.packageName,
                            appLabel = label
                        )
                    )
                }
            }

            if (items.isEmpty()) return

            val plan = ScanPlan(
                items = items,
                totalBytes = items.sumOf { it.sizeBytes },
                fileCount = items.count { it.packageName == null },
                appCount = items.count { it.packageName != null },
                inaccessibleCount = 0
            )
            val result = MalwareScannerEngine(this).scan(
                mode = ScanMode.APPS,
                plan = plan,
                ignoredPaths = emptySet(),
                scanArchives = true,
                detectPua = true,
                fastScan = true,
                useRootIfAvailable = preferRoot,
                onProgress = {}
            )

            if (result.threats.isEmpty()) return

            val dao = EngineDatabase.getInstance(this).dao()
            val remediation = ThreatRemediationManager(this)
            val hasRoot = preferRoot && RuntimeAssetsManager.isRootAvailable()
            val hasShizuku = preferShizuku && PrivilegedRemovalManager.isShizukuGranted()

            for (threat in result.threats) {
                val targetName = threat.appLabel ?: File(threat.filePath).name
                val pkg = threat.packageName
                var finalAction = if (threat.isSystemProtected) ThreatAction.SYSTEM_PROTECTED else ThreatAction.ACTIVE
                var actionSummary = threat.detectionReason

                if (!threat.isSystemProtected && !pkg.isNullOrBlank()) {
                    // Attacking malicious app identified:
                    // Root/Shizuku -> freeze + uninstall/disable immediately; otherwise ask confirmation.
                    if (hasRoot || hasShizuku) {
                        val removed = PrivilegedRemovalManager.removeAppPrivileged(
                            context = this,
                            packageName = pkg,
                            preferRoot = hasRoot,
                            preferShizuku = hasShizuku
                        )
                        if (removed.success) {
                            finalAction = ThreatAction.REMOVED
                            actionSummary = "Canary containment froze & removed $targetName via ${removed.channel.label}. ${removed.message}"
                            postContainmentResultAlert("Threat Frozen & Removed", actionSummary, targetName.hashCode())
                        } else {
                            actionSummary = "Automatic removal failed (${removed.message}). Confirmation required."
                            launchConfirmationPrompt(targetName, threat)
                        }
                    } else {
                        if (showOverlay) {
                            OverlayAlertManager.showMalwareAlert(
                                context = this,
                                itemName = targetName,
                                malwareType = threat.category.label,
                                signature = threat.signature,
                                filePath = threat.filePath,
                                packageName = pkg
                            )
                        }
                        launchConfirmationPrompt(targetName, threat)
                    }
                } else if (!threat.isSystemProtected) {
                    // Malicious file (not an installed app): freeze & delete immediately.
                    val directDel = remediation.deleteFilePermanently(threat.filePath)
                    val deleted = if (directDel.success) {
                        directDel
                    } else if (hasRoot || hasShizuku) {
                        PrivilegedRemovalManager.deleteFilePrivileged(this, threat.filePath, hasRoot, hasShizuku)
                    } else {
                        directDel
                    }
                    if (deleted.success) {
                        finalAction = ThreatAction.DELETED
                        actionSummary = "Canary containment immediately deleted malicious file '$targetName' (${threat.signature})."
                        postContainmentResultAlert("Malicious File Deleted", actionSummary, threat.filePath.hashCode())
                    } else if (showOverlay) {
                        OverlayAlertManager.showMalwareAlert(
                            context = this,
                            itemName = targetName,
                            malwareType = threat.category.label,
                            signature = threat.signature,
                            filePath = threat.filePath,
                            packageName = null
                        )
                    }
                }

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
                            detectionReason = actionSummary,
                            sizeBytes = threat.sizeBytes,
                            detectedAtMs = System.currentTimeMillis(),
                            actionTaken = finalAction.name,
                            isSystemProtected = threat.isSystemProtected
                        )
                    )
                )
            }
        } finally {
            scanMutex.unlock()
        }
    }

    private fun launchConfirmationPrompt(itemName: String, threat: DetectedThreat) {
        val intent = Intent(this, ThreatActionActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
            putExtra(ThreatActionActivity.EXTRA_ITEM_NAME, itemName)
            putExtra(ThreatActionActivity.EXTRA_MALWARE_TYPE, threat.category.label)
            putExtra(ThreatActionActivity.EXTRA_SIGNATURE, threat.signature)
            putExtra(ThreatActionActivity.EXTRA_FILE_PATH, threat.filePath)
            putExtra(ThreatActionActivity.EXTRA_PACKAGE_NAME, threat.packageName)
            putExtra(ThreatActionActivity.EXTRA_IS_PREVIEW, false)
        }
        runCatching { startActivity(intent) }
    }

    private fun postContainmentResultAlert(title: String, detail: String, key: Int) {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        val openIntent = PendingIntent.getActivity(
            this,
            5209,
            Intent(this, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val notification = NotificationCompat.Builder(this, CHANNEL_ALERT)
            .setSmallIcon(R.drawable.ic_stat_shield)
            .setContentTitle(title)
            .setContentText(detail.take(96))
            .setStyle(NotificationCompat.BigTextStyle().bigText(detail))
            .setPriority(NotificationCompat.PRIORITY_MAX)
            .setCategory(NotificationCompat.CATEGORY_ALARM)
            .setAutoCancel(true)
            .setContentIntent(openIntent)
            .build()
        nm.notify((key and 0x7FFFFFF) + 8000, notification)
    }

    private fun postMaxPriorityAlert(fileName: String, fullPath: String, eventName: String) {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        val openIntent = PendingIntent.getActivity(
            this,
            5202,
            Intent(this, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val notification = NotificationCompat.Builder(this, CHANNEL_ALERT)
            .setSmallIcon(R.drawable.ic_stat_shield)
            .setContentTitle("Suspected Ransomware Activity!")
            .setContentText("Canary '$fileName' was $eventName externally. Scanning apps now.")
            .setStyle(
                NotificationCompat.BigTextStyle().bigText(
                    "Unauthorized $eventName detected on decoy file:\n$fullPath\n\nAegisGuard has triggered an immediate scan of recent Download APKs and third-party apps and regenerated the decoy."
                )
            )
            .setPriority(NotificationCompat.PRIORITY_MAX)
            .setCategory(NotificationCompat.CATEGORY_ALARM)
            .setAutoCancel(true)
            .setContentIntent(openIntent)
            .build()

        nm.notify((fullPath.hashCode() and 0x7FFFFFF) + 6000, notification)
    }

    private fun describeEvent(event: Int): String = when {
        (event and FileObserver.DELETE) != 0 -> "DELETED"
        (event and FileObserver.MOVED_FROM) != 0 -> "MOVED/RENAMED"
        (event and FileObserver.MODIFY) != 0 -> "MODIFIED"
        (event and FileObserver.CLOSE_WRITE) != 0 -> "OVERWRITTEN"
        (event and FileObserver.ATTRIB) != 0 -> "ATTRIBUTE_CHANGED"
        else -> "TAMPERED"
    }

    private fun detachObservers() {
        observers.values.forEach { runCatching { it.stopWatching() } }
        observers.clear()
    }

    companion object {
        const val CHANNEL_WATCHER = "aegis_honeypot_watcher"
        const val CHANNEL_ALERT = "aegis_honeypot_alert"
        private const val WATCHER_NOTIFICATION_ID = 4401
        private const val ALERT_COOLDOWN_MS = 6_000L

        const val ACTION_START = "com.example.action.HONEYPOT_START"
        const val ACTION_STOP = "com.example.action.HONEYPOT_STOP"
        const val ACTION_RELOAD = "com.example.action.HONEYPOT_RELOAD"

        fun ensureChannels(context: Context) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
                nm.createNotificationChannel(
                    NotificationChannel(
                        CHANNEL_WATCHER,
                        "Canary Shield Service",
                        NotificationManager.IMPORTANCE_LOW
                    ).apply {
                        description = "Low-power indicator while ransomware decoy vaults are monitored offline"
                    }
                )
                nm.createNotificationChannel(
                    NotificationChannel(
                        CHANNEL_ALERT,
                        "Ransomware Canary Alerts",
                        NotificationManager.IMPORTANCE_HIGH
                    ).apply {
                        description = "Immediate alerts when an app touches or encrypts a decoy file"
                        enableVibration(true)
                    }
                )
            }
        }

        fun start(context: Context, reload: Boolean = false) {
            val intent = Intent(context, HoneypotWatcherService::class.java).apply {
                action = if (reload) ACTION_RELOAD else ACTION_START
            }
            runCatching {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    context.startForegroundService(intent)
                } else {
                    context.startService(intent)
                }
            }
        }

        fun stop(context: Context) {
            runCatching { context.stopService(Intent(context, HoneypotWatcherService::class.java)) }
        }
    }
}
