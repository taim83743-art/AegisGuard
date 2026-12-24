package com.example.engine

import android.app.Notification
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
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
import com.example.data.PreferencesManager
import com.example.data.ThreatEntity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import java.io.File
import java.util.concurrent.ConcurrentHashMap

/**
 * Always-on foreground monitoring service watching newly downloaded files and directories
 * in real time using Android FileObserver. Serializes and batches burst downloads with a
 * Mutex so the signature database only loads once per batch without overlapping processes.
 */
class RealtimeMonitorService : Service() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val observers = ConcurrentHashMap<String, FileObserver>()
    private val pendingPaths = ConcurrentHashMap.newKeySet<String>()
    private val scanMutex = Mutex()
    private var batchJob: Job? = null

    private val ignoredExtensions = setOf("tmp", "part", "crdownload", "download", "pending")
    private val maxWatchedDirs = 32

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        ScanForegroundService.ensureChannels(this)
        startAsForeground()
        attachDownloadWatchers()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            detachWatchers()
            ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
            stopSelf()
            return START_NOT_STICKY
        }
        startAsForeground()
        if (observers.isEmpty()) attachDownloadWatchers()
        return START_STICKY
    }

    override fun onDestroy() {
        detachWatchers()
        scope.cancel()
        super.onDestroy()
    }

    private fun startAsForeground() {
        val openIntent = PendingIntent.getActivity(
            this,
            5100,
            Intent(this, MainActivity::class.java).apply { flags = Intent.FLAG_ACTIVITY_SINGLE_TOP },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val notification: Notification = NotificationCompat.Builder(this, ScanForegroundService.CHANNEL_SCAN)
            .setSmallIcon(R.drawable.ic_stat_shield)
            .setContentTitle("AegisGuard Real-Time Shield")
            .setContentText("Monitoring new downloads and installed apps")
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setContentIntent(openIntent)
            .build()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            ServiceCompat.startForeground(
                this,
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun attachDownloadWatchers() {
        detachWatchers()
        val roots = listOfNotNull(
            Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS),
            Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOCUMENTS)
        ).distinctBy { it.absolutePath }

        for (root in roots) {
            if (root.isDirectory && root.canRead()) {
                watchDirectory(root)
                root.listFiles()?.filter { it.isDirectory && it.canRead() }?.forEach { sub ->
                    watchDirectory(sub)
                }
            }
        }
    }

    private fun watchDirectory(dir: File) {
        if (observers.size >= maxWatchedDirs) return
        val key = dir.absolutePath
        if (observers.containsKey(key) || !dir.isDirectory || !dir.canRead()) return

        val eventMask = FileObserver.CLOSE_WRITE or FileObserver.MOVED_TO or FileObserver.CREATE
        val observer = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            object : FileObserver(dir, eventMask) {
                override fun onEvent(event: Int, path: String?) {
                    handleFileEvent(dir, event, path)
                }
            }
        } else {
            @Suppress("DEPRECATION")
            object : FileObserver(dir.absolutePath, eventMask) {
                override fun onEvent(event: Int, path: String?) {
                    handleFileEvent(dir, event, path)
                }
            }
        }
        runCatching {
            observer.startWatching()
            observers[key] = observer
        }
    }

    private fun handleFileEvent(dir: File, event: Int, relativePath: String?) {
        if (relativePath.isNullOrBlank() || relativePath.startsWith(".")) return
        val file = File(dir, relativePath)
        if (file.isDirectory) {
            if ((event and FileObserver.CREATE) != 0) {
                watchDirectory(file)
            }
            return
        }
        if ((event and (FileObserver.CLOSE_WRITE or FileObserver.MOVED_TO)) == 0) return
        if (!file.isFile || file.length() <= 0L) return
        val ext = file.extension.lowercase()
        if (ext in ignoredExtensions) return

        pendingPaths.add(file.absolutePath)
        scheduleBatchScan()
    }

    private fun scheduleBatchScan() {
        if (batchJob?.isActive == true) return
        batchJob = scope.launch {
            if (!scanMutex.tryLock()) return@launch
            try {
                while (pendingPaths.isNotEmpty()) {
                    delay(1400L) // Debounce burst downloads into a single engine launch
                    val paths = pendingPaths.toList()
                    pendingPaths.removeAll(paths.toSet())
                    if (paths.isEmpty()) continue
                    runBatchScan(paths)
                }
            } finally {
                scanMutex.unlock()
            }
        }
    }

    private suspend fun runBatchScan(paths: List<String>) {
        val prefs = PreferencesManager(this@RealtimeMonitorService).settingsFlow.first()
        if (!prefs.backgroundMonitorEnabled) return
        if (!RuntimeAssetsManager.hasUsableDatabase(this@RealtimeMonitorService)) return
        if (!RuntimeAssetsManager.isArm64Supported()) return

        val validItems = paths.mapNotNull { path ->
            val f = File(path)
            if (f.isFile && f.canRead() && f.length() > 0L) {
                ScanItem(
                    path = f.absolutePath,
                    sizeBytes = f.length().coerceAtLeast(1L),
                    modifiedAt = f.lastModified(),
                    isApp = f.extension.equals("apk", ignoreCase = true)
                )
            } else null
        }
        if (validItems.isEmpty()) return

            val plan = ScanPlan(
                items = validItems,
                totalBytes = validItems.sumOf { it.sizeBytes },
                fileCount = validItems.count { !it.isApp },
                appCount = validItems.count { it.isApp },
                inaccessibleCount = 0
            )

            val engine = MalwareScannerEngine(this@RealtimeMonitorService)
            val result = engine.scan(
                mode = ScanMode.CUSTOM,
                plan = plan,
                ignoredPaths = emptySet(),
                scanArchives = prefs.scanArchives,
                detectPua = prefs.detectPua,
                fastScan = prefs.fastScanEnabled,
                useRootIfAvailable = prefs.useRootIfAvailable,
                onProgress = {}
            )

            if (result.threats.isNotEmpty()) {
                val dao = EngineDatabase.getInstance(this@RealtimeMonitorService).dao()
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
                    if (prefs.overlayAlertsEnabled) {
                        OverlayAlertManager.showMalwareAlert(
                            context = this@RealtimeMonitorService,
                            itemName = File(threat.filePath).name,
                            malwareType = threat.category.label,
                            signature = threat.signature,
                            filePath = threat.filePath,
                            packageName = threat.packageName
                        )
                    }
                }
            } else if (result.status == ScanOutcome.CLEAN && prefs.overlayAlertsEnabled) {
                val lastItem = validItems.last()
                val displayName = if (validItems.size == 1) {
                    File(lastItem.path).name
                } else {
                    "${validItems.size} downloaded files"
                }
            OverlayAlertManager.showCleanPopup(
                context = this@RealtimeMonitorService,
                itemName = displayName,
                isApp = false
            )
        }
    }

    private fun detachWatchers() {
        observers.values.forEach { runCatching { it.stopWatching() } }
        observers.clear()
    }

    companion object {
        private const val NOTIFICATION_ID = 4301
        const val ACTION_START = "com.example.action.MONITOR_START"
        const val ACTION_STOP = "com.example.action.MONITOR_STOP"

        fun start(context: Context) {
            val intent = Intent(context, RealtimeMonitorService::class.java).apply {
                action = ACTION_START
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
            val intent = Intent(context, RealtimeMonitorService::class.java).apply {
                action = ACTION_STOP
            }
            runCatching { context.stopService(intent) }
        }
    }
}
