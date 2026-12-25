package com.example.engine

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import com.example.MainActivity
import com.example.R

/**
 * Lightweight foreground notification helper used during user-initiated scans
 * so Android keeps scanning smoothly if the user switches apps.
 */
class ScanForegroundService : Service() {

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        ensureChannels(this)
        val action = intent?.action
        val statusText = intent?.getStringExtra(EXTRA_STATUS_TEXT) ?: "Scanning device for threats..."
        val notification = buildNotification(statusText)
        val startedFg = runCatching {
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
            true
        }.getOrDefault(false)

        if (!startedFg || action == ACTION_STOP || pendingStop.getAndSet(false)) {
            isForegroundActive.set(false)
            runCatching { ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE) }
            stopSelf()
            return START_NOT_STICKY
        }

        isForegroundActive.set(true)
        return START_NOT_STICKY
    }

    override fun onDestroy() {
        isForegroundActive.set(false)
        super.onDestroy()
    }

    private fun buildNotification(text: String): Notification {
        val openIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP
        }
        val pi = PendingIntent.getActivity(
            this,
            100,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        return NotificationCompat.Builder(this, CHANNEL_SCAN)
            .setSmallIcon(R.drawable.ic_stat_shield)
            .setContentTitle("AegisGuard Security Scan")
            .setContentText(text)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(pi)
            .build()
    }

    companion object {
        const val CHANNEL_SCAN = "aegis_scan_progress"
        const val CHANNEL_ALERTS = "aegis_security_alerts"
        const val CHANNEL_UPDATES = "aegis_database_updates"
        private const val NOTIFICATION_ID = 4201
        const val ACTION_UPDATE = "com.example.action.SCAN_UPDATE"
        const val ACTION_STOP = "com.example.action.SCAN_STOP"
        const val EXTRA_STATUS_TEXT = "extra_status_text"

        private val isForegroundActive = java.util.concurrent.atomic.AtomicBoolean(false)
        private val pendingStart = java.util.concurrent.atomic.AtomicBoolean(false)
        private val pendingStop = java.util.concurrent.atomic.AtomicBoolean(false)

        fun ensureChannels(context: Context) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
                nm.createNotificationChannel(
                    NotificationChannel(
                        CHANNEL_SCAN,
                        context.getString(R.string.notification_channel_scan_name),
                        NotificationManager.IMPORTANCE_LOW
                    ).apply {
                        description = context.getString(R.string.notification_channel_scan_desc)
                    }
                )
                nm.createNotificationChannel(
                    NotificationChannel(
                        CHANNEL_ALERTS,
                        context.getString(R.string.notification_channel_alerts_name),
                        NotificationManager.IMPORTANCE_HIGH
                    ).apply {
                        description = context.getString(R.string.notification_channel_alerts_desc)
                    }
                )
                nm.createNotificationChannel(
                    NotificationChannel(
                        CHANNEL_UPDATES,
                        context.getString(R.string.notification_channel_updates_name),
                        NotificationManager.IMPORTANCE_DEFAULT
                    ).apply {
                        description = context.getString(R.string.notification_channel_updates_desc)
                    }
                )
            }
        }

        fun updateStatus(context: Context, statusText: String) {
            pendingStop.set(false)
            pendingStart.set(true)
            val intent = Intent(context, ScanForegroundService::class.java).apply {
                action = ACTION_UPDATE
                putExtra(EXTRA_STATUS_TEXT, statusText)
            }
            runCatching {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    context.startForegroundService(intent)
                } else {
                    context.startService(intent)
                }
            }.onFailure {
                pendingStart.set(false)
            }
        }

        fun stop(context: Context) {
            pendingStop.set(true)
            if (isForegroundActive.get() || !pendingStart.get()) {
                pendingStart.set(false)
                pendingStop.set(false)
                runCatching {
                    context.stopService(Intent(context, ScanForegroundService::class.java))
                }
            }
        }
    }
}
