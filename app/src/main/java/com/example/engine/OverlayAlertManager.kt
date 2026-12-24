package com.example.engine

import android.content.Context
import android.content.Intent
import android.graphics.Color
import android.graphics.PixelFormat
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.view.WindowManager
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import androidx.core.app.NotificationCompat
import com.example.R

/**
 * Displays floating Material 3 Expressive overlay alerts over other apps when
 * SYSTEM_ALERT_WINDOW is granted:
 * - Bottom pill popup when a newly downloaded file or installed app is CLEAN
 * - Prominent warning card when MALWARE is detected with a Delete/Uninstall action
 *
 * Falls back honestly to a high-priority notification if overlay permission is not granted.
 */
object OverlayAlertManager {

    private val mainHandler = Handler(Looper.getMainLooper())
    private var currentOverlay: View? = null
    private var dismissRunnable: Runnable? = null

    fun canDrawOverlays(context: Context): Boolean = Settings.canDrawOverlays(context)

    fun showCleanPopup(context: Context, itemName: String, isApp: Boolean) {
        val label = if (isApp) "$itemName is clean" else "$itemName is clean"
        if (!canDrawOverlays(context)) {
            postFallbackNotification(
                context = context,
                id = itemName.hashCode(),
                title = label,
                text = "Scanned and verified with no matching malware signatures.",
                isThreat = false,
                threatIntent = null
            )
            return
        }

        mainHandler.post {
            dismissCurrentOverlay(context)
            val wm = context.getSystemService(Context.WINDOW_SERVICE) as? WindowManager ?: return@post
            val dp = { v: Int -> TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v.toFloat(), context.resources.displayMetrics).toInt() }

            val container = LinearLayout(context).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                setPadding(dp(20), dp(14), dp(22), dp(14))
                elevation = dp(10).toFloat()
                background = GradientDrawable().apply {
                    shape = GradientDrawable.RECTANGLE
                    cornerRadius = dp(999).toFloat()
                    setColor(Color.parseColor("#064E3B"))
                    setStroke(dp(1), Color.parseColor("#34D399"))
                }
                setOnClickListener { dismissCurrentOverlay(context) }
            }

            val badge = TextView(context).apply {
                text = "✓"
                textSize = 16f
                typeface = Typeface.DEFAULT_BOLD
                setTextColor(Color.parseColor("#022C22"))
                gravity = Gravity.CENTER
                background = GradientDrawable().apply {
                    shape = GradientDrawable.OVAL
                    setColor(Color.parseColor("#34D399"))
                }
            }
            container.addView(badge, LinearLayout.LayoutParams(dp(28), dp(28)).apply {
                marginEnd = dp(12)
            })

            val textCol = LinearLayout(context).apply {
                orientation = LinearLayout.VERTICAL
            }
            textCol.addView(TextView(context).apply {
                text = label
                textSize = 15f
                typeface = Typeface.create("sans-serif-medium", Typeface.BOLD)
                setTextColor(Color.WHITE)
            })
            textCol.addView(TextView(context).apply {
                text = "AegisGuard · Verified safe"
                textSize = 12f
                setTextColor(Color.parseColor("#A7F3D0"))
            })
            container.addView(textCol)

            val params = WindowManager.LayoutParams(
                WindowManager.LayoutParams.WRAP_CONTENT,
                WindowManager.LayoutParams.WRAP_CONTENT,
                overlayType(),
                WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN,
                PixelFormat.TRANSLUCENT
            ).apply {
                gravity = Gravity.BOTTOM or Gravity.CENTER_HORIZONTAL
                y = dp(48)
            }

            runCatching {
                wm.addView(container, params)
                currentOverlay = container
                val r = Runnable { dismissCurrentOverlay(context) }
                dismissRunnable = r
                mainHandler.postDelayed(r, 4200L)
            }
        }
    }

    fun showMalwareAlert(
        context: Context,
        itemName: String,
        malwareType: String,
        signature: String,
        filePath: String,
        packageName: String?,
        isPreview: Boolean = false
    ) {
        val actionIntent = Intent(context, ThreatActionActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
            putExtra(ThreatActionActivity.EXTRA_ITEM_NAME, itemName)
            putExtra(ThreatActionActivity.EXTRA_MALWARE_TYPE, malwareType)
            putExtra(ThreatActionActivity.EXTRA_SIGNATURE, signature)
            putExtra(ThreatActionActivity.EXTRA_FILE_PATH, filePath)
            putExtra(ThreatActionActivity.EXTRA_PACKAGE_NAME, packageName)
            putExtra(ThreatActionActivity.EXTRA_IS_PREVIEW, isPreview)
        }

        if (!canDrawOverlays(context)) {
            postFallbackNotification(
                context = context,
                id = (packageName ?: filePath).hashCode(),
                title = "Malware Detected: $itemName",
                text = "Type: $malwareType — Tap to delete or uninstall.",
                isThreat = true,
                threatIntent = actionIntent
            )
            return
        }

        mainHandler.post {
            dismissCurrentOverlay(context)
            val wm = context.getSystemService(Context.WINDOW_SERVICE) as? WindowManager ?: return@post
            val dp = { v: Int -> TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v.toFloat(), context.resources.displayMetrics).toInt() }

            val card = LinearLayout(context).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(dp(22), dp(20), dp(22), dp(18))
                elevation = dp(16).toFloat()
                background = GradientDrawable().apply {
                    shape = GradientDrawable.RECTANGLE
                    cornerRadius = dp(28).toFloat()
                    setColor(Color.parseColor("#2A0F14"))
                    setStroke(dp(2), Color.parseColor("#EF4444"))
                }
            }

            val header = TextView(context).apply {
                text = if (isPreview) "MALWARE DETECTED (PREVIEW)" else "MALWARE DETECTED"
                textSize = 13f
                typeface = Typeface.create("sans-serif-medium", Typeface.BOLD)
                setTextColor(Color.parseColor("#FCA5A5"))
                letterSpacing = 0.08f
            }
            card.addView(header)

            val title = TextView(context).apply {
                text = itemName
                textSize = 20f
                typeface = Typeface.create("sans-serif-medium", Typeface.BOLD)
                setTextColor(Color.WHITE)
                setPadding(0, dp(6), 0, dp(4))
            }
            card.addView(title)

            val body = TextView(context).apply {
                text = "This ${if (!packageName.isNullOrBlank()) "app" else "file"} is malicious.\nType: $malwareType\nSignature: $signature"
                textSize = 14f
                setTextColor(Color.parseColor("#FEE2E2"))
                setPadding(0, 0, 0, dp(16))
            }
            card.addView(body)

            val buttonRow = LinearLayout(context).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.END
            }

            val dismissBtn = Button(context).apply {
                text = "Dismiss"
                isAllCaps = false
                textSize = 14f
                setTextColor(Color.parseColor("#FECACA"))
                background = GradientDrawable().apply {
                    shape = GradientDrawable.RECTANGLE
                    cornerRadius = dp(999).toFloat()
                    setColor(Color.parseColor("#451A22"))
                }
                setPadding(dp(18), dp(10), dp(18), dp(10))
                setOnClickListener { dismissCurrentOverlay(context) }
            }
            buttonRow.addView(dismissBtn, LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                dp(48)
            ).apply { marginEnd = dp(10) })

            val deleteBtn = Button(context).apply {
                text = if (!packageName.isNullOrBlank()) "Delete App" else "Delete File"
                isAllCaps = false
                textSize = 15f
                typeface = Typeface.create("sans-serif-medium", Typeface.BOLD)
                setTextColor(Color.WHITE)
                background = GradientDrawable().apply {
                    shape = GradientDrawable.RECTANGLE
                    cornerRadius = dp(999).toFloat()
                    setColor(Color.parseColor("#DC2626"))
                }
                setPadding(dp(22), dp(10), dp(22), dp(10))
                setOnClickListener {
                    dismissCurrentOverlay(context)
                    runCatching { context.startActivity(actionIntent) }
                }
            }
            buttonRow.addView(deleteBtn, LinearLayout.LayoutParams(
                0,
                dp(48),
                1f
            ))

            card.addView(buttonRow)

            val params = WindowManager.LayoutParams(
                WindowManager.LayoutParams.MATCH_PARENT,
                WindowManager.LayoutParams.WRAP_CONTENT,
                overlayType(),
                WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN,
                PixelFormat.TRANSLUCENT
            ).apply {
                gravity = Gravity.TOP or Gravity.CENTER_HORIZONTAL
                y = dp(48)
                horizontalMargin = 0.04f
            }

            runCatching {
                wm.addView(card, params)
                currentOverlay = card
            }
        }
    }

    fun dismissCurrentOverlay(context: Context) {
        dismissRunnable?.let { mainHandler.removeCallbacks(it) }
        dismissRunnable = null
        val view = currentOverlay ?: return
        currentOverlay = null
        val wm = context.getSystemService(Context.WINDOW_SERVICE) as? WindowManager ?: return
        runCatching { wm.removeView(view) }
    }

    private fun overlayType(): Int =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY
        } else {
            @Suppress("DEPRECATION")
            WindowManager.LayoutParams.TYPE_PHONE
        }

    private fun postFallbackNotification(
        context: Context,
        id: Int,
        title: String,
        text: String,
        isThreat: Boolean,
        threatIntent: Intent?
    ) {
        ScanForegroundService.ensureChannels(context)
        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as? android.app.NotificationManager ?: return
        val pi = threatIntent?.let {
            android.app.PendingIntent.getActivity(
                context,
                id,
                it,
                android.app.PendingIntent.FLAG_UPDATE_CURRENT or android.app.PendingIntent.FLAG_IMMUTABLE
            )
        }
        val builder = NotificationCompat.Builder(
            context,
            if (isThreat) ScanForegroundService.CHANNEL_ALERTS else ScanForegroundService.CHANNEL_UPDATES
        )
            .setSmallIcon(R.drawable.ic_stat_shield)
            .setContentTitle(title)
            .setContentText(text)
            .setAutoCancel(true)
            .setPriority(if (isThreat) NotificationCompat.PRIORITY_HIGH else NotificationCompat.PRIORITY_LOW)
        if (pi != null) builder.setContentIntent(pi)
        nm.notify(id, builder.build())
    }
}
