package com.example.ui.components

import java.text.NumberFormat
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import kotlin.math.ln
import kotlin.math.pow

object FormatUtils {
    private val dateTimeFormat = SimpleDateFormat("MMM d, yyyy · HH:mm", Locale.getDefault())
    private val compactDateFormat = SimpleDateFormat("MMM d, HH:mm", Locale.getDefault())
    private val numberFormat = NumberFormat.getIntegerInstance(Locale.getDefault())

    fun formatBytes(bytes: Long): String {
        if (bytes <= 0L) return "0 B"
        if (bytes < 1024L) return "$bytes B"
        val exp = (ln(bytes.toDouble()) / ln(1024.0)).toInt().coerceAtMost(5)
        val unit = "KMGTPE"[exp - 1]
        return String.format(Locale.US, "%.1f %sB", bytes / 1024.0.pow(exp), unit)
    }

    fun formatCount(value: Long): String = numberFormat.format(value)

    fun formatCount(value: Int): String = numberFormat.format(value)

    fun formatTimestamp(ms: Long): String {
        if (ms <= 0L) return "Never"
        return dateTimeFormat.format(Date(ms))
    }

    fun formatCompactTimestamp(ms: Long): String {
        if (ms <= 0L) return "Never"
        return compactDateFormat.format(Date(ms))
    }

    fun formatDuration(durationMs: Long): String {
        val totalSec = (durationMs / 1000L).coerceAtLeast(0L)
        val mins = totalSec / 60L
        val secs = totalSec % 60L
        return if (mins > 0L) "${mins}m ${secs}s" else "${secs}s"
    }

    fun shortPath(fullPath: String, maxLen: Int = 52): String {
        if (fullPath.length <= maxLen) return fullPath
        val fileName = fullPath.substringAfterLast('/')
        return if (fileName.length >= maxLen - 4) {
            "…" + fileName.takeLast(maxLen - 1)
        } else {
            val headLen = (maxLen - fileName.length - 4).coerceAtLeast(6)
            fullPath.take(headLen) + "/…/" + fileName
        }
    }
}
