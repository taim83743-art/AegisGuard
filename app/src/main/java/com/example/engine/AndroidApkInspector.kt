package com.example.engine

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import java.io.File
import java.util.zip.ZipFile

/**
 * Fast, fully offline static APK analyzer that inspects real manifest permissions
 * and zip payloads inside APK files to catch newer Android 14-17 behavioral threats
 * (dropper APKs, Accessibility + Overlay hijackers, fake Device Admin lockers,
 * OTP/notification stealers) alongside the signature engine.
 *
 * Zero network calls, zero mocked data: every finding reports exact observed evidence.
 */
object AndroidApkInspector {

    data class ApkRiskSignals(
        val permissions: Set<String>,
        val hasAccessibilityService: Boolean,
        val hasNotificationListener: Boolean,
        val hasDeviceAdmin: Boolean,
        val embeddedPayloads: List<String>,
        val nativeLibCount: Int,
        val dexCount: Int,
        val packageName: String?,
        val appLabel: String?,
        val isSystemApp: Boolean
    )

    data class HeuristicFinding(
        val signature: String,
        val displayTitle: String,
        val category: ThreatCategory,
        val severity: ThreatSeverity,
        val reason: String,
        val score: Int
    )

    private const val PERM_OVERLAY = "android.permission.SYSTEM_ALERT_WINDOW"
    private const val PERM_INSTALL_PKGS = "android.permission.REQUEST_INSTALL_PACKAGES"
    private const val PERM_READ_SMS = "android.permission.READ_SMS"
    private const val PERM_RECEIVE_SMS = "android.permission.RECEIVE_SMS"
    private const val PERM_SEND_SMS = "android.permission.SEND_SMS"
    private const val PERM_BOOT = "android.permission.RECEIVE_BOOT_COMPLETED"
    private const val PERM_INTERNET = "android.permission.INTERNET"
    private const val PERM_CONTACTS = "android.permission.READ_CONTACTS"
    private const val PERM_CALL_LOG = "android.permission.READ_CALL_LOG"
    private const val PERM_RECORD_AUDIO = "android.permission.RECORD_AUDIO"
    private const val PERM_CAMERA = "android.permission.CAMERA"
    private const val PERM_FINE_LOC = "android.permission.ACCESS_FINE_LOCATION"
    private const val PERM_QUERY_ALL = "android.permission.QUERY_ALL_PACKAGES"
    private const val PERM_ACCESSIBILITY = "android.permission.BIND_ACCESSIBILITY_SERVICE"
    private const val PERM_NOTIF_LISTENER = "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE"
    private const val PERM_DEVICE_ADMIN = "android.permission.BIND_DEVICE_ADMIN"

    private const val HIGH_RISK_THRESHOLD = 7

    /**
     * Inspects an APK file on disk and returns a concrete heuristic threat finding
     * only when multiple high-risk behavioral signals co-occur.
     */
    fun inspectApkFile(
        context: Context,
        apkFile: File,
        knownPackageName: String? = null,
        knownAppLabel: String? = null
    ): DetectedThreat? {
        if (!apkFile.isFile || !apkFile.canRead()) return null
        if (!apkFile.extension.equals("apk", ignoreCase = true)) return null

        val signals = extractSignals(context, apkFile, knownPackageName, knownAppLabel) ?: return null
        val finding = evaluateSignals(signals) ?: return null

        val isProtected = ThreatClassifier.isSystemProtectedPath(apkFile.absolutePath) || signals.isSystemApp
        if (isProtected) return null // Never raise heuristic guesses against OS-installed system packages

        return DetectedThreat(
            filePath = apkFile.absolutePath,
            packageName = signals.packageName ?: knownPackageName,
            appLabel = signals.appLabel ?: knownAppLabel,
            signature = finding.signature,
            displayTitle = finding.displayTitle,
            category = finding.category,
            severity = finding.severity,
            detectionReason = finding.reason,
            sizeBytes = apkFile.length().coerceAtLeast(1L),
            isSystemProtected = false
        )
    }

    /**
     * Pure evaluation function (also unit-testable without an Android device).
     */
    fun evaluateSignals(signals: ApkRiskSignals): HeuristicFinding? {
        if (signals.isSystemApp) return null
        val perms = signals.permissions
        val reasons = mutableListOf<String>()
        var score = 0

        val hasOverlay = PERM_OVERLAY in perms
        val hasInstaller = PERM_INSTALL_PKGS in perms
        val hasSms = PERM_READ_SMS in perms || PERM_RECEIVE_SMS in perms || PERM_SEND_SMS in perms
        val hasInternet = PERM_INTERNET in perms
        val hasBoot = PERM_BOOT in perms
        val hasQueryAll = PERM_QUERY_ALL in perms

        // 1. Embedded executable payload dropper inside assets/ or res/raw/
        if (signals.embeddedPayloads.isNotEmpty()) {
            score += 5
            val sample = signals.embeddedPayloads.take(3).joinToString(", ")
            reasons.add("Contains hidden executable payload(s): $sample")
        }

        // 2. Classic Android 14-17 banking trojan / Accessibility hijack combo
        if (signals.hasAccessibilityService && hasOverlay) {
            score += 5
            reasons.add("Combines Accessibility Service control with screen-overlay permission")
        }
        if (signals.hasAccessibilityService && hasInstaller) {
            score += 4
            reasons.add("Combines Accessibility Service control with app-installation permission")
        }

        // 3. Fake Device Admin locker / persistence combo
        if (signals.hasDeviceAdmin && hasBoot && (hasSms || hasOverlay)) {
            score += 5
            reasons.add("Requests Device Admin lock alongside boot persistence and SMS/overlay access")
        }

        // 4. OTP / Notification interceptor combo
        if (signals.hasNotificationListener && hasSms && hasInternet) {
            score += 4
            reasons.add("Combines Notification Listener access with SMS and internet permissions")
        }

        // 5. Full surveillance / stalkerware toolkit (requires multiple sensitive sensors together)
        val spyPermCount = listOf(
            PERM_RECORD_AUDIO,
            PERM_CAMERA,
            PERM_FINE_LOC,
            PERM_CONTACTS,
            PERM_CALL_LOG,
            PERM_READ_SMS
        ).count { it in perms }
        if (spyPermCount >= 5 && hasInternet && hasBoot) {
            score += 5
            reasons.add("Requests $spyPermCount sensitive surveillance permissions with boot persistence")
        } else if (signals.embeddedPayloads.isNotEmpty() && hasInstaller && hasInternet) {
            score += 3
            reasons.add("Pairs hidden payload with app-installation and network permissions")
        }

        // 6. Broad app enumeration combined with overlay + installer
        if (hasQueryAll && hasOverlay && hasInstaller) {
            score += 3
            reasons.add("Combines full installed-app visibility with overlay and installer permissions")
        }

        if (score < HIGH_RISK_THRESHOLD || reasons.isEmpty()) return null

        val category: ThreatCategory
        val title: String
        val sig: String
        when {
            signals.embeddedPayloads.isNotEmpty() -> {
                category = ThreatCategory.TROJAN
                title = "Heuristic: Suspected APK Dropper"
                sig = "Heuristic.Android.Dropper"
            }
            signals.hasDeviceAdmin && hasBoot -> {
                category = ThreatCategory.RANSOMWARE
                title = "Heuristic: Device-Admin Locker Risk"
                sig = "Heuristic.Android.AdminLocker"
            }
            signals.hasNotificationListener && hasSms || spyPermCount >= 5 -> {
                category = ThreatCategory.SPYWARE
                title = "Heuristic: Spyware Capability Profile"
                sig = "Heuristic.Android.SpyProfile"
            }
            else -> {
                category = ThreatCategory.TROJAN
                title = "Heuristic: Accessibility Overlay Risk"
                sig = "Heuristic.Android.OverlayTrojan"
            }
        }

        val severity = if (score >= 9) ThreatSeverity.HIGH else ThreatSeverity.MEDIUM
        val reasonText = "Offline behavior check (score $score): ${reasons.joinToString("; ")}."

        return HeuristicFinding(
            signature = sig,
            displayTitle = title,
            category = category,
            severity = severity,
            reason = reasonText,
            score = score
        )
    }

    private fun extractSignals(
        context: Context,
        apkFile: File,
        knownPackageName: String?,
        knownAppLabel: String?
    ): ApkRiskSignals? {
        val pm = context.packageManager
        val flags = PackageManager.GET_PERMISSIONS or PackageManager.GET_SERVICES or PackageManager.GET_RECEIVERS

        val pkgInfo = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageArchiveInfo(apkFile.absolutePath, PackageManager.PackageInfoFlags.of(flags.toLong()))
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageArchiveInfo(apkFile.absolutePath, flags)
            }
        }.getOrNull()

        val permissions = pkgInfo?.requestedPermissions?.toSet().orEmpty()
        val hasAccessibility = pkgInfo?.services?.any { it.permission == PERM_ACCESSIBILITY } == true
        val hasNotifListener = pkgInfo?.services?.any { it.permission == PERM_NOTIF_LISTENER } == true
        val hasDeviceAdmin = pkgInfo?.receivers?.any { it.permission == PERM_DEVICE_ADMIN } == true

        val appInfo = pkgInfo?.applicationInfo
        val isSystem = (appInfo?.flags ?: 0) and (ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
        val resolvedPkg = pkgInfo?.packageName ?: knownPackageName
        val resolvedLabel = knownAppLabel ?: appInfo?.let {
            it.sourceDir = apkFile.absolutePath
            it.publicSourceDir = apkFile.absolutePath
            runCatching { pm.getApplicationLabel(it).toString() }.getOrNull()
        }

        val embedded = ArrayList<String>()
        var dexCount = 0
        var nativeLibCount = 0

        runCatching {
            ZipFile(apkFile).use { zip ->
                val entries = zip.entries()
                var inspected = 0
                while (entries.hasMoreElements() && inspected < 4000) {
                    inspected++
                    val entry = entries.nextElement()
                    if (entry.isDirectory) continue
                    val name = entry.name
                    val lower = name.lowercase()
                    when {
                        !name.contains('/') && lower.endsWith(".dex") -> dexCount++
                        lower.startsWith("lib/") && lower.endsWith(".so") -> nativeLibCount++
                        (lower.startsWith("assets/") || lower.startsWith("res/raw/")) &&
                            (lower.endsWith(".apk") || lower.endsWith(".dex") || lower.endsWith(".jar")) -> {
                            if (entry.size > 4096L) { // Skip tiny dummy marker files
                                embedded.add(name)
                            }
                        }
                    }
                }
            }
        }

        if (pkgInfo == null && embedded.isEmpty()) return null

        return ApkRiskSignals(
            permissions = permissions,
            hasAccessibilityService = hasAccessibility,
            hasNotificationListener = hasNotifListener,
            hasDeviceAdmin = hasDeviceAdmin,
            embeddedPayloads = embedded,
            nativeLibCount = nativeLibCount,
            dexCount = dexCount,
            packageName = resolvedPkg,
            appLabel = resolvedLabel,
            isSystemApp = isSystem
        )
    }
}
