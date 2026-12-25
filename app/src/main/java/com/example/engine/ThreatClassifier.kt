package com.example.engine

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import java.io.File

/**
 * Parses actual scanner engine output lines and classifies threats strictly from
 * real detection signature evidence. Never invents categories or threat names.
 */
object ThreatClassifier {

    sealed interface ParsedLine {
        data class Infected(val path: String, val signature: String) : ParsedLine
        data class Clean(val path: String) : ParsedLine
        data class Error(val path: String, val detail: String) : ParsedLine
        data class Excluded(val path: String) : ParsedLine
        data class Other(val raw: String) : ParsedLine
    }

    private val PROTECTED_ROOTS = listOf(
        "/system",
        "/system_ext",
        "/system_dlkm",
        "/vendor",
        "/vendor_dlkm",
        "/apex",
        "/product",
        "/proc",
        "/dev",
        "/sys",
        "/oem",
        "/odm",
        "/odm_dlkm",
        "/sbin",
        "/init",
        "/boot",
        "/recovery",
        "/data/system",
        "/my_product",
        "/my_region",
        "/my_stock",
        "/my_heytap",
        "/my_preload",
        "/my_bigball"
    )

    fun parseEngineLine(rawLine: String): ParsedLine {
        val line = rawLine.trim()
        if (line.isEmpty()) return ParsedLine.Other(rawLine)

        if (line.endsWith(" FOUND")) {
            val withoutSuffix = line.removeSuffix(" FOUND")
            val sepIdx = withoutSuffix.lastIndexOf(": ")
            if (sepIdx > 0) {
                val path = withoutSuffix.substring(0, sepIdx)
                val sig = withoutSuffix.substring(sepIdx + 2).trim()
                if (sig.isNotEmpty()) return ParsedLine.Infected(path, sig)
            }
        }
        if (line.endsWith(": OK")) {
            return ParsedLine.Clean(line.removeSuffix(": OK"))
        }
        if (line.endsWith(": Excluded")) {
            return ParsedLine.Excluded(line.removeSuffix(": Excluded"))
        }
        val errorIdx = line.lastIndexOf(": ")
        if (errorIdx > 0 && line.endsWith(" ERROR")) {
            val path = line.substring(0, errorIdx)
            val detail = line.substring(errorIdx + 2).trim()
            return ParsedLine.Error(path, detail)
        }
        return ParsedLine.Other(line)
    }

    fun isSystemProtectedPath(path: String): Boolean {
        val normalized = path.trim()
        if (normalized.isEmpty()) return true
        return PROTECTED_ROOTS.any { root ->
            normalized == root || normalized.startsWith("$root/")
        }
    }

    /**
     * Pure decision helper for verifying whether a package is a genuine OS/system app.
     * Note: PackageManager.getPackageArchiveInfo() never sets FLAG_SYSTEM / FLAG_UPDATED_SYSTEM_APP,
     * so callers must pass real installed ApplicationInfo flags and platform signature status.
     */
    fun isTrustedSystemAppDecision(
        packageName: String?,
        filePath: String?,
        knownSystemFlag: Boolean,
        installedAppFlags: Int,
        hasPlatformSignature: Boolean
    ): Boolean {
        if (knownSystemFlag) return true
        if (packageName == "android") return true
        if (!filePath.isNullOrBlank() && isSystemProtectedPath(filePath)) return true
        val systemFlagMask = ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP
        if ((installedAppFlags and systemFlagMask) != 0) return true
        return hasPlatformSignature
    }

    /**
     * Checks all reliable Android signals to avoid false alerts on pre-installed or updated
     * system applications (including updated system apps stored under /data/app/~~...).
     */
    fun isTrustedSystemApp(
        context: Context,
        packageName: String?,
        filePath: String?,
        knownSystemFlag: Boolean = false
    ): Boolean {
        if (knownSystemFlag || packageName == "android") return true
        if (!filePath.isNullOrBlank() && isSystemProtectedPath(filePath)) return true
        if (packageName.isNullOrBlank()) return false

        val pm = context.packageManager
        val installedFlags = runCatching {
            pm.getApplicationInfo(packageName, 0).flags
        }.getOrDefault(0)

        val platformSigned = runCatching {
            pm.checkSignatures("android", packageName) == PackageManager.SIGNATURE_MATCH
        }.getOrDefault(false)

        return isTrustedSystemAppDecision(
            packageName = packageName,
            filePath = filePath,
            knownSystemFlag = knownSystemFlag,
            installedAppFlags = installedFlags,
            hasPlatformSignature = platformSigned
        )
    }

    /**
     * Pure decision helper that identifies AegisGuard's own package, APK/split APKs,
     * and internal data/rules directories so the app never flags itself as malware.
     * Deliberately allows explicit self-check verification samples and in-flight download snapshots.
     */
    fun isSelfAppOrFileDecision(
        selfPackageName: String,
        targetPackageName: String?,
        filePath: String?,
        selfSourceDirs: Set<String>,
        selfInternalDirs: Set<String>
    ): Boolean {
        if (!targetPackageName.isNullOrBlank() && targetPackageName == selfPackageName) {
            return true
        }
        if (filePath.isNullOrBlank()) return false

        val normalized = runCatching { File(filePath).canonicalPath }.getOrDefault(filePath)
        val rawName = File(normalized).name

        // Allow explicit benign health-check samples and temporary download snapshots.
        if (normalized.contains("/verification_sample/") && rawName == "engine_health_check.txt") {
            return false
        }
        if (rawName.startsWith("inflight_snap_") && normalized.contains("/cache/")) {
            return false
        }

        if (selfSourceDirs.any { src ->
                val canonSrc = src.trimEnd('/')
                canonSrc.isNotEmpty() && (normalized == canonSrc || normalized.startsWith("$canonSrc/"))
            }
        ) {
            return true
        }

        if (selfInternalDirs.any { dir ->
                val canonDir = dir.trimEnd('/')
                canonDir.isNotEmpty() && (normalized == canonDir || normalized.startsWith("$canonDir/"))
            }
        ) {
            return true
        }

        if (normalized.contains("/Android/data/$selfPackageName/") ||
            normalized.endsWith("/Android/data/$selfPackageName")
        ) {
            return true
        }

        return false
    }

    fun isSelfAppOrFile(
        context: Context,
        packageName: String?,
        filePath: String?
    ): Boolean {
        val appInfo = context.applicationInfo
        val sourceDirs = buildSet {
            appInfo.sourceDir?.takeIf { it.isNotBlank() }?.let { add(it); runCatching { add(File(it).canonicalPath) } }
            appInfo.publicSourceDir?.takeIf { it.isNotBlank() }?.let { add(it); runCatching { add(File(it).canonicalPath) } }
            appInfo.splitSourceDirs?.forEach { if (!it.isNullOrBlank()) { add(it); runCatching { add(File(it).canonicalPath) } } }
            appInfo.splitPublicSourceDirs?.forEach { if (!it.isNullOrBlank()) { add(it); runCatching { add(File(it).canonicalPath) } } }
        }
        val internalDirs = buildSet {
            context.filesDir?.let { add(it.absolutePath); runCatching { add(it.canonicalPath) } }
            context.cacheDir?.let { add(it.absolutePath); runCatching { add(it.canonicalPath) } }
            appInfo.dataDir?.takeIf { it.isNotBlank() }?.let { add(it); runCatching { add(File(it).canonicalPath) } }
        }
        return isSelfAppOrFileDecision(
            selfPackageName = context.packageName,
            targetPackageName = packageName,
            filePath = filePath,
            selfSourceDirs = sourceDirs,
            selfInternalDirs = internalDirs
        )
    }

    fun classify(
        signature: String,
        filePath: String,
        sizeBytes: Long,
        packageName: String? = null,
        appLabel: String? = null
    ): DetectedThreat {
        val lower = signature.lowercase()
        val isTest = lower.contains("eicar") || lower.contains("test-signature") || lower.contains("test.file")

        val category = when {
            isTest -> ThreatCategory.TEST_SAMPLE
            lower.contains("ransom") || lower.contains("cryptolocker") || lower.contains("filecoder") -> ThreatCategory.RANSOMWARE
            lower.contains("spy") || lower.contains("stalker") || lower.contains("keylog") || lower.contains("stealer") || lower.contains("infostealer") -> ThreatCategory.SPYWARE
            lower.contains("adware") || lower.contains("adload") || lower.contains("hiddenads") || lower.contains("airpush") -> ThreatCategory.ADWARE
            lower.startsWith("pua.") || lower.contains(".pua.") || lower.contains("riskware") || lower.contains("potentially") || lower.contains("grayware") || lower.contains("hacktool") -> ThreatCategory.PUA
            lower.contains("trojan") || lower.contains("backdoor") || lower.contains("dropper") || lower.contains("banker") || lower.contains("bot") -> ThreatCategory.TROJAN
            else -> ThreatCategory.MALWARE
        }

        val severity = when (category) {
            ThreatCategory.RANSOMWARE -> ThreatSeverity.CRITICAL
            ThreatCategory.SPYWARE, ThreatCategory.TROJAN -> ThreatSeverity.HIGH
            ThreatCategory.MALWARE -> ThreatSeverity.HIGH
            ThreatCategory.ADWARE -> ThreatSeverity.MEDIUM
            ThreatCategory.PUA -> ThreatSeverity.LOW
            ThreatCategory.TEST_SAMPLE -> ThreatSeverity.INFO
        }

        val displayTitle = formatReadableTitle(signature, category)
        val targetDesc = if (!appLabel.isNullOrBlank()) "installed app \"$appLabel\"" else File(filePath).name
        val reason = when (category) {
            ThreatCategory.TEST_SAMPLE ->
                "Matched standard antivirus verification sample signature ($signature) inside $targetDesc. This file is harmless and confirms detection is working."
            else ->
                "Matched active signature rule \"$signature\" (${category.label.lowercase()}) while scanning $targetDesc."
        }

        return DetectedThreat(
            filePath = filePath,
            signature = signature,
            displayTitle = displayTitle,
            category = category,
            severity = severity,
            detectionReason = reason,
            sizeBytes = sizeBytes,
            packageName = packageName,
            appLabel = appLabel,
            isSystemProtected = isSystemProtectedPath(filePath)
        )
    }

    private fun formatReadableTitle(signature: String, category: ThreatCategory): String {
        val cleaned = signature
            .removeSuffix(".UNOFFICIAL")
            .replace(Regex("^(Andr|Android|Win|Linux|Unix|OSX|Doc|Pdf|Html|Js|Php|PUA)\\.", RegexOption.IGNORE_CASE), "")
            .replace(Regex("[-_]\\d+$"), "")
            .replace('.', ' ')
            .replace('_', ' ')
            .trim()
        return if (cleaned.length >= 4) cleaned else "${category.label} ($signature)"
    }
}
