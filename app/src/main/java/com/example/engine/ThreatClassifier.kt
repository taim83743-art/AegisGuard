package com.example.engine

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
        "/vendor",
        "/apex",
        "/product",
        "/system_ext",
        "/proc",
        "/dev",
        "/sys",
        "/oem",
        "/odm",
        "/sbin",
        "/init",
        "/boot",
        "/recovery",
        "/data/system"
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
