package com.example.engine

import java.io.File
import java.io.FileInputStream
import java.security.MessageDigest

/**
 * Inspects and validates `.yar` and `.yara` rule files inside `files/customrules/`.
 * VirusTotal YARA-X requires at least one valid rules file saved inside `files/customrules/`.
 */
object SignatureDatabaseParser {

    val ALLOWED_RULE_EXTENSIONS = setOf("yar", "yara", "zip")

    const val OFFICIAL_YARA_RULES_ZIP_URL =
        "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip"

    private val YARA_RULE_REGEX =
        Regex("""^\s*(?:private\s+|global\s+)?rule\s+[A-Za-z_][A-Za-z0-9_]*""", RegexOption.MULTILINE)

    fun countRulesInFile(file: File): Long {
        if (!file.isFile || file.length() == 0L) return 0L
        return runCatching {
            val text = file.readText(Charsets.UTF_8)
            YARA_RULE_REGEX.findAll(text).count().toLong()
        }.getOrDefault(0L)
    }

    fun countRulesInText(text: String): Long {
        if (text.isBlank()) return 0L
        return YARA_RULE_REGEX.findAll(text).count().toLong()
    }

    fun sha256Prefix(file: File, chars: Int = 12): String? {
        if (!file.isFile || file.length() == 0L) return null
        return runCatching {
            val md = MessageDigest.getInstance("SHA-256")
            FileInputStream(file).use { input ->
                val buf = ByteArray(32_768)
                var read: Int
                while (input.read(buf).also { read = it } != -1) {
                    md.update(buf, 0, read)
                }
            }
            md.digest().joinToString("") { "%02x".format(it) }.take(chars)
        }.getOrNull()
    }

    fun inspectLocalDatabase(rulesDir: File): DatabaseStatus {
        val ruleFiles = RuntimeAssetsManager.getAllRuleFiles(rulesDir)
        val cacheFile = File(rulesDir, RuntimeAssetsManager.COMPILED_CACHE_FILE_NAME)

        val nativeCount = if (ruleFiles.isNotEmpty() && YaraXNativeBridge.isNativeAvailable()) {
            YaraXNativeBridge.ensureDirectoryRulesLoaded(rulesDir, cacheFile)
        } else {
            -1
        }

        val components = if (ruleFiles.isEmpty()) {
            listOf(
                DatabaseComponentInfo(
                    id = "custom_yara_rules",
                    displayName = "YARA-X Rules (custom_rules.yar)",
                    fileName = RuntimeAssetsManager.CUSTOM_RULES_FILE_NAME,
                    installed = false,
                    version = null,
                    signatureCount = null,
                    buildDate = null,
                    sizeBytes = 0L,
                    md5Prefix = null,
                    functionalityLevel = null
                )
            )
        } else {
            ruleFiles.map { file ->
                val fileRuleCount = countRulesInFile(file)
                DatabaseComponentInfo(
                    id = "rule_${file.name}",
                    displayName = file.name,
                    fileName = file.name,
                    installed = fileRuleCount > 0L || nativeCount > 0,
                    version = 1,
                    signatureCount = if (ruleFiles.size == 1 && nativeCount > 0) nativeCount.toLong() else fileRuleCount,
                    buildDate = formatDate(file.lastModified()),
                    sizeBytes = file.length(),
                    md5Prefix = sha256Prefix(file, 12),
                    functionalityLevel = null
                )
            }
        }

        val parsedTotalRules = ruleFiles.sumOf { countRulesInFile(it) }
        val totalRules = if (nativeCount > 0) nativeCount.toLong() else parsedTotalRules
        val totalSize = ruleFiles.sumOf { it.length() }
        val lastMod = ruleFiles.maxOfOrNull { it.lastModified() } ?: 0L

        val ready = ruleFiles.isNotEmpty() && totalRules > 0L
        val versionSummary = if (ready) {
            "YARA-X · $totalRules rule${if (totalRules == 1L) "" else "s"}"
        } else {
            "Rules file required"
        }

        return DatabaseStatus(
            isReady = ready,
            components = components,
            customRuleFiles = if (ready) ruleFiles.size else 0,
            totalSignatures = totalRules,
            totalSizeBytes = totalSize,
            versionSummary = versionSummary,
            lastModifiedAt = lastMod
        )
    }

    /** Validates a candidate `.yar`, `.yara`, or `.zip` file (case-insensitive extension + valid rule syntax). */
    fun isValidImportCandidate(file: File): Boolean {
        if (!file.isFile || file.length() == 0L) return false
        val ext = file.extension.lowercase()
        if (ext !in ALLOWED_RULE_EXTENSIONS) return false
        if (ext == "zip") return true
        return countRulesInFile(file) > 0L
    }

    private fun formatDate(ms: Long): String {
        if (ms <= 0L) return "Not loaded"
        val fmt = java.text.SimpleDateFormat("yyyy-MM-dd", java.util.Locale.US)
        return fmt.format(java.util.Date(ms))
    }
}
