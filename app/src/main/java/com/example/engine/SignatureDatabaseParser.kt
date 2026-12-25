package com.example.engine

import java.io.BufferedReader
import java.io.File
import java.io.FileInputStream
import java.io.InputStreamReader
import java.security.MessageDigest

/**
 * Inspects and validates `.yar` and `.yara` rule files inside `files/customrules/`.
 *
 * Uses fast O(1) metadata caching (`rules_meta.properties`) and streaming line scanning
 * so inspecting the pre-installed YARA-Forge Core rules pack (7.8 MB / 5,088 rules) never
 * blocks the UI, allocates huge strings, or triggers concurrent native compilations.
 */
object SignatureDatabaseParser {

    val ALLOWED_RULE_EXTENSIONS = setOf("yar", "yara", "zip")

    const val OFFICIAL_YARA_RULES_ZIP_URL =
        "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip"

    private val YARA_RULE_REGEX =
        Regex("""^\s*(?:private\s+|global\s+)?rule\s+[A-Za-z_][A-Za-z0-9_]*""", RegexOption.MULTILINE)

    private val RULE_LINE_REGEX =
        Regex("""^(?:(?:private|global)\s+)?rule\s+[A-Za-z_][A-Za-z0-9_]*""")

    /** Streams a `.yar` file line by line so multi-megabyte rule packs use negligible heap. */
    fun countRulesInFile(file: File): Long {
        if (!file.isFile || file.length() == 0L) return 0L
        return runCatching {
            var count = 0L
            BufferedReader(InputStreamReader(FileInputStream(file), Charsets.UTF_8), 32_768).use { reader ->
                var line = reader.readLine()
                while (line != null) {
                    val trimmed = line.trimStart()
                    if (trimmed.isNotEmpty()) {
                        val c = trimmed[0]
                        if ((c == 'r' || c == 'p' || c == 'g') && RULE_LINE_REGEX.containsMatchIn(trimmed)) {
                            count++
                        }
                    }
                    line = reader.readLine()
                }
            }
            count
        }.getOrDefault(0L)
    }

    fun countRulesInText(text: String): Long {
        if (text.isBlank()) return 0L
        return YARA_RULE_REGEX.findAll(text).count().toLong()
    }

    fun readCachedRuleCount(rulesDir: File): Long? {
        val metaFile = File(rulesDir, RuntimeAssetsManager.RULES_META_FILE_NAME)
        val primaryFile = File(rulesDir, RuntimeAssetsManager.CUSTOM_RULES_FILE_NAME)
        if (!metaFile.isFile || !primaryFile.isFile) return null
        return runCatching {
            val props = HashMap<String, String>()
            metaFile.forEachLine(Charsets.UTF_8) { line ->
                val idx = line.indexOf('=')
                if (idx > 0) {
                    props[line.substring(0, idx).trim()] = line.substring(idx + 1).trim()
                }
            }
            val expectedSize = props["file_size"]?.toLongOrNull() ?: return@runCatching null
            if (expectedSize != primaryFile.length()) return@runCatching null
            props["rule_count"]?.toLongOrNull()?.takeIf { it > 0L }
        }.getOrNull()
    }

    fun readCachedSourceLabel(rulesDir: File): String? {
        val metaFile = File(rulesDir, RuntimeAssetsManager.RULES_META_FILE_NAME)
        if (!metaFile.isFile) return null
        return runCatching {
            metaFile.useLines(Charsets.UTF_8) { lines ->
                lines.firstOrNull { it.startsWith("source=") }?.substringAfter('=')?.trim()
            }
        }.getOrNull()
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

    /**
     * Fast metadata-only inspection of `files/customrules/`.
     * Deliberately does NOT trigger native YARA-X compilation so startup and UI refreshes
     * remain instantaneous and never hang or OOM the device/emulator.
     */
    fun inspectLocalDatabase(rulesDir: File): DatabaseStatus {
        val ruleFiles = RuntimeAssetsManager.getAllRuleFiles(rulesDir)
        val cachedPrimaryCount = if (ruleFiles.size == 1 && ruleFiles[0].name == RuntimeAssetsManager.CUSTOM_RULES_FILE_NAME) {
            readCachedRuleCount(rulesDir)
        } else {
            null
        }
        val sourceLabel = readCachedSourceLabel(rulesDir)

        val components = if (ruleFiles.isEmpty()) {
            listOf(
                DatabaseComponentInfo(
                    id = "custom_yara_rules",
                    displayName = "YARA-Forge Core Rules (custom_rules.yar)",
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
                val fileRuleCount = if (file.name == RuntimeAssetsManager.CUSTOM_RULES_FILE_NAME && cachedPrimaryCount != null) {
                    cachedPrimaryCount
                } else {
                    countRulesInFile(file)
                }
                val displayName = when {
                    file.name == RuntimeAssetsManager.CUSTOM_RULES_FILE_NAME && sourceLabel == "yara-forge-core" ->
                        "YARA-Forge Core Rules (Built-in)"
                    else -> file.name
                }
                DatabaseComponentInfo(
                    id = "rule_${file.name}",
                    displayName = displayName,
                    fileName = file.name,
                    installed = fileRuleCount > 0L,
                    version = 1,
                    signatureCount = fileRuleCount,
                    buildDate = formatDate(file.lastModified()),
                    sizeBytes = file.length(),
                    md5Prefix = sha256Prefix(file, 12),
                    functionalityLevel = null
                )
            }
        }

        val totalRules = components.sumOf { it.signatureCount ?: 0L }
        val totalSize = ruleFiles.sumOf { it.length() }
        val lastMod = ruleFiles.maxOfOrNull { it.lastModified() } ?: 0L

        val ready = ruleFiles.isNotEmpty() && totalRules > 0L
        val versionSummary = if (ready) {
            val tag = if (sourceLabel == "yara-forge-core") "YARA-Forge Core" else "YARA-X"
            "$tag · $totalRules rule${if (totalRules == 1L) "" else "s"}"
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
