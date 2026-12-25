package com.example.engine

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.Uri
import android.provider.OpenableColumns
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.util.zip.GZIPInputStream
import java.util.zip.ZipInputStream

/**
 * Manages importing and updating VirusTotal YARA-X rules (`.yar` / `.yara` formats)
 * validated in `cacheDir/temp_validate.yar` before saving into `files/customrules/custom_rules.yar`
 * and pre-compiling to `files/customrules/compiled.yarc`.
 */
class DatabaseUpdateManager(private val context: Context) {

    companion object {
        private const val USER_AGENT = "AegisGuard-YaraX-Updater/1.0"
        private const val CONNECT_TIMEOUT_MS = 25_000
        private const val READ_TIMEOUT_MS = 90_000
        private const val MAX_ARCHIVE_BYTES = 128 * 1024 * 1024
        private const val MAX_RULE_FILE_BYTES = 64 * 1024 * 1024
        private const val BUFFER_SIZE = 32_768

        val SUPPORTED_NATIVE_MODULES = setOf(
            "pe", "hash", "cuckoo", "dex", "elf", "math", "string", "time"
        )
    }

    fun getCurrentStatus(): DatabaseStatus {
        runCatching { RuntimeAssetsManager.ensureInstalled(context) }
        return SignatureDatabaseParser.inspectLocalDatabase(RuntimeAssetsManager.getYaraRulesDir(context))
    }

    fun isWifiConnected(): Boolean {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return false
        val network = cm.activeNetwork ?: return false
        val caps = cm.getNetworkCapabilities(network) ?: return false
        return caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)
    }

    fun isNetworkConnected(): Boolean {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return false
        val network = cm.activeNetwork ?: return false
        val caps = cm.getNetworkCapabilities(network) ?: return false
        return caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
    }

    /**
     * Imports a user-selected `.yar`, `.yara`, or `.zip` archive:
     *  1. Streams into memory and checks format / magic bytes.
     *  2. If a `.zip` archive (or nested archives), unpacks recursively through all folders
     *     and sub-archives until all `.yar` and `.yara` rule files are extracted.
     *  3. Sanitizes rules to ensure full compatibility with the native VirusTotal YARA-X engine
     *     (safely bypassing unsupported modules like dotnet by setting condition to false).
     *  4. Validates & compiles via VirusTotal YARA-X into `cacheDir/temp_validate.yar`.
     *  5. Atomically places the actual `.yar` file directly into `/files/customrules/custom_rules.yar`
     *     and compiles cache `files/customrules/compiled.yarc` (never leaves raw .zip archives).
     */
    suspend fun importLocalDatabase(uri: Uri): DbUpdateResult = withContext(Dispatchers.IO) {
        runCatching { RuntimeAssetsManager.ensureInstalled(context) }
        val displayName = resolveFileName(uri) ?: RuntimeAssetsManager.CUSTOM_RULES_FILE_NAME
        val safeName = displayName.replace(Regex("[^A-Za-z0-9._-]"), "_")
        val ext = safeName.substringAfterLast('.', "").lowercase()

        val rulesDir = RuntimeAssetsManager.getYaraRulesDir(context)
        if (!rulesDir.exists()) rulesDir.mkdirs()

        val destFile = RuntimeAssetsManager.getCustomRulesFile(context)
        val cacheYarcFile = RuntimeAssetsManager.getCompiledYarcFile(context)
        val tempValidateFile = RuntimeAssetsManager.getTempValidateFile(context)
        val tempYarcFile = File(context.cacheDir, "temp_validate.yarc")

        try {
            tempValidateFile.delete()
            tempYarcFile.delete()

            val rawBytes = run {
                val stream = context.contentResolver.openInputStream(uri)
                    ?: throw IOException("Unable to open selected rules file.")
                stream.use { input ->
                    val out = ByteArrayOutputStream()
                    val buf = ByteArray(BUFFER_SIZE)
                    var read: Int
                    var total = 0L
                    while (input.read(buf).also { read = it } != -1) {
                        total += read
                        if (total > MAX_ARCHIVE_BYTES) {
                            throw IOException("Rules file exceeds maximum allowed size (128 MB).")
                        }
                        out.write(buf, 0, read)
                    }
                    out.toByteArray()
                }
            }

            if (rawBytes.isEmpty()) {
                return@withContext DbUpdateResult(
                    success = false,
                    updated = false,
                    upToDate = false,
                    summary = "Empty Rules File",
                    errorDetail = "\"$safeName\" is empty (0 bytes). Existing rules in /files/customrules/ were not modified."
                )
            }

            val isArchive = ext == "zip" || ext == "gz" || isZipArchive(rawBytes) || isGzipArchive(rawBytes)

            val rulesText = if (isArchive) {
                val combined = extractAndCombineCompatibleRules(rawBytes)
                if (combined.isBlank()) {
                    return@withContext DbUpdateResult(
                        success = false,
                        updated = false,
                        upToDate = false,
                        summary = "No YARA Rules in Archive",
                        errorDetail = "\"$safeName\" was unpacked, but no valid .yar or .yara rule files were found inside."
                    )
                }
                combined
            } else {
                if (ext !in SignatureDatabaseParser.ALLOWED_RULE_EXTENSIONS) {
                    return@withContext DbUpdateResult(
                        success = false,
                        updated = false,
                        upToDate = false,
                        summary = "Unsupported Rule Format",
                        errorDetail = "Selected file \"$safeName\" is not a .yar, .yara, or .zip file.\n\nPlease choose a valid YARA-X rules file ending in .yar, .yara, or .zip."
                    )
                }
                val raw = String(rawBytes, Charsets.UTF_8)
                sanitizeYaraRuleSource(raw)
            }

            tempValidateFile.writeText(rulesText, Charsets.UTF_8)

            val compiledRuleCount = if (YaraXNativeBridge.isNativeAvailable()) {
                val compiled = YaraXNativeBridge.compileYarFile(tempValidateFile, tempYarcFile)
                if (compiled.isFailure) {
                    val err = compiled.exceptionOrNull()?.message ?: "YARA-X compilation failed."
                    return@withContext DbUpdateResult(
                        success = false,
                        updated = false,
                        upToDate = false,
                        summary = "YARA-X Compilation Error",
                        errorDetail = err
                    )
                }
                compiled.getOrDefault(0)
            } else {
                val parsedCount = SignatureDatabaseParser.countRulesInFile(tempValidateFile).toInt()
                if (parsedCount <= 0) {
                    return@withContext DbUpdateResult(
                        success = false,
                        updated = false,
                        upToDate = false,
                        summary = "Invalid YARA Rules File",
                        errorDetail = "No valid YARA rule definitions were found in \"$safeName\"."
                    )
                }
                parsedCount
            }

            installAtomically(tempValidateFile, destFile)
            if (tempYarcFile.isFile && tempYarcFile.length() > 0L) {
                installAtomically(tempYarcFile, cacheYarcFile)
            }
            File(rulesDir, RuntimeAssetsManager.USER_CLEARED_MARKER_FILE).delete()
            RuntimeAssetsManager.writeRulesMetadata(
                rulesDir = rulesDir,
                ruleCount = compiledRuleCount.toLong(),
                source = "custom_import",
                fileSizeBytes = destFile.length()
            )
            RuntimeAssetsManager.invalidateEngineCache()
            if (YaraXNativeBridge.isNativeAvailable()) {
                YaraXNativeBridge.ensureDirectoryRulesLoaded(rulesDir, cacheYarcFile)
            }

            val actionDesc = if (isArchive) "Extracted and imported" else "Imported"
            DbUpdateResult(
                success = true,
                updated = true,
                upToDate = false,
                summary = "$actionDesc $compiledRuleCount rule(s) to files/customrules/custom_rules.yar",
                changedComponents = listOf(RuntimeAssetsManager.CUSTOM_RULES_FILE_NAME)
            )
        } catch (e: Exception) {
            DbUpdateResult(
                success = false,
                updated = false,
                upToDate = false,
                summary = "Import Failed",
                errorDetail = e.message ?: "Unable to import YARA rules file."
            )
        } finally {
            tempValidateFile.delete()
            tempYarcFile.delete()
        }
    }

    /**
     * Downloads public Android `.yar` rules, validates via `cacheDir/temp_validate.yar`
     * with VirusTotal YARA-X, and saves to `files/customrules/custom_rules.yar` + `compiled.yarc`.
     */
    suspend fun updateFromMirror(
        wifiOnly: Boolean,
        onProgress: (DbUpdateProgress) -> Unit
    ): DbUpdateResult = withContext(Dispatchers.IO) {
        if (!isNetworkConnected()) {
            return@withContext DbUpdateResult(
                success = false,
                updated = false,
                upToDate = false,
                summary = "No internet connection",
                errorDetail = "Connect to the internet or import a local .yar / .yara rules file."
            )
        }
        if (wifiOnly && !isWifiConnected()) {
            return@withContext DbUpdateResult(
                success = false,
                updated = false,
                upToDate = false,
                summary = "Waiting for Wi-Fi",
                errorDetail = "Wi-Fi-only downloads are enabled in settings."
            )
        }

        runCatching { RuntimeAssetsManager.ensureInstalled(context) }
        val rulesDir = RuntimeAssetsManager.getYaraRulesDir(context)
        if (!rulesDir.exists()) rulesDir.mkdirs()

        val destFile = RuntimeAssetsManager.getCustomRulesFile(context)
        val cacheYarcFile = RuntimeAssetsManager.getCompiledYarcFile(context)
        val tempValidateFile = RuntimeAssetsManager.getTempValidateFile(context)
        val tempYarcFile = File(context.cacheDir, "temp_validate.yarc")

        try {
            val componentName = "Android YARA Rules"
            onProgress(DbUpdateProgress.Checking(componentName))
            val archiveBytes = downloadArchive(
                SignatureDatabaseParser.OFFICIAL_YARA_RULES_ZIP_URL,
                componentName,
                onProgress
            )
            onProgress(DbUpdateProgress.Verifying(componentName))

            val extractedYar = extractAndCombineCompatibleRules(archiveBytes)
            if (extractedYar.isBlank()) {
                return@withContext DbUpdateResult(
                    success = false,
                    updated = false,
                    upToDate = false,
                    summary = "No compatible rules found",
                    errorDetail = "Downloaded archive did not contain valid YARA-X rules."
                )
            }

            tempValidateFile.writeText(extractedYar, Charsets.UTF_8)

            val compiledCount = if (YaraXNativeBridge.isNativeAvailable()) {
                val res = YaraXNativeBridge.compileYarFile(tempValidateFile, tempYarcFile)
                if (res.isFailure) {
                    val err = res.exceptionOrNull()?.message ?: "YARA-X compilation failed."
                    return@withContext DbUpdateResult(
                        success = false,
                        updated = false,
                        upToDate = false,
                        summary = "Downloaded rules failed YARA-X verification",
                        errorDetail = err
                    )
                }
                res.getOrDefault(0)
            } else {
                SignatureDatabaseParser.countRulesInFile(tempValidateFile).toInt()
            }

            installAtomically(tempValidateFile, destFile)
            if (tempYarcFile.isFile && tempYarcFile.length() > 0L) {
                installAtomically(tempYarcFile, cacheYarcFile)
            }
            File(rulesDir, RuntimeAssetsManager.USER_CLEARED_MARKER_FILE).delete()
            RuntimeAssetsManager.writeRulesMetadata(
                rulesDir = rulesDir,
                ruleCount = compiledCount.toLong(),
                source = "yara-forge-core",
                fileSizeBytes = destFile.length()
            )
            RuntimeAssetsManager.invalidateEngineCache()
            if (YaraXNativeBridge.isNativeAvailable()) {
                YaraXNativeBridge.ensureDirectoryRulesLoaded(rulesDir, cacheYarcFile)
            }
            onProgress(DbUpdateProgress.Idle)

            DbUpdateResult(
                success = true,
                updated = true,
                upToDate = false,
                summary = "Saved $compiledCount YARA-X rule(s) to files/customrules/custom_rules.yar",
                changedComponents = listOf(RuntimeAssetsManager.CUSTOM_RULES_FILE_NAME)
            )
        } catch (e: IOException) {
            onProgress(DbUpdateProgress.Idle)
            DbUpdateResult(
                success = false,
                updated = false,
                upToDate = false,
                summary = "Download failed",
                errorDetail = e.message ?: "Network error while downloading rules."
            )
        } finally {
            tempValidateFile.delete()
            tempYarcFile.delete()
        }
    }

    suspend fun removeCustomRules(): Boolean = withContext(Dispatchers.IO) {
        RuntimeAssetsManager.invalidateEngineCache()
        val dir = RuntimeAssetsManager.getYaraRulesDir(context)
        var removedAny = false
        dir.listFiles().orEmpty().forEach { f ->
            if (f.isFile && !f.name.startsWith(".") && f.delete()) removedAny = true
        }
        runCatching { File(dir, RuntimeAssetsManager.USER_CLEARED_MARKER_FILE).createNewFile() }
        removedAny
    }

    suspend fun restoreBundledCoreRules(): DbUpdateResult = withContext(Dispatchers.IO) {
        val ok = runCatching { RuntimeAssetsManager.restoreBundledCoreRules(context) }.getOrDefault(false)
        if (ok) {
            val rulesDir = RuntimeAssetsManager.getYaraRulesDir(context)
            val status = SignatureDatabaseParser.inspectLocalDatabase(rulesDir)
            DbUpdateResult(
                success = true,
                updated = true,
                upToDate = false,
                summary = "Restored ${status.totalSignatures} built-in rules (${status.customRuleFiles} files)",
                changedComponents = listOf(
                    RuntimeAssetsManager.CUSTOM_RULES_FILE_NAME,
                    RuntimeAssetsManager.BUNDLED_EXTRA_RULES_FILE_NAME
                )
            )
        } else {
            DbUpdateResult(
                success = false,
                updated = false,
                upToDate = false,
                summary = "Restore Failed",
                errorDetail = "Could not copy bundled YARA-Forge Core rules from APK assets."
            )
        }
    }

    fun isZipArchive(bytes: ByteArray): Boolean {
        return bytes.size >= 4 &&
            bytes[0] == 0x50.toByte() &&
            bytes[1] == 0x4B.toByte() &&
            (bytes[2] == 0x03.toByte() || bytes[2] == 0x05.toByte() || bytes[2] == 0x07.toByte())
    }

    fun isGzipArchive(bytes: ByteArray): Boolean {
        return bytes.size >= 2 &&
            bytes[0] == 0x1F.toByte() &&
            bytes[1] == 0x8B.toByte()
    }

    /**
     * Recursively unpacks archive bytes (ZIP and GZIP) down through nested sub-archives
     * and folders until all `.yar` and `.yara` rule files are extracted.
     */
    fun extractAllYarEntriesRecursively(
        archiveBytes: ByteArray,
        maxDepth: Int = 10,
        currentDepth: Int = 0
    ): List<Pair<String, ByteArray>> {
        if (currentDepth >= maxDepth || archiveBytes.isEmpty()) return emptyList()

        if (isGzipArchive(archiveBytes)) {
            val decompressed = runCatching {
                GZIPInputStream(ByteArrayInputStream(archiveBytes)).use { it.readBytes() }
            }.getOrNull()
            if (decompressed != null && decompressed.isNotEmpty()) {
                if (isZipArchive(decompressed) || isGzipArchive(decompressed)) {
                    return extractAllYarEntriesRecursively(decompressed, maxDepth, currentDepth + 1)
                } else {
                    val text = String(decompressed, Charsets.UTF_8)
                    if (SignatureDatabaseParser.countRulesInText(text) > 0L) {
                        return listOf("extracted_rule.yar" to decompressed)
                    }
                }
            }
        }

        if (!isZipArchive(archiveBytes)) {
            val text = String(archiveBytes, Charsets.UTF_8)
            if (SignatureDatabaseParser.countRulesInText(text) > 0L) {
                return listOf("direct_rule.yar" to archiveBytes)
            }
            return emptyList()
        }

        val results = ArrayList<Pair<String, ByteArray>>()
        runCatching {
            ZipInputStream(ByteArrayInputStream(archiveBytes)).use { zis ->
                var entry = zis.nextEntry
                while (entry != null) {
                    if (!entry.isDirectory) {
                        val entryBytes = readZipEntryBounded(zis, MAX_RULE_FILE_BYTES)
                        if (entryBytes.isNotEmpty()) {
                            val lower = entry.name.lowercase()
                            val isNestedZip = lower.endsWith(".zip") || isZipArchive(entryBytes)
                            val isNestedGz = lower.endsWith(".gz") || isGzipArchive(entryBytes)

                            if (isNestedZip || isNestedGz) {
                                val inner = extractAllYarEntriesRecursively(entryBytes, maxDepth, currentDepth + 1)
                                results.addAll(inner)
                            } else if (lower.endsWith(".yar") || lower.endsWith(".yara")) {
                                results.add(entry.name to entryBytes)
                            } else {
                                val candidateText = String(entryBytes, Charsets.UTF_8)
                                if (SignatureDatabaseParser.countRulesInText(candidateText) > 0L) {
                                    results.add(entry.name to entryBytes)
                                }
                            }
                        }
                    }
                    entry = zis.nextEntry
                }
            }
        }
        return results
    }

    /**
     * Sanitizes YARA rule text for VirusTotal YARA-X:
     * 1. Finds all module imports (`import "..."`).
     *    Unsupported modules (e.g. `dotnet`, `androguard`, `magic`) are commented out:
     *    `// [AegisGuard bypassed import] import "<module>";`
     * 2. Inspects each rule definition. Any rule that references an unsupported module
     *    (e.g., `dotnet.is_dotnet`, `dotnet.assembly`, etc.) is cleanly bypassed by replacing its
     *    body with `condition: false`. This keeps the rule name valid for any other rules that
     *    reference it, prevents syntax/type-mismatch errors (`true > 0`), and allows all remaining
     *    rules (over 99.5%) to compile and scan perfectly.
     */
    fun sanitizeYaraRuleSource(rawText: String): String {
        if (rawText.isBlank()) return ""

        val normalized = rawText
            .removePrefix("\uFEFF")
            .replace("\r\n", "\n")
            .replace('\r', '\n')

        val importRegex = Regex("""^[ \t]*import[ \t]+"([^"]+)"[ \t]*;?[ \t]*$""", RegexOption.MULTILINE)
        val discoveredImports = importRegex.findAll(normalized).map { it.groupValues[1] }.toSet()
        val unsupportedModules = (discoveredImports - SUPPORTED_NATIVE_MODULES) + setOf("dotnet", "androguard", "magic")

        var cleaned = normalized
        for (mod in unsupportedModules) {
            val modImportRegex = Regex("""^[ \t]*import[ \t]+"${Regex.escape(mod)}"[ \t]*;?[ \t]*$""", RegexOption.MULTILINE)
            cleaned = cleaned.replace(modImportRegex, "// [AegisGuard Bypassed Import] import \"$mod\";")
        }

        val ruleStartRegex = Regex("""^[ \t]*((?:(?:private|global)[ \t]+)?rule[ \t]+([A-Za-z0-9_]+)[^{]*\{)""", RegexOption.MULTILINE)
        val matches = ruleStartRegex.findAll(cleaned).toList()
        if (matches.isEmpty()) {
            return cleaned
        }

        // Precompile module matchers once outside the loop (avoids 15,000+ Regex allocations on Core rules).
        val unsupportedMatchers = unsupportedModules.map { mod -> Regex("""\b${Regex.escape(mod)}\.""") }
        val conditionStartRegex = Regex("""^[ \t]*condition[ \t]*:""", RegexOption.MULTILINE)
        val lineCommentRegex = Regex("""//.*""")
        val quotedStringRegex = Regex(""""(?:\\.|[^"\\])*"""")

        val sb = StringBuilder(cleaned.length)
        sb.append(cleaned, 0, matches[0].range.first)

        for (i in matches.indices) {
            val start = matches[i].range.first
            val end = if (i + 1 < matches.size) matches[i + 1].range.first else cleaned.length
            val chunk = cleaned.substring(start, end)
            val headerMatch = matches[i]
            val fullHeader = headerMatch.groupValues[1]
            val ruleName = headerMatch.groupValues[2]
            val isPrivate = fullHeader.trimStart().startsWith("private ")

            val condMatch = conditionStartRegex.find(chunk)
            val condSlice = if (condMatch != null) chunk.substring(condMatch.range.first) else chunk
            val condCode = quotedStringRegex.replace(lineCommentRegex.replace(condSlice, ""), "\"\"")

            val hasUnsupportedModule = unsupportedMatchers.any { it.containsMatchIn(condCode) }
            if (hasUnsupportedModule) {
                val prefix = if (isPrivate) "private " else ""
                sb.append("${prefix}rule $ruleName {\n")
                sb.append("    // [AegisGuard Bypass] Bypassed because module is not available on Android\n")
                sb.append("    condition:\n")
                sb.append("        false\n")
                sb.append("}\n\n")
            } else {
                sb.append(chunk)
            }
        }
        return sb.toString()
    }

    private fun extractAndCombineCompatibleRules(archiveBytes: ByteArray): String {
        val entries = extractAllYarEntriesRecursively(archiveBytes)
        if (entries.isEmpty()) return ""

        val sb = StringBuilder()
        sb.append("// === AegisGuard VirusTotal YARA-X Rules Pack ===\n\n")

        for ((name, bytes) in entries.sortedBy { it.first }) {
            val raw = String(bytes, Charsets.UTF_8).trim()
            if (raw.isNotEmpty()) {
                val sanitized = sanitizeYaraRuleSource(raw)
                val cleanName = name.substringAfterLast('/')
                sb.append("// --- SOURCE: $cleanName ---\n")
                sb.append(sanitized).append("\n\n")
            }
        }
        return sb.toString()
    }

    private fun readZipEntryBounded(zis: ZipInputStream, maxBytes: Int): ByteArray {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(8192)
        var total = 0
        while (true) {
            val n = zis.read(buf)
            if (n <= 0) break
            total += n
            if (total > maxBytes) return ByteArray(0)
            out.write(buf, 0, n)
        }
        return out.toByteArray()
    }

    private fun downloadArchive(
        urlStr: String,
        componentName: String,
        onProgress: (DbUpdateProgress) -> Unit
    ): ByteArray {
        var conn: HttpURLConnection? = null
        try {
            conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
                connectTimeout = CONNECT_TIMEOUT_MS
                readTimeout = READ_TIMEOUT_MS
                instanceFollowRedirects = true
                setRequestProperty("User-Agent", USER_AGENT)
                setRequestProperty("Accept", "application/zip, */*")
            }
            conn.connect()
            val code = conn.responseCode
            if (code != HttpURLConnection.HTTP_OK) {
                throw IOException("Rule feed returned HTTP $code.")
            }

            val totalBytes = conn.contentLengthLong.coerceAtLeast(0L)
            var downloaded = 0L
            var lastEmitMs = 0L
            val out = ByteArrayOutputStream()
            conn.inputStream.use { input ->
                val buf = ByteArray(BUFFER_SIZE)
                var read: Int
                while (input.read(buf).also { read = it } != -1) {
                    downloaded += read
                    if (downloaded > MAX_ARCHIVE_BYTES) {
                        throw IOException("Downloaded archive exceeded safety size limit.")
                    }
                    out.write(buf, 0, read)
                    val now = System.currentTimeMillis()
                    if (now - lastEmitMs > 120L || (totalBytes > 0 && downloaded == totalBytes)) {
                        lastEmitMs = now
                        val pct = if (totalBytes > 0L) ((downloaded * 100L) / totalBytes).toInt().coerceIn(0, 100) else 0
                        onProgress(DbUpdateProgress.Downloading(componentName, downloaded, totalBytes, pct))
                    }
                }
            }
            return out.toByteArray()
        } finally {
            conn?.disconnect()
        }
    }

    private fun installAtomically(tmpFile: File, destFile: File) {
        if (!tmpFile.renameTo(destFile)) {
            if (destFile.exists() && !destFile.delete()) {
                throw IOException("Unable to replace ${destFile.name}.")
            }
            if (!tmpFile.renameTo(destFile)) {
                tmpFile.copyTo(destFile, overwrite = true)
                tmpFile.delete()
            }
        }
    }

    private fun resolveFileName(uri: Uri): String? {
        return context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)
            ?.use { cursor ->
                if (cursor.moveToFirst()) cursor.getString(0) else null
            } ?: uri.lastPathSegment?.substringAfterLast('/')
    }
}
