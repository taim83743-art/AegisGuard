package com.example.engine

import android.content.Context
import android.os.Build
import android.os.Environment
import java.io.File
import java.io.FileOutputStream
import java.io.IOException

/**
 * Manages internal storage paths for the VirusTotal YARA-X engine:
 *  - Rules directory: `files/customrules/` (`File(context.filesDir, "customrules")`)
 *  - Active rules file: `files/customrules/custom_rules.yar` (pre-installed from bundled YARA-Forge Core)
 *  - Rules metadata cache: `files/customrules/rules_meta.properties` (fast O(1) startup inspection)
 *  - Compiled YARA-X binary cache: `files/customrules/compiled.yarc`
 *  - Validation staging file: `cacheDir/temp_validate.yar`
 *  - Quarantine vault: `files/quarantine/`
 */
object RuntimeAssetsManager {

    const val YARA_RULES_DIR_NAME = "customrules"
    const val CUSTOM_RULES_FILE_NAME = "custom_rules.yar"
    const val RULES_META_FILE_NAME = "rules_meta.properties"
    const val COMPILED_CACHE_FILE_NAME = "compiled.yarc"
    const val TEMP_VALIDATE_FILE_NAME = "temp_validate.yar"

    const val BUNDLED_RULES_ASSET_PATH = "customrules/custom_rules.yar"
    const val BUNDLED_META_ASSET_PATH = "customrules/rules_meta.properties"
    const val BUNDLED_EXTRA_RULES_FILE_NAME = "eicar_and_mobile.yar"
    const val BUNDLED_EXTRA_RULES_ASSET_PATH = "customrules/eicar_and_mobile.yar"
    const val USER_CLEARED_MARKER_FILE = ".user_cleared"

    private const val COPY_BUFFER_SIZE = 32_768

    private val SU_CANDIDATES = arrayOf(
        "/system/bin/su",
        "/system/xbin/su",
        "/sbin/su",
        "/system_ext/bin/su"
    )

    fun getYaraRulesDir(context: Context): File {
        val rulesDir = File(context.filesDir, YARA_RULES_DIR_NAME)
        if (!rulesDir.exists()) {
            rulesDir.mkdirs()
        }
        return rulesDir
    }

    fun getDatabaseDir(context: Context): File = getYaraRulesDir(context)

    fun getRulesRoot(context: Context): File = getYaraRulesDir(context)

    fun getCustomRulesFile(context: Context): File = File(getYaraRulesDir(context), CUSTOM_RULES_FILE_NAME)

    fun getRulesMetaFile(context: Context): File = File(getYaraRulesDir(context), RULES_META_FILE_NAME)

    fun getCompiledYarcFile(context: Context): File = File(getYaraRulesDir(context), COMPILED_CACHE_FILE_NAME)

    fun getTempValidateFile(context: Context): File = File(context.cacheDir, TEMP_VALIDATE_FILE_NAME)

    fun getQuarantineDir(context: Context): File = File(context.filesDir, "quarantine")

    fun getVerificationDir(context: Context): File = File(context.cacheDir, "verification_sample")

    fun findSuBinary(): String? = SU_CANDIDATES.firstOrNull { File(it).exists() }

    fun isRootAvailable(): Boolean = findSuBinary() != null

    fun isEngineAbiSupported(): Boolean = YaraXNativeBridge.isNativeAvailable()

    fun hasAllFilesAccess(): Boolean =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            runCatching { Environment.isExternalStorageManager() }.getOrDefault(false)
        } else {
            true
        }

    fun getAllRuleFiles(rulesDir: File): List<File> {
        if (!rulesDir.isDirectory) return emptyList()
        return rulesDir.listFiles().orEmpty()
            .filter { f ->
                f.isFile &&
                    f.length() > 0L &&
                    !f.name.startsWith(".") &&
                    f.extension.lowercase() in setOf("yar", "yara")
            }
            .sortedWith(
                compareBy<File>(
                    { if (it.name == CUSTOM_RULES_FILE_NAME) 0 else 1 },
                    { it.name.lowercase() }
                )
            )
    }

    fun hasUsableDatabase(context: Context): Boolean {
        runCatching { ensureInstalled(context) }
        return hasUsableDatabase(getYaraRulesDir(context))
    }

    fun hasUsableDatabase(rulesDir: File): Boolean {
        val ruleFiles = getAllRuleFiles(rulesDir)
        if (ruleFiles.isEmpty()) return false
        val cachedCount = SignatureDatabaseParser.readCachedRuleCount(rulesDir)
        if (cachedCount != null && cachedCount > 0L) return true
        return ruleFiles.any { SignatureDatabaseParser.countRulesInFile(it) > 0L }
    }

    /** Clears in-memory compiled YARA-X rules so updated or removed rules take effect immediately. */
    fun invalidateEngineCache() {
        YaraXNativeBridge.clearLoadedRules()
    }

    /**
     * Ensures required internal folders (`files/customrules` and `files/quarantine`) exist
     * and automatically copies the pre-bundled YARA-Forge Core rules on first launch so the app
     * works immediately with zero downloads or manual imports.
     */
    @Throws(IOException::class)
    fun ensureInstalled(context: Context) {
        val rulesDir = getYaraRulesDir(context)
        ensureDirectory(rulesDir)
        ensureDirectory(getQuarantineDir(context))
        cleanupTempFiles(rulesDir)

        val customRulesFile = File(rulesDir, CUSTOM_RULES_FILE_NAME)
        val extraRulesFile = File(rulesDir, BUNDLED_EXTRA_RULES_FILE_NAME)
        val marker = File(rulesDir, USER_CLEARED_MARKER_FILE)
        val hasAnyRules = getAllRuleFiles(rulesDir).isNotEmpty()
        if (!marker.exists()) {
            if (!hasAnyRules && !customRulesFile.exists()) {
                copyBundledCoreRulesLocked(context, rulesDir)
            }
            if (!extraRulesFile.exists() || extraRulesFile.length() == 0L) {
                copyBundledExtraRulesLocked(context, rulesDir)
            }
        }
    }

    /**
     * Restores the bundled YARA-Forge Core rules pack directly from APK assets into
     * `files/customrules/custom_rules.yar`.
     */
    @Throws(IOException::class)
    fun restoreBundledCoreRules(context: Context): Boolean {
        val rulesDir = getYaraRulesDir(context)
        ensureDirectory(rulesDir)
        File(rulesDir, USER_CLEARED_MARKER_FILE).delete()
        File(rulesDir, COMPILED_CACHE_FILE_NAME).delete()
        invalidateEngineCache()
        val coreOk = copyBundledCoreRulesLocked(context, rulesDir)
        val extraOk = copyBundledExtraRulesLocked(context, rulesDir)
        return coreOk && extraOk
    }

    @Synchronized
    private fun copyBundledCoreRulesLocked(context: Context, rulesDir: File): Boolean {
        val destFile = File(rulesDir, CUSTOM_RULES_FILE_NAME)
        val metaDest = File(rulesDir, RULES_META_FILE_NAME)
        val tmpRules = File(rulesDir, "$CUSTOM_RULES_FILE_NAME.tmp")
        val tmpMeta = File(rulesDir, "$RULES_META_FILE_NAME.tmp")

        return try {
            val assetManager = context.assets
            assetManager.open(BUNDLED_RULES_ASSET_PATH).use { input ->
                FileOutputStream(tmpRules).use { output ->
                    val buf = ByteArray(COPY_BUFFER_SIZE)
                    var read: Int
                    while (input.read(buf).also { read = it } != -1) {
                        output.write(buf, 0, read)
                    }
                    output.fd.sync()
                }
            }
            if (!tmpRules.isFile || tmpRules.length() == 0L) {
                tmpRules.delete()
                return false
            }
            if (!tmpRules.renameTo(destFile)) {
                destFile.delete()
                if (!tmpRules.renameTo(destFile)) {
                    tmpRules.copyTo(destFile, overwrite = true)
                    tmpRules.delete()
                }
            }

            runCatching {
                assetManager.open(BUNDLED_META_ASSET_PATH).use { input ->
                    FileOutputStream(tmpMeta).use { output ->
                        val buf = ByteArray(4096)
                        var read: Int
                        while (input.read(buf).also { read = it } != -1) {
                            output.write(buf, 0, read)
                        }
                        output.fd.sync()
                    }
                }
                if (!tmpMeta.renameTo(metaDest)) {
                    metaDest.delete()
                    if (!tmpMeta.renameTo(metaDest)) {
                        tmpMeta.copyTo(metaDest, overwrite = true)
                        tmpMeta.delete()
                    }
                }
            }.onFailure {
                tmpMeta.delete()
            }
            true
        } catch (_: Exception) {
            tmpRules.delete()
            tmpMeta.delete()
            false
        }
    }

    @Synchronized
    private fun copyBundledExtraRulesLocked(context: Context, rulesDir: File): Boolean {
        val destFile = File(rulesDir, BUNDLED_EXTRA_RULES_FILE_NAME)
        val tmpFile = File(rulesDir, "$BUNDLED_EXTRA_RULES_FILE_NAME.tmp")
        return try {
            context.assets.open(BUNDLED_EXTRA_RULES_ASSET_PATH).use { input ->
                FileOutputStream(tmpFile).use { output ->
                    val buf = ByteArray(COPY_BUFFER_SIZE)
                    var read: Int
                    while (input.read(buf).also { read = it } != -1) {
                        output.write(buf, 0, read)
                    }
                    output.fd.sync()
                }
            }
            if (!tmpFile.isFile || tmpFile.length() == 0L) {
                tmpFile.delete()
                return false
            }
            if (!tmpFile.renameTo(destFile)) {
                destFile.delete()
                if (!tmpFile.renameTo(destFile)) {
                    tmpFile.copyTo(destFile, overwrite = true)
                    tmpFile.delete()
                }
            }
            true
        } catch (_: Exception) {
            tmpFile.delete()
            false
        }
    }

    fun writeRulesMetadata(rulesDir: File, ruleCount: Long, source: String, fileSizeBytes: Long) {
        runCatching {
            val metaFile = File(rulesDir, RULES_META_FILE_NAME)
            metaFile.writeText(
                buildString {
                    appendLine("version=1")
                    appendLine("source=$source")
                    appendLine("rule_count=$ruleCount")
                    appendLine("active_rule_count=$ruleCount")
                    appendLine("file_size=$fileSizeBytes")
                },
                Charsets.UTF_8
            )
        }
    }

    fun isIgnoringBatteryOptimizations(context: Context): Boolean {
        val pm = context.getSystemService(Context.POWER_SERVICE) as? android.os.PowerManager ?: return false
        return pm.isIgnoringBatteryOptimizations(context.packageName)
    }

    fun getDiagnostics(context: Context): EngineDiagnostics {
        runCatching { ensureInstalled(context) }
        val nativeReady = YaraXNativeBridge.isNativeAvailable()
        val dbReady = hasUsableDatabase(context)
        val allFiles = hasAllFilesAccess()
        val shizukuRunning = PrivilegedRemovalManager.isShizukuRunning()
        val shizukuGranted = PrivilegedRemovalManager.isShizukuGranted()
        val batteryUnrestricted = isIgnoringBatteryOptimizations(context)
        val overlaysAllowed = OverlayAlertManager.canDrawOverlays(context)
        val yaraVer = YaraXNativeBridge.getNativeVersion() ?: "1.25.0"

        val note = when {
            !nativeReady -> "Native VirusTotal YARA-X v$yaraVer library failed to load on ${Build.SUPPORTED_ABIS.joinToString(", ")}."
            !dbReady -> "VirusTotal YARA-X v$yaraVer ready. Tap Restore Core Rules in the Rules tab to load built-in YARA-Forge Core rules."
            !allFiles -> "VirusTotal YARA-X v$yaraVer ready with pre-installed YARA-Forge Core rules. Grant All Files Access for full shared storage scanning."
            else -> "VirusTotal YARA-X v$yaraVer (sole native engine, Pulley VM) active offline with pre-installed YARA-Forge Core rules."
        }

        return EngineDiagnostics(
            isAbiSupported = nativeReady,
            supportedAbis = Build.SUPPORTED_ABIS.joinToString(", ").ifBlank { "unknown" },
            scannerBinaryPresent = nativeReady,
            scannerBinaryExecutable = nativeReady,
            updaterBinaryPresent = true,
            certsPresent = true,
            databaseReady = dbReady,
            rootAvailable = isRootAvailable(),
            shizukuRunning = shizukuRunning,
            shizukuGranted = shizukuGranted,
            ignoringBatteryOptimizations = batteryUnrestricted,
            canDrawOverlays = overlaysAllowed,
            hasAllFilesAccess = allFiles,
            nativeLibDir = runCatching { context.applicationInfo?.nativeLibraryDir }.getOrNull().orEmpty(),
            compatibilityNote = note
        )
    }

    private fun cleanupTempFiles(dir: File) {
        dir.listFiles().orEmpty().forEach { f ->
            if (f.isFile && (f.name.endsWith(".tmp") || f.name.endsWith(".part"))) {
                f.delete()
            }
        }
    }

    private fun ensureDirectory(dir: File) {
        if (!dir.exists() && !dir.mkdirs() && !dir.isDirectory) {
            throw IOException("Cannot create directory: ${dir.absolutePath}")
        }
    }
}
