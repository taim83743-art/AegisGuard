package com.example.engine

import android.content.Context
import android.os.Build
import android.os.Environment
import java.io.File
import java.io.IOException

/**
 * Manages internal storage paths for the VirusTotal YARA-X engine:
 *  - Rules directory: `files/customrules/` (`File(context.filesDir, "customrules")`)
 *  - Active rules file: `files/customrules/custom_rules.yar` (`.yar` / `.yara` required before scanning)
 *  - Compiled YARA-X binary cache: `files/customrules/compiled.yarc`
 *  - Validation staging file: `cacheDir/temp_validate.yar`
 *  - Quarantine vault: `files/quarantine/`
 *
 * By design, no pre-bundled malware rules are auto-installed; YARA-X requires a user-supplied
 * or downloaded `.yar` / `.yara` rules file before scanning can detect anything.
 */
object RuntimeAssetsManager {

    const val YARA_RULES_DIR_NAME = "customrules"
    const val CUSTOM_RULES_FILE_NAME = "custom_rules.yar"
    const val COMPILED_CACHE_FILE_NAME = "compiled.yarc"
    const val TEMP_VALIDATE_FILE_NAME = "temp_validate.yar"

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

    fun getCompiledYarcFile(context: Context): File = File(getYaraRulesDir(context), COMPILED_CACHE_FILE_NAME)

    fun getTempValidateFile(context: Context): File = File(context.cacheDir, TEMP_VALIDATE_FILE_NAME)

    fun getQuarantineDir(context: Context): File = File(context.filesDir, "quarantine")

    fun getVerificationDir(context: Context): File = File(context.cacheDir, "verification_sample")

    fun findSuBinary(): String? = SU_CANDIDATES.firstOrNull { File(it).exists() }

    fun isRootAvailable(): Boolean = findSuBinary() != null

    fun isEngineAbiSupported(): Boolean = YaraXNativeBridge.isNativeAvailable()

    fun hasAllFilesAccess(): Boolean =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            Environment.isExternalStorageManager()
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
        return ruleFiles.any { SignatureDatabaseParser.countRulesInFile(it) > 0L }
    }

    /** Clears in-memory compiled YARA-X rules so updated or removed rules take effect immediately. */
    fun invalidateEngineCache() {
        YaraXNativeBridge.clearLoadedRules()
    }

    /**
     * Ensures required internal folders (`files/customrules` and `files/quarantine`) exist
     * without copying any default rules.
     */
    @Throws(IOException::class)
    fun ensureInstalled(context: Context) {
        val rulesDir = getYaraRulesDir(context)
        ensureDirectory(rulesDir)
        ensureDirectory(getQuarantineDir(context))
        cleanupTempFiles(rulesDir)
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
            !dbReady -> "VirusTotal YARA-X v$yaraVer ready. Import a .yar or .yara rules file into files/customrules/custom_rules.yar to enable scanning."
            !allFiles -> "VirusTotal YARA-X v$yaraVer active with files/customrules/. Grant All Files Access for full shared storage scanning."
            else -> "VirusTotal YARA-X v$yaraVer (sole native engine, Pulley VM) active offline with files/customrules/."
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
            nativeLibDir = context.applicationInfo.nativeLibraryDir,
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
