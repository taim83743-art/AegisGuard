package com.example.engine

import android.content.Context
import android.content.res.AssetManager
import android.os.Build
import android.os.Environment
import java.io.File
import java.io.FileOutputStream
import java.io.IOException

/**
 * Manages the bundled native scanning runtime assets (certificates, TLS config, updater config),
 * database directories, quarantine vault, and device compatibility checks.
 *
 * Adapted from ClamGuard's RuntimeAssetsManager (GPL-2.0).
 */
object RuntimeAssetsManager {
    private const val ASSET_ROOT = "runtime"
    private const val MARKER_NAME = ".runtime-version"
    private const val RUNTIME_VERSION = "aegis-runtime-v1"
    private const val SCANNER_BINARY = "libclamscan_exec.so"
    private const val UPDATER_BINARY = "libfreshclam_exec.so"

    private val SU_CANDIDATES = arrayOf(
        "/system/bin/su",
        "/system/xbin/su",
        "/sbin/su",
        "/system_ext/bin/su"
    )

    private val SUPPORTED_DB_EXTENSIONS = setOf(
        "cvd", "cld", "cud", "hdb", "hdu", "mdb", "mdu",
        "ndb", "ndu", "ldb", "ldu", "sdb", "fp", "ign", "ign2"
    )

    fun getRuntimeRoot(context: Context): File = File(context.filesDir, "runtime")

    fun getScannerBinary(context: Context): File =
        File(context.applicationInfo.nativeLibraryDir, SCANNER_BINARY)

    fun getUpdaterBinary(context: Context): File =
        File(context.applicationInfo.nativeLibraryDir, UPDATER_BINARY)

    fun getDatabaseDir(context: Context): File = File(getRuntimeRoot(context), "db")

    fun getCertsDir(context: Context): File =
        File(getRuntimeRoot(context), "usr/etc/clamav/certs")

    fun getUpdaterConfigFile(context: Context): File =
        File(getRuntimeRoot(context), "usr/etc/clamav/freshclam.conf")

    fun getTlsCertFile(context: Context): File =
        File(getRuntimeRoot(context), "usr/etc/tls/cert.pem")

    fun getOpenSslConfigFile(context: Context): File =
        File(getRuntimeRoot(context), "usr/etc/tls/openssl.cnf")

    fun getQuarantineDir(context: Context): File = File(context.filesDir, "quarantine")

    fun getVerificationDir(context: Context): File = File(context.cacheDir, "verification_sample")

    fun findSuBinary(): String? = SU_CANDIDATES.firstOrNull { File(it).exists() }

    fun isRootAvailable(): Boolean = findSuBinary() != null

    fun isArm64Supported(): Boolean =
        Build.SUPPORTED_ABIS.any { it.equals("arm64-v8a", ignoreCase = true) }

    fun hasAllFilesAccess(): Boolean =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            Environment.isExternalStorageManager()
        } else {
            true
        }

    fun hasUsableDatabase(context: Context): Boolean = hasUsableDatabase(getDatabaseDir(context))

    fun hasUsableDatabase(databaseDir: File): Boolean {
        if (!databaseDir.isDirectory) return false
        val files = databaseDir.listFiles() ?: return false
        return files.any { f ->
            f.isFile && f.length() > 0L && SUPPORTED_DB_EXTENSIONS.contains(f.extension.lowercase())
        }
    }

    @Throws(IOException::class)
    fun ensureInstalled(context: Context) {
        val root = getRuntimeRoot(context)
        val marker = File(root, MARKER_NAME)
        val existingVersion = if (marker.exists()) runCatching { marker.readText().trim() }.getOrNull() else null

        if (root.exists() && existingVersion == RUNTIME_VERSION && getCertsDir(context).isDirectory) {
            ensureDirectory(getDatabaseDir(context))
            ensureDirectory(getQuarantineDir(context))
            cleanupTempFiles(getDatabaseDir(context))
            return
        }

        // Preserve any already-downloaded database directory across runtime config upgrades.
        val dbBackupDir = File(context.filesDir, "db_preserve_tmp")
        val dbDir = getDatabaseDir(context)
        val hadDb = dbDir.isDirectory && hasUsableDatabase(dbDir)
        if (hadDb) {
            dbBackupDir.deleteRecursively()
            dbDir.renameTo(dbBackupDir)
        }

        try {
            root.deleteRecursively()
            ensureDirectory(root)
            copyAssetTree(context.assets, ASSET_ROOT, root)
            ensureDirectory(getDatabaseDir(context))
            ensureDirectory(getQuarantineDir(context))
            if (hadDb && dbBackupDir.isDirectory) {
                dbBackupDir.listFiles()?.forEach { file ->
                    file.copyTo(File(getDatabaseDir(context), file.name), overwrite = true)
                }
            }
            writeUpdaterConfig(context)
            marker.writeText(RUNTIME_VERSION)
        } finally {
            if (dbBackupDir.exists()) dbBackupDir.deleteRecursively()
        }
    }

    fun isIgnoringBatteryOptimizations(context: Context): Boolean {
        val pm = context.getSystemService(Context.POWER_SERVICE) as? android.os.PowerManager ?: return false
        return pm.isIgnoringBatteryOptimizations(context.packageName)
    }

    fun getDiagnostics(context: Context): EngineDiagnostics {
        val scanner = getScannerBinary(context)
        val updater = getUpdaterBinary(context)
        val certsReady = File(getCertsDir(context), "clamav.crt").exists()
        val abiOk = isArm64Supported()
        val dbReady = hasUsableDatabase(context)
        val allFiles = hasAllFilesAccess()
        val shizukuRunning = PrivilegedRemovalManager.isShizukuRunning()
        val shizukuGranted = PrivilegedRemovalManager.isShizukuGranted()
        val batteryUnrestricted = isIgnoringBatteryOptimizations(context)
        val overlaysAllowed = OverlayAlertManager.canDrawOverlays(context)

        val note = when {
            !abiOk -> "This device uses ${Build.SUPPORTED_ABIS.joinToString(", ")}. The native scanning module requires an ARM64 (arm64-v8a) Android device."
            !scanner.exists() -> "Native scanning binary is missing from this installation package."
            !scanner.canExecute() -> "Operating system restricted execute access on the scanning module."
            !dbReady -> "Engine is ready. Download the signature database to begin scanning."
            !allFiles -> "Ready for installed apps and accessible folders. Grant All Files Access for full device storage scans."
            else -> "Native detection engine and signature database are ready."
        }

        return EngineDiagnostics(
            isAbiSupported = abiOk,
            supportedAbis = Build.SUPPORTED_ABIS.joinToString(", ").ifBlank { "unknown" },
            scannerBinaryPresent = scanner.exists(),
            scannerBinaryExecutable = scanner.exists() && scanner.canExecute(),
            updaterBinaryPresent = updater.exists(),
            certsPresent = certsReady,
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

    fun buildProcessEnvironment(context: Context): Map<String, String> = mapOf(
        "LD_LIBRARY_PATH" to context.applicationInfo.nativeLibraryDir,
        "HOME" to getRuntimeRoot(context).absolutePath,
        "SSL_CERT_FILE" to getTlsCertFile(context).absolutePath,
        "OPENSSL_CONF" to getOpenSslConfigFile(context).absolutePath,
        "TMPDIR" to context.cacheDir.absolutePath
    )

    private fun copyAssetTree(assets: AssetManager, assetPath: String, targetDir: File) {
        val children = assets.list(assetPath)
        if (children.isNullOrEmpty()) {
            copyAssetFile(assets, assetPath, targetDir)
            return
        }
        ensureDirectory(targetDir)
        for (child in children) {
            val childAssetPath = "$assetPath/$child"
            val childTarget = File(targetDir, child)
            val grandChildren = assets.list(childAssetPath)
            if (!grandChildren.isNullOrEmpty()) {
                copyAssetTree(assets, childAssetPath, childTarget)
            } else {
                copyAssetFile(assets, childAssetPath, childTarget)
            }
        }
    }

    private fun copyAssetFile(assets: AssetManager, assetPath: String, targetFile: File) {
        targetFile.parentFile?.let { ensureDirectory(it) }
        assets.open(assetPath).use { input ->
            FileOutputStream(targetFile).use { output ->
                input.copyTo(output, bufferSize = 8192)
                output.fd.sync()
            }
        }
    }

    private fun writeUpdaterConfig(context: Context) {
        val configFile = getUpdaterConfigFile(context)
        val logDir = File(getRuntimeRoot(context), "var/log/clamav")
        ensureDirectory(logDir)
        configFile.parentFile?.let { ensureDirectory(it) }
        val config = buildString {
            appendLine("DatabaseDirectory ${getDatabaseDir(context).absolutePath}")
            appendLine("UpdateLogFile ${File(logDir, "updater.log").absolutePath}")
            appendLine("LogTime yes")
            appendLine("Foreground yes")
            appendLine("Checks 12")
            appendLine("DNSDatabaseInfo current.cvd.clamav.net")
            appendLine("DatabaseMirror database.clamav.net")
            appendLine("ConnectTimeout 30")
            appendLine("ReceiveTimeout 60")
            appendLine("TestDatabases yes")
        }
        configFile.writeText(config, Charsets.UTF_8)
    }

    private fun cleanupTempFiles(dir: File) {
        dir.listFiles()?.forEach { f ->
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
