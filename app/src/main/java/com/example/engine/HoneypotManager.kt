package com.example.engine

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.provider.Settings
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.io.File
import java.io.FileOutputStream
import java.security.MessageDigest
import java.util.concurrent.ConcurrentHashMap
import java.util.regex.Pattern

/**
 * 100% offline, battery-efficient Honeypot (Ransomware Canary) defense module.
 *
 * Places realistic, magic-byte-valid decoy files (zero malware/EICAR strings) inside strategic
 * top-of-alphabet and bottom-of-alphabet directories so automated file-encrypting malware hits
 * them first. Uses a Mutex + volatile self-write lock so our own initialization and repairs
 * never trigger false alarms.
 */
object HoneypotManager {

    data class CanarySpec(
        val fileName: String,
        val targetSizeBytes: Int,
        val magicHeader: ByteArray,
        val trailerBytes: ByteArray = ByteArray(0)
    )

    data class CanaryIntegrityReport(
        val decoyDirectories: List<File>,
        val totalCanaryFiles: Int,
        val healthyCount: Int,
        val tamperedPaths: List<String>,
        val usingSharedStorage: Boolean
    )

    val DECOY_RELATIVE_DIRS = listOf(
        "000_System_Backup_Vault",
        "Documents/.sys_recovery_cache",
        "Download/00_Important_Records",
        "zzz_Archive_DoNotDelete"
    )

    val CANARY_SPECS: List<CanarySpec> = listOf(
        CanarySpec(
            fileName = "00_Wallet_Recovery_Seed_2026.txt",
            targetSizeBytes = 2_048,
            magicHeader = "Personal Backup Notes - Reference Archive\n".toByteArray(Charsets.UTF_8)
        ),
        CanarySpec(
            fileName = "01_Tax_Return_Statement_2025.pdf",
            targetSizeBytes = 15_360,
            magicHeader = "%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n2 0 obj\n<< /Type /Pages /Kids [] /Count 0 >>\nendobj\n".toByteArray(Charsets.US_ASCII),
            trailerBytes = "\n%%EOF\n".toByteArray(Charsets.US_ASCII)
        ),
        CanarySpec(
            fileName = "02_Family_Photo_Backup.jpg",
            targetSizeBytes = 25_600,
            magicHeader = byteArrayOf(
                0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte(), 0xE0.toByte(),
                0x00, 0x10, 0x4A, 0x46, 0x49, 0x46, 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00
            ),
            trailerBytes = byteArrayOf(0xFF.toByte(), 0xD9.toByte())
        ),
        CanarySpec(
            fileName = "03_Passwords_And_Keys.xlsx",
            targetSizeBytes = 10_240,
            magicHeader = byteArrayOf(0x50, 0x4B, 0x03, 0x04, 0x14, 0x00, 0x06, 0x00, 0x08, 0x00)
        ),
        CanarySpec(
            fileName = "04_Master_Database.db",
            targetSizeBytes = 12_288,
            magicHeader = byteArrayOf(
                0x53, 0x51, 0x4C, 0x69, 0x74, 0x65, 0x20, 0x66,
                0x6F, 0x72, 0x6D, 0x61, 0x74, 0x20, 0x33, 0x00
            )
        )
    )

    private val writeMutex = Mutex()
    private val expectedHashes = ConcurrentHashMap<String, String>()

    /**
     * Self-exclusion flag checked by HoneypotWatcherService so our own initialization,
     * verification, and repair writes are ignored silently.
     */
    @Volatile
    var isAppWriting: Boolean = false
        private set

    fun hasAllFilesAccess(): Boolean =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            Environment.isExternalStorageManager()
        } else {
            true
        }

    fun createAllFilesAccessIntent(context: Context): Intent {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            Intent(
                Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,
                Uri.parse("package:${context.packageName}")
            )
        } else {
            Intent(
                Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                Uri.parse("package:${context.packageName}")
            )
        }
    }

    /**
     * Returns active decoy base root: shared external storage (/storage/emulated/0) when
     * MANAGE_EXTERNAL_STORAGE is granted, otherwise falls back cleanly to app-specific external dir.
     */
    fun getBaseStorageRoot(context: Context): Pair<File, Boolean> {
        return if (hasAllFilesAccess()) {
            Environment.getExternalStorageDirectory() to true
        } else {
            val fallback = context.getExternalFilesDir(null) ?: context.filesDir
            File(fallback, "honeypot_fallback") to false
        }
    }

    fun getDecoyDirectories(context: Context): List<File> {
        val (base, _) = getBaseStorageRoot(context)
        return DECOY_RELATIVE_DIRS.map { rel -> File(base, rel) }
    }

    fun isInsideDecoyDirectory(context: Context, absolutePath: String): Boolean {
        val normalized = absolutePath.replace('\\', '/')
        val knownRoots = getDecoyDirectories(context).map { it.absolutePath.replace('\\', '/') }
        val fallbackRoots = DECOY_RELATIVE_DIRS.map { "/$it" }
        return knownRoots.any { root -> normalized == root || normalized.startsWith("$root/") } ||
            fallbackRoots.any { suffix -> normalized.contains(suffix) }
    }

    /**
     * Returns regex exclusion patterns so any external or future scanner skips decoy folders.
     */
    fun getExcludeDirArgs(context: Context): List<String> {
        return getDecoyDirectories(context).map { dir ->
            "--exclude-dir=^${Pattern.quote(dir.absolutePath)}(/|\$)"
        }
    }

    /**
     * Creates all decoy directories and generates any missing or tampered canary files safely
     * under the self-write exclusion lock.
     */
    suspend fun initializeOrRepairAll(context: Context): CanaryIntegrityReport = writeMutex.withLock {
        val (base, usingShared) = getBaseStorageRoot(context)
        val dirs = DECOY_RELATIVE_DIRS.map { rel -> File(base, rel) }
        val tampered = mutableListOf<String>()
        var healthy = 0
        var total = 0

        isAppWriting = true
        try {
            for (dir in dirs) {
                if (!dir.exists()) {
                    dir.mkdirs()
                }
                for (spec in CANARY_SPECS) {
                    total++
                    val target = File(dir, spec.fileName)
                    if (isCanaryValid(target, spec)) {
                        healthy++
                        expectedHashes[target.absolutePath] = sha256(target)
                    } else {
                        if (target.exists()) {
                            tampered.add(target.absolutePath)
                        }
                        writeCanaryFile(target, spec)
                        expectedHashes[target.absolutePath] = sha256(target)
                    }
                }
            }
        } finally {
            isAppWriting = false
        }

        CanaryIntegrityReport(
            decoyDirectories = dirs,
            totalCanaryFiles = total,
            healthyCount = healthy,
            tamperedPaths = tampered,
            usingSharedStorage = usingShared
        )
    }

    /**
     * Regenerates a single tampered or deleted canary file under the self-write lock.
     */
    suspend fun regenerateCanary(context: Context, dir: File, fileName: String): Boolean = writeMutex.withLock {
        val spec = CANARY_SPECS.firstOrNull { it.fileName == fileName } ?: return@withLock false
        isAppWriting = true
        try {
            if (!dir.exists()) dir.mkdirs()
            val file = File(dir, spec.fileName)
            writeCanaryFile(file, spec)
            expectedHashes[file.absolutePath] = sha256(file)
            true
        } catch (_: Exception) {
            false
        } finally {
            isAppWriting = false
        }
    }

    fun isKnownCanaryName(fileName: String): Boolean =
        CANARY_SPECS.any { it.fileName == fileName }

    fun isCanaryValid(file: File, spec: CanarySpec): Boolean {
        if (!file.isFile || !file.canRead()) return false
        if (file.length().toInt() != spec.targetSizeBytes) return false
        return runCatching {
            val bytes = file.readBytes()
            val headerOk = spec.magicHeader.indices.all { i -> bytes.getOrNull(i) == spec.magicHeader[i] }
            val trailerOk = if (spec.trailerBytes.isEmpty()) true else {
                val start = bytes.size - spec.trailerBytes.size
                spec.trailerBytes.indices.all { i -> bytes.getOrNull(start + i) == spec.trailerBytes[i] }
            }
            val expectedHash = expectedHashes[file.absolutePath]
            val hashOk = expectedHash == null || sha256(bytes) == expectedHash
            headerOk && trailerOk && hashOk
        }.getOrDefault(false)
    }

    /**
     * Builds deterministic, harmless, magic-byte-valid decoy bytes (no EICAR/malware signatures).
     */
    fun buildCanaryBytes(spec: CanarySpec): ByteArray {
        val out = ByteArray(spec.targetSizeBytes)
        val header = spec.magicHeader
        val trailer = spec.trailerBytes
        val bodyLimit = (out.size - trailer.size).coerceAtLeast(header.size)

        header.copyInto(out, destinationOffset = 0, endIndex = minOf(header.size, out.size))

        if (spec.fileName.endsWith(".txt")) {
            val dummyText = buildString {
                appendLine("# Personal Offline Reference Notes (2026)")
                appendLine("Archive-Ref: AG-CANARY-PLACEHOLDER-DO-NOT-SYNC")
                appendLine("Item-01: atlas maple river stone lantern cloud timber")
                appendLine("Item-02: harbor cedar prism valley summit breeze anchor")
                appendLine("Item-03: quartz meadow falcon orbit signal bridge lantern")
                appendLine("Note: Synthetic decoy record reserved for local integrity checks.")
            }.toByteArray(Charsets.UTF_8)
            var pos = header.size
            while (pos < bodyLimit) {
                val chunk = minOf(dummyText.size, bodyLimit - pos)
                dummyText.copyInto(out, destinationOffset = pos, endIndex = chunk)
                pos += chunk
            }
        } else {
            // Deterministic benign pattern bytes matching realistic non-zero entropy
            for (i in header.size until bodyLimit) {
                out[i] = ((i * 31 + spec.fileName.length * 17 + 0x4A) and 0xFF).toByte()
            }
        }

        if (trailer.isNotEmpty() && out.size >= trailer.size) {
            trailer.copyInto(out, destinationOffset = out.size - trailer.size)
        }
        return out
    }

    private fun writeCanaryFile(file: File, spec: CanarySpec) {
        val payload = buildCanaryBytes(spec)
        FileOutputStream(file).use { stream ->
            stream.write(payload)
            stream.fd.sync()
        }
    }

    private fun sha256(file: File): String = sha256(file.readBytes())

    private fun sha256(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
}
