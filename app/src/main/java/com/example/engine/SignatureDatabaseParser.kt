package com.example.engine

import java.io.File
import java.io.FileInputStream
import java.security.MessageDigest

/**
 * Parses and verifies authentic signature database archives (512-byte ASCII header)
 * without fabricating versions, signature counts, or integrity checks.
 */
object SignatureDatabaseParser {
    const val HEADER_SIZE_BYTES = 512
    private const val HEADER_PREFIX = "ClamAV-VDB:"

    data class ArchiveHeader(
        val buildDate: String,
        val version: Int,
        val signatureCount: Long,
        val functionalityLevel: Int,
        val md5Hex: String,
        val digitalSignature: String,
        val builder: String,
        val buildEpochSeconds: Long
    )

    data class DatabaseSpec(
        val id: String,
        val displayName: String,
        val fileName: String
    )

    val STANDARD_DATABASES = listOf(
        DatabaseSpec("main", "Core Signatures", "main.cvd"),
        DatabaseSpec("daily", "Daily Definitions", "daily.cvd"),
        DatabaseSpec("bytecode", "Heuristic Rules", "bytecode.cvd")
    )

    fun parseHeaderBytes(bytes: ByteArray): ArchiveHeader? {
        if (bytes.size < 24) return null
        val text = String(bytes, 0, minOf(bytes.size, HEADER_SIZE_BYTES), Charsets.US_ASCII)
            .trimEnd(' ', '\u0000', '\r', '\n')
        if (!text.startsWith(HEADER_PREFIX)) return null
        val parts = text.split(':')
        if (parts.size < 6) return null
        val buildDate = parts[1].trim()
        val version = parts[2].trim().toIntOrNull() ?: return null
        val sigCount = parts[3].trim().toLongOrNull() ?: return null
        val fLevel = parts[4].trim().toIntOrNull() ?: 0
        val md5 = parts[5].trim().lowercase()
        val dSig = parts.getOrNull(6)?.trim().orEmpty()
        val builder = parts.getOrNull(7)?.trim().orEmpty()
        val sTime = parts.getOrNull(8)?.trim()?.toLongOrNull() ?: 0L
        if (version < 0 || sigCount < 0) return null
        return ArchiveHeader(
            buildDate = buildDate,
            version = version,
            signatureCount = sigCount,
            functionalityLevel = fLevel,
            md5Hex = md5,
            digitalSignature = dSig,
            builder = builder,
            buildEpochSeconds = sTime
        )
    }

    fun readLocalHeader(file: File): ArchiveHeader? {
        if (!file.isFile || file.length() < HEADER_SIZE_BYTES) return null
        return runCatching {
            FileInputStream(file).use { input ->
                val header = ByteArray(HEADER_SIZE_BYTES)
                var readTotal = 0
                while (readTotal < HEADER_SIZE_BYTES) {
                    val n = input.read(header, readTotal, HEADER_SIZE_BYTES - readTotal)
                    if (n < 0) break
                    readTotal += n
                }
                if (readTotal < 24) null else parseHeaderBytes(header.copyOf(readTotal))
            }
        }.getOrNull()
    }

    /**
     * Verifies both the 512-byte signature archive header and the streaming MD5 checksum
     * of the compressed payload (bytes 512..EOF).
     */
    fun verifyArchiveIntegrity(file: File): Result<ArchiveHeader> {
        if (!file.isFile || file.length() <= HEADER_SIZE_BYTES) {
            return Result.failure(IllegalArgumentException("Downloaded file is empty or incomplete."))
        }
        return runCatching {
            FileInputStream(file).use { input ->
                val headerBytes = ByteArray(HEADER_SIZE_BYTES)
                var headerRead = 0
                while (headerRead < HEADER_SIZE_BYTES) {
                    val n = input.read(headerBytes, headerRead, HEADER_SIZE_BYTES - headerRead)
                    if (n < 0) break
                    headerRead += n
                }
                if (headerRead < HEADER_SIZE_BYTES) {
                    throw IllegalStateException("Signature header is truncated.")
                }
                val header = parseHeaderBytes(headerBytes)
                    ?: throw IllegalStateException("Unrecognized signature archive format (not a valid database file).")

                val md = MessageDigest.getInstance("MD5")
                val buffer = ByteArray(65536)
                var read: Int
                var payloadBytes = 0L
                while (input.read(buffer).also { read = it } != -1) {
                    md.update(buffer, 0, read)
                    payloadBytes += read
                }
                if (payloadBytes <= 0L) {
                    throw IllegalStateException("Signature archive contains no payload data.")
                }
                val computedMd5 = md.digest().joinToString("") { "%02x".format(it) }
                if (header.md5Hex.length == 32 && !computedMd5.equals(header.md5Hex, ignoreCase = true)) {
                    throw IllegalStateException("Checksum verification failed (expected ${header.md5Hex.take(8)}, got ${computedMd5.take(8)}).")
                }
                header
            }
        }
    }

    fun inspectLocalDatabase(databaseDir: File): DatabaseStatus {
        val components = STANDARD_DATABASES.map { spec ->
            val cvdFile = File(databaseDir, spec.fileName)
            val cldFile = File(databaseDir, "${spec.id}.cld")
            val activeFile = when {
                cvdFile.isFile && cvdFile.length() > 0L -> cvdFile
                cldFile.isFile && cldFile.length() > 0L -> cldFile
                else -> null
            }
            val header = activeFile?.let { readLocalHeader(it) }
            DatabaseComponentInfo(
                id = spec.id,
                displayName = spec.displayName,
                fileName = activeFile?.name ?: spec.fileName,
                installed = activeFile != null && header != null,
                version = header?.version,
                signatureCount = header?.signatureCount,
                buildDate = header?.buildDate,
                sizeBytes = activeFile?.length() ?: 0L,
                md5Prefix = header?.md5Hex?.takeIf { it.isNotBlank() }?.take(12),
                functionalityLevel = header?.functionalityLevel
            )
        }

        val customExtensions = setOf("hdb", "hdu", "mdb", "mdu", "ndb", "ndu", "ldb", "ldu", "sdb")
        val allFiles = databaseDir.listFiles().orEmpty().filter { it.isFile && it.length() > 0L }
        val customFiles = allFiles.filter { customExtensions.contains(it.extension.lowercase()) }
        val customSigEstimate = customFiles.sumOf { f ->
            runCatching { f.useLines { seq -> seq.count { it.isNotBlank() && !it.startsWith("#") }.toLong() } }.getOrDefault(0L)
        }

        val totalSigs = components.sumOf { it.signatureCount ?: 0L } + customSigEstimate
        val totalSize = allFiles.sumOf { it.length() }
        val lastMod = allFiles.maxOfOrNull { it.lastModified() } ?: 0L
        val installedComponents = components.filter { it.installed }

        val versionSummary = when {
            installedComponents.isNotEmpty() -> installedComponents.joinToString(" · ") { "${it.id.replaceFirstChar(Char::uppercase)} v${it.version}" }
            customFiles.isNotEmpty() -> "${customFiles.size} custom rule file(s)"
            else -> "Not installed"
        }

        val ready = installedComponents.isNotEmpty() || customFiles.isNotEmpty()

        return DatabaseStatus(
            isReady = ready,
            components = components,
            customRuleFiles = customFiles.size,
            totalSignatures = totalSigs,
            totalSizeBytes = totalSize,
            versionSummary = versionSummary,
            lastModifiedAt = lastMod
        )
    }

    /**
     * Checks whether a user-imported local file is a recognized signature database
     * (.cvd/.cld archive or text-based .hdb/.ndb/.ldb signature list).
     */
    fun isValidImportCandidate(file: File): Boolean {
        if (!file.isFile || file.length() == 0L) return false
        return when (file.extension.lowercase()) {
            "cvd", "cld", "cud" -> readLocalHeader(file) != null
            "hdb", "hdu", "mdb", "mdu", "ndb", "ndu", "ldb", "ldu", "sdb", "fp", "ign", "ign2" -> true
            else -> false
        }
    }
}
