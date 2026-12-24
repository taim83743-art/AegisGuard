package com.example.engine

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.security.MessageDigest
import java.util.UUID

/**
 * Handles safe user-confirmed threat removal:
 * - Quarantine vault isolation with SHA-256 copy verification before original removal
 * - Restore from quarantine
 * - Verified permanent deletion (strictly refusing critical Android system paths)
 * - Official Android uninstall Intent builder for installed apps
 */
class ThreatRemediationManager(private val context: Context) {

    data class QuarantineTransferResult(
        val success: Boolean,
        val quarantinePath: String? = null,
        val message: String
    )

    suspend fun quarantineFile(originalPath: String): QuarantineTransferResult = withContext(Dispatchers.IO) {
        if (ThreatClassifier.isSystemProtectedPath(originalPath)) {
            return@withContext QuarantineTransferResult(
                success = false,
                message = "Android system file is protected and cannot be moved or deleted."
            )
        }
        val source = File(originalPath)
        if (!source.exists()) {
            return@withContext QuarantineTransferResult(
                success = false,
                message = "File no longer exists at its original location."
            )
        }
        if (!source.canRead()) {
            return@withContext QuarantineTransferResult(
                success = false,
                message = "Android permissions prevented reading this file for quarantine."
            )
        }

        val vaultDir = RuntimeAssetsManager.getQuarantineDir(context)
        if (!vaultDir.exists() && !vaultDir.mkdirs()) {
            return@withContext QuarantineTransferResult(
                success = false,
                message = "Unable to access quarantine storage."
            )
        }

        val destFile = File(vaultDir, "${UUID.randomUUID()}.qtn")
        try {
            val sourceHash = copyAndHash(source, destFile)
            val destHash = sha256Of(destFile)
            if (!sourceHash.equals(destHash, ignoreCase = true) || destFile.length() != source.length()) {
                destFile.delete()
                return@withContext QuarantineTransferResult(
                    success = false,
                    message = "Quarantine verification failed. Original file was left untouched."
                )
            }
            val removed = source.delete()
            if (!removed || source.exists()) {
                destFile.delete()
                return@withContext QuarantineTransferResult(
                    success = false,
                    message = "Android scoped storage prevented removing the original file. Grant All Files Access or delete it in your file manager."
                )
            }
            QuarantineTransferResult(
                success = true,
                quarantinePath = destFile.absolutePath,
                message = "File safely isolated in quarantine."
            )
        } catch (e: Exception) {
            destFile.delete()
            QuarantineTransferResult(
                success = false,
                message = "Could not quarantine file: ${e.message ?: "Access denied"}"
            )
        }
    }

    suspend fun deleteFilePermanently(path: String): RemediationOutcome = withContext(Dispatchers.IO) {
        if (ThreatClassifier.isSystemProtectedPath(path)) {
            return@withContext RemediationOutcome(
                targetPath = path,
                packageName = null,
                action = ThreatAction.SYSTEM_PROTECTED,
                success = false,
                message = "Protected Android system file cannot be deleted."
            )
        }
        val file = File(path)
        if (!file.exists()) {
            return@withContext RemediationOutcome(
                targetPath = path,
                packageName = null,
                action = ThreatAction.DELETED,
                success = true,
                message = "File is already absent from storage."
            )
        }
        val deleted = runCatching { file.delete() }.getOrDefault(false)
        if (deleted && !file.exists()) {
            RemediationOutcome(
                targetPath = path,
                packageName = null,
                action = ThreatAction.DELETED,
                success = true,
                message = "File permanently deleted and verified removed."
            )
        } else {
            RemediationOutcome(
                targetPath = path,
                packageName = null,
                action = ThreatAction.ACTIVE,
                success = false,
                message = "Android denied permission to delete this file. Enable All Files Access or remove it manually."
            )
        }
    }

    suspend fun restoreFromQuarantine(
        quarantinePath: String,
        originalPath: String
    ): RemediationOutcome = withContext(Dispatchers.IO) {
        val vaultFile = File(quarantinePath)
        if (!vaultFile.exists()) {
            return@withContext RemediationOutcome(
                targetPath = originalPath,
                packageName = null,
                action = ThreatAction.ACTIVE,
                success = false,
                message = "Quarantined file is missing from vault."
            )
        }
        if (ThreatClassifier.isSystemProtectedPath(originalPath)) {
            return@withContext RemediationOutcome(
                targetPath = originalPath,
                packageName = null,
                action = ThreatAction.SYSTEM_PROTECTED,
                success = false,
                message = "Cannot restore directly to a protected system directory."
            )
        }
        val target = File(originalPath)
        return@withContext try {
            target.parentFile?.mkdirs()
            val expectedHash = copyAndHash(vaultFile, target)
            val restoredHash = sha256Of(target)
            if (expectedHash.equals(restoredHash, ignoreCase = true) && target.exists()) {
                vaultFile.delete()
                RemediationOutcome(
                    targetPath = originalPath,
                    packageName = null,
                    action = ThreatAction.IGNORED,
                    success = true,
                    message = "File restored to its original location."
                )
            } else {
                target.delete()
                RemediationOutcome(
                    targetPath = originalPath,
                    packageName = null,
                    action = ThreatAction.QUARANTINED,
                    success = false,
                    message = "Restore verification failed. File remains safely quarantined."
                )
            }
        } catch (e: Exception) {
            RemediationOutcome(
                targetPath = originalPath,
                packageName = null,
                action = ThreatAction.QUARANTINED,
                success = false,
                message = "Cannot restore file: ${e.message ?: "Location not writable"}"
            )
        }
    }

    fun isPackageStillInstalled(packageName: String): Boolean {
        return try {
            context.packageManager.getPackageInfo(packageName, 0)
            true
        } catch (_: PackageManager.NameNotFoundException) {
            false
        }
    }

    fun createOfficialUninstallIntent(packageName: String): Intent {
        return Intent(Intent.ACTION_DELETE, Uri.parse("package:$packageName")).apply {
            putExtra(Intent.EXTRA_RETURN_RESULT, true)
        }
    }

    private fun copyAndHash(source: File, dest: File): String {
        val digest = MessageDigest.getInstance("SHA-256")
        FileInputStream(source).use { input ->
            FileOutputStream(dest).use { output ->
                val buffer = ByteArray(32768)
                var read: Int
                while (input.read(buffer).also { read = it } != -1) {
                    digest.update(buffer, 0, read)
                    output.write(buffer, 0, read)
                }
                output.fd.sync()
            }
        }
        return digest.digest().joinToString("") { "%02x".format(it) }
    }

    private fun sha256Of(file: File): String {
        val digest = MessageDigest.getInstance("SHA-256")
        FileInputStream(file).use { input ->
            val buffer = ByteArray(32768)
            var read: Int
            while (input.read(buffer).also { read = it } != -1) {
                digest.update(buffer, 0, read)
            }
        }
        return digest.digest().joinToString("") { "%02x".format(it) }
    }
}
