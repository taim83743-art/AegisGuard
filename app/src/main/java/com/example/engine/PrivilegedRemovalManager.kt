package com.example.engine

import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.ServiceConnection
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.IBinder
import com.example.BuildConfig
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import rikka.shizuku.Shizuku
import java.io.BufferedReader
import java.io.InputStreamReader
import java.util.concurrent.TimeUnit

enum class PrivilegeChannel(val label: String) {
    ROOT("Root"),
    SHIZUKU("Shizuku"),
    STANDARD("Standard Android")
}

data class PrivilegedRemovalStatus(
    val channel: PrivilegeChannel,
    val success: Boolean,
    val deviceAdminRemoved: Boolean,
    val message: String
)

/**
 * Manages Shizuku & Root privileged remediation for malicious apps that abuse Device Admin
 * or install themselves as system/privileged apps, while strictly protecting critical OS packages.
 */
object PrivilegedRemovalManager {

    private val CRITICAL_SYSTEM_PACKAGES = setOf(
        "android",
        "com.android.systemui",
        "com.android.settings",
        "com.android.phone",
        "com.android.providers.settings",
        "com.android.shell",
        "com.android.packageinstaller",
        "com.google.android.packageinstaller",
        "com.android.permissioncontroller",
        "com.google.android.permissioncontroller",
        "moe.shizuku.privileged.api"
    )

    data class ShellResult(val exitCode: Int, val output: String)

    fun isShizukuRunning(): Boolean = runCatching { Shizuku.pingBinder() }.getOrDefault(false)

    fun isShizukuGranted(): Boolean = runCatching {
        Shizuku.pingBinder() &&
            !Shizuku.isPreV11() &&
            Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED
    }.getOrDefault(false)

    fun requestShizukuPermission(requestCode: Int = 9001): Boolean = runCatching {
        if (!Shizuku.pingBinder() || Shizuku.isPreV11()) return false
        if (Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED) return true
        Shizuku.requestPermission(requestCode)
        true
    }.getOrDefault(false)

    fun isCriticalSystemPackage(context: Context, packageName: String): Boolean {
        val pkg = packageName.trim()
        return pkg == context.packageName || pkg in CRITICAL_SYSTEM_PACKAGES
    }

    fun getActiveAdminComponents(context: Context, packageName: String): List<String> {
        val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as? DevicePolicyManager
            ?: return emptyList()
        return runCatching {
            dpm.activeAdmins.orEmpty()
                .filter { it.packageName == packageName }
                .map { it.flattenToShortString() }
        }.getOrDefault(emptyList())
    }

    fun isSystemApp(context: Context, packageName: String): Boolean {
        return runCatching {
            val info = context.packageManager.getApplicationInfo(packageName, 0)
            (info.flags and ApplicationInfo.FLAG_SYSTEM) != 0 ||
                (info.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
        }.getOrDefault(false)
    }

    suspend fun removeAppPrivileged(
        context: Context,
        packageName: String,
        preferRoot: Boolean,
        preferShizuku: Boolean
    ): PrivilegedRemovalStatus = withContext(Dispatchers.IO) {
        if (isCriticalSystemPackage(context, packageName)) {
            return@withContext PrivilegedRemovalStatus(
                channel = PrivilegeChannel.STANDARD,
                success = false,
                deviceAdminRemoved = false,
                message = "Refused: $packageName is a critical Android OS component."
            )
        }

        val useRoot = preferRoot && RuntimeAssetsManager.isRootAvailable()
        val useShizuku = preferShizuku && isShizukuGranted()

        if (!useRoot && !useShizuku) {
            return@withContext PrivilegedRemovalStatus(
                channel = PrivilegeChannel.STANDARD,
                success = false,
                deviceAdminRemoved = false,
                message = "Neither Root nor Shizuku permission is active. Use Android's standard uninstall confirmation."
            )
        }

        val channel = if (useRoot) PrivilegeChannel.ROOT else PrivilegeChannel.SHIZUKU
        val exec: suspend (String) -> ShellResult = { cmd ->
            if (useRoot) runRootCommand(cmd) else runShizukuCommand(context, cmd)
        }

        val logs = mutableListOf<String>()
        var adminRemoved = false

        // 1. Disable any active Device Admin held by the malicious app
        val admins = getActiveAdminComponents(context, packageName)
        for (component in admins) {
            val res = exec("dpm remove-active-admin ${shellQuote(component)}")
            if (res.exitCode == 0) {
                adminRemoved = true
                logs.add("Deactivated Device Admin ($component).")
            } else {
                logs.add("Device Admin notice: ${res.output.ifBlank { "exit ${res.exitCode}" }}")
            }
        }

        val systemApp = isSystemApp(context, packageName)
        val safePkg = shellQuote(packageName)

        // 2. Force-stop malicious app first
        exec("am force-stop $safePkg")

        // 3. Uninstall for active user (works for both normal apps and system-installed malware!)
        val uninstallRes = exec("pm uninstall --user 0 $safePkg")
        if (uninstallRes.exitCode == 0 && uninstallRes.output.contains("Success", ignoreCase = true)) {
            val msg = if (systemApp && channel == PrivilegeChannel.ROOT) {
                val extra = tryEraseSystemApkRoot(context, packageName, exec)
                logs.add("Removed system app for current user. $extra")
                logs.joinToString(" ")
            } else if (systemApp) {
                logs.add("Removed system-installed app for your user profile via Shizuku (read-only system partition requires root to physically erase).")
                logs.joinToString(" ")
            } else {
                logs.add("Uninstalled $packageName via ${channel.label}.")
                logs.joinToString(" ")
            }
            return@withContext PrivilegedRemovalStatus(
                channel = channel,
                success = true,
                deviceAdminRemoved = adminRemoved,
                message = msg
            )
        }

        // 4. Fallback for immutable system apps: disable completely for user 0
        if (systemApp) {
            val disableRes = exec("pm disable-user --user 0 $safePkg")
            if (disableRes.exitCode == 0) {
                logs.add("Disabled system app for your user profile via ${channel.label}. It can no longer run.")
                return@withContext PrivilegedRemovalStatus(
                    channel = channel,
                    success = true,
                    deviceAdminRemoved = adminRemoved,
                    message = logs.joinToString(" ")
                )
            }
        }

        logs.add("Removal failed: ${uninstallRes.output.ifBlank { "exit code ${uninstallRes.exitCode}" }}")
        PrivilegedRemovalStatus(
            channel = channel,
            success = false,
            deviceAdminRemoved = adminRemoved,
            message = logs.joinToString(" ")
        )
    }

    private suspend fun tryEraseSystemApkRoot(
        context: Context,
        packageName: String,
        exec: suspend (String) -> ShellResult
    ): String {
        val sourceDir = runCatching {
            context.packageManager.getApplicationInfo(packageName, PackageManager.MATCH_UNINSTALLED_PACKAGES).sourceDir
        }.getOrNull() ?: return ""
        if (!sourceDir.endsWith(".apk")) return ""
        val parentDir = sourceDir.substringBeforeLast('/')
        val isRemovablePartition = parentDir.startsWith("/system/app/") ||
            parentDir.startsWith("/system/priv-app/") ||
            parentDir.startsWith("/data/app/")
        if (!isRemovablePartition) {
            return "Partition is protected by Android verified boot."
        }
        if (parentDir.startsWith("/system/")) {
            exec("mount -o rw,remount /system 2>/dev/null || mount -o rw,remount / 2>/dev/null")
        }
        val rmRes = exec("rm -rf ${shellQuote(parentDir)}")
        return if (rmRes.exitCode == 0) {
            "APK directory erased from partition."
        } else {
            "System partition is read-only (dm-verity); app remains disabled/uninstalled for user 0."
        }
    }

    suspend fun deleteFilePrivileged(
        context: Context,
        path: String,
        preferRoot: Boolean,
        preferShizuku: Boolean
    ): RemediationOutcome = withContext(Dispatchers.IO) {
        if (ThreatClassifier.isSystemProtectedPath(path)) {
            return@withContext RemediationOutcome(
                targetPath = path,
                packageName = null,
                action = ThreatAction.SYSTEM_PROTECTED,
                success = false,
                message = "Protected Android system path cannot be deleted."
            )
        }
        val useRoot = preferRoot && RuntimeAssetsManager.isRootAvailable()
        val useShizuku = preferShizuku && isShizukuGranted()
        if (!useRoot && !useShizuku) {
            return@withContext RemediationOutcome(
                targetPath = path,
                packageName = null,
                action = ThreatAction.ACTIVE,
                success = false,
                message = "No elevated privilege granted."
            )
        }
        val channel = if (useRoot) PrivilegeChannel.ROOT else PrivilegeChannel.SHIZUKU
        val res = if (useRoot) runRootCommand("rm -f ${shellQuote(path)}")
        else runShizukuCommand(context, "rm -f ${shellQuote(path)}")

        if (res.exitCode == 0) {
            RemediationOutcome(
                targetPath = path,
                packageName = null,
                action = ThreatAction.DELETED,
                success = true,
                message = "File deleted via ${channel.label}."
            )
        } else {
            RemediationOutcome(
                targetPath = path,
                packageName = null,
                action = ThreatAction.ACTIVE,
                success = false,
                message = "${channel.label} could not delete file: ${res.output.ifBlank { "access denied" }}"
            )
        }
    }

    private fun runRootCommand(command: String): ShellResult {
        val su = RuntimeAssetsManager.findSuBinary() ?: return ShellResult(127, "Root binary not found")
        return runCatching {
            val process = ProcessBuilder(su, "-c", command)
                .redirectErrorStream(true)
                .start()
            val out = StringBuilder()
            BufferedReader(InputStreamReader(process.inputStream)).use { reader ->
                var line: String?
                while (reader.readLine().also { line = it } != null) {
                    out.appendLine(line)
                }
            }
            val finished = process.waitFor(20, TimeUnit.SECONDS)
            if (!finished) {
                process.destroyForcibly()
                return ShellResult(124, "Root command timed out")
            }
            ShellResult(process.exitValue(), out.toString().trim())
        }.getOrElse { ShellResult(1, it.message ?: "Root execution error") }
    }

    private suspend fun runShizukuCommand(context: Context, command: String): ShellResult {
        if (!isShizukuGranted()) return ShellResult(1, "Shizuku permission not granted")

        val args = Shizuku.UserServiceArgs(
            ComponentName(context.packageName, PrivilegedShellService::class.java.name)
        )
            .daemon(false)
            .processNameSuffix("shell")
            .debuggable(BuildConfig.DEBUG)
            .version(BuildConfig.VERSION_CODE)

        val deferred = CompletableDeferred<IPrivilegedShellService>()
        val connection = object : ServiceConnection {
            override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
                if (service != null) {
                    deferred.complete(IPrivilegedShellService.Stub.asInterface(service))
                }
            }

            override fun onServiceDisconnected(name: ComponentName?) {
                if (!deferred.isCompleted) {
                    deferred.completeExceptionally(IllegalStateException("Shizuku service disconnected"))
                }
            }
        }

        return try {
            Shizuku.bindUserService(args, connection)
            val service = withTimeoutOrNull(8_000L) { deferred.await() }
                ?: return ShellResult(1, "Timed out connecting to Shizuku service")
            val raw = service.execCommand(command).orEmpty()
            val firstLine = raw.substringBefore('\n')
            val body = if (raw.contains('\n')) raw.substringAfter('\n') else ""
            val code = firstLine.removePrefix("EXIT:").trim().toIntOrNull() ?: 1
            ShellResult(code, body.trim())
        } catch (e: Exception) {
            ShellResult(1, e.message ?: "Shizuku execution error")
        } finally {
            runCatching { Shizuku.unbindUserService(args, connection, true) }
        }
    }

    private fun shellQuote(value: String): String =
        "'" + value.replace("'", "'\"'\"'") + "'"
}
