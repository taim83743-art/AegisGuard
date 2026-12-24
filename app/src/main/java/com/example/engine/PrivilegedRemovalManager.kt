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
import java.io.File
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
 * Manages safe, allow-listed Shizuku & Root remediation for malicious apps that abuse Device Admin
 * or appear as system-installed apps. Never remounts /system, never runs recursive rm -rf,
 * and strictly protects critical Android OS packages.
 */
object PrivilegedRemovalManager {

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
        return pkg == context.packageName ||
            pkg in PrivilegedShellService.CRITICAL_PACKAGES ||
            !PrivilegedShellService.PACKAGE_REGEX.matches(pkg)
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
        val safePkg = packageName.trim()
        if (isCriticalSystemPackage(context, safePkg)) {
            return@withContext PrivilegedRemovalStatus(
                channel = PrivilegeChannel.STANDARD,
                success = false,
                deviceAdminRemoved = false,
                message = "Refused: $safePkg is invalid or a critical Android OS component."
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
        val logs = mutableListOf<String>()
        var adminRemoved = false

        // 1. Deactivate any active Device Admin held by the malicious app
        val admins = getActiveAdminComponents(context, safePkg)
        for (component in admins) {
            if (!PrivilegedShellService.COMPONENT_REGEX.matches(component)) continue
            val res = if (useRoot) {
                runRootArgs(listOf("dpm", "remove-active-admin", component))
            } else {
                callShizuku(context) { it.removeActiveAdmin(component) }
            }
            if (res.exitCode == 0) {
                adminRemoved = true
                logs.add("Deactivated Device Admin ($component).")
            } else {
                logs.add("Device Admin notice: ${res.output.ifBlank { "exit ${res.exitCode}" }}")
            }
        }

        val systemApp = isSystemApp(context, safePkg)

        // 2. Immediately freeze the malicious app (force-stop + pm suspend for user 0)
        if (useRoot) {
            runRootArgs(listOf("am", "force-stop", safePkg))
            val suspendRes = runRootArgs(listOf("pm", "suspend", "--user", "0", safePkg))
            if (suspendRes.exitCode == 0) logs.add("Froze app process and suspended execution.")
        } else {
            callShizuku(context) { it.forceStopPackage(safePkg) }
            val suspendRes = callShizuku(context) { it.suspendPackageForUser(safePkg) }
            if (suspendRes.exitCode == 0) logs.add("Froze app process and suspended execution.")
        }

        // 3. Uninstall for active user using official Android PackageManager command
        val uninstallRes = if (useRoot) {
            runRootArgs(listOf("pm", "uninstall", "--user", "0", safePkg))
        } else {
            callShizuku(context) { it.uninstallPackageForUser(safePkg) }
        }

        if (uninstallRes.exitCode == 0 && uninstallRes.output.contains("Success", ignoreCase = true)) {
            val msg = if (systemApp) {
                logs.add("Removed system-installed app for your user profile via ${channel.label}. It can no longer run or launch.")
                logs.joinToString(" ")
            } else {
                logs.add("Uninstalled $safePkg via ${channel.label}.")
                logs.joinToString(" ")
            }
            return@withContext PrivilegedRemovalStatus(
                channel = channel,
                success = true,
                deviceAdminRemoved = adminRemoved,
                message = msg
            )
        }

        // 4. Safe fallback for immutable system apps: disable completely for user 0
        if (systemApp) {
            val disableRes = if (useRoot) {
                runRootArgs(listOf("pm", "disable-user", "--user", "0", safePkg))
            } else {
                callShizuku(context) { it.disablePackageForUser(safePkg) }
            }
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

    suspend fun deleteFilePrivileged(
        context: Context,
        path: String,
        preferRoot: Boolean,
        preferShizuku: Boolean
    ): RemediationOutcome = withContext(Dispatchers.IO) {
        val canonical = runCatching { File(path).canonicalPath }.getOrNull() ?: path
        if (ThreatClassifier.isSystemProtectedPath(canonical)) {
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
        val res = if (useRoot) {
            runRootArgs(listOf("rm", "-f", "--", canonical))
        } else {
            callShizuku(context) { it.deleteFileAtPath(canonical) }
        }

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

    private fun runRootArgs(args: List<String>): ShellResult {
        val su = RuntimeAssetsManager.findSuBinary() ?: return ShellResult(127, "Root binary not found")
        // Build safe single-quoted invocation strictly from validated fixed args
        val quoted = args.joinToString(" ") { arg ->
            "'" + arg.replace("'", "'\"'\"'") + "'"
        }
        return runCatching {
            val process = ProcessBuilder(su, "-c", quoted)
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

    private suspend fun callShizuku(
        context: Context,
        action: (IPrivilegedShellService) -> String?
    ): ShellResult {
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
            val raw = action(service).orEmpty()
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
}
