package com.example.engine

import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.util.concurrent.TimeUnit
import kotlin.system.exitProcess

/**
 * Hardened Shizuku UserService that executes only fixed, strictly validated Android
 * package-management and user-file cleanup commands directly (never invokes /system/bin/sh -c,
 * never remounts /system, and never executes arbitrary shell strings or recursive deletions).
 */
class PrivilegedShellService() : IPrivilegedShellService.Stub() {

    constructor(@Suppress("UNUSED_PARAMETER") context: android.content.Context) : this()

    override fun removeActiveAdmin(component: String?): String {
        val clean = component?.trim().orEmpty()
        if (!COMPONENT_REGEX.matches(clean)) return "EXIT:2\nInvalid component identifier"
        val pkg = clean.substringBefore('/')
        if (pkg in CRITICAL_PACKAGES) return "EXIT:3\nRefused: protected OS component"
        return runDirect(listOf("dpm", "remove-active-admin", clean))
    }

    override fun forceStopPackage(packageName: String?): String {
        val clean = packageName?.trim().orEmpty()
        if (!isAllowedPackage(clean)) return "EXIT:2\nInvalid or protected package name"
        return runDirect(listOf("am", "force-stop", clean))
    }

    override fun suspendPackageForUser(packageName: String?): String {
        val clean = packageName?.trim().orEmpty()
        if (!isAllowedPackage(clean)) return "EXIT:2\nInvalid or protected package name"
        return runDirect(listOf("pm", "suspend", "--user", "0", clean))
    }

    override fun uninstallPackageForUser(packageName: String?): String {
        val clean = packageName?.trim().orEmpty()
        if (!isAllowedPackage(clean)) return "EXIT:2\nInvalid or protected package name"
        return runDirect(listOf("pm", "uninstall", "--user", "0", clean))
    }

    override fun disablePackageForUser(packageName: String?): String {
        val clean = packageName?.trim().orEmpty()
        if (!isAllowedPackage(clean)) return "EXIT:2\nInvalid or protected package name"
        return runDirect(listOf("pm", "disable-user", "--user", "0", clean))
    }

    override fun deleteFileAtPath(absolutePath: String?): String {
        val raw = absolutePath?.trim().orEmpty()
        if (raw.isEmpty() || !raw.startsWith("/")) return "EXIT:2\nInvalid file path"
        val canonical = runCatching { File(raw).canonicalPath }.getOrNull() ?: return "EXIT:2\nInvalid file path"
        if (ThreatClassifier.isSystemProtectedPath(canonical)) {
            return "EXIT:3\nRefused: protected Android system path"
        }
        return runDirect(listOf("rm", "-f", "--", canonical))
    }

    override fun destroy() {
        exitProcess(0)
    }

    private fun isAllowedPackage(pkg: String): Boolean {
        return PACKAGE_REGEX.matches(pkg) && pkg !in CRITICAL_PACKAGES
    }

    private fun runDirect(args: List<String>): String {
        return try {
            val process = ProcessBuilder(args)
                .redirectErrorStream(true)
                .start()
            val output = StringBuilder()
            BufferedReader(InputStreamReader(process.inputStream)).use { reader ->
                var line: String?
                while (reader.readLine().also { line = it } != null) {
                    output.appendLine(line)
                }
            }
            val finished = process.waitFor(20, TimeUnit.SECONDS)
            if (!finished) {
                process.destroyForcibly()
                return "EXIT:124\nCommand timed out"
            }
            "EXIT:${process.exitValue()}\n${output.toString().trim()}"
        } catch (e: Exception) {
            "EXIT:1\n${e.message ?: e.javaClass.simpleName}"
        }
    }

    companion object {
        val PACKAGE_REGEX = Regex("^[a-zA-Z][a-zA-Z0-9_]*(\\.[a-zA-Z][a-zA-Z0-9_]*)+$")
        val COMPONENT_REGEX = Regex("^[a-zA-Z][a-zA-Z0-9_]*(\\.[a-zA-Z][a-zA-Z0-9_]*)+/[a-zA-Z0-9_.$]+$")
        val CRITICAL_PACKAGES = setOf(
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
    }
}
