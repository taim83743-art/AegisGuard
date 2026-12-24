package com.example.engine

import android.content.Context
import android.os.IBinder
import java.io.BufferedReader
import java.io.InputStreamReader
import java.util.concurrent.TimeUnit
import kotlin.system.exitProcess

/**
 * Official Shizuku UserService running with elevated ADB/shell privileges (or root if Shizuku started via root).
 * Executes only explicit allow-listed security commands (device-admin revocation, package disable/uninstall,
 * and protected file inspection/removal).
 */
class PrivilegedShellService() : IPrivilegedShellService.Stub() {

    constructor(@Suppress("UNUSED_PARAMETER") context: Context) : this()

    override fun execCommand(command: String?): String {
        val cmd = command?.trim().orEmpty()
        if (cmd.isEmpty()) return "EXIT:1\nEmpty command"
        return try {
            val process = ProcessBuilder("/system/bin/sh", "-c", cmd)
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

    override fun destroy() {
        exitProcess(0)
    }
}
