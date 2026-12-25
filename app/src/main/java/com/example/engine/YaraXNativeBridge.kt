package com.example.engine

import android.os.Build
import java.io.File

/**
 * Native JNI bridge to the official VirusTotal YARA-X v1.25.0 engine (`libaegis_yarax.so`),
 * compiled directly from official YARA-X source code for Android (`arm64-v8a` and `x86_64`)
 * using Wasmtime's portable Pulley VM (16 KB ELF page-aligned).
 *
 * YARA-X is the sole scanning engine in AegisGuard. By default, no rules are loaded and
 * nothing is detected until at least one valid `.yar` or `.yara` rules file is stored inside
 * `files/customrules/` (default `files/customrules/custom_rules.yar`).
 */
object YaraXNativeBridge {

    data class NativeYaraMatch(
        val ruleName: String,
        val description: String,
        val tags: List<String>
    )

    @Volatile
    private var loaded: Boolean = false

    @Volatile
    private var attempted: Boolean = false

    @Volatile
    private var loadedSourceKey: String? = null

    @Volatile
    private var loadedSourceStamp: Long = -1L

    @Volatile
    private var loadedRuleCount: Int = 0

    @Volatile
    private var lastCompileError: String? = null

    fun getLastCompileError(): String? = lastCompileError

    fun isNativeAvailable(): Boolean {
        if (!attempted) {
            synchronized(this) {
                if (!attempted) {
                    attempted = true
                    loaded = try {
                        System.loadLibrary("aegis_yarax")
                        true
                    } catch (_: UnsatisfiedLinkError) {
                        false
                    } catch (_: SecurityException) {
                        false
                    }
                }
            }
        }
        return loaded
    }

    fun getNativeVersion(): String? {
        if (!isNativeAvailable()) return null
        return runCatching { nativeGetVersion() }.getOrNull()
    }

    fun getLoadedRuleCount(): Int = loadedRuleCount

    fun getRuntimeLabel(): String {
        val abi = Build.SUPPORTED_ABIS.firstOrNull() ?: "native"
        return if (isNativeAvailable()) {
            val ver = getNativeVersion() ?: "1.25.0"
            "VirusTotal YARA-X v$ver ($abi)"
        } else {
            "VirusTotal YARA-X v1.25.0 (Unavailable on $abi)"
        }
    }

    fun clearLoadedRules() {
        synchronized(this) {
            loadedSourceKey = null
            loadedSourceStamp = -1L
            loadedRuleCount = 0
            if (isNativeAvailable()) {
                runCatching { nativeClearRules() }
            }
        }
    }

    /**
     * Scans [rulesDir] (`files/customrules/`) for all `.yar` and `.yara` files and ensures they
     * are compiled and loaded into native YARA-X memory, reusing [yarcCacheFile] (`compiled.yarc`)
     * directly on subsequent launches whenever it is up to date.
     */
    fun ensureDirectoryRulesLoaded(rulesDir: File, yarcCacheFile: File): Int {
        if (!isNativeAvailable()) {
            clearLoadedRules()
            return -1
        }
        val ruleFiles = RuntimeAssetsManager.getAllRuleFiles(rulesDir)
        if (ruleFiles.isEmpty()) {
            clearLoadedRules()
            return -1
        }
        val stamp = computeDirectoryStamp(ruleFiles)
        val key = rulesDir.absolutePath
        if (loadedSourceKey == key && loadedSourceStamp == stamp && loadedRuleCount > 0) {
            return loadedRuleCount
        }
        return synchronized(this) {
            if (loadedSourceKey == key && loadedSourceStamp == stamp && loadedRuleCount > 0) {
                loadedRuleCount
            } else {
                val newestSourceMod = ruleFiles.maxOf { it.lastModified() }
                val cacheValid = yarcCacheFile.isFile &&
                    yarcCacheFile.length() > 0L &&
                    yarcCacheFile.lastModified() >= newestSourceMod
                if (cacheValid) {
                    val cachedCount = runCatching { nativeLoadRulesFile(yarcCacheFile.absolutePath) }.getOrDefault(-1)
                    if (cachedCount > 0) {
                        loadedSourceKey = key
                        loadedSourceStamp = stamp
                        loadedRuleCount = cachedCount
                        return@synchronized cachedCount
                    }
                }
                val compiledCount = try {
                    if (ruleFiles.size == 1) {
                        val result = nativeCompileYarFileToYarc(ruleFiles[0].absolutePath, yarcCacheFile.absolutePath)
                        if (result.startsWith("OK:")) {
                            lastCompileError = null
                            parseOkRuleCount(result)
                        } else {
                            lastCompileError = result.removePrefix("ERR:").ifBlank { "YARA-X compilation failed." }
                            -1
                        }
                    } else {
                        val combinedSource = buildCombinedRulesSource(ruleFiles)
                        val result = nativeCompileRulesToFile(combinedSource, yarcCacheFile.absolutePath)
                        if (result.startsWith("OK:")) {
                            lastCompileError = null
                            parseOkRuleCount(result)
                        } else {
                            lastCompileError = result.removePrefix("ERR:").ifBlank { "YARA-X compilation failed." }
                            -1
                        }
                    }
                } catch (t: Throwable) {
                    lastCompileError = t.message ?: t.javaClass.simpleName
                    -1
                }
                if (compiledCount > 0) {
                    loadedSourceKey = key
                    loadedSourceStamp = stamp
                    loadedRuleCount = compiledCount
                }
                compiledCount
            }
        }
    }

    /**
     * Ensures the `.yar` / `.yara` rules file (or its parent `customrules/` directory) is compiled
     * and loaded into native YARA-X memory. Returns the compiled rule count, or -1 if missing/unavailable.
     */
    fun ensureRulesLoaded(yarFile: File, yarcCacheFile: File): Int {
        val parentDir = yarFile.parentFile
        if (parentDir != null && parentDir.isDirectory && RuntimeAssetsManager.getAllRuleFiles(parentDir).isNotEmpty()) {
            return ensureDirectoryRulesLoaded(parentDir, yarcCacheFile)
        }
        if (!isNativeAvailable() || !yarFile.isFile || yarFile.length() == 0L) {
            clearLoadedRules()
            return -1
        }
        val stamp = (yarFile.lastModified() * 31L) xor yarFile.length()
        if (loadedSourceKey == yarFile.absolutePath && loadedSourceStamp == stamp && loadedRuleCount > 0) {
            return loadedRuleCount
        }
        return synchronized(this) {
            if (loadedSourceKey == yarFile.absolutePath && loadedSourceStamp == stamp && loadedRuleCount > 0) {
                loadedRuleCount
            } else {
                val cacheValid = yarcCacheFile.isFile &&
                    yarcCacheFile.length() > 0L &&
                    yarcCacheFile.lastModified() >= yarFile.lastModified()
                if (cacheValid) {
                    val cachedCount = runCatching { nativeLoadRulesFile(yarcCacheFile.absolutePath) }.getOrDefault(-1)
                    if (cachedCount > 0) {
                        loadedSourceKey = yarFile.absolutePath
                        loadedSourceStamp = stamp
                        loadedRuleCount = cachedCount
                        return@synchronized cachedCount
                    }
                }
                val compiled = compileYarFile(yarFile, yarcCacheFile)
                compiled.getOrElse { -1 }
            }
        }
    }

    /**
     * Validates and compiles an on-disk `.yar` / `.yara` rules file directly via VirusTotal YARA-X
     * (`nativeCompileYarFileToYarc`) into [outYarcFile] and activates the compiled rules on success.
     */
    fun compileYarFile(yarFile: File, outYarcFile: File): Result<Int> {
        if (!isNativeAvailable()) {
            return Result.failure(UnsupportedOperationException("Native YARA-X library is not loaded on this device ABI."))
        }
        if (!yarFile.isFile || yarFile.length() == 0L) {
            return Result.failure(IllegalArgumentException("Rules file does not exist or is empty."))
        }
        return runCatching {
            val result = nativeCompileYarFileToYarc(yarFile.absolutePath, outYarcFile.absolutePath)
            if (result.startsWith("OK:")) {
                val count = result.removePrefix("OK:").toIntOrNull() ?: 0
                if (count <= 0) {
                    throw IllegalStateException("No valid YARA-X rules found in file.")
                }
                val dir = outYarcFile.parentFile
                if (dir != null) {
                    val all = RuntimeAssetsManager.getAllRuleFiles(dir)
                    loadedSourceKey = dir.absolutePath
                    loadedSourceStamp = if (all.isNotEmpty()) computeDirectoryStamp(all) else ((yarFile.lastModified() * 31L) xor yarFile.length())
                } else {
                    loadedSourceKey = yarFile.absolutePath
                    loadedSourceStamp = (yarFile.lastModified() * 31L) xor yarFile.length()
                }
                loadedRuleCount = count
                count
            } else {
                throw IllegalStateException(result.removePrefix("ERR:").ifBlank { "YARA-X compilation failed." })
            }
        }
    }

    fun scanFile(yarFile: File, yarcCacheFile: File, targetFilePath: String): List<NativeYaraMatch> {
        if (ensureRulesLoaded(yarFile, yarcCacheFile) <= 0) return emptyList()
        val raw = runCatching { nativeScanFile(targetFilePath) }.getOrDefault(emptyArray())
        return parseRawMatches(raw)
    }

    fun scanBytes(yarFile: File, yarcCacheFile: File, data: ByteArray): List<NativeYaraMatch> {
        if (data.isEmpty() || ensureRulesLoaded(yarFile, yarcCacheFile) <= 0) return emptyList()
        val raw = runCatching { nativeScanBytes(data) }.getOrDefault(emptyArray())
        return parseRawMatches(raw)
    }

    private fun computeDirectoryStamp(files: List<File>): Long {
        var acc = 17L
        for (f in files) {
            acc = acc * 31L + f.name.hashCode()
            acc = acc * 31L + f.length()
            acc = acc * 31L + f.lastModified()
        }
        return acc
    }

    private fun parseOkRuleCount(result: String): Int {
        if (!result.startsWith("OK:")) return -1
        return result.removePrefix("OK:").toIntOrNull()?.takeIf { it > 0 } ?: -1
    }

    private fun buildCombinedRulesSource(files: List<File>): String {
        val sb = StringBuilder()
        for (file in files) {
            sb.append("// === FILE: ").append(file.name).append(" ===\n")
            sb.append(file.readText(Charsets.UTF_8)).append("\n\n")
        }
        return sb.toString()
    }

    private fun parseRawMatches(raw: Array<String>): List<NativeYaraMatch> {
        if (raw.isEmpty()) return emptyList()
        return raw.mapNotNull { entry ->
            val parts = entry.split("||")
            val name = parts.getOrNull(0)?.trim().orEmpty()
            if (name.isEmpty()) return@mapNotNull null
            val desc = parts.getOrNull(1)?.trim().orEmpty()
                .ifBlank { "Matched VirusTotal YARA-X rule $name" }
            val tags = parts.getOrNull(2)?.split(',')?.map { it.trim() }?.filter { it.isNotEmpty() }.orEmpty()
            NativeYaraMatch(name, desc, tags)
        }
    }

    @JvmStatic
    private external fun nativeGetVersion(): String

    @JvmStatic
    private external fun nativeClearRules()

    @JvmStatic
    private external fun nativeLoadRulesFile(yarcPath: String): Int

    @JvmStatic
    private external fun nativeCompileRulesToFile(sourceText: String, outYarcPath: String): String

    @JvmStatic
    private external fun nativeCompileYarFileToYarc(yarPath: String, outYarcPath: String): String

    @JvmStatic
    private external fun nativeScanFile(targetPath: String): Array<String>

    @JvmStatic
    private external fun nativeScanBytes(data: ByteArray): Array<String>
}
