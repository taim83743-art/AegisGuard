package com.example.engine

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Environment
import java.io.File

/**
 * Builds honest, scoped-storage-compliant scan plans for accessible device files
 * and installed application APKs. Counts inaccessible entries transparently.
 */
object ScanPlanner {

    fun buildPlan(
        context: Context,
        mode: ScanMode,
        customTargetDir: File? = null,
        maxFilesLimit: Int = 25000
    ): ScanPlan {
        val items = ArrayList<ScanItem>()
        val seenPaths = LinkedHashSet<String>()
        val excludedRoots = buildExcludedRoots(context)
        var totalBytes = 0L
        var fileCount = 0
        var appCount = 0
        var inaccessibleCount = 0
        var skippedReason: String? = null

        val targetDirs: List<File> = when (mode) {
            ScanMode.QUICK -> listOfNotNull(
                Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS),
                Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOCUMENTS),
                Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_PICTURES),
                RuntimeAssetsManager.getVerificationDir(context).takeIf { it.exists() }
            )
            ScanMode.FULL -> {
                val root = Environment.getExternalStorageDirectory()
                listOfNotNull(
                    root,
                    RuntimeAssetsManager.getVerificationDir(context).takeIf { it.exists() }
                )
            }
            ScanMode.APPS -> listOfNotNull(
                RuntimeAssetsManager.getVerificationDir(context).takeIf { it.exists() }
            )
            ScanMode.CUSTOM -> listOfNotNull(customTargetDir)
        }

        if (mode == ScanMode.FULL && !RuntimeAssetsManager.hasAllFilesAccess()) {
            skippedReason = "Full device storage access is not granted. Only accessible public folders and installed apps can be scanned."
        }

        val visitedDirs = HashSet<String>()
        for (dir in targetDirs) {
            val stats = collectPath(
                context = context,
                file = dir,
                items = items,
                seenPaths = seenPaths,
                visitedDirs = visitedDirs,
                excludedRoots = excludedRoots,
                maxFiles = maxFilesLimit,
                depth = 0
            )
            totalBytes += stats.bytes
            fileCount += stats.filesAdded
            inaccessibleCount += stats.inaccessible
        }

        if (mode == ScanMode.QUICK || mode == ScanMode.FULL || mode == ScanMode.APPS) {
            val appStats = collectInstalledApks(context, items, seenPaths, excludedRoots)
            totalBytes += appStats.bytes
            appCount += appStats.filesAdded
            inaccessibleCount += appStats.inaccessible
        }

        return ScanPlan(
            items = items,
            totalBytes = totalBytes,
            fileCount = fileCount,
            appCount = appCount,
            inaccessibleCount = inaccessibleCount,
            skippedReason = skippedReason
        )
    }

    fun buildSingleFilePlan(context: Context, file: File): ScanPlan {
        if (!file.exists()) {
            return ScanPlan(emptyList(), 0L, 0, 0, 1, "Target file does not exist.")
        }
        if (!file.canRead()) {
            return ScanPlan(emptyList(), 0L, 0, 0, 1, "Target file is not readable.")
        }
        if (ThreatClassifier.isSelfAppOrFile(context, null, file.absolutePath)) {
            return ScanPlan(emptyList(), 0L, 0, 0, 0, "Skipped AegisGuard application file.")
        }
        val size = file.length().coerceAtLeast(1L)
        return ScanPlan(
            items = listOf(ScanItem(file.absolutePath, size, file.lastModified())),
            totalBytes = size,
            fileCount = 1,
            appCount = 0,
            inaccessibleCount = 0
        )
    }

    private data class CollectionStats(
        val filesAdded: Int = 0,
        val bytes: Long = 0L,
        val inaccessible: Int = 0
    )

    private fun collectInstalledApks(
        context: Context,
        items: MutableList<ScanItem>,
        seenPaths: MutableSet<String>,
        excludedRoots: Set<String>
    ): CollectionStats {
        val pm = context.packageManager
        val apps = runCatching {
            pm.getInstalledApplications(PackageManager.GET_META_DATA)
        }.getOrElse {
            return CollectionStats(inaccessible = 1)
        }

        var added = 0
        var totalBytes = 0L
        var inaccessible = 0

        for (app in apps) {
            if (app.packageName == context.packageName) continue
            val label = runCatching { pm.getApplicationLabel(app).toString() }.getOrDefault(app.packageName)
            val sourcePath = app.publicSourceDir?.takeIf { it.isNotBlank() } ?: app.sourceDir
            if (sourcePath.isNullOrBlank()) {
                inaccessible++
                continue
            }
            val apkFile = File(sourcePath)
            if (!apkFile.exists() || !apkFile.canRead()) {
                inaccessible++
                continue
            }
            val abs = apkFile.absolutePath
            if (isExcluded(abs, excludedRoots) || !seenPaths.add(abs)) continue

            val size = apkFile.length().coerceAtLeast(1L)
            val isSystem = (app.flags and (ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)) != 0
            items.add(
                ScanItem(
                    path = abs,
                    sizeBytes = size,
                    modifiedAt = apkFile.lastModified(),
                    isApp = true,
                    packageName = app.packageName,
                    appLabel = label,
                    isSystemApp = isSystem
                )
            )
            added++
            totalBytes += size

            val splits = app.splitPublicSourceDirs ?: app.splitSourceDirs
            splits?.forEach { splitPath ->
                if (splitPath.isNullOrBlank()) return@forEach
                val splitFile = File(splitPath)
                if (splitFile.exists() && splitFile.canRead()) {
                    val splitAbs = splitFile.absolutePath
                    if (!isExcluded(splitAbs, excludedRoots) && seenPaths.add(splitAbs)) {
                        val splitSize = splitFile.length().coerceAtLeast(1L)
                        items.add(
                            ScanItem(
                                path = splitAbs,
                                sizeBytes = splitSize,
                                modifiedAt = splitFile.lastModified(),
                                isApp = true,
                                packageName = app.packageName,
                                appLabel = label,
                                isSystemApp = isSystem
                            )
                        )
                        totalBytes += splitSize
                    }
                }
            }
        }
        return CollectionStats(filesAdded = added, bytes = totalBytes, inaccessible = inaccessible)
    }

    private fun collectPath(
        context: Context,
        file: File,
        items: MutableList<ScanItem>,
        seenPaths: MutableSet<String>,
        visitedDirs: MutableSet<String>,
        excludedRoots: Set<String>,
        maxFiles: Int,
        depth: Int
    ): CollectionStats {
        if (items.size >= maxFiles || depth > MAX_SCAN_DEPTH) return CollectionStats()
        val exists = runCatching { file.exists() }.getOrDefault(false)
        if (!exists) return CollectionStats()
        val abs = runCatching { file.absolutePath }.getOrNull() ?: return CollectionStats(inaccessible = 1)
        if (isExcluded(abs, excludedRoots)) return CollectionStats()
        if (ThreatClassifier.isSelfAppOrFile(context, null, abs)) return CollectionStats()

        val canRead = runCatching { file.canRead() }.getOrDefault(false)
        if (!canRead) {
            return CollectionStats(inaccessible = 1)
        }

        val isDir = runCatching { file.isDirectory }.getOrDefault(false)
        if (isDir) {
            // Skip Android/data and Android/obb unless root-assisted scanning handles them
            if (abs.contains("/Android/data") || abs.contains("/Android/obb")) {
                return CollectionStats(inaccessible = 1)
            }
            val canonDir = runCatching { file.canonicalPath }.getOrDefault(abs)
            if (!visitedDirs.add(canonDir)) return CollectionStats()

            val children = runCatching { file.listFiles() }.getOrNull() ?: return CollectionStats(inaccessible = 1)
            var added = 0
            var bytes = 0L
            var inaccessible = 0
            for (child in children) {
                if (items.size >= maxFiles) break
                val childStats = collectPath(context, child, items, seenPaths, visitedDirs, excludedRoots, maxFiles, depth + 1)
                added += childStats.filesAdded
                bytes += childStats.bytes
                inaccessible += childStats.inaccessible
            }
            return CollectionStats(added, bytes, inaccessible)
        }

        if (!seenPaths.add(abs)) return CollectionStats()
        val size = runCatching { file.length().coerceAtLeast(1L) }.getOrDefault(1L)
        val mod = runCatching { file.lastModified() }.getOrDefault(0L)
        items.add(ScanItem(path = abs, sizeBytes = size, modifiedAt = mod))
        return CollectionStats(filesAdded = 1, bytes = size)
    }

    private const val MAX_SCAN_DEPTH = 24

    private fun buildExcludedRoots(context: Context): Set<String> = buildSet {
        add(RuntimeAssetsManager.getQuarantineDir(context).absolutePath)
        add(RuntimeAssetsManager.getYaraRulesDir(context).absolutePath)
        context.applicationInfo.sourceDir?.takeIf { it.isNotBlank() }?.let { add(it) }
        context.applicationInfo.publicSourceDir?.takeIf { it.isNotBlank() }?.let { add(it) }
        context.applicationInfo.splitSourceDirs?.forEach { if (!it.isNullOrBlank()) add(it) }
        context.applicationInfo.splitPublicSourceDirs?.forEach { if (!it.isNullOrBlank()) add(it) }
        HoneypotManager.getDecoyDirectories(context).forEach { add(it.absolutePath) }
    }

    private fun isExcluded(path: String, excludedRoots: Set<String>): Boolean =
        excludedRoots.any { root -> path == root || path.startsWith("$root/") }
}
