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

        for (dir in targetDirs) {
            val stats = collectPath(
                file = dir,
                items = items,
                seenPaths = seenPaths,
                excludedRoots = excludedRoots,
                maxFiles = maxFilesLimit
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
        file: File,
        items: MutableList<ScanItem>,
        seenPaths: MutableSet<String>,
        excludedRoots: Set<String>,
        maxFiles: Int
    ): CollectionStats {
        if (items.size >= maxFiles) return CollectionStats()
        if (!file.exists()) return CollectionStats()
        val abs = file.absolutePath
        if (isExcluded(abs, excludedRoots)) return CollectionStats()

        if (!file.canRead()) {
            return CollectionStats(inaccessible = 1)
        }

        if (file.isDirectory) {
            // Skip Android/data and Android/obb unless root-assisted scanning handles them
            if (abs.contains("/Android/data") || abs.contains("/Android/obb")) {
                return CollectionStats(inaccessible = 1)
            }
            val children = file.listFiles() ?: return CollectionStats(inaccessible = 1)
            var added = 0
            var bytes = 0L
            var inaccessible = 0
            for (child in children) {
                if (items.size >= maxFiles) break
                val childStats = collectPath(child, items, seenPaths, excludedRoots, maxFiles)
                added += childStats.filesAdded
                bytes += childStats.bytes
                inaccessible += childStats.inaccessible
            }
            return CollectionStats(added, bytes, inaccessible)
        }

        if (!seenPaths.add(abs)) return CollectionStats()
        val size = file.length().coerceAtLeast(1L)
        items.add(ScanItem(path = abs, sizeBytes = size, modifiedAt = file.lastModified()))
        return CollectionStats(filesAdded = 1, bytes = size)
    }

    private fun buildExcludedRoots(context: Context): Set<String> = buildSet {
        add(RuntimeAssetsManager.getQuarantineDir(context).absolutePath)
        add(RuntimeAssetsManager.getYaraRulesDir(context).absolutePath)
        HoneypotManager.getDecoyDirectories(context).forEach { add(it.absolutePath) }
    }

    private fun isExcluded(path: String, excludedRoots: Set<String>): Boolean =
        excludedRoots.any { root -> path == root || path.startsWith("$root/") }
}
