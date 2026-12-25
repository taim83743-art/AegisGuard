package com.example.engine

enum class ScanMode(val label: String, val subtitle: String) {
    QUICK("Quick Scan", "Downloads, documents, recent files & apps"),
    FULL("Full Scan", "All accessible storage directories & installed apps"),
    APPS("Apps Scan", "Installed application packages and split APKs"),
    CUSTOM("Custom Folder", "Scan a specific folder you select")
}

enum class ThreatCategory(val label: String) {
    TROJAN("Trojan"),
    SPYWARE("Spyware"),
    RANSOMWARE("Ransomware"),
    ADWARE("Adware"),
    PUA("Potentially Unwanted App"),
    TEST_SAMPLE("Test Sample"),
    MALWARE("Malware")
}

enum class ThreatSeverity(val label: String, val rank: Int) {
    CRITICAL("Critical", 4),
    HIGH("High", 3),
    MEDIUM("Medium", 2),
    LOW("Low", 1),
    INFO("Info", 0)
}

enum class ThreatAction(val label: String) {
    ACTIVE("Action Needed"),
    QUARANTINED("Quarantined"),
    DELETED("Deleted"),
    UNINSTALL_REQUESTED("Uninstall Pending"),
    REMOVED("Removed"),
    IGNORED("Ignored"),
    SYSTEM_PROTECTED("System Protected")
}

data class DatabaseComponentInfo(
    val id: String,
    val displayName: String,
    val fileName: String,
    val installed: Boolean,
    val version: Int?,
    val signatureCount: Long?,
    val buildDate: String?,
    val sizeBytes: Long,
    val md5Prefix: String?,
    val functionalityLevel: Int?
)

data class DatabaseStatus(
    val isReady: Boolean,
    val components: List<DatabaseComponentInfo>,
    val customRuleFiles: Int,
    val totalSignatures: Long,
    val totalSizeBytes: Long,
    val versionSummary: String,
    val lastModifiedAt: Long
)

data class ScanItem(
    val path: String,
    val sizeBytes: Long,
    val modifiedAt: Long,
    val isApp: Boolean = false,
    val packageName: String? = null,
    val appLabel: String? = null,
    val isSystemApp: Boolean = false,
    val contentUri: String? = null
)

data class ScanPlan(
    val items: List<ScanItem>,
    val totalBytes: Long,
    val fileCount: Int,
    val appCount: Int,
    val inaccessibleCount: Int,
    val skippedReason: String? = null
)

data class DetectedThreat(
    val filePath: String,
    val signature: String,
    val displayTitle: String,
    val category: ThreatCategory,
    val severity: ThreatSeverity,
    val detectionReason: String,
    val sizeBytes: Long,
    val packageName: String? = null,
    val appLabel: String? = null,
    val isSystemProtected: Boolean = false
)

sealed interface ScanProgressState {
    data object Idle : ScanProgressState
    data class Preparing(val mode: ScanMode, val message: String) : ScanProgressState
    data class Scanning(
        val mode: ScanMode,
        val scannedFiles: Int,
        val totalFiles: Int,
        val appsScanned: Int,
        val totalApps: Int,
        val inaccessibleCount: Int,
        val scannedBytes: Long,
        val totalBytes: Long,
        val currentPath: String,
        val threatsFound: Int,
        val startedAtMs: Long,
        val phaseLabel: String
    ) : ScanProgressState
}

data class ScanExecutionResult(
    val mode: ScanMode,
    val exitCode: Int,
    val startedAtMs: Long,
    val completedAtMs: Long,
    val filesScanned: Int,
    val appsScanned: Int,
    val inaccessibleCount: Int,
    val cachedCleanCount: Int = 0,
    val totalBytesScanned: Long,
    val threats: List<DetectedThreat>,
    val status: ScanOutcome,
    val dbVersionSummary: String,
    val errorMessage: String? = null
)

enum class ScanOutcome(val label: String) {
    CLEAN("Clean"),
    THREATS_FOUND("Threats Found"),
    PARTIAL("Partial Scan"),
    CANCELLED("Cancelled"),
    ERROR("Scan Error")
}

sealed interface DbUpdateProgress {
    data object Idle : DbUpdateProgress
    data class Checking(val componentName: String) : DbUpdateProgress
    data class Downloading(
        val componentName: String,
        val bytesDownloaded: Long,
        val totalBytes: Long,
        val percent: Int
    ) : DbUpdateProgress
    data class Verifying(val componentName: String) : DbUpdateProgress
}

data class DbUpdateResult(
    val success: Boolean,
    val updated: Boolean,
    val upToDate: Boolean,
    val summary: String,
    val changedComponents: List<String> = emptyList(),
    val errorDetail: String? = null
)

data class EngineDiagnostics(
    val isAbiSupported: Boolean,
    val supportedAbis: String,
    val scannerBinaryPresent: Boolean,
    val scannerBinaryExecutable: Boolean,
    val updaterBinaryPresent: Boolean,
    val certsPresent: Boolean,
    val databaseReady: Boolean,
    val rootAvailable: Boolean,
    val shizukuRunning: Boolean,
    val shizukuGranted: Boolean,
    val ignoringBatteryOptimizations: Boolean,
    val canDrawOverlays: Boolean,
    val hasAllFilesAccess: Boolean,
    val nativeLibDir: String,
    val compatibilityNote: String
)

data class RemediationOutcome(
    val targetPath: String,
    val packageName: String?,
    val action: ThreatAction,
    val success: Boolean,
    val message: String
)
