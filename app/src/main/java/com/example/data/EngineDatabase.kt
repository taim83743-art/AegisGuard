package com.example.data

import android.content.Context
import androidx.room.Dao
import androidx.room.Database
import androidx.room.Entity
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.PrimaryKey
import androidx.room.Query
import androidx.room.Room
import androidx.room.RoomDatabase
import kotlinx.coroutines.flow.Flow

@Entity(tableName = "scan_history")
data class ScanHistoryEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val startedAtMs: Long,
    val completedAtMs: Long,
    val mode: String,
    val status: String,
    val filesScanned: Int,
    val appsScanned: Int,
    val inaccessibleCount: Int,
    val totalBytesScanned: Long,
    val threatsFoundCount: Int,
    val dbVersionSummary: String,
    val exitCode: Int,
    val errorMessage: String?
)

@Entity(tableName = "threats")
data class ThreatEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val scanId: Long,
    val filePath: String,
    val packageName: String?,
    val appLabel: String?,
    val signature: String,
    val displayTitle: String,
    val category: String,
    val severity: String,
    val severityRank: Int,
    val detectionReason: String,
    val sizeBytes: Long,
    val detectedAtMs: Long,
    val actionTaken: String,
    val isSystemProtected: Boolean
)

@Entity(tableName = "quarantine_items")
data class QuarantineEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val originalPath: String,
    val quarantinePath: String,
    val fileName: String,
    val signature: String,
    val displayTitle: String,
    val category: String,
    val severity: String,
    val sizeBytes: Long,
    val quarantinedAtMs: Long
)

/**
 * Caches files/APKs already verified clean by the real native scanner engine
 * against a specific signature database version so unchanged files skip redundant re-scans.
 */
@Entity(tableName = "clean_file_cache")
data class CleanFileCacheEntity(
    @PrimaryKey val path: String,
    val sizeBytes: Long,
    val lastModifiedMs: Long,
    val dbVersionSummary: String,
    val verifiedAtMs: Long
)

@Entity(tableName = "honeypot_incidents")
data class HoneypotIncidentEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val timestampMs: Long,
    val canaryPath: String,
    val eventType: String,
    val detail: String,
    val repaired: Boolean,
    val scanTriggered: Boolean
)

@Dao
interface AntivirusDao {
    @Query("SELECT * FROM scan_history ORDER BY completedAtMs DESC LIMIT 100")
    fun observeHistory(): Flow<List<ScanHistoryEntity>>

    @Query("SELECT * FROM scan_history ORDER BY completedAtMs DESC LIMIT 1")
    fun observeLatestScan(): Flow<ScanHistoryEntity?>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertScan(scan: ScanHistoryEntity): Long

    @Query("DELETE FROM scan_history")
    suspend fun clearHistory()

    @Query("SELECT * FROM threats WHERE actionTaken IN ('ACTIVE', 'UNINSTALL_REQUESTED', 'SYSTEM_PROTECTED') ORDER BY severityRank DESC, detectedAtMs DESC")
    fun observeActiveThreats(): Flow<List<ThreatEntity>>

    @Query("SELECT * FROM threats WHERE actionTaken IN ('ACTIVE', 'UNINSTALL_REQUESTED', 'SYSTEM_PROTECTED')")
    suspend fun getAllActiveThreats(): List<ThreatEntity>

    @Query("DELETE FROM threats WHERE id = :id")
    suspend fun deleteThreatById(id: Long)

    @Query("SELECT * FROM threats WHERE actionTaken = 'IGNORED' ORDER BY detectedAtMs DESC")
    fun observeIgnoredThreats(): Flow<List<ThreatEntity>>

    @Query("SELECT * FROM threats WHERE scanId = :scanId ORDER BY severityRank DESC")
    suspend fun getThreatsForScan(scanId: Long): List<ThreatEntity>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertThreats(threats: List<ThreatEntity>)

    @Query("UPDATE threats SET actionTaken = :action WHERE id = :id")
    suspend fun updateThreatAction(id: Long, action: String)

    @Query("DELETE FROM threats WHERE filePath = :path AND actionTaken = 'ACTIVE'")
    suspend fun deleteActiveThreatByPath(path: String)

    @Query("SELECT filePath FROM threats WHERE actionTaken = 'IGNORED'")
    suspend fun getIgnoredPaths(): List<String>

    @Query("SELECT * FROM threats WHERE actionTaken = 'UNINSTALL_REQUESTED'")
    suspend fun getPendingUninstallThreats(): List<ThreatEntity>

    @Query("SELECT * FROM quarantine_items ORDER BY quarantinedAtMs DESC")
    fun observeQuarantine(): Flow<List<QuarantineEntity>>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertQuarantine(item: QuarantineEntity): Long

    @Query("DELETE FROM quarantine_items WHERE id = :id")
    suspend fun deleteQuarantineById(id: Long)

    // Clean-file verification cache for faster repeat scans
    @Query("SELECT * FROM clean_file_cache WHERE dbVersionSummary = :dbVersion")
    suspend fun getCleanCacheForDb(dbVersion: String): List<CleanFileCacheEntity>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertCleanCache(entries: List<CleanFileCacheEntity>)

    @Query("DELETE FROM clean_file_cache")
    suspend fun clearCleanCache()

    @Query("SELECT COUNT(*) FROM clean_file_cache")
    fun observeCleanCacheCount(): Flow<Int>

    // Honeypot (Ransomware Canary) incident log
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertHoneypotIncident(incident: HoneypotIncidentEntity): Long

    @Query("SELECT * FROM honeypot_incidents ORDER BY timestampMs DESC LIMIT 50")
    fun observeHoneypotIncidents(): Flow<List<HoneypotIncidentEntity>>

    @Query("DELETE FROM honeypot_incidents")
    suspend fun clearHoneypotIncidents()
}

@Database(
    entities = [
        ScanHistoryEntity::class,
        ThreatEntity::class,
        QuarantineEntity::class,
        CleanFileCacheEntity::class,
        HoneypotIncidentEntity::class
    ],
    version = 3,
    exportSchema = false
)
abstract class EngineDatabase : RoomDatabase() {
    abstract fun dao(): AntivirusDao

    companion object {
        @Volatile
        private var INSTANCE: EngineDatabase? = null

        fun getInstance(context: Context): EngineDatabase {
            return INSTANCE ?: synchronized(this) {
                INSTANCE ?: Room.databaseBuilder(
                    context.applicationContext,
                    EngineDatabase::class.java,
                    "aegisguard_local.db"
                )
                    .fallbackToDestructiveMigration(true)
                    .build()
                    .also { INSTANCE = it }
            }
        }
    }
}
