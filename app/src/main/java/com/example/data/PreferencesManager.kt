package com.example.data

import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.longPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map

private val Context.aegisDataStore: DataStore<Preferences> by preferencesDataStore(name = "aegis_settings")

enum class ThemeMode(val label: String) {
    SYSTEM("System"),
    DARK("Dark"),
    LIGHT("Light")
}

data class ProtectionSettings(
    val autoUpdateEnabled: Boolean = true,
    val wifiOnlyUpdate: Boolean = true,
    val scanArchives: Boolean = true,
    val detectPua: Boolean = true,
    val scanApksOnInstall: Boolean = true,
    val backgroundMonitorEnabled: Boolean = true,
    val inFlightDownloadGuardEnabled: Boolean = true,
    val honeypotEnabled: Boolean = true,
    val overlayAlertsEnabled: Boolean = true,
    val fastScanEnabled: Boolean = true,
    val useShizukuIfAvailable: Boolean = true,
    val useRootIfAvailable: Boolean = false,
    val dynamicWallpaperColors: Boolean = true,
    val themeMode: ThemeMode = ThemeMode.SYSTEM,
    val lastUpdateCheckAtMs: Long = 0L,
    val lastSuccessfulUpdateAtMs: Long = 0L,
    val lastUpdateError: String? = null
)

class PreferencesManager(private val context: Context) {
    private object Keys {
        val AUTO_UPDATE = booleanPreferencesKey("auto_update_enabled")
        val WIFI_ONLY = booleanPreferencesKey("wifi_only_update")
        val SCAN_ARCHIVES = booleanPreferencesKey("scan_archives")
        val DETECT_PUA = booleanPreferencesKey("detect_pua")
        val SCAN_ON_INSTALL = booleanPreferencesKey("scan_apks_on_install")
        val BACKGROUND_MONITOR = booleanPreferencesKey("background_monitor_enabled")
        val IN_FLIGHT_GUARD = booleanPreferencesKey("in_flight_download_guard_enabled")
        val HONEYPOT_ENABLED = booleanPreferencesKey("honeypot_enabled")
        val OVERLAY_ALERTS = booleanPreferencesKey("overlay_alerts_enabled")
        val FAST_SCAN = booleanPreferencesKey("fast_scan_enabled")
        val USE_SHIZUKU = booleanPreferencesKey("use_shizuku_if_available")
        val USE_ROOT = booleanPreferencesKey("use_root_if_available")
        val DYNAMIC_WALLPAPER = booleanPreferencesKey("dynamic_wallpaper_colors")
        val THEME_MODE = stringPreferencesKey("theme_mode")
        val LAST_CHECK_AT = longPreferencesKey("last_update_check_at")
        val LAST_SUCCESS_AT = longPreferencesKey("last_successful_update_at")
        val LAST_UPDATE_ERROR = stringPreferencesKey("last_update_error")
    }

    val settingsFlow: Flow<ProtectionSettings> = context.aegisDataStore.data.map { prefs ->
        val themeName = prefs[Keys.THEME_MODE] ?: ThemeMode.SYSTEM.name
        val theme = runCatching { ThemeMode.valueOf(themeName) }.getOrDefault(ThemeMode.SYSTEM)
        ProtectionSettings(
            autoUpdateEnabled = prefs[Keys.AUTO_UPDATE] ?: true,
            wifiOnlyUpdate = prefs[Keys.WIFI_ONLY] ?: true,
            scanArchives = prefs[Keys.SCAN_ARCHIVES] ?: true,
            detectPua = prefs[Keys.DETECT_PUA] ?: true,
            scanApksOnInstall = prefs[Keys.SCAN_ON_INSTALL] ?: true,
            backgroundMonitorEnabled = prefs[Keys.BACKGROUND_MONITOR] ?: true,
            inFlightDownloadGuardEnabled = prefs[Keys.IN_FLIGHT_GUARD] ?: true,
            honeypotEnabled = prefs[Keys.HONEYPOT_ENABLED] ?: true,
            overlayAlertsEnabled = prefs[Keys.OVERLAY_ALERTS] ?: true,
            fastScanEnabled = prefs[Keys.FAST_SCAN] ?: true,
            useShizukuIfAvailable = prefs[Keys.USE_SHIZUKU] ?: true,
            useRootIfAvailable = prefs[Keys.USE_ROOT] ?: false,
            dynamicWallpaperColors = prefs[Keys.DYNAMIC_WALLPAPER] ?: true,
            themeMode = theme,
            lastUpdateCheckAtMs = prefs[Keys.LAST_CHECK_AT] ?: 0L,
            lastSuccessfulUpdateAtMs = prefs[Keys.LAST_SUCCESS_AT] ?: 0L,
            lastUpdateError = prefs[Keys.LAST_UPDATE_ERROR]?.takeIf { it.isNotBlank() }
        )
    }

    suspend fun setAutoUpdate(enabled: Boolean) {
        context.aegisDataStore.edit { it[Keys.AUTO_UPDATE] = enabled }
    }

    suspend fun setWifiOnly(enabled: Boolean) {
        context.aegisDataStore.edit { it[Keys.WIFI_ONLY] = enabled }
    }

    suspend fun setScanArchives(enabled: Boolean) {
        context.aegisDataStore.edit { it[Keys.SCAN_ARCHIVES] = enabled }
    }

    suspend fun setDetectPua(enabled: Boolean) {
        context.aegisDataStore.edit { it[Keys.DETECT_PUA] = enabled }
    }

    suspend fun setScanOnInstall(enabled: Boolean) {
        context.aegisDataStore.edit { it[Keys.SCAN_ON_INSTALL] = enabled }
    }

    suspend fun setBackgroundMonitor(enabled: Boolean) {
        context.aegisDataStore.edit { it[Keys.BACKGROUND_MONITOR] = enabled }
    }

    suspend fun setInFlightDownloadGuard(enabled: Boolean) {
        context.aegisDataStore.edit { it[Keys.IN_FLIGHT_GUARD] = enabled }
    }

    suspend fun setHoneypotEnabled(enabled: Boolean) {
        context.aegisDataStore.edit { it[Keys.HONEYPOT_ENABLED] = enabled }
    }

    suspend fun setOverlayAlerts(enabled: Boolean) {
        context.aegisDataStore.edit { it[Keys.OVERLAY_ALERTS] = enabled }
    }

    suspend fun setFastScan(enabled: Boolean) {
        context.aegisDataStore.edit { it[Keys.FAST_SCAN] = enabled }
    }

    suspend fun setUseShizuku(enabled: Boolean) {
        context.aegisDataStore.edit { it[Keys.USE_SHIZUKU] = enabled }
    }

    suspend fun setUseRoot(enabled: Boolean) {
        context.aegisDataStore.edit { it[Keys.USE_ROOT] = enabled }
    }

    suspend fun setDynamicWallpaperColors(enabled: Boolean) {
        context.aegisDataStore.edit { it[Keys.DYNAMIC_WALLPAPER] = enabled }
    }

    suspend fun setThemeMode(mode: ThemeMode) {
        context.aegisDataStore.edit { it[Keys.THEME_MODE] = mode.name }
    }

    suspend fun recordUpdateCheck(timestamp: Long, succeeded: Boolean, error: String?) {
        context.aegisDataStore.edit { prefs ->
            prefs[Keys.LAST_CHECK_AT] = timestamp
            if (succeeded) {
                prefs[Keys.LAST_SUCCESS_AT] = timestamp
                prefs[Keys.LAST_UPDATE_ERROR] = ""
            } else if (!error.isNullOrBlank()) {
                prefs[Keys.LAST_UPDATE_ERROR] = error
            }
        }
    }
}
