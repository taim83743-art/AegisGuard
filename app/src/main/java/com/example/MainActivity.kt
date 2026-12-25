package com.example

import android.Manifest
import android.annotation.SuppressLint
import android.content.Intent
import android.content.pm.PackageManager
import android.content.res.Configuration
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Environment
import android.provider.DocumentsContract
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.OnBackPressedCallback
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.runtime.getValue
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import com.example.data.ThemeMode
import com.example.engine.RuntimeAssetsManager
import com.example.engine.ScanMode
import com.example.ui.AntivirusViewModel
import com.example.ui.ComposeFallbackHost
import com.example.ui.RustUiBridge
import com.example.ui.RustUiSurfaceView
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.launch
import java.io.File

/**
 * Thin Android OS host activity for AegisGuard.
 *
 * The entire user interface is built and rendered natively in Rust (`libaegis_ui.so`)
 * using `egui 0.38` + `MasterKPG/rust-glass` v0.4.0 Liquid Glass WGSL shaders over `wgpu 30`.
 * Kotlin handles strictly Android OS lifecycle, background services, permissions, SAF pickers,
 * Room/DataStore state emission, and VirusTotal YARA-X native engine invocation.
 */
class MainActivity : ComponentActivity() {

    private val viewModel: AntivirusViewModel by viewModels()
    private lateinit var rustSurfaceView: RustUiSurfaceView

    private val hasNotifPermissionFlow = MutableStateFlow(true)
    private var hasAutoPromptedStorage = false

    private val notificationPermLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { granted ->
        hasNotifPermissionFlow.value = granted
        viewModel.refreshEnvironmentAndDatabase()
    }

    private val dbImportLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        if (uri != null) viewModel.importLocalDatabase(uri)
    }

    private val customFolderLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocumentTree()
    ) { treeUri: Uri? ->
        if (treeUri != null) {
            runCatching {
                val resolved = resolveTreeUriToFile(treeUri)
                when {
                    resolved == null -> {
                        viewModel.showMessage("Could not access that folder. Choose a folder inside internal storage.")
                    }
                    !resolved.exists() || !resolved.isDirectory -> {
                        viewModel.showMessage("Selected location is not an accessible folder.")
                    }
                    !resolved.canRead() -> {
                        viewModel.showMessage("Grant All Files Access to scan this folder.")
                    }
                    else -> {
                        viewModel.selectScanMode(ScanMode.CUSTOM)
                        viewModel.startScan(ScanMode.CUSTOM, customDir = resolved)
                    }
                }
            }.onFailure { err ->
                viewModel.showMessage("Unable to open selected folder: ${err.message ?: "Access denied"}")
            }
        }
    }

    private val uninstallLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) {
        viewModel.refreshEnvironmentAndDatabase()
    }

    private val actionCallbacks = object : RustUiBridge.ActionCallbacks {
        override fun onPickCustomFolder() {
            runCatching { customFolderLauncher.launch(null) }
                .onFailure { viewModel.showMessage("No folder picker available on this device.") }
        }

        override fun onImportRules() {
            runCatching { dbImportLauncher.launch(arrayOf("*/*")) }
                .onFailure { viewModel.showMessage("No document picker available on this device.") }
        }

        override fun onRequestStorage() {
            requestStorageAccess()
        }

        override fun onRequestNotifications() {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                notificationPermLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }

        override fun onRequestBattery() {
            requestBatteryExemption()
        }

        override fun onRequestOverlay() {
            requestOverlayPermission()
        }

        override fun onLaunchUninstall(intent: Intent) {
            runCatching { uninstallLauncher.launch(intent) }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        hasAutoPromptedStorage = savedInstanceState?.getBoolean(KEY_AUTO_PROMPTED_STORAGE, false) ?: false
        hasNotifPermissionFlow.value = checkNotificationPermission()

        if (RustUiBridge.isNativeLoaded) {
            rustSurfaceView = RustUiSurfaceView(this) { actionJson ->
                RustUiBridge.dispatchAction(actionJson, viewModel, actionCallbacks)
            }
            setContentView(rustSurfaceView)

            onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
                override fun handleOnBackPressed() {
                    if (!rustSurfaceView.handleBackPressed()) {
                        isEnabled = false
                        onBackPressedDispatcher.onBackPressed()
                        isEnabled = true
                    }
                }
            })

            observeStateForRustUi()
        } else {
            observeAutoStoragePrompt()
            setContent {
                val hasNotif by hasNotifPermissionFlow.collectAsStateWithLifecycle()
                ComposeFallbackHost(
                    viewModel = viewModel,
                    hasNotificationPermission = hasNotif,
                    onPickCustomFolder = actionCallbacks::onPickCustomFolder,
                    onImportRules = actionCallbacks::onImportRules,
                    onRequestStorage = actionCallbacks::onRequestStorage,
                    onRequestNotifications = actionCallbacks::onRequestNotifications,
                    onRequestBattery = actionCallbacks::onRequestBattery,
                    onRequestOverlay = actionCallbacks::onRequestOverlay,
                    onLaunchUninstall = actionCallbacks::onLaunchUninstall
                )
            }
        }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putBoolean(KEY_AUTO_PROMPTED_STORAGE, hasAutoPromptedStorage)
    }

    override fun onResume() {
        super.onResume()
        hasNotifPermissionFlow.value = checkNotificationPermission()
        viewModel.refreshEnvironmentAndDatabase()
    }

    override fun onDestroy() {
        if (::rustSurfaceView.isInitialized) {
            rustSurfaceView.release()
        }
        super.onDestroy()
    }

    private fun observeAutoStoragePrompt() {
        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                viewModel.uiState.collect { state ->
                    if (!state.isCheckingInitialRules && !hasAutoPromptedStorage) {
                        hasAutoPromptedStorage = true
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R &&
                            !RuntimeAssetsManager.hasAllFilesAccess()
                        ) {
                            requestStorageAccess()
                        }
                    }
                }
            }
        }
    }

    private fun observeStateForRustUi() {
        val coreFlow = combine(
            viewModel.uiState,
            viewModel.settings,
            viewModel.latestScan,
            viewModel.scanHistory
        ) { uiState, settings, latest, history ->
            CoreBundle(uiState, settings, latest, history)
        }
        val listFlow = combine(
            viewModel.activeThreats,
            viewModel.quarantineItems,
            viewModel.honeypotIncidents,
            viewModel.cachedCleanCount,
            hasNotifPermissionFlow
        ) { threats, quarantine, incidents, cachedCount, hasNotif ->
            ListBundle(threats, quarantine, incidents, cachedCount, hasNotif)
        }

        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                combine(coreFlow, listFlow) { core, lists -> core to lists }
                    .collect { (core, lists) ->
                        if (!core.uiState.isCheckingInitialRules && !hasAutoPromptedStorage) {
                            hasAutoPromptedStorage = true
                            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R &&
                                !RuntimeAssetsManager.hasAllFilesAccess()
                            ) {
                                requestStorageAccess()
                            }
                        }

                        val systemDark = (resources.configuration.uiMode and
                            Configuration.UI_MODE_NIGHT_MASK) == Configuration.UI_MODE_NIGHT_YES
                        val isDark = when (core.settings.themeMode) {
                            ThemeMode.DARK -> true
                            ThemeMode.LIGHT -> false
                            ThemeMode.SYSTEM -> systemDark
                        }

                        val json = RustUiBridge.serializeState(
                            uiState = core.uiState,
                            settings = core.settings,
                            latestScan = core.latestScan,
                            history = core.history,
                            threats = lists.threats,
                            quarantine = lists.quarantine,
                            honeypotIncidents = lists.incidents,
                            cachedCleanCount = lists.cachedCount,
                            hasNotificationPermission = lists.hasNotif,
                            isDark = isDark
                        )
                        rustSurfaceView.updateStateJson(json)
                    }
            }
        }
    }

    private fun checkNotificationPermission(): Boolean {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            ContextCompat.checkSelfPermission(
                this,
                Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
        } else {
            true
        }
    }

    private fun requestStorageAccess() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            val intent = Intent(
                Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,
                Uri.parse("package:$packageName")
            )
            runCatching { startActivity(intent) }.onFailure {
                runCatching { startActivity(Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION)) }
            }
        }
    }

    @SuppressLint("BatteryLife")
    private fun requestBatteryExemption() {
        val intent = Intent(
            Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
            Uri.parse("package:$packageName")
        )
        runCatching { startActivity(intent) }.onFailure {
            runCatching { startActivity(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)) }
        }
    }

    private fun requestOverlayPermission() {
        val intent = Intent(
            Settings.ACTION_MANAGE_OVERLAY_PERMISSION,
            Uri.parse("package:$packageName")
        )
        runCatching { startActivity(intent) }
    }

    private data class CoreBundle(
        val uiState: com.example.ui.AntivirusUiState,
        val settings: com.example.data.ProtectionSettings,
        val latestScan: com.example.data.ScanHistoryEntity?,
        val history: List<com.example.data.ScanHistoryEntity>
    )

    private data class ListBundle(
        val threats: List<com.example.data.ThreatEntity>,
        val quarantine: List<com.example.data.QuarantineEntity>,
        val incidents: List<com.example.data.HoneypotIncidentEntity>,
        val cachedCount: Int,
        val hasNotif: Boolean
    )

    companion object {
        private const val KEY_AUTO_PROMPTED_STORAGE = "auto_prompted_storage"
    }
}

private fun resolveTreeUriToFile(treeUri: Uri): File? {
    return runCatching {
        val docId = DocumentsContract.getTreeDocumentId(treeUri) ?: return@runCatching null
        val authority = treeUri.authority.orEmpty()
        when {
            docId.startsWith("raw:", ignoreCase = true) -> {
                val rawPath = docId.substringAfter(":")
                if (rawPath.isNotBlank()) File(rawPath) else null
            }
            authority.equals("com.android.providers.downloads.documents", ignoreCase = true) -> {
                when {
                    docId.equals("downloads", ignoreCase = true) ->
                        Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)
                    else -> null
                }
            }
            else -> {
                val sep = docId.indexOf(':')
                if (sep <= 0) return@runCatching null
                val type = docId.substring(0, sep)
                val relPath = docId.substring(sep + 1)
                when {
                    type.equals("primary", ignoreCase = true) -> {
                        val base = Environment.getExternalStorageDirectory()
                        if (relPath.isBlank()) base else File(base, relPath)
                    }
                    type.equals("home", ignoreCase = true) -> {
                        val docs = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOCUMENTS)
                        if (relPath.isBlank()) docs else File(docs, relPath)
                    }
                    else -> null
                }
            }
        }
    }.getOrNull()
}
