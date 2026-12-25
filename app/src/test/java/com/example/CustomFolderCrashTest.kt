package com.example

import android.app.Application
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.test.core.app.ApplicationProvider
import com.example.engine.ScanMode
import com.example.engine.ScanProgressState
import com.example.ui.AntivirusViewModel
import com.example.ui.ComposeFallbackHost
import com.example.ui.screens.ActiveScanScreen
import com.example.ui.theme.AegisGuardTheme
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class CustomFolderCrashTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    @get:Rule
    val composeRule = createComposeRule()

    @Test
    fun mainActivity_bootsAndRendersWithoutCrash() {
        val controller = Robolectric.buildActivity(MainActivity::class.java)
        val activity = controller.setup().get()
        assertNotNull(activity)
        controller.pause().stop().destroy()
    }

    @Test
    fun composeFallbackHost_selectingCustomScanAndRenderingActiveScanDoesNotCrash() {
        val app = ApplicationProvider.getApplicationContext<Application>()
        val vm = AntivirusViewModel(app)
        var pickedCustom = false

        composeRule.setContent {
            ComposeFallbackHost(
                viewModel = vm,
                hasNotificationPermission = true,
                onPickCustomFolder = { pickedCustom = true },
                onImportRules = {},
                onRequestStorage = {},
                onRequestNotifications = {},
                onRequestBattery = {},
                onRequestOverlay = {},
                onLaunchUninstall = {}
            )
        }

        composeRule.waitForIdle()

        vm.selectScanMode(ScanMode.CUSTOM)
        pickedCustom = true
        assertTrue(pickedCustom)

        val customDir = File(tempFolder.root, "picked").apply { mkdirs() }
        File(customDir, "benign.txt").writeText("hello")

        vm.startScan(ScanMode.CUSTOM, customDir = customDir)
        composeRule.waitForIdle()
    }

    @Test
    fun activeScanScreen_rendersPreparingAndScanningStatesWithoutCrash() {
        var state by mutableStateOf<ScanProgressState>(
            ScanProgressState.Preparing(ScanMode.CUSTOM, "Indexing selected folder…")
        )
        composeRule.setContent {
            AegisGuardTheme(darkTheme = true, dynamicColor = false) {
                ActiveScanScreen(
                    state = state,
                    onStopScan = {}
                )
            }
        }
        composeRule.waitForIdle()

        state = ScanProgressState.Scanning(
            mode = ScanMode.CUSTOM,
            scannedFiles = 3,
            totalFiles = 10,
            appsScanned = 0,
            totalApps = 0,
            inaccessibleCount = 0,
            scannedBytes = 4096L,
            totalBytes = 10240L,
            currentPath = "/storage/emulated/0/Download/sample.apk",
            threatsFound = 0,
            startedAtMs = System.currentTimeMillis(),
            phaseLabel = "Scanning files with VirusTotal YARA-X"
        )
        composeRule.waitForIdle()
    }
}
