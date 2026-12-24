package com.example

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import com.example.data.ThreatEntity
import com.example.ui.screens.ThreatRemovalConfirmationDialog
import com.example.ui.theme.AegisGuardTheme
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class ThreatSelectionUiTest {

    @get:Rule
    val composeRule = createComposeRule()

    @Test
    fun deleteConfirmationDialog_allowsSelectingAndDeselectingThreatsAndShowsPackageName() {
        val threat1 = ThreatEntity(
            id = 101L,
            scanId = 1L,
            filePath = "/data/app/~~abc/com.evil.dropper/base.apk",
            packageName = "com.evil.dropper",
            appLabel = "Evil Dropper",
            signature = "YaraX.Andr_Trojan_Dropper",
            displayTitle = "Andr Trojan Dropper",
            category = "TROJAN",
            severity = "HIGH",
            severityRank = 3,
            detectionReason = "Matched VirusTotal YARA-X rule.",
            sizeBytes = 4096L,
            detectedAtMs = 1_700_000_000_000L,
            actionTaken = "ACTIVE",
            isSystemProtected = false
        )
        val threat2 = ThreatEntity(
            id = 102L,
            scanId = 1L,
            filePath = "/storage/emulated/0/Download/payload.apk",
            packageName = "com.bad.spyware",
            appLabel = "Bad Spyware",
            signature = "YaraX.Andr_Spyware_Agent",
            displayTitle = "Andr Spyware Agent",
            category = "SPYWARE",
            severity = "HIGH",
            severityRank = 3,
            detectionReason = "Matched VirusTotal YARA-X rule.",
            sizeBytes = 8192L,
            detectedAtMs = 1_700_000_000_000L,
            actionTaken = "ACTIVE",
            isSystemProtected = false
        )

        var selectedIds by mutableStateOf(setOf(101L, 102L))
        val threats = listOf(threat1, threat2)

        composeRule.setContent {
            AegisGuardTheme(darkTheme = true, dynamicColor = false) {
                ThreatRemovalConfirmationDialog(
                    threats = threats,
                    selectedIds = selectedIds,
                    canElevateWithShizukuOrRoot = false,
                    elevatedChannelLabel = "Shizuku",
                    onToggleThreat = { id ->
                        selectedIds = if (id in selectedIds) selectedIds - id else selectedIds + id
                    },
                    onSelectAll = { selectedIds = setOf(101L, 102L) },
                    onClearSelection = { selectedIds = emptySet() },
                    onDismiss = {},
                    onConfirm = { _, _ -> }
                )
            }
        }

        // Verify both App Name, Package Name, and Rule are displayed clearly
        composeRule.onNodeWithText("Evil Dropper").assertExists()
        composeRule.onNodeWithText("com.evil.dropper").assertExists()
        composeRule.onNodeWithText("Rule: YaraX.Andr_Trojan_Dropper").assertExists()
        composeRule.onNodeWithText("Proceed (2)").assertIsEnabled()

        // Clicking row toggles threat1 off
        composeRule.onNodeWithTag("confirm_threat_row_101").performClick()
        assertEquals(setOf(102L), selectedIds)
        composeRule.onNodeWithText("Proceed (1)").assertIsEnabled()

        // Clicking checkbox toggles threat2 off -> Proceed disabled
        composeRule.onNodeWithTag("confirm_threat_checkbox_102").performClick()
        assertEquals(emptySet<Long>(), selectedIds)
        composeRule.onNodeWithText("Proceed (0)").assertIsNotEnabled()

        // Clicking Select All selects both again
        composeRule.onNodeWithTag("confirm_select_all_button").performClick()
        assertEquals(setOf(101L, 102L), selectedIds)
        composeRule.onNodeWithText("Proceed (2)").assertIsEnabled()
    }
}
