package com.example.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.CloudDownload
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.Science
import androidx.compose.material.icons.rounded.Storage
import androidx.compose.material.icons.rounded.UploadFile
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3ExpressiveApi
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearWavyProgressIndicator
import androidx.compose.material3.MaterialShapes
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.toShape
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.example.data.ProtectionSettings
import com.example.engine.DatabaseComponentInfo
import com.example.engine.DbUpdateProgress
import com.example.ui.AntivirusUiState
import com.example.ui.components.FormatUtils
import com.example.ui.theme.LocalSecurityColors

@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
fun DatabaseScreen(
    uiState: AntivirusUiState,
    settings: ProtectionSettings,
    onUpdateNow: () -> Unit,
    onImportLocalDb: () -> Unit,
    onToggleAutoUpdate: (Boolean) -> Unit,
    onToggleWifiOnly: (Boolean) -> Unit,
    onRunVerificationTest: () -> Unit,
    onRemoveVerificationSample: () -> Unit,
    modifier: Modifier = Modifier
) {
    val sec = LocalSecurityColors.current
    val dbStatus = uiState.dbStatus

    Box(
        modifier = modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
        contentAlignment = Alignment.TopCenter
    ) {
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .widthIn(max = 680.dp),
            contentPadding = PaddingValues(horizontal = 20.dp, vertical = 16.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            item {
                Text(
                    text = "Database",
                    style = MaterialTheme.typography.headlineLarge,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onBackground
                )
                Spacer(modifier = Modifier.height(4.dp))
                Text(
                    text = "Genuine malware definition packages verified by checksum before installation.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }

            item {
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(30.dp),
                    colors = CardDefaults.cardColors(
                        containerColor = if (dbStatus.isReady) sec.safeContainer else sec.warningContainer
                    )
                ) {
                    Column(modifier = Modifier.padding(20.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Box(
                                modifier = Modifier
                                    .size(48.dp)
                                    .clip(MaterialShapes.Cookie9Sided.toShape())
                                    .background((if (dbStatus.isReady) sec.safe else sec.warning).copy(alpha = 0.2f)),
                                contentAlignment = Alignment.Center
                            ) {
                                Icon(
                                    imageVector = if (dbStatus.isReady) Icons.Rounded.VerifiedUser else Icons.Rounded.CloudDownload,
                                    contentDescription = null,
                                    tint = if (dbStatus.isReady) sec.safe else sec.warning,
                                    modifier = Modifier.size(26.dp)
                                )
                            }
                            Spacer(modifier = Modifier.width(14.dp))
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = if (dbStatus.isReady) "Definitions Ready" else "Database Missing",
                                    style = MaterialTheme.typography.titleLarge,
                                    fontWeight = FontWeight.Bold
                                )
                                Text(
                                    text = if (dbStatus.isReady) {
                                        "${FormatUtils.formatCount(dbStatus.totalSignatures)} signatures · ${FormatUtils.formatBytes(dbStatus.totalSizeBytes)}"
                                    } else {
                                        "Tap Update Database to download official definitions."
                                    },
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }

                        Spacer(modifier = Modifier.height(14.dp))
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                            Column {
                                Text("LAST UPDATE", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                Text(FormatUtils.formatTimestamp(settings.lastSuccessfulUpdateAtMs), style = MaterialTheme.typography.bodySmall)
                            }
                            Column(horizontalAlignment = Alignment.End) {
                                Text("VERSION", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                Text(dbStatus.versionSummary, style = MaterialTheme.typography.bodySmall)
                            }
                        }

                        if (uiState.isUpdatingDb) {
                            Spacer(modifier = Modifier.height(14.dp))
                            when (val prog = uiState.dbUpdateProgress) {
                                is DbUpdateProgress.Downloading -> {
                                    Text(
                                        text = "Downloading ${prog.componentName} · ${prog.percent}% (${FormatUtils.formatBytes(prog.bytesDownloaded)} / ${FormatUtils.formatBytes(prog.totalBytes)})",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.primary
                                    )
                                    Spacer(modifier = Modifier.height(8.dp))
                                    LinearWavyProgressIndicator(
                                        progress = { (prog.percent / 100f).coerceIn(0f, 1f) },
                                        modifier = Modifier.fillMaxWidth()
                                    )
                                }
                                is DbUpdateProgress.Checking -> {
                                    Text("Checking ${prog.componentName}…", style = MaterialTheme.typography.labelSmall)
                                    Spacer(modifier = Modifier.height(8.dp))
                                    LinearWavyProgressIndicator(modifier = Modifier.fillMaxWidth())
                                }
                                is DbUpdateProgress.Verifying -> {
                                    Text("Verifying checksum for ${prog.componentName}…", style = MaterialTheme.typography.labelSmall)
                                    Spacer(modifier = Modifier.height(8.dp))
                                    LinearWavyProgressIndicator(modifier = Modifier.fillMaxWidth(), color = sec.safe)
                                }
                                DbUpdateProgress.Idle -> Unit
                            }
                        }

                        Spacer(modifier = Modifier.height(18.dp))
                        Button(
                            onClick = onUpdateNow,
                            enabled = !uiState.isUpdatingDb,
                            shapes = ButtonDefaults.shapes(),
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(62.dp)
                                .testTag("update_database_button")
                        ) {
                            Icon(Icons.Rounded.CloudDownload, contentDescription = null, modifier = Modifier.size(22.dp))
                            Spacer(modifier = Modifier.width(8.dp))
                            Text(
                                text = if (uiState.isUpdatingDb) "Updating…" else "Update Database Now",
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.Bold
                            )
                        }

                        Spacer(modifier = Modifier.height(10.dp))
                        OutlinedButton(
                            onClick = onImportLocalDb,
                            enabled = !uiState.isUpdatingDb,
                            shapes = ButtonDefaults.shapes(),
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(52.dp)
                                .testTag("import_database_button")
                        ) {
                            Icon(Icons.Rounded.UploadFile, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(modifier = Modifier.width(8.dp))
                            Text("Import Local Database File")
                        }
                    }
                }
            }

            val feedback = uiState.updateFeedbackMessage ?: settings.lastUpdateError
            if (!feedback.isNullOrBlank()) {
                val isError = uiState.updateFeedbackIsError || (uiState.updateFeedbackMessage == null && settings.lastUpdateError != null)
                item {
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(22.dp),
                        color = if (isError) sec.threatContainer else sec.safeContainer
                    ) {
                        Row(modifier = Modifier.padding(16.dp), verticalAlignment = Alignment.Top) {
                            Icon(
                                imageVector = if (isError) Icons.Rounded.ErrorOutline else Icons.Rounded.CheckCircle,
                                contentDescription = null,
                                tint = if (isError) sec.threat else sec.safe,
                                modifier = Modifier.size(22.dp)
                            )
                            Spacer(modifier = Modifier.width(10.dp))
                            Text(feedback, style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
            }

            item {
                Text("Installed Modules", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
            }
            items(dbStatus.components, key = { it.id }) { component ->
                DatabaseComponentCard(component)
            }

            item {
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(26.dp),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)
                ) {
                    Column(modifier = Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                        Text("Update Preferences", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                        TogglePreferenceRow(
                            title = "Automatic Update Checks",
                            subtitle = "Check twice daily for newer verified signatures",
                            checked = settings.autoUpdateEnabled,
                            onCheckedChange = onToggleAutoUpdate,
                            testTag = "toggle_auto_update"
                        )
                        TogglePreferenceRow(
                            title = "Wi-Fi Only Downloads",
                            subtitle = "Save mobile data on full signature downloads",
                            checked = settings.wifiOnlyUpdate,
                            onCheckedChange = onToggleWifiOnly,
                            testTag = "toggle_wifi_only"
                        )
                    }
                }
            }

            item {
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(26.dp),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)
                ) {
                    Column(modifier = Modifier.padding(18.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(Icons.Rounded.Science, contentDescription = null, tint = MaterialTheme.colorScheme.tertiary, modifier = Modifier.size(22.dp))
                            Spacer(modifier = Modifier.width(10.dp))
                            Text("Detection Verification Test", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                        }
                        Spacer(modifier = Modifier.height(6.dp))
                        Text(
                            text = "Creates the harmless standard EICAR test sample and scans it with the live engine to confirm real detection works.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Spacer(modifier = Modifier.height(12.dp))
                        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                            Button(
                                shapes = ButtonDefaults.shapes(),
                                onClick = onRunVerificationTest,
                                enabled = dbStatus.isReady,
                                modifier = Modifier
                                    .weight(1f)
                                    .height(52.dp)
                                    .testTag("run_eicar_test_button")
                            ) {
                                Text("Run Test", maxLines = 1)
                            }
                            if (uiState.eicarSampleActive) {
                                OutlinedButton(
                                    shapes = ButtonDefaults.shapes(),
                                    onClick = onRemoveVerificationSample,
                                    modifier = Modifier.height(52.dp)
                                ) {
                                    Icon(Icons.Rounded.DeleteOutline, contentDescription = "Remove test file", modifier = Modifier.size(18.dp))
                                }
                            }
                        }
                    }
                }
            }

            item { Spacer(modifier = Modifier.height(16.dp)) }
        }
    }
}

@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
private fun DatabaseComponentCard(component: DatabaseComponentInfo) {
    val sec = LocalSecurityColors.current
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)
    ) {
        Row(modifier = Modifier.fillMaxWidth().padding(16.dp), verticalAlignment = Alignment.CenterVertically) {
            Box(
                modifier = Modifier
                    .size(44.dp)
                    .clip(MaterialShapes.Clover4Leaf.toShape())
                    .background(if (component.installed) sec.safeContainer else MaterialTheme.colorScheme.surfaceContainerHighest),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    Icons.Rounded.Storage,
                    contentDescription = null,
                    tint = if (component.installed) sec.safe else MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.size(20.dp)
                )
            }
            Spacer(modifier = Modifier.width(12.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(component.displayName, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                if (component.installed) {
                    Text(
                        text = "v${component.version} · ${FormatUtils.formatCount(component.signatureCount ?: 0L)} rules · ${FormatUtils.formatBytes(component.sizeBytes)}",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                } else {
                    Text("Not installed", style = MaterialTheme.typography.bodySmall, color = sec.warning)
                }
            }
            if (!component.md5Prefix.isNullOrBlank()) {
                Surface(color = MaterialTheme.colorScheme.surfaceContainerHighest, shape = RoundedCornerShape(999.dp)) {
                    Text(component.md5Prefix.take(8), style = MaterialTheme.typography.labelSmall, modifier = Modifier.padding(horizontal = 9.dp, vertical = 4.dp))
                }
            }
        }
    }
}

@Composable
fun TogglePreferenceRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    enabled: Boolean = true,
    testTag: String = "",
    onCheckedChange: (Boolean) -> Unit
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Column(modifier = Modifier.weight(1f).padding(end = 12.dp)) {
            Text(
                text = title,
                style = MaterialTheme.typography.bodyLarge,
                color = if (enabled) MaterialTheme.colorScheme.onSurface else MaterialTheme.colorScheme.onSurfaceVariant
            )
            Text(subtitle, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Switch(
            checked = checked,
            onCheckedChange = onCheckedChange,
            enabled = enabled,
            modifier = if (testTag.isNotEmpty()) Modifier.testTag(testTag) else Modifier
        )
    }
}
