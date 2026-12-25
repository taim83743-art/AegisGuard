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
import com.example.engine.YaraXNativeBridge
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
    onRemoveCustomRules: () -> Unit = {},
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
                    text = "YARA-X Rules",
                    style = MaterialTheme.typography.headlineLarge,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onBackground
                )
                Spacer(modifier = Modifier.height(4.dp))
                Text(
                    text = "${YaraXNativeBridge.getRuntimeLabel()} · Sole scanning engine. Stores validated .yar / .yara files in /files/customrules/.",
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
                                    imageVector = if (dbStatus.isReady) Icons.Rounded.VerifiedUser else Icons.Rounded.UploadFile,
                                    contentDescription = null,
                                    tint = if (dbStatus.isReady) sec.safe else sec.warning,
                                    modifier = Modifier.size(26.dp)
                                )
                            }
                            Spacer(modifier = Modifier.width(14.dp))
                            Column(modifier = Modifier.weight(1f)) {
                                val loadedNames = dbStatus.components.filter { it.installed }.joinToString(", ") { it.fileName }
                                Text(
                                    text = if (dbStatus.isReady) "YARA-X Rules Active" else "Rules File Required",
                                    style = MaterialTheme.typography.titleLarge,
                                    fontWeight = FontWeight.Bold
                                )
                                Text(
                                    text = if (dbStatus.isReady) {
                                        "${loadedNames.ifBlank { "custom_rules.yar" }} · ${FormatUtils.formatCount(dbStatus.totalSignatures)} rule(s) · ${FormatUtils.formatBytes(dbStatus.totalSizeBytes)}"
                                    } else {
                                        "YARA-X requires a .yar or .yara rules file in /files/customrules/ before scanning."
                                    },
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }

                        Spacer(modifier = Modifier.height(14.dp))
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                            Column {
                                Text("LAST UPDATED", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                Text(FormatUtils.formatTimestamp(dbStatus.lastModifiedAt.takeIf { it > 0L } ?: settings.lastSuccessfulUpdateAtMs), style = MaterialTheme.typography.bodySmall)
                            }
                            Column(horizontalAlignment = Alignment.End) {
                                Text("COMPILED RULES", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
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
                                    Text("Compiling with VirusTotal YARA-X…", style = MaterialTheme.typography.labelSmall)
                                    Spacer(modifier = Modifier.height(8.dp))
                                    LinearWavyProgressIndicator(modifier = Modifier.fillMaxWidth(), color = sec.safe)
                                }
                                DbUpdateProgress.Idle -> Unit
                            }
                        }

                        Spacer(modifier = Modifier.height(18.dp))
                        Button(
                            onClick = onImportLocalDb,
                            enabled = !uiState.isUpdatingDb,
                            shapes = com.example.ui.components.expressiveButtonShapes(),
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(62.dp)
                                .testTag("import_database_button")
                        ) {
                            Icon(Icons.Rounded.UploadFile, contentDescription = null, modifier = Modifier.size(22.dp))
                            Spacer(modifier = Modifier.width(8.dp))
                            Text(
                                text = when {
                                    uiState.isUpdatingDb -> "Validating…"
                                    dbStatus.isReady -> "Replace / Import New Rules"
                                    else -> "Import YARA Rules (.yar / .zip)"
                                },
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.Bold
                            )
                        }

                        Spacer(modifier = Modifier.height(10.dp))
                        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                            OutlinedButton(
                                onClick = onUpdateNow,
                                enabled = !uiState.isUpdatingDb,
                                shapes = com.example.ui.components.expressiveButtonShapes(),
                                modifier = Modifier
                                    .weight(1f)
                                    .height(52.dp)
                                    .testTag("update_database_button")
                            ) {
                                Icon(Icons.Rounded.CloudDownload, contentDescription = null, modifier = Modifier.size(18.dp))
                                Spacer(modifier = Modifier.width(8.dp))
                                Text("Download Rules", maxLines = 1)
                            }
                            if (dbStatus.isReady) {
                                OutlinedButton(
                                    onClick = onRemoveCustomRules,
                                    enabled = !uiState.isUpdatingDb,
                                    shapes = com.example.ui.components.expressiveCompactShapes(),
                                    modifier = Modifier
                                        .weight(1f)
                                        .height(52.dp)
                                        .testTag("remove_rules_button")
                                ) {
                                    Icon(Icons.Rounded.DeleteOutline, contentDescription = null, modifier = Modifier.size(18.dp))
                                    Spacer(modifier = Modifier.width(6.dp))
                                    Text("Clear Custom Rules", maxLines = 1)
                                }
                            }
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
                Text("Rules Storage", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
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
                        Text("Rule Update Preferences", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                        TogglePreferenceRow(
                            title = "Automatic Rule Checks",
                            subtitle = "Check twice daily when custom_rules.yar was downloaded",
                            checked = settings.autoUpdateEnabled,
                            onCheckedChange = onToggleAutoUpdate,
                            testTag = "toggle_auto_update"
                        )
                        TogglePreferenceRow(
                            title = "Wi-Fi Only Downloads",
                            subtitle = "Save mobile data on rule feed downloads",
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
                            Text("YARA-X Engine Health Check", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                        }
                        Spacer(modifier = Modifier.height(6.dp))
                        Text(
                            text = "Scans a harmless status file with VirusTotal YARA-X and /files/customrules/ to confirm the native engine compiles and runs cleanly.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Spacer(modifier = Modifier.height(12.dp))
                        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                            Button(
                                shapes = com.example.ui.components.expressiveButtonShapes(),
                                onClick = onRunVerificationTest,
                                enabled = dbStatus.isReady,
                                modifier = Modifier
                                    .weight(1f)
                                    .height(52.dp)
                                    .testTag("run_engine_health_check_button")
                            ) {
                                Text("Run Health Check", maxLines = 1)
                            }
                            if (uiState.eicarSampleActive) {
                                OutlinedButton(
                                    shapes = com.example.ui.components.expressiveCompactShapes(),
                                    onClick = onRemoveVerificationSample,
                                    modifier = Modifier.height(52.dp)
                                ) {
                                    Icon(Icons.Rounded.DeleteOutline, contentDescription = "Clean check file", modifier = Modifier.size(18.dp))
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
                        text = "${FormatUtils.formatCount(component.signatureCount ?: 0L)} rules · ${FormatUtils.formatBytes(component.sizeBytes)} · ${component.buildDate ?: "Loaded"} · /files/customrules/${component.fileName}",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                } else {
                    Text("Not imported yet (/files/customrules/custom_rules.yar)", style = MaterialTheme.typography.bodySmall, color = sec.warning)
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
