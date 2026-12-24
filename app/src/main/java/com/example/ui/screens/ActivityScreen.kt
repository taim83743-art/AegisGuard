package com.example.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Android
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.DeleteForever
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.History
import androidx.compose.material.icons.rounded.Description
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Restore
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.ExperimentalMaterial3ExpressiveApi
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialShapes
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.RadioButton
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.toShape
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.data.QuarantineEntity
import com.example.data.ScanHistoryEntity
import com.example.data.ThreatEntity
import com.example.engine.ScanOutcome
import com.example.engine.ThreatCategory
import com.example.engine.ThreatSeverity
import com.example.ui.ActivitySubTab
import com.example.ui.AntivirusUiState
import com.example.ui.components.FormatUtils
import com.example.ui.theme.LocalSecurityColors

@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
fun ActivityScreen(
    uiState: AntivirusUiState,
    activeThreats: List<ThreatEntity>,
    scanHistory: List<ScanHistoryEntity>,
    quarantineItems: List<QuarantineEntity>,
    onSelectSubTab: (ActivitySubTab) -> Unit,
    onToggleThreat: (Long) -> Unit,
    onSelectAllThreats: () -> Unit,
    onClearSelection: () -> Unit,
    onRemoveThreatsClick: () -> Unit,
    onIgnoreThreat: (ThreatEntity) -> Unit,
    onRestoreQuarantine: (QuarantineEntity) -> Unit,
    onDeleteQuarantine: (QuarantineEntity) -> Unit,
    onClearHistory: () -> Unit,
    modifier: Modifier = Modifier
) {
    val sec = LocalSecurityColors.current
    var pendingRestore by remember { mutableStateOf<QuarantineEntity?>(null) }
    var pendingQuarantineDelete by remember { mutableStateOf<QuarantineEntity?>(null) }

    Box(
        modifier = modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
        contentAlignment = Alignment.TopCenter
    ) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .widthIn(max = 680.dp)
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 20.dp, vertical = 16.dp)
            ) {
                Text(
                    text = "Activity",
                    style = MaterialTheme.typography.headlineLarge,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onBackground
                )
                Spacer(modifier = Modifier.height(4.dp))
                Text(
                    text = "Review threats, past scan logs, and quarantined files.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Spacer(modifier = Modifier.height(14.dp))

                SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                    ActivitySubTab.entries.forEachIndexed { index, tab ->
                        val count = when (tab) {
                            ActivitySubTab.THREATS -> activeThreats.size
                            ActivitySubTab.HISTORY -> scanHistory.size
                            ActivitySubTab.QUARANTINE -> quarantineItems.size
                        }
                        SegmentedButton(
                            shape = SegmentedButtonDefaults.itemShape(index, ActivitySubTab.entries.size),
                            selected = uiState.activitySubTab == tab,
                            onClick = { onSelectSubTab(tab) },
                            modifier = Modifier.testTag("activity_tab_${tab.name.lowercase()}")
                        ) {
                            Text(
                                text = if (count > 0 && tab != ActivitySubTab.HISTORY) "${tab.label} ($count)" else tab.label,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }
                }
            }

            when (uiState.activitySubTab) {
                ActivitySubTab.THREATS -> ThreatsTabContent(
                    threats = activeThreats,
                    selectedIds = uiState.selectedThreatIds,
                    lastResult = uiState.lastCompletedResult,
                    onToggleThreat = onToggleThreat,
                    onSelectAll = onSelectAllThreats,
                    onClearSelection = onClearSelection,
                    onRemoveClick = onRemoveThreatsClick,
                    onIgnore = onIgnoreThreat
                )
                ActivitySubTab.HISTORY -> HistoryTabContent(scanHistory, onClearHistory)
                ActivitySubTab.QUARANTINE -> QuarantineTabContent(
                    items = quarantineItems,
                    onRestoreClick = { pendingRestore = it },
                    onDeleteClick = { pendingQuarantineDelete = it }
                )
            }
        }
    }

    pendingRestore?.let { item ->
        AlertDialog(
            onDismissRequest = { pendingRestore = null },
            title = { Text("Restore File?") },
            text = { Text("Only restore \"${item.displayTitle}\" if you trust it.\n\nPath: ${item.originalPath}") },
            confirmButton = {
                Button(shapes = com.example.ui.components.expressiveButtonShapes(), onClick = {
                    onRestoreQuarantine(item)
                    pendingRestore = null
                }) { Text("Restore") }
            },
            dismissButton = { TextButton(onClick = { pendingRestore = null }) { Text("Cancel") } }
        )
    }

    pendingQuarantineDelete?.let { item ->
        AlertDialog(
            onDismissRequest = { pendingQuarantineDelete = null },
            title = { Text("Delete Permanently?") },
            text = { Text("Permanently remove \"${item.fileName}\" from quarantine?") },
            confirmButton = {
                Button(
                    shapes = com.example.ui.components.expressiveButtonShapes(),
                    onClick = {
                        onDeleteQuarantine(item)
                        pendingQuarantineDelete = null
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = sec.threat, contentColor = Color.White)
                ) { Text("Delete") }
            },
            dismissButton = { TextButton(onClick = { pendingQuarantineDelete = null }) { Text("Cancel") } }
        )
    }
}

@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
private fun ThreatsTabContent(
    threats: List<ThreatEntity>,
    selectedIds: Set<Long>,
    lastResult: com.example.engine.ScanExecutionResult?,
    onToggleThreat: (Long) -> Unit,
    onSelectAll: () -> Unit,
    onClearSelection: () -> Unit,
    onRemoveClick: () -> Unit,
    onIgnore: (ThreatEntity) -> Unit
) {
    val sec = LocalSecurityColors.current
    Column(modifier = Modifier.fillMaxSize()) {
        if (threats.isEmpty()) {
            EmptyStatePanel(
                icon = Icons.Rounded.CheckCircle,
                iconTint = sec.safe,
                title = "No Active Threats",
                subtitle = if (lastResult != null && lastResult.status == ScanOutcome.CLEAN) {
                    "Last scan checked ${FormatUtils.formatCount(lastResult.filesScanned + lastResult.appsScanned)} items and found no malware."
                } else {
                    "Detected malware, adware, spyware, ransomware, and suspicious apps appear here."
                }
            )
            return
        }

        Surface(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 20.dp),
            shape = RoundedCornerShape(22.dp),
            color = sec.threatContainer
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "${threats.size} threat(s) need attention",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.Bold,
                        color = sec.threat
                    )
                    Text(
                        text = if (selectedIds.isEmpty()) "Select items or remove all" else "${selectedIds.size} selected",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                TextButton(onClick = if (selectedIds.isEmpty()) onSelectAll else onClearSelection) {
                    Text(if (selectedIds.isEmpty()) "Select All" else "Clear")
                }
            }
        }

        Spacer(modifier = Modifier.height(10.dp))

        LazyColumn(
            modifier = Modifier.weight(1f),
            contentPadding = PaddingValues(horizontal = 20.dp, vertical = 6.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            items(threats, key = { it.id }) { threat ->
                ThreatItemCard(threat, threat.id in selectedIds, { onToggleThreat(threat.id) }, { onIgnore(threat) })
            }
            item { Spacer(modifier = Modifier.height(12.dp)) }
        }

        Surface(
            modifier = Modifier.fillMaxWidth(),
            color = MaterialTheme.colorScheme.surfaceContainer,
            tonalElevation = 4.dp
        ) {
            Button(
                onClick = onRemoveClick,
                shapes = com.example.ui.components.expressiveButtonShapes(),
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 20.dp, vertical = 14.dp)
                    .height(62.dp)
                    .testTag("remove_threats_button"),
                colors = ButtonDefaults.buttonColors(containerColor = sec.threat, contentColor = Color.White)
            ) {
                Icon(Icons.Rounded.DeleteOutline, contentDescription = null, modifier = Modifier.size(22.dp))
                Spacer(modifier = Modifier.width(8.dp))
                val labelCount = if (selectedIds.isEmpty()) threats.count { !it.isSystemProtected } else selectedIds.size
                Text("Remove Threats ($labelCount)", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
            }
        }
    }
}

@Composable
private fun ThreatItemCard(
    threat: ThreatEntity,
    selected: Boolean,
    onToggle: () -> Unit,
    onIgnore: () -> Unit
) {
    val sec = LocalSecurityColors.current
    val severity = runCatching { ThreatSeverity.valueOf(threat.severity) }.getOrDefault(ThreatSeverity.MEDIUM)
    val category = runCatching { ThreatCategory.valueOf(threat.category) }.getOrDefault(ThreatCategory.MALWARE)

    val severityColor = when (severity) {
        ThreatSeverity.CRITICAL, ThreatSeverity.HIGH -> sec.threat
        ThreatSeverity.MEDIUM -> sec.warning
        ThreatSeverity.LOW -> sec.scanning
        ThreatSeverity.INFO -> sec.info
    }
    val severityBg = when (severity) {
        ThreatSeverity.CRITICAL, ThreatSeverity.HIGH -> sec.threatContainer
        ThreatSeverity.MEDIUM -> sec.warningContainer
        ThreatSeverity.LOW -> sec.scanningContainer
        ThreatSeverity.INFO -> sec.infoContainer
    }

    Card(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(enabled = !threat.isSystemProtected, onClick = onToggle),
        shape = RoundedCornerShape(26.dp),
        colors = CardDefaults.cardColors(
            containerColor = if (selected) sec.threatContainer else MaterialTheme.colorScheme.surfaceContainer
        )
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            Row(verticalAlignment = Alignment.Top) {
                if (!threat.isSystemProtected) {
                    Checkbox(checked = selected, onCheckedChange = { onToggle() })
                } else {
                    Box(modifier = Modifier.size(48.dp), contentAlignment = Alignment.Center) {
                        Icon(Icons.Rounded.Shield, contentDescription = "Protected", tint = sec.warning, modifier = Modifier.size(22.dp))
                    }
                }
                Spacer(modifier = Modifier.width(6.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        Surface(color = severityBg, shape = RoundedCornerShape(999.dp)) {
                            Text(
                                text = severity.label.uppercase(),
                                style = MaterialTheme.typography.labelSmall,
                                color = severityColor,
                                modifier = Modifier.padding(horizontal = 9.dp, vertical = 4.dp)
                            )
                        }
                        Surface(color = MaterialTheme.colorScheme.surfaceContainerHighest, shape = RoundedCornerShape(999.dp)) {
                            Text(
                                text = category.label,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.padding(horizontal = 9.dp, vertical = 4.dp)
                            )
                        }
                    }
                    Spacer(modifier = Modifier.height(6.dp))
                    Text(
                        text = threat.appLabel?.takeIf { it.isNotBlank() } ?: threat.displayTitle,
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold
                    )
                    if (!threat.packageName.isNullOrBlank()) {
                        Spacer(modifier = Modifier.height(2.dp))
                        Text(
                            text = "Package: ${threat.packageName}",
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.primary,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    Spacer(modifier = Modifier.height(4.dp))
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(
                            imageVector = if (!threat.packageName.isNullOrBlank()) Icons.Rounded.Android else Icons.Rounded.Description,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.size(16.dp)
                        )
                        Spacer(modifier = Modifier.width(5.dp))
                        Text(
                            text = "Rule: ${threat.signature} · ${FormatUtils.shortPath(threat.filePath, 42)}",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
            }
            Spacer(modifier = Modifier.height(8.dp))
            Text(threat.detectionReason, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Spacer(modifier = Modifier.height(6.dp))
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                Text(
                    text = "${FormatUtils.formatBytes(threat.sizeBytes)} · ${FormatUtils.formatCompactTimestamp(threat.detectedAtMs)}",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                TextButton(onClick = onIgnore) { Text("Ignore") }
            }
        }
    }
}

@Composable
private fun HistoryTabContent(history: List<ScanHistoryEntity>, onClearHistory: () -> Unit) {
    val sec = LocalSecurityColors.current
    if (history.isEmpty()) {
        EmptyStatePanel(Icons.Rounded.History, MaterialTheme.colorScheme.onSurfaceVariant, "No Scan History", "Completed scans and real file statistics appear here.")
        return
    }
    LazyColumn(
        contentPadding = PaddingValues(horizontal = 20.dp, vertical = 8.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                TextButton(onClick = onClearHistory) { Text("Clear History") }
            }
        }
        items(history, key = { it.id }) { entry ->
            val outcome = runCatching { ScanOutcome.valueOf(entry.status) }.getOrDefault(ScanOutcome.CLEAN)
            val color = when (outcome) {
                ScanOutcome.CLEAN -> sec.safe
                ScanOutcome.THREATS_FOUND, ScanOutcome.ERROR -> sec.threat
                ScanOutcome.PARTIAL, ScanOutcome.CANCELLED -> sec.warning
            }
            Card(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(24.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)
            ) {
                Column(modifier = Modifier.padding(16.dp)) {
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                        Text("${entry.mode.lowercase().replaceFirstChar(Char::uppercase)} Scan", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                        Surface(color = color.copy(alpha = 0.16f), shape = RoundedCornerShape(999.dp)) {
                            Text(outcome.label, style = MaterialTheme.typography.labelMedium, color = color, modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp))
                        }
                    }
                    Spacer(modifier = Modifier.height(6.dp))
                    Text("${FormatUtils.formatTimestamp(entry.completedAtMs)} · ${FormatUtils.formatDuration(entry.completedAtMs - entry.startedAtMs)}", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    Spacer(modifier = Modifier.height(6.dp))
                    Text("${FormatUtils.formatCount(entry.filesScanned)} files · ${FormatUtils.formatCount(entry.appsScanned)} apps · ${FormatUtils.formatBytes(entry.totalBytesScanned)} · ${entry.threatsFoundCount} threat(s)", style = MaterialTheme.typography.labelSmall)
                    if (!entry.errorMessage.isNullOrBlank()) {
                        Spacer(modifier = Modifier.height(4.dp))
                        Text(entry.errorMessage, style = MaterialTheme.typography.bodySmall, color = if (outcome == ScanOutcome.ERROR) sec.threat else MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }
        }
        item { Spacer(modifier = Modifier.height(16.dp)) }
    }
}

@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
private fun QuarantineTabContent(
    items: List<QuarantineEntity>,
    onRestoreClick: (QuarantineEntity) -> Unit,
    onDeleteClick: (QuarantineEntity) -> Unit
) {
    val sec = LocalSecurityColors.current
    if (items.isEmpty()) {
        EmptyStatePanel(Icons.Rounded.Lock, sec.info, "Quarantine Empty", "Isolated files are kept safely here in non-executable form.")
        return
    }
    LazyColumn(
        contentPadding = PaddingValues(horizontal = 20.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        items(items, key = { it.id }) { item ->
            Card(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(26.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)
            ) {
                Column(modifier = Modifier.padding(16.dp)) {
                    Text(item.displayTitle, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                    Spacer(modifier = Modifier.height(4.dp))
                    Text(FormatUtils.shortPath(item.originalPath, 54), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    Spacer(modifier = Modifier.height(4.dp))
                    Text("${FormatUtils.formatBytes(item.sizeBytes)} · ${FormatUtils.formatCompactTimestamp(item.quarantinedAtMs)}", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    Spacer(modifier = Modifier.height(12.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        OutlinedButton(shapes = com.example.ui.components.expressiveButtonShapes(), onClick = { onRestoreClick(item) }, modifier = Modifier.weight(1f).height(50.dp)) {
                            Icon(Icons.Rounded.Restore, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text("Restore")
                        }
                        Button(
                            shapes = com.example.ui.components.expressiveButtonShapes(),
                            onClick = { onDeleteClick(item) },
                            modifier = Modifier.weight(1f).height(50.dp),
                            colors = ButtonDefaults.buttonColors(containerColor = sec.threat, contentColor = Color.White)
                        ) {
                            Icon(Icons.Rounded.DeleteForever, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text("Delete")
                        }
                    }
                }
            }
        }
        item { Spacer(modifier = Modifier.height(16.dp)) }
    }
}

@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
fun ThreatRemovalConfirmationDialog(
    threats: List<ThreatEntity>,
    selectedIds: Set<Long>,
    canElevateWithShizukuOrRoot: Boolean,
    elevatedChannelLabel: String,
    onToggleThreat: (Long) -> Unit,
    onSelectAll: () -> Unit = {},
    onClearSelection: () -> Unit = {},
    onDismiss: () -> Unit,
    onConfirm: (quarantineFiles: Boolean, useElevatedRemoval: Boolean) -> Unit
) {
    val sec = LocalSecurityColors.current
    var useQuarantine by remember { mutableStateOf(true) }
    var useElevated by remember { mutableStateOf(false) }
    val removableThreats = threats.filter { !it.isSystemProtected }
    val selectedList = threats.filter { it.id in selectedIds }
    val hasFiles = selectedList.any { it.packageName.isNullOrBlank() && !it.isSystemProtected }
    val hasApps = selectedList.any { !it.packageName.isNullOrBlank() }
    val allSelected = removableThreats.isNotEmpty() && removableThreats.all { it.id in selectedIds }

    AlertDialog(
        onDismissRequest = onDismiss,
        icon = { Icon(Icons.Rounded.WarningAmber, contentDescription = null, tint = sec.threat) },
        title = { Text("Confirm Threat Removal") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "${selectedList.size} of ${threats.size} selected",
                        style = MaterialTheme.typography.labelLarge,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                    TextButton(
                        onClick = { if (allSelected) onClearSelection() else onSelectAll() },
                        modifier = Modifier.testTag("confirm_select_all_button")
                    ) {
                        Text(if (allSelected) "Clear All" else "Select All")
                    }
                }
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 72.dp, max = 250.dp)
                        .verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    threats.forEach { threat ->
                        val isSelected = threat.id in selectedIds
                        val selectable = !threat.isSystemProtected || (useElevated && canElevateWithShizukuOrRoot)
                        Surface(
                            onClick = { onToggleThreat(threat.id) },
                            enabled = selectable,
                            modifier = Modifier
                                .fillMaxWidth()
                                .testTag("confirm_threat_row_${threat.id}"),
                            shape = RoundedCornerShape(14.dp),
                            color = if (isSelected) sec.threatContainer else MaterialTheme.colorScheme.surfaceContainerHigh
                        ) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(horizontal = 8.dp, vertical = 6.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Checkbox(
                                    checked = isSelected,
                                    enabled = selectable,
                                    onCheckedChange = { onToggleThreat(threat.id) },
                                    modifier = Modifier.testTag("confirm_threat_checkbox_${threat.id}")
                                )
                                Column(modifier = Modifier.weight(1f).padding(end = 6.dp)) {
                                    Text(
                                        text = threat.appLabel?.takeIf { it.isNotBlank() } ?: threat.displayTitle,
                                        style = MaterialTheme.typography.labelLarge,
                                        fontWeight = FontWeight.SemiBold,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                    Text(
                                        text = if (!threat.packageName.isNullOrBlank()) {
                                            threat.packageName
                                        } else {
                                            FormatUtils.shortPath(threat.filePath, 38)
                                        },
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.primary,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                    Text(
                                        text = "Rule: ${threat.signature}",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                }
                            }
                        }
                    }
                }
                if (hasFiles) {
                    Column {
                        Row(Modifier.fillMaxWidth().clickable { useQuarantine = true }, verticalAlignment = Alignment.CenterVertically) {
                            RadioButton(selected = useQuarantine, onClick = { useQuarantine = true })
                            Text("Move files to Quarantine", style = MaterialTheme.typography.bodySmall)
                        }
                        Row(Modifier.fillMaxWidth().clickable { useQuarantine = false }, verticalAlignment = Alignment.CenterVertically) {
                            RadioButton(selected = !useQuarantine, onClick = { useQuarantine = false })
                            Text("Permanently delete files", style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
                if (hasApps && canElevateWithShizukuOrRoot) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(14.dp))
                            .background(MaterialTheme.colorScheme.secondaryContainer)
                            .padding(horizontal = 12.dp, vertical = 8.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("Use $elevatedChannelLabel removal", style = MaterialTheme.typography.labelLarge)
                            Text("Disables Device Admin & removes system-installed malware.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                        Switch(checked = useElevated, onCheckedChange = { useElevated = it })
                    }
                }
            }
        },
        confirmButton = {
            Button(
                shapes = com.example.ui.components.expressiveButtonShapes(),
                onClick = { onConfirm(useQuarantine, useElevated) },
                enabled = selectedList.isNotEmpty(),
                colors = ButtonDefaults.buttonColors(containerColor = sec.threat, contentColor = Color.White),
                modifier = Modifier.testTag("confirm_remove_threats_button")
            ) {
                Text("Proceed (${selectedList.size})")
            }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } }
    )
}

@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
private fun EmptyStatePanel(icon: ImageVector, iconTint: Color, title: String, subtitle: String) {
    Column(
        modifier = Modifier.fillMaxSize().padding(horizontal = 36.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center
    ) {
        Box(
            modifier = Modifier
                .size(84.dp)
                .clip(MaterialShapes.Cookie9Sided.toShape())
                .background(iconTint.copy(alpha = 0.16f)),
            contentAlignment = Alignment.Center
        ) {
            Icon(icon, contentDescription = null, tint = iconTint, modifier = Modifier.size(38.dp))
        }
        Spacer(modifier = Modifier.height(16.dp))
        Text(title, style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold, textAlign = TextAlign.Center)
        Spacer(modifier = Modifier.height(6.dp))
        Text(subtitle, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant, textAlign = TextAlign.Center)
    }
}
