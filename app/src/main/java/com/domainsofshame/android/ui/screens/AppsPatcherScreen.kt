package com.domainsofshame.android.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.domainsofshame.android.DosUiState
import com.domainsofshame.android.scanner.AppScanResult
import com.domainsofshame.android.ui.theme.DosColors
import java.io.File

@Composable
fun AppsPatcherScreen(
    uiState: DosUiState,
    onStartScan: () -> Unit,
    onCancelScan: () -> Unit,
    onPickExternalApk: () -> Unit,
    onToggleHeuristic: (Boolean) -> Unit,
    onToggleSystemApps: (Boolean) -> Unit,
    onToggleLoopbackMode: (Boolean) -> Unit,
    onSelectApp: (AppScanResult?) -> Unit,
    onPatchApp: (AppScanResult) -> Unit,
    onInstallApk: (File) -> Unit,
    onShareFile: (File, String) -> Unit,
    onSaveDiscoveredHosts: (Collection<String>) -> Unit
) {
    var searchQuery by remember { mutableStateOf("") }
    var onlyWithTelemetry by remember { mutableStateOf(false) }

    val filtered = remember(uiState.scanResults, searchQuery, onlyWithTelemetry) {
        uiState.scanResults.filter { app ->
            val q = searchQuery.trim()
            val matchesText = q.isEmpty() ||
                app.appName.contains(q, ignoreCase = true) ||
                app.packageName.contains(q, ignoreCase = true) ||
                app.uniqueKnownHosts.any { it.contains(q, ignoreCase = true) } ||
                app.detectedSdks.any { it.name.contains(q, ignoreCase = true) }
            val matchesFilter = !onlyWithTelemetry || app.hits.isNotEmpty() || app.detectedSdks.isNotEmpty()
            matchesText && matchesFilter
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(DosColors.Background)
            .padding(horizontal = 16.dp)
    ) {
        Spacer(Modifier.height(12.dp))

        // Controls card
        Card(
            colors = CardDefaults.cardColors(containerColor = DosColors.Surface),
            shape = RoundedCornerShape(14.dp),
            modifier = Modifier.fillMaxWidth().border(1.dp, DosColors.Border, RoundedCornerShape(14.dp))
        ) {
            Column(modifier = Modifier.padding(12.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Button(
                        onClick = if (uiState.isScanningApps) onCancelScan else onStartScan,
                        colors = ButtonDefaults.buttonColors(
                            containerColor = if (uiState.isScanningApps) DosColors.Amber else DosColors.Crimson
                        ),
                        shape = RoundedCornerShape(10.dp),
                        modifier = Modifier.weight(1f)
                    ) {
                        Icon(
                            if (uiState.isScanningApps) Icons.Default.Close else Icons.Default.Search,
                            contentDescription = null,
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(Modifier.width(6.dp))
                        Text(if (uiState.isScanningApps) "Stop Scan" else "Scan Installed")
                    }

                    OutlinedButton(
                        onClick = onPickExternalApk,
                        shape = RoundedCornerShape(10.dp)
                    ) {
                        Icon(Icons.Default.FolderOpen, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("Pick .APK")
                    }
                }

                Spacer(Modifier.height(8.dp))

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    FilterChip(
                        selected = uiState.heuristicEnabled,
                        onClick = { onToggleHeuristic(!uiState.heuristicEnabled) },
                        label = { Text("Heuristic", fontSize = 11.sp) }
                    )
                    FilterChip(
                        selected = uiState.includeSystemApps,
                        onClick = { onToggleSystemApps(!uiState.includeSystemApps) },
                        label = { Text("System Apps", fontSize = 11.sp) }
                    )
                    FilterChip(
                        selected = onlyWithTelemetry,
                        onClick = { onlyWithTelemetry = !onlyWithTelemetry },
                        label = { Text("Offenders Only", fontSize = 11.sp) }
                    )
                }

                Text(
                    text = uiState.scanStatusText,
                    color = DosColors.TextSecondary,
                    fontSize = 11.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )

                if (uiState.isScanningApps && uiState.scanProgressTotal > 0) {
                    Spacer(Modifier.height(6.dp))
                    LinearProgressIndicator(
                        progress = { uiState.scanProgressCurrent.toFloat() / uiState.scanProgressTotal },
                        modifier = Modifier.fillMaxWidth().height(5.dp).clip(RoundedCornerShape(4.dp)),
                        color = DosColors.Crimson,
                        trackColor = DosColors.SurfaceElevated
                    )
                }
            }
        }

        Spacer(Modifier.height(10.dp))

        OutlinedTextField(
            value = searchQuery,
            onValueChange = { searchQuery = it },
            placeholder = { Text("Search apps, packages, domains, SDKs...", fontSize = 13.sp) },
            leadingIcon = { Icon(Icons.Default.Search, contentDescription = null, modifier = Modifier.size(18.dp)) },
            singleLine = true,
            shape = RoundedCornerShape(10.dp),
            modifier = Modifier.fillMaxWidth()
        )

        Spacer(Modifier.height(10.dp))

        LazyColumn(
            modifier = Modifier.weight(1f),
            verticalArrangement = Arrangement.spacedBy(8.dp),
            contentPadding = PaddingValues(bottom = 20.dp)
        ) {
            items(filtered, key = { "${it.packageName}:${it.apkPath}" }) { app ->
                AppAuditRow(app = app, onClick = { onSelectApp(app) })
            }
        }
    }

    // Selected App Inspector & On-Device APK Binary Patcher Dialog
    val selected = uiState.selectedApp
    if (selected != null) {
        AppPatcherDetailDialog(
            app = selected,
            uiState = uiState,
            onDismiss = { onSelectApp(null) },
            onToggleLoopbackMode = onToggleLoopbackMode,
            onPatch = { onPatchApp(selected) },
            onInstallApk = onInstallApk,
            onShareFile = onShareFile,
            onSaveDiscoveredHosts = onSaveDiscoveredHosts
        )
    }
}

@Composable
private fun AppAuditRow(app: AppScanResult, onClick: () -> Unit) {
    Card(
        colors = CardDefaults.cardColors(containerColor = DosColors.Surface),
        shape = RoundedCornerShape(12.dp),
        modifier = Modifier
            .fillMaxWidth()
            .border(1.dp, DosColors.Border, RoundedCornerShape(12.dp))
            .clickable(onClick = onClick)
    ) {
        Column(modifier = Modifier.padding(12.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(
                            text = app.appName,
                            color = DosColors.TextPrimary,
                            fontWeight = FontWeight.Bold,
                            fontSize = 14.sp,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        if (app.isSystemApp) {
                            Spacer(Modifier.width(6.dp))
                            Surface(color = DosColors.SurfaceElevated, shape = RoundedCornerShape(4.dp)) {
                                Text(
                                    "SYS",
                                    color = DosColors.TextMuted,
                                    fontSize = 9.sp,
                                    fontWeight = FontWeight.Bold,
                                    modifier = Modifier.padding(horizontal = 4.dp, vertical = 1.dp)
                                )
                            }
                        }
                    }
                    Text(
                        text = app.packageName,
                        color = DosColors.TextMuted,
                        fontSize = 11.sp,
                        fontFamily = FontFamily.Monospace,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                Spacer(Modifier.width(8.dp))
                GradeBadge(app.grade, app.shameScore)
            }

            Spacer(Modifier.height(6.dp))

            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                SmallPill("${app.uniqueKnownHosts.size} Known Hosts", DosColors.Crimson)
                if (app.uniqueDiscoveredHosts.isNotEmpty()) {
                    SmallPill("${app.uniqueDiscoveredHosts.size} Discovered", DosColors.Amber)
                }
                SmallPill("${app.detectedSdks.size} SDKs", DosColors.Sky)
            }
        }
    }
}

@Composable
private fun SmallPill(text: String, tint: androidx.compose.ui.graphics.Color) {
    Surface(color = tint.copy(alpha = 0.14f), shape = RoundedCornerShape(6.dp)) {
        Text(
            text = text,
            color = tint,
            fontSize = 10.sp,
            fontWeight = FontWeight.SemiBold,
            modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
        )
    }
}

@Composable
private fun AppPatcherDetailDialog(
    app: AppScanResult,
    uiState: DosUiState,
    onDismiss: () -> Unit,
    onToggleLoopbackMode: (Boolean) -> Unit,
    onPatch: () -> Unit,
    onInstallApk: (File) -> Unit,
    onShareFile: (File, String) -> Unit,
    onSaveDiscoveredHosts: (Collection<String>) -> Unit
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = DosColors.Surface,
        title = {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(app.appName, color = DosColors.TextPrimary, fontWeight = FontWeight.Bold, fontSize = 16.sp)
                    Text(app.packageName, color = DosColors.TextMuted, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                }
                GradeBadge(app.grade, app.shameScore)
            }
        },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(max = 440.dp)
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Text(
                    "APK: ${app.apkSizeBytes / 1024} KB · ${app.hits.size} telemetry byte hits · Scanned in ${app.scanDurationMs} ms",
                    color = DosColors.TextSecondary,
                    fontSize = 11.sp
                )

                // Patch mode toggle
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Text(
                        text = if (uiState.useLoopbackPatchMode) "Mode: 0.0.0.0 Loopback" else "Mode: RFC 2606 .invalid (DEX-safe)",
                        color = DosColors.Sky,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.SemiBold
                    )
                    Switch(
                        checked = uiState.useLoopbackPatchMode,
                        onCheckedChange = onToggleLoopbackMode
                    )
                }

                // Patch Action Box
                if (uiState.isPatching) {
                    LinearProgressIndicator(modifier = Modifier.fillMaxWidth(), color = DosColors.Crimson)
                    Text(uiState.patchStatusText, color = DosColors.Amber, fontSize = 12.sp)
                } else if (uiState.lastPatchResult != null) {
                    val pr = uiState.lastPatchResult
                    Card(
                        colors = CardDefaults.cardColors(
                            containerColor = if (pr.success) DosColors.EmeraldDim else DosColors.CrimsonDim
                        ),
                        shape = RoundedCornerShape(10.dp)
                    ) {
                        Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            Text(
                                text = uiState.patchStatusText,
                                color = if (pr.success) DosColors.Emerald else DosColors.Crimson,
                                fontSize = 12.sp,
                                fontWeight = FontWeight.Bold
                            )
                            if (pr.success && pr.outputApk != null) {
                                Text(
                                    "Signed with APK v1 + v2 · Original backed up to ${pr.backupApk?.name}",
                                    color = DosColors.TextSecondary,
                                    fontSize = 11.sp
                                )
                                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    Button(
                                        onClick = { onInstallApk(pr.outputApk) },
                                        colors = ButtonDefaults.buttonColors(containerColor = DosColors.Emerald),
                                        modifier = Modifier.weight(1f)
                                    ) {
                                        Text("Install Patched", fontSize = 12.sp)
                                    }
                                    OutlinedButton(
                                        onClick = { onShareFile(pr.outputApk, "application/vnd.android.package-archive") },
                                        modifier = Modifier.weight(1f)
                                    ) {
                                        Text("Export APK", fontSize = 12.sp)
                                    }
                                }
                            }
                        }
                    }
                }

                // Known blocked hosts
                if (app.uniqueKnownHosts.isNotEmpty()) {
                    SectionLabel("BLOCKED TELEMETRY HOSTS (${app.uniqueKnownHosts.size})", DosColors.Crimson)
                    app.uniqueKnownHosts.take(25).forEach { host ->
                        Text("• $host", color = DosColors.TextPrimary, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                    }
                    if (app.uniqueKnownHosts.size > 25) {
                        Text("... +${app.uniqueKnownHosts.size - 25} more", color = DosColors.TextMuted, fontSize = 11.sp)
                    }
                }

                // Heuristic discovered hosts
                if (app.uniqueDiscoveredHosts.isNotEmpty()) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        SectionLabel("DISCOVERED HEURISTIC (${app.uniqueDiscoveredHosts.size})", DosColors.Amber)
                        TextButton(onClick = { onSaveDiscoveredHosts(app.uniqueDiscoveredHosts) }) {
                            Text("Save -> YAML", color = DosColors.Amber, fontSize = 11.sp)
                        }
                    }
                    app.uniqueDiscoveredHosts.take(20).forEach { host ->
                        Text("• [NEW] $host", color = DosColors.Amber, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                    }
                }

                // Tracker SDKs
                if (app.detectedSdks.isNotEmpty()) {
                    SectionLabel("TRACKER SDKs (${app.detectedSdks.size})", DosColors.Sky)
                    app.detectedSdks.forEach { sdk ->
                        Text("• ${sdk.name} (${sdk.vendor} · ${sdk.category})", color = DosColors.TextPrimary, fontSize = 11.sp)
                    }
                }

                // Tracking Permissions
                if (app.trackingPermissions.isNotEmpty()) {
                    SectionLabel("TRACKING PERMISSIONS (${app.trackingPermissions.size})", DosColors.TextSecondary)
                    app.trackingPermissions.forEach { p ->
                        Text("• ${p.shortName}: ${p.reason}", color = DosColors.TextSecondary, fontSize = 11.sp)
                    }
                }

                // Telemetry Manifest Components
                if (app.telemetryComponents.isNotEmpty()) {
                    SectionLabel("TELEMETRY SERVICES / RECEIVERS (${app.telemetryComponents.size})", DosColors.TextSecondary)
                    app.telemetryComponents.take(12).forEach { c ->
                        Text("• $c", color = DosColors.TextMuted, fontSize = 10.sp, fontFamily = FontFamily.Monospace)
                    }
                }
            }
        },
        confirmButton = {
            Button(
                onClick = onPatch,
                enabled = !uiState.isPatching && app.hits.isNotEmpty(),
                colors = ButtonDefaults.buttonColors(containerColor = DosColors.Crimson)
            ) {
                Icon(Icons.Default.Build, contentDescription = null, modifier = Modifier.size(16.dp))
                Spacer(Modifier.width(6.dp))
                Text("Patch & Sign APK")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Close", color = DosColors.TextSecondary)
            }
        }
    )
}

@Composable
private fun SectionLabel(text: String, color: androidx.compose.ui.graphics.Color) {
    Text(
        text = text,
        color = color,
        fontSize = 11.sp,
        fontWeight = FontWeight.ExtraBold,
        letterSpacing = 0.6.sp
    )
}
