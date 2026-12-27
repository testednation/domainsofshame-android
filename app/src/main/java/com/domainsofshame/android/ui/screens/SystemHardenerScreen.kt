package com.domainsofshame.android.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.domainsofshame.android.DosUiState
import com.domainsofshame.android.hardener.AndroidSystemHardener
import com.domainsofshame.android.hardener.BloatAction
import com.domainsofshame.android.hardener.DetectedTelemetryPackage
import com.domainsofshame.android.ui.theme.DosColors

@Composable
fun SystemHardenerScreen(
    uiState: DosUiState,
    onRefresh: () -> Unit,
    onRunRootDebloat: (restore: Boolean) -> Unit,
    onRunRootHosts: (remove: Boolean) -> Unit,
    onExportAdbBash: (restore: Boolean) -> Unit,
    onExportAdbPowerShell: (restore: Boolean) -> Unit,
    onOpenPrivateDnsSettings: () -> Unit,
    onOpenPrivacySettings: () -> Unit,
    onOpenUsageAccessSettings: () -> Unit
) {
    val activeBloat = uiState.detectedBloatPackages.count { it.isEnabled }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .background(DosColors.Background)
            .padding(horizontal = 16.dp),
        contentPadding = PaddingValues(top = 12.dp, bottom = 24.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        // Mode & Actions Card
        item {
            Card(
                colors = CardDefaults.cardColors(containerColor = DosColors.Surface),
                shape = RoundedCornerShape(14.dp),
                modifier = Modifier.fillMaxWidth().border(1.dp, DosColors.Border, RoundedCornerShape(14.dp))
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column {
                            Text(
                                text = "ANDROID SYSTEM TELEMETRY HARDENER",
                                color = DosColors.TextPrimary,
                                fontWeight = FontWeight.ExtraBold,
                                fontSize = 13.sp
                            )
                            Text(
                                text = if (uiState.isRootAvailable) {
                                    "Root (su) detected — 1-click on-device execution ready"
                                } else {
                                    "Non-root device — export tailored ADB scripts or use Private DNS"
                                },
                                color = if (uiState.isRootAvailable) DosColors.Emerald else DosColors.Sky,
                                fontSize = 11.sp
                            )
                        }
                        IconButton(onClick = onRefresh) {
                            Icon(Icons.Default.Refresh, contentDescription = "Refresh", tint = DosColors.TextSecondary)
                        }
                    }

                    // Root 1-click buttons
                    if (uiState.isRootAvailable) {
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                            Button(
                                onClick = { onRunRootDebloat(false) },
                                enabled = !uiState.isRunningHardener,
                                colors = ButtonDefaults.buttonColors(containerColor = DosColors.Crimson),
                                modifier = Modifier.weight(1f)
                            ) {
                                Text("Root Harden All", fontSize = 12.sp)
                            }
                            OutlinedButton(
                                onClick = { onRunRootDebloat(true) },
                                enabled = !uiState.isRunningHardener,
                                modifier = Modifier.weight(1f)
                            ) {
                                Text("Restore All", fontSize = 12.sp)
                            }
                        }

                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                            Button(
                                onClick = { onRunRootHosts(false) },
                                enabled = !uiState.isRunningHardener,
                                colors = ButtonDefaults.buttonColors(containerColor = DosColors.Emerald),
                                modifier = Modifier.weight(1f)
                            ) {
                                Text("Apply /etc/hosts", fontSize = 12.sp)
                            }
                            OutlinedButton(
                                onClick = { onRunRootHosts(true) },
                                enabled = !uiState.isRunningHardener,
                                modifier = Modifier.weight(1f)
                            ) {
                                Text("Remove hosts", fontSize = 12.sp)
                            }
                        }
                    }

                    // Non-root Tailored ADB Script Export (always available!)
                    Text(
                        text = "TAILORED NON-ROOT ADB SCRIPTS (${uiState.detectedBloatPackages.size} device packages + ${AndroidSystemHardener.SYSTEM_SETTINGS.size} OS settings)",
                        color = DosColors.TextSecondary,
                        fontSize = 10.sp,
                        fontWeight = FontWeight.Bold
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                        FilledTonalButton(
                            onClick = { onExportAdbBash(false) },
                            modifier = Modifier.weight(1f)
                        ) {
                            Icon(Icons.Default.Terminal, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(4.dp))
                            Text("Export .sh", fontSize = 12.sp)
                        }
                        FilledTonalButton(
                            onClick = { onExportAdbPowerShell(false) },
                            modifier = Modifier.weight(1f)
                        ) {
                            Icon(Icons.Default.Code, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(4.dp))
                            Text("Export .ps1", fontSize = 12.sp)
                        }
                        OutlinedButton(
                            onClick = { onExportAdbBash(true) }
                        ) {
                            Text("Restore", fontSize = 11.sp)
                        }
                    }
                }
            }
        }

        // Direct Android System Privacy Shortcuts
        item {
            Card(
                colors = CardDefaults.cardColors(containerColor = DosColors.Surface),
                shape = RoundedCornerShape(14.dp),
                modifier = Modifier.fillMaxWidth().border(1.dp, DosColors.Border, RoundedCornerShape(14.dp))
            ) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(
                        text = "QUICK ANDROID PRIVACY SETTINGS",
                        color = DosColors.TextSecondary,
                        fontSize = 11.sp,
                        fontWeight = FontWeight.Bold
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp), modifier = Modifier.fillMaxWidth()) {
                        OutlinedButton(onClick = onOpenPrivateDnsSettings, modifier = Modifier.weight(1f)) {
                            Text("Private DNS", fontSize = 11.sp)
                        }
                        OutlinedButton(onClick = onOpenPrivacySettings, modifier = Modifier.weight(1f)) {
                            Text("Ads / Privacy", fontSize = 11.sp)
                        }
                        OutlinedButton(onClick = onOpenUsageAccessSettings, modifier = Modifier.weight(1f)) {
                            Text("Usage Access", fontSize = 11.sp)
                        }
                    }
                }
            }
        }

        if (uiState.hardenerLog.isNotBlank()) {
            item {
                Card(
                    colors = CardDefaults.cardColors(containerColor = DosColors.SurfaceElevated),
                    shape = RoundedCornerShape(10.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = uiState.hardenerLog,
                        color = DosColors.Emerald,
                        fontSize = 11.sp,
                        fontFamily = FontFamily.Monospace,
                        modifier = Modifier.padding(10.dp)
                    )
                }
            }
        }

        // Detected OEM & Carrier Bloatware section
        item {
            Text(
                text = "DETECTED OEM / CARRIER TELEMETRY PACKAGES ($activeBloat active / ${uiState.detectedBloatPackages.size} installed)",
                color = DosColors.TextSecondary,
                fontSize = 11.sp,
                fontWeight = FontWeight.Bold
            )
        }

        if (uiState.detectedBloatPackages.isEmpty()) {
            item {
                Card(
                    colors = CardDefaults.cardColors(containerColor = DosColors.EmeraldDim),
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = "No known Motorola, Lenovo, InMobi, Meta stub, Samsung, Xiaomi, Qualcomm, or carrier bloat packages found on this device!",
                        color = DosColors.Emerald,
                        fontSize = 12.sp,
                        modifier = Modifier.padding(14.dp)
                    )
                }
            }
        } else {
            items(uiState.detectedBloatPackages, key = { it.rule.packageName }) { item ->
                DetectedBloatCard(item)
            }
        }

        // Android OS Telemetry Settings section
        item {
            Spacer(Modifier.height(4.dp))
            Text(
                text = "OS TELEMETRY SETTINGS HARDENED (${AndroidSystemHardener.SYSTEM_SETTINGS.size})",
                color = DosColors.TextSecondary,
                fontSize = 11.sp,
                fontWeight = FontWeight.Bold
            )
        }

        items(AndroidSystemHardener.SYSTEM_SETTINGS, key = { it.id }) { setting ->
            Card(
                colors = CardDefaults.cardColors(containerColor = DosColors.Surface),
                shape = RoundedCornerShape(10.dp),
                modifier = Modifier.fillMaxWidth().border(1.dp, DosColors.Border, RoundedCornerShape(10.dp))
            ) {
                Column(modifier = Modifier.padding(10.dp)) {
                    Text(setting.title, color = DosColors.TextPrimary, fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
                    Text(setting.description, color = DosColors.TextSecondary, fontSize = 11.sp)
                    Text(
                        text = "settings put ${setting.namespace} ${setting.key} ${setting.hardenedValue}",
                        color = DosColors.Sky,
                        fontSize = 10.sp,
                        fontFamily = FontFamily.Monospace
                    )
                }
            }
        }
    }
}

@Composable
private fun DetectedBloatCard(item: DetectedTelemetryPackage) {
    val actionLabel = if (item.rule.recommendedAction == BloatAction.DISABLE_PACKAGE) "DISABLE" else "RESTRICT BG"
    Card(
        colors = CardDefaults.cardColors(containerColor = DosColors.Surface),
        shape = RoundedCornerShape(10.dp),
        modifier = Modifier.fillMaxWidth().border(1.dp, DosColors.Border, RoundedCornerShape(10.dp))
    ) {
        Row(
            modifier = Modifier.padding(10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(item.rule.vendor, color = DosColors.Amber, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                    Surface(
                        color = if (item.isEnabled) DosColors.CrimsonDim else DosColors.EmeraldDim,
                        shape = RoundedCornerShape(4.dp)
                    ) {
                        Text(
                            text = if (item.isEnabled) "ACTIVE · $actionLabel" else "DISABLED",
                            color = if (item.isEnabled) DosColors.Crimson else DosColors.Emerald,
                            fontSize = 9.sp,
                            fontWeight = FontWeight.ExtraBold,
                            modifier = Modifier.padding(horizontal = 5.dp, vertical = 1.dp)
                        )
                    }
                }
                Text(item.rule.packageName, color = DosColors.TextPrimary, fontSize = 12.sp, fontFamily = FontFamily.Monospace)
                Text(item.rule.description, color = DosColors.TextSecondary, fontSize = 11.sp)
            }
        }
    }
}
