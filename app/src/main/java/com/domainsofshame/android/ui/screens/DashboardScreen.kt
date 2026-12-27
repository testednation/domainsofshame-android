package com.domainsofshame.android.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.domainsofshame.android.BuildConfig
import com.domainsofshame.android.DosUiState
import com.domainsofshame.android.scanner.AppScanResult
import com.domainsofshame.android.ui.theme.DosColors
import com.domainsofshame.android.vpn.DnsMonitorSnapshot

@Composable
fun DashboardScreen(
    uiState: DosUiState,
    dnsState: DnsMonitorSnapshot,
    onToggleVpn: () -> Unit,
    onQuickScanApps: () -> Unit,
    onOpenAppDetail: (AppScanResult) -> Unit,
    onNavigateTab: (Int) -> Unit
) {
    val db = uiState.db
    val offenders = uiState.scanResults.filter { it.shameScore > 0 }.take(5)
    val totalEndpoints = uiState.scanResults.sumOf { it.hits.size }
    val activeBloat = uiState.detectedBloatPackages.count { it.isEnabled }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .background(DosColors.Background)
            .padding(horizontal = 16.dp),
        contentPadding = PaddingValues(top = 14.dp, bottom = 24.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // Header
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column {
                    Text(
                        text = "DOMAINS OF SHAME",
                        color = DosColors.TextPrimary,
                        fontSize = 20.sp,
                        fontWeight = FontWeight.ExtraBold,
                        letterSpacing = 1.sp
                    )
                    Text(
                        text = "Android Telemetry Auditor & Patcher · v${BuildConfig.VERSION_NAME}",
                        color = DosColors.TextSecondary,
                        fontSize = 12.sp
                    )
                }
                Surface(
                    color = if (uiState.isRootAvailable) DosColors.EmeraldDim else DosColors.SkyDim,
                    shape = RoundedCornerShape(20.dp)
                ) {
                    Text(
                        text = if (uiState.isRootAvailable) "ROOT READY" else "NON-ROOT",
                        color = if (uiState.isRootAvailable) DosColors.Emerald else DosColors.Sky,
                        fontSize = 11.sp,
                        fontWeight = FontWeight.Bold,
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp)
                    )
                }
            }
        }

        // Hero Local DNS Shield Card
        item {
            val active = dnsState.isRunning
            Card(
                colors = CardDefaults.cardColors(
                    containerColor = if (active) DosColors.EmeraldDim else DosColors.Surface
                ),
                shape = RoundedCornerShape(16.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .border(
                        1.dp,
                        if (active) DosColors.Emerald.copy(alpha = 0.6f) else DosColors.Border,
                        RoundedCornerShape(16.dp)
                    )
            ) {
                Column(modifier = Modifier.padding(16.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Box(
                                modifier = Modifier
                                    .size(44.dp)
                                    .clip(CircleShape)
                                    .background(if (active) DosColors.Emerald else DosColors.CrimsonDim),
                                contentAlignment = Alignment.Center
                            ) {
                                Icon(
                                    imageVector = if (active) Icons.Default.VerifiedUser else Icons.Default.Shield,
                                    contentDescription = null,
                                    tint = if (active) Color.White else DosColors.Crimson,
                                    modifier = Modifier.size(24.dp)
                                )
                            }
                            Spacer(Modifier.width(12.dp))
                            Column {
                                Text(
                                    text = if (active) "DNS Telemetry Shield ON" else "DNS Telemetry Shield OFF",
                                    color = DosColors.TextPrimary,
                                    fontSize = 16.sp,
                                    fontWeight = FontWeight.Bold
                                )
                                Text(
                                    text = if (active) {
                                        "Sinkholing ${db?.dnsSafeDomains?.size ?: 0} domains · Upstream ${dnsState.upstreamDns}"
                                    } else {
                                        "Tap Enable for zero-root, DNS-only local sinkhole"
                                    },
                                    color = DosColors.TextSecondary,
                                    fontSize = 12.sp
                                )
                            }
                        }
                    }

                    Spacer(Modifier.height(14.dp))

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Button(
                            onClick = onToggleVpn,
                            colors = ButtonDefaults.buttonColors(
                                containerColor = if (active) DosColors.Crimson else DosColors.Emerald
                            ),
                            shape = RoundedCornerShape(10.dp),
                            modifier = Modifier.weight(1f)
                        ) {
                            Icon(
                                if (active) Icons.Default.Stop else Icons.Default.PlayArrow,
                                contentDescription = null,
                                modifier = Modifier.size(18.dp)
                            )
                            Spacer(Modifier.width(6.dp))
                            Text(if (active) "Stop Shield" else "Enable Shield", fontWeight = FontWeight.Bold)
                        }

                        OutlinedButton(
                            onClick = onQuickScanApps,
                            shape = RoundedCornerShape(10.dp),
                            modifier = Modifier.weight(1f)
                        ) {
                            Icon(Icons.Default.Search, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(Modifier.width(6.dp))
                            Text(if (uiState.isScanningApps) "Scanning..." else "Scan All Apps")
                        }
                    }
                }
            }
        }

        // 2x2 Metrics Grid
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                MetricTile(
                    title = "Blocklist DB",
                    value = "${db?.totalBlockedEntries ?: 0}",
                    subtitle = "${db?.activeCategoryCount ?: 0} categories",
                    accent = DosColors.Sky,
                    icon = Icons.Default.Storage,
                    modifier = Modifier.weight(1f).clickable { onNavigateTab(4) }
                )
                MetricTile(
                    title = "Live DNS Blocked",
                    value = "${dnsState.totalBlocked}",
                    subtitle = "${dnsState.discoveredHosts.size} heuristic",
                    accent = DosColors.Emerald,
                    icon = Icons.Default.Dns,
                    modifier = Modifier.weight(1f).clickable { onNavigateTab(2) }
                )
            }
            Spacer(Modifier.height(10.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                MetricTile(
                    title = "APK Endpoints",
                    value = "$totalEndpoints",
                    subtitle = "${uiState.scanResults.size} apps scanned",
                    accent = DosColors.Crimson,
                    icon = Icons.Default.BugReport,
                    modifier = Modifier.weight(1f).clickable { onNavigateTab(1) }
                )
                MetricTile(
                    title = "OEM Bloat Active",
                    value = "$activeBloat",
                    subtitle = "${uiState.detectedBloatPackages.size} detected",
                    accent = DosColors.Amber,
                    icon = Icons.Default.Build,
                    modifier = Modifier.weight(1f).clickable { onNavigateTab(3) }
                )
            }
        }

        // Scan Progress Banner if scanning
        if (uiState.isScanningApps) {
            item {
                Card(
                    colors = CardDefaults.cardColors(containerColor = DosColors.Surface),
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(modifier = Modifier.padding(14.dp)) {
                        Text(uiState.scanStatusText, color = DosColors.TextPrimary, fontSize = 13.sp)
                        Spacer(Modifier.height(8.dp))
                        val progress = if (uiState.scanProgressTotal > 0) {
                            uiState.scanProgressCurrent.toFloat() / uiState.scanProgressTotal
                        } else 0f
                        LinearProgressIndicator(
                            progress = { progress },
                            modifier = Modifier.fillMaxWidth().height(6.dp).clip(RoundedCornerShape(4.dp)),
                            color = DosColors.Crimson,
                            trackColor = DosColors.SurfaceElevated
                        )
                    }
                }
            }
        }

        // Hall of Shame Top Offenders
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "HALL OF SHAME · TOP OFFENDERS",
                    color = DosColors.TextSecondary,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.Bold,
                    letterSpacing = 0.8.sp
                )
                if (offenders.isNotEmpty()) {
                    Text(
                        text = "View all ->",
                        color = DosColors.Sky,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.SemiBold,
                        modifier = Modifier.clickable { onNavigateTab(1) }
                    )
                }
            }
        }

        if (offenders.isEmpty()) {
            item {
                Card(
                    colors = CardDefaults.cardColors(containerColor = DosColors.Surface),
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(modifier = Modifier.padding(16.dp)) {
                        Text(
                            text = "No device scan run yet",
                            color = DosColors.TextPrimary,
                            fontWeight = FontWeight.SemiBold,
                            fontSize = 14.sp
                        )
                        Spacer(Modifier.height(4.dp))
                        Text(
                            text = "Tap \"Scan All Apps\" to audit every installed APK's DEX bytecode, native .so libraries, tracker SDKs, and manifest components — then patch & re-sign offenders right on your phone.",
                            color = DosColors.TextSecondary,
                            fontSize = 12.sp,
                            lineHeight = 18.sp
                        )
                    }
                }
            }
        } else {
            items(offenders, key = { it.packageName }) { app ->
                OffenderMiniRow(app = app, onClick = { onOpenAppDetail(app) })
            }
        }
    }
}

@Composable
private fun MetricTile(
    title: String,
    value: String,
    subtitle: String,
    accent: Color,
    icon: ImageVector,
    modifier: Modifier = Modifier
) {
    Card(
        colors = CardDefaults.cardColors(containerColor = DosColors.Surface),
        shape = RoundedCornerShape(14.dp),
        modifier = modifier.border(1.dp, DosColors.Border, RoundedCornerShape(14.dp))
    ) {
        Column(modifier = Modifier.padding(14.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(title, color = DosColors.TextSecondary, fontSize = 12.sp)
                Icon(icon, contentDescription = null, tint = accent, modifier = Modifier.size(18.dp))
            }
            Spacer(Modifier.height(6.dp))
            Text(value, color = DosColors.TextPrimary, fontSize = 24.sp, fontWeight = FontWeight.ExtraBold)
            Text(subtitle, color = DosColors.TextMuted, fontSize = 11.sp)
        }
    }
}

@Composable
fun GradeBadge(grade: String, score: Int) {
    val (bg, fg) = when (grade) {
        "A+", "A" -> DosColors.EmeraldDim to DosColors.Emerald
        "B" -> DosColors.SkyDim to DosColors.Sky
        "C" -> DosColors.AmberDim to DosColors.Amber
        else -> DosColors.CrimsonDim to DosColors.Crimson
    }
    Surface(color = bg, shape = RoundedCornerShape(8.dp)) {
        Text(
            text = "$grade · $score",
            color = fg,
            fontSize = 12.sp,
            fontWeight = FontWeight.ExtraBold,
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)
        )
    }
}

@Composable
private fun OffenderMiniRow(app: AppScanResult, onClick: () -> Unit) {
    Card(
        colors = CardDefaults.cardColors(containerColor = DosColors.Surface),
        shape = RoundedCornerShape(12.dp),
        modifier = Modifier
            .fillMaxWidth()
            .border(1.dp, DosColors.Border, RoundedCornerShape(12.dp))
            .clickable(onClick = onClick)
    ) {
        Row(
            modifier = Modifier.padding(12.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = app.appName,
                    color = DosColors.TextPrimary,
                    fontWeight = FontWeight.Bold,
                    fontSize = 14.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Text(
                    text = "${app.uniqueKnownHosts.size} blocked hosts · ${app.detectedSdks.size} tracker SDKs · ${app.hits.size} refs",
                    color = DosColors.TextSecondary,
                    fontSize = 12.sp
                )
            }
            Spacer(Modifier.width(8.dp))
            GradeBadge(app.grade, app.shameScore)
        }
    }
}
