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
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.domainsofshame.android.ui.theme.DosColors
import com.domainsofshame.android.vpn.DnsAction
import com.domainsofshame.android.vpn.DnsMonitorSnapshot
import com.domainsofshame.android.vpn.LiveDnsEvent
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun LiveDnsScreen(
    dnsState: DnsMonitorSnapshot,
    onToggleVpn: () -> Unit,
    onSelectUpstream: (String) -> Unit,
    onToggleHeuristic: (Boolean) -> Unit,
    onSaveDiscovered: (Collection<String>) -> Unit,
    onClearLogs: () -> Unit,
    onQuickBlockDomain: (String) -> Unit,
    onQuickAllowDomain: (String) -> Unit
) {
    var filterMode by remember { mutableStateOf("ALL") }
    val timeFmt = remember { SimpleDateFormat("HH:mm:ss", Locale.US) }

    val filteredEvents = remember(dnsState.recentEvents, filterMode) {
        when (filterMode) {
            "BLOCKED" -> dnsState.recentEvents.filter { it.action != DnsAction.ALLOWED }
            "DISCOVERED" -> dnsState.recentEvents.filter { it.action == DnsAction.BLOCKED_HEURISTIC }
            "ALLOWED" -> dnsState.recentEvents.filter { it.action == DnsAction.ALLOWED }
            else -> dnsState.recentEvents
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(DosColors.Background)
            .padding(horizontal = 16.dp)
    ) {
        Spacer(Modifier.height(12.dp))

        Card(
            colors = CardDefaults.cardColors(containerColor = DosColors.Surface),
            shape = RoundedCornerShape(14.dp),
            modifier = Modifier.fillMaxWidth().border(1.dp, DosColors.Border, RoundedCornerShape(14.dp))
        ) {
            Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column {
                        Text(
                            text = if (dnsState.isRunning) "LIVE DNS SINKHOLE · ACTIVE" else "LIVE DNS SINKHOLE · STOPPED",
                            color = if (dnsState.isRunning) DosColors.Emerald else DosColors.TextPrimary,
                            fontWeight = FontWeight.ExtraBold,
                            fontSize = 13.sp
                        )
                        Text(
                            text = "${dnsState.totalQueries} queries · ${dnsState.knownBlocked} known · ${dnsState.heuristicBlocked} heuristic",
                            color = DosColors.TextSecondary,
                            fontSize = 11.sp
                        )
                    }
                    Button(
                        onClick = onToggleVpn,
                        colors = ButtonDefaults.buttonColors(
                            containerColor = if (dnsState.isRunning) DosColors.Crimson else DosColors.Emerald
                        ),
                        shape = RoundedCornerShape(10.dp)
                    ) {
                        Text(if (dnsState.isRunning) "Stop" else "Start", fontWeight = FontWeight.Bold)
                    }
                }

                // Upstream DNS pills
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    listOf("1.1.1.1" to "Cloudflare", "9.9.9.9" to "Quad9", "94.140.14.14" to "AdGuard", "8.8.8.8" to "Google").forEach { (ip, label) ->
                        FilterChip(
                            selected = dnsState.upstreamDns == ip,
                            onClick = { onSelectUpstream(ip) },
                            label = { Text(label, fontSize = 11.sp) }
                        )
                    }
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Switch(
                            checked = dnsState.heuristicBlockingEnabled,
                            onCheckedChange = onToggleHeuristic
                        )
                        Spacer(Modifier.width(8.dp))
                        Text("Live Heuristic Discovery", color = DosColors.TextPrimary, fontSize = 12.sp)
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                        if (dnsState.discoveredHosts.isNotEmpty()) {
                            FilledTonalButton(
                                onClick = { onSaveDiscovered(dnsState.discoveredHosts) },
                                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp)
                            ) {
                                Text("Save ${dnsState.discoveredHosts.size} -> YAML", fontSize = 11.sp)
                            }
                        }
                        IconButton(onClick = onClearLogs) {
                            Icon(Icons.Default.DeleteSweep, contentDescription = "Clear", tint = DosColors.TextSecondary)
                        }
                    }
                }
            }
        }

        Spacer(Modifier.height(8.dp))

        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            listOf("ALL" to "All", "BLOCKED" to "Blocked", "DISCOVERED" to "Discovered", "ALLOWED" to "Allowed").forEach { (id, label) ->
                FilterChip(
                    selected = filterMode == id,
                    onClick = { filterMode = id },
                    label = { Text(label, fontSize = 11.sp) }
                )
            }
        }

        Spacer(Modifier.height(6.dp))

        if (filteredEvents.isEmpty()) {
            Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                Text(
                    text = if (dnsState.isRunning) "Waiting for DNS traffic..." else "Start the DNS Sinkhole to inspect & block live telemetry queries.",
                    color = DosColors.TextMuted,
                    fontSize = 13.sp
                )
            }
        } else {
            LazyColumn(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(6.dp),
                contentPadding = PaddingValues(bottom = 20.dp)
            ) {
                items(filteredEvents) { ev ->
                    DnsEventRow(
                        event = ev,
                        timeText = timeFmt.format(Date(ev.timestampMs)),
                        onBlock = { onQuickBlockDomain(ev.domain) },
                        onAllow = { onQuickAllowDomain(ev.domain) }
                    )
                }
            }
        }
    }
}

@Composable
private fun DnsEventRow(
    event: LiveDnsEvent,
    timeText: String,
    onBlock: () -> Unit,
    onAllow: () -> Unit
) {
    val (badgeText, badgeBg, badgeFg) = when (event.action) {
        DnsAction.BLOCKED_KNOWN -> Triple("BLOCKED", DosColors.CrimsonDim, DosColors.Crimson)
        DnsAction.BLOCKED_HEURISTIC -> Triple("DISCOVERED", DosColors.AmberDim, DosColors.Amber)
        DnsAction.ALLOWED -> Triple("ALLOWED", DosColors.EmeraldDim, DosColors.Emerald)
    }

    Card(
        colors = CardDefaults.cardColors(containerColor = DosColors.Surface),
        shape = RoundedCornerShape(10.dp),
        modifier = Modifier.fillMaxWidth().border(1.dp, DosColors.Border, RoundedCornerShape(10.dp))
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Surface(color = badgeBg, shape = RoundedCornerShape(4.dp)) {
                        Text(
                            text = badgeText,
                            color = badgeFg,
                            fontSize = 9.sp,
                            fontWeight = FontWeight.ExtraBold,
                            modifier = Modifier.padding(horizontal = 5.dp, vertical = 2.dp)
                        )
                    }
                    Spacer(Modifier.width(6.dp))
                    Text(
                        text = "$timeText · ${event.qtype}",
                        color = DosColors.TextMuted,
                        fontSize = 10.sp,
                        fontFamily = FontFamily.Monospace
                    )
                }
                Spacer(Modifier.height(3.dp))
                Text(
                    text = event.domain,
                    color = DosColors.TextPrimary,
                    fontSize = 12.sp,
                    fontFamily = FontFamily.Monospace,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                if (event.action != DnsAction.ALLOWED) {
                    Text(
                        text = "Rule: ${event.rule} (${event.category})",
                        color = DosColors.TextSecondary,
                        fontSize = 10.sp
                    )
                }
            }
            IconButton(onClick = if (event.action == DnsAction.ALLOWED) onBlock else onAllow) {
                Icon(
                    imageVector = if (event.action == DnsAction.ALLOWED) Icons.Default.Block else Icons.Default.CheckCircleOutline,
                    contentDescription = null,
                    tint = if (event.action == DnsAction.ALLOWED) DosColors.Crimson else DosColors.Emerald,
                    modifier = Modifier.size(18.dp)
                )
            }
        }
    }
}
