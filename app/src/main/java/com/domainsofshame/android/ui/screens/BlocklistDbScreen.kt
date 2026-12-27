package com.domainsofshame.android.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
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
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.domainsofshame.android.data.DomainCategory
import com.domainsofshame.android.data.DomainsDatabase
import com.domainsofshame.android.ui.theme.DosColors

@Composable
fun BlocklistDbScreen(
    db: DomainsDatabase?,
    onToggleCategory: (String, Boolean) -> Unit,
    onAddCustomRule: (String, Boolean) -> Unit,
    onRemoveCustomRule: (String) -> Unit,
    onExportFormat: (String) -> Unit,
    onResetDb: () -> Unit
) {
    if (db == null) {
        Box(modifier = Modifier.fillMaxSize().background(DosColors.Background), contentAlignment = Alignment.Center) {
            CircularProgressIndicator(color = DosColors.Crimson)
        }
        return
    }

    var searchQuery by remember { mutableStateOf("") }
    var customInput by remember { mutableStateOf("") }
    var expandedCategory by remember { mutableStateOf<String?>(null) }

    val filteredCategories = remember(db, searchQuery) {
        val q = searchQuery.trim()
        if (q.isEmpty()) db.categories
        else db.categories.filter { cat ->
            cat.displayName.contains(q, ignoreCase = true) ||
                cat.name.contains(q, ignoreCase = true) ||
                cat.domains.any { it.contains(q, ignoreCase = true) }
        }
    }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .background(DosColors.Background)
            .padding(horizontal = 16.dp),
        contentPadding = PaddingValues(top = 12.dp, bottom = 24.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        // Summary & Export Card
        item {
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
                            Text("DOMAINS.YML DATABASE", color = DosColors.TextPrimary, fontWeight = FontWeight.ExtraBold, fontSize = 14.sp)
                            Text(
                                "${db.totalBlockedEntries} blocked rules · ${db.dnsSafeDomains.size} DNS-safe · ${db.totalAllowedEntries} whitelisted",
                                color = DosColors.TextSecondary,
                                fontSize = 11.sp
                            )
                        }
                        TextButton(onClick = onResetDb) {
                            Text("Reset", color = DosColors.Amber, fontSize = 12.sp)
                        }
                    }

                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp), modifier = Modifier.fillMaxWidth()) {
                        FilledTonalButton(onClick = { onExportFormat("yaml") }, modifier = Modifier.weight(1f), contentPadding = PaddingValues(4.dp)) {
                            Text("domains.yml", fontSize = 10.sp)
                        }
                        FilledTonalButton(onClick = { onExportFormat("hosts") }, modifier = Modifier.weight(1f), contentPadding = PaddingValues(4.dp)) {
                            Text("hosts", fontSize = 10.sp)
                        }
                        FilledTonalButton(onClick = { onExportFormat("adguard") }, modifier = Modifier.weight(1f), contentPadding = PaddingValues(4.dp)) {
                            Text("adguard.txt", fontSize = 10.sp)
                        }
                        FilledTonalButton(onClick = { onExportFormat("flat") }, modifier = Modifier.weight(1f), contentPadding = PaddingValues(4.dp)) {
                            Text("blocklist", fontSize = 10.sp)
                        }
                    }
                }
            }
        }

        // Add Custom Rule Card
        item {
            Card(
                colors = CardDefaults.cardColors(containerColor = DosColors.Surface),
                shape = RoundedCornerShape(14.dp),
                modifier = Modifier.fillMaxWidth().border(1.dp, DosColors.Border, RoundedCornerShape(14.dp))
            ) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("CUSTOM BLOCK / ALLOW RULE", color = DosColors.TextSecondary, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                    OutlinedTextField(
                        value = customInput,
                        onValueChange = { customInput = it },
                        placeholder = { Text("telemetry.vendor.com", fontSize = 12.sp) },
                        singleLine = true,
                        shape = RoundedCornerShape(10.dp),
                        modifier = Modifier.fillMaxWidth()
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(
                            onClick = {
                                onAddCustomRule(customInput, false)
                                customInput = ""
                            },
                            colors = ButtonDefaults.buttonColors(containerColor = DosColors.Crimson),
                            modifier = Modifier.weight(1f)
                        ) {
                            Text("Block Domain", fontSize = 12.sp)
                        }
                        Button(
                            onClick = {
                                onAddCustomRule(customInput, true)
                                customInput = ""
                            },
                            colors = ButtonDefaults.buttonColors(containerColor = DosColors.Emerald),
                            modifier = Modifier.weight(1f)
                        ) {
                            Text("Allow Whitelist", fontSize = 12.sp)
                        }
                    }

                    if (db.customBlockedHosts.isNotEmpty() || db.customAllowedHosts.isNotEmpty()) {
                        db.customBlockedHosts.sorted().forEach { h ->
                            CustomRuleRow(host = h, isAllow = false, onRemove = { onRemoveCustomRule(h) })
                        }
                        db.customAllowedHosts.sorted().forEach { h ->
                            CustomRuleRow(host = h, isAllow = true, onRemove = { onRemoveCustomRule(h) })
                        }
                    }
                }
            }
        }

        // Search
        item {
            OutlinedTextField(
                value = searchQuery,
                onValueChange = { searchQuery = it },
                placeholder = { Text("Filter ${db.categories.size} categories or search a domain...", fontSize = 13.sp) },
                leadingIcon = { Icon(Icons.Default.Search, contentDescription = null, modifier = Modifier.size(18.dp)) },
                singleLine = true,
                shape = RoundedCornerShape(10.dp),
                modifier = Modifier.fillMaxWidth()
            )
        }

        // Category List
        items(filteredCategories, key = { it.name }) { cat ->
            CategoryCard(
                category = cat,
                expanded = expandedCategory == cat.name,
                searchQuery = searchQuery.trim(),
                onExpandToggle = {
                    expandedCategory = if (expandedCategory == cat.name) null else cat.name
                },
                onEnabledChange = { onToggleCategory(cat.name, it) }
            )
        }
    }
}

@Composable
private fun CustomRuleRow(host: String, isAllow: Boolean, onRemove: () -> Unit) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(
            text = (if (isAllow) "[ALLOW] " else "[BLOCK] ") + host,
            color = if (isAllow) DosColors.Emerald else DosColors.Crimson,
            fontSize = 11.sp,
            fontFamily = FontFamily.Monospace
        )
        IconButton(onClick = onRemove, modifier = Modifier.size(28.dp)) {
            Icon(Icons.Default.Close, contentDescription = "Remove", tint = DosColors.TextMuted, modifier = Modifier.size(16.dp))
        }
    }
}

@Composable
private fun CategoryCard(
    category: DomainCategory,
    expanded: Boolean,
    searchQuery: String,
    onExpandToggle: () -> Unit,
    onEnabledChange: (Boolean) -> Unit
) {
    Card(
        colors = CardDefaults.cardColors(containerColor = DosColors.Surface),
        shape = RoundedCornerShape(12.dp),
        modifier = Modifier
            .fillMaxWidth()
            .border(1.dp, DosColors.Border, RoundedCornerShape(12.dp))
            .clickable(onClick = onExpandToggle)
    ) {
        Column(modifier = Modifier.padding(12.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(category.displayName, color = DosColors.TextPrimary, fontWeight = FontWeight.Bold, fontSize = 13.sp)
                    Text("${category.domains.size} domains · ${category.name}", color = DosColors.TextMuted, fontSize = 11.sp)
                }
                Switch(checked = category.enabled, onCheckedChange = onEnabledChange)
            }

            if (expanded) {
                Spacer(Modifier.height(8.dp))
                val matching = if (searchQuery.isEmpty()) category.domains else category.domains.filter { it.contains(searchQuery, ignoreCase = true) }
                matching.take(40).forEach { d ->
                    Text("• $d", color = DosColors.TextSecondary, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                }
                if (matching.size > 40) {
                    Text("... +${matching.size - 40} more domains", color = DosColors.TextMuted, fontSize = 10.sp)
                }
            }
        }
    }
}
