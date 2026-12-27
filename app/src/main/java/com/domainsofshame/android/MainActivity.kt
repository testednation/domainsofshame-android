package com.domainsofshame.android

import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.unit.sp
import androidx.core.content.FileProvider
import androidx.lifecycle.lifecycleScope
import com.domainsofshame.android.hardener.AndroidSystemHardener
import com.domainsofshame.android.ui.screens.*
import com.domainsofshame.android.ui.theme.DosColors
import com.domainsofshame.android.ui.theme.DosTheme
import com.domainsofshame.android.vpn.DnsSinkholeState
import com.domainsofshame.android.vpn.DnsSinkholeVpnService
import kotlinx.coroutines.launch
import java.io.File

class MainActivity : ComponentActivity() {

    private val viewModel: DosViewModel by viewModels()

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == RESULT_OK) {
            startVpnSinkholeService()
        } else {
            viewModel.showMessage("VPN permission denied — DNS sinkhole not started")
        }
    }

    private val pickApkLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            viewModel.scanExternalApkUri(uri)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        setContent {
            DosTheme {
                val uiState by viewModel.uiState.collectAsState()
                val dnsState by viewModel.dnsState.collectAsState()
                var currentTab by remember { mutableIntStateOf(0) }
                val snackbarHostState = remember { SnackbarHostState() }

                LaunchedEffect(uiState.snackbarMessage) {
                    val msg = uiState.snackbarMessage
                    if (msg != null) {
                        snackbarHostState.showSnackbar(msg)
                        viewModel.clearSnackbar()
                    }
                }

                Scaffold(
                    containerColor = DosColors.Background,
                    snackbarHost = { SnackbarHost(snackbarHostState) },
                    bottomBar = {
                        NavigationBar(containerColor = DosColors.Surface) {
                            NavTab.entries.forEachIndexed { idx, tab ->
                                NavigationBarItem(
                                    selected = currentTab == idx,
                                    onClick = { currentTab = idx },
                                    icon = { Icon(tab.icon, contentDescription = tab.label) },
                                    label = { Text(tab.label, fontSize = 10.sp) },
                                    colors = NavigationBarItemDefaults.colors(
                                        selectedIconColor = DosColors.Crimson,
                                        selectedTextColor = DosColors.Crimson,
                                        indicatorColor = DosColors.CrimsonDim,
                                        unselectedIconColor = DosColors.TextSecondary,
                                        unselectedTextColor = DosColors.TextSecondary
                                    )
                                )
                            }
                        }
                    }
                ) { innerPadding ->
                    Box(modifier = Modifier.padding(innerPadding)) {
                        when (currentTab) {
                            0 -> DashboardScreen(
                                uiState = uiState,
                                dnsState = dnsState,
                                onToggleVpn = { toggleVpnSinkhole() },
                                onQuickScanApps = {
                                    currentTab = 1
                                    viewModel.startInstalledAppsScan()
                                },
                                onOpenAppDetail = { app ->
                                    viewModel.selectApp(app)
                                    currentTab = 1
                                },
                                onNavigateTab = { currentTab = it }
                            )
                            1 -> AppsPatcherScreen(
                                uiState = uiState,
                                onStartScan = { viewModel.startInstalledAppsScan() },
                                onCancelScan = { viewModel.cancelScan() },
                                onPickExternalApk = {
                                    pickApkLauncher.launch(arrayOf("application/vnd.android.package-archive", "*/*"))
                                },
                                onToggleHeuristic = { viewModel.setHeuristicEnabled(it) },
                                onToggleSystemApps = { viewModel.setIncludeSystemApps(it) },
                                onToggleLoopbackMode = { viewModel.setUseLoopbackPatchMode(it) },
                                onSelectApp = { viewModel.selectApp(it) },
                                onPatchApp = { viewModel.patchSelectedApp(it) },
                                onInstallApk = { installPatchedApk(it) },
                                onShareFile = { file, mime -> shareLocalFile(file, mime) },
                                onSaveDiscoveredHosts = { viewModel.saveDiscoveredHostsToYaml(it) }
                            )
                            2 -> LiveDnsScreen(
                                dnsState = dnsState,
                                onToggleVpn = { toggleVpnSinkhole() },
                                onSelectUpstream = { viewModel.setUpstreamDns(it) },
                                onToggleHeuristic = { viewModel.setHeuristicEnabled(it) },
                                onSaveDiscovered = { viewModel.saveDiscoveredHostsToYaml(it) },
                                onClearLogs = { DnsSinkholeState.clearLogs() },
                                onQuickBlockDomain = { viewModel.addCustomRule(it, isAllow = false) },
                                onQuickAllowDomain = { viewModel.addCustomRule(it, isAllow = true) }
                            )
                            3 -> SystemHardenerScreen(
                                uiState = uiState,
                                onRefresh = { viewModel.refreshHardenerPackages() },
                                onRunRootDebloat = { viewModel.runRootDebloat(it) },
                                onRunRootHosts = { viewModel.runRootHosts(it) },
                                onExportAdbBash = { restore ->
                                    exportTextAndShare(
                                        fileName = if (restore) "Restore-AndroidTelemetry.sh" else "Harden-AndroidTelemetry.sh",
                                        content = AndroidSystemHardener.generateAdbBashScript(
                                            detected = uiState.detectedBloatPackages,
                                            restore = restore
                                        )
                                    )
                                },
                                onExportAdbPowerShell = { restore ->
                                    exportTextAndShare(
                                        fileName = if (restore) "Restore-AndroidTelemetry.ps1" else "Harden-AndroidTelemetry.ps1",
                                        content = AndroidSystemHardener.generateAdbPowerShellScript(
                                            detected = uiState.detectedBloatPackages,
                                            restore = restore
                                        )
                                    )
                                },
                                onOpenPrivateDnsSettings = { openSystemSettings(Settings.ACTION_WIRELESS_SETTINGS) },
                                onOpenPrivacySettings = { openSystemSettings(Settings.ACTION_PRIVACY_SETTINGS) },
                                onOpenUsageAccessSettings = { openSystemSettings(Settings.ACTION_USAGE_ACCESS_SETTINGS) }
                            )
                            4 -> BlocklistDbScreen(
                                db = uiState.db,
                                onToggleCategory = { name, enabled -> viewModel.toggleCategory(name, enabled) },
                                onAddCustomRule = { host, isAllow -> viewModel.addCustomRule(host, isAllow) },
                                onRemoveCustomRule = { viewModel.removeCustomRule(it) },
                                onExportFormat = { fmt -> exportBlocklist(fmt) },
                                onResetDb = { viewModel.resetDatabaseToBundled() }
                            )
                        }
                    }
                }
            }
        }
    }

    private fun toggleVpnSinkhole() {
        if (DnsSinkholeState.snapshot.value.isRunning) {
            val stopIntent = Intent(this, DnsSinkholeVpnService::class.java).apply {
                action = DnsSinkholeVpnService.ACTION_STOP
            }
            startService(stopIntent)
            return
        }
        val prep = VpnService.prepare(this)
        if (prep != null) {
            vpnPermissionLauncher.launch(prep)
        } else {
            startVpnSinkholeService()
        }
    }

    private fun startVpnSinkholeService() {
        val startIntent = Intent(this, DnsSinkholeVpnService::class.java).apply {
            action = DnsSinkholeVpnService.ACTION_START
            putExtra(DnsSinkholeVpnService.EXTRA_UPSTREAM_DNS, DnsSinkholeState.snapshot.value.upstreamDns)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(startIntent)
        } else {
            startService(startIntent)
        }
    }

    private fun installPatchedApk(apkFile: File) {
        try {
            val uri = FileProvider.getUriForFile(this, "$packageName.fileprovider", apkFile)
            val intent = Intent(Intent.ACTION_VIEW).apply {
                setDataAndType(uri, "application/vnd.android.package-archive")
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            startActivity(intent)
        } catch (e: Exception) {
            viewModel.showMessage("Cannot launch APK installer: ${e.message}")
        }
    }

    private fun shareLocalFile(file: File, mimeType: String) {
        try {
            val uri = FileProvider.getUriForFile(this, "$packageName.fileprovider", file)
            val intent = Intent(Intent.ACTION_SEND).apply {
                type = mimeType
                putExtra(Intent.EXTRA_STREAM, uri)
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }
            startActivity(Intent.createChooser(intent, "Export ${file.name}"))
        } catch (e: Exception) {
            viewModel.showMessage("Export failed: ${e.message}")
        }
    }

    private fun exportTextAndShare(fileName: String, content: String) {
        lifecycleScope.launch {
            val file = viewModel.writeExportFile(fileName, content)
            shareLocalFile(file, "text/plain")
        }
    }

    private fun exportBlocklist(format: String) {
        val db = viewModel.uiState.value.db ?: return
        val ver = BuildConfig.VERSION_NAME
        val (name, text) = when (format) {
            "hosts" -> "domains-of-shame-hosts.txt" to db.generateHostsFile(ver)
            "adguard" -> "domains-of-shame-adguard.txt" to db.generateAdGuardList(ver)
            "flat" -> "domains-of-shame-blocklist.txt" to db.generateFlatBlocklist(ver)
            else -> "domains.yml" to db.rawYaml
        }
        exportTextAndShare(name, text)
    }

    private fun openSystemSettings(action: String) {
        try {
            startActivity(Intent(action))
        } catch (_: Exception) {
            startActivity(Intent(Settings.ACTION_SETTINGS))
        }
    }

    private enum class NavTab(val label: String, val icon: ImageVector) {
        DASHBOARD("Shield", Icons.Default.Shield),
        APPS("Apps", Icons.Default.Apps),
        DNS("Live DNS", Icons.Default.Dns),
        HARDEN("Harden", Icons.Default.Tune),
        DATABASE("Blocklist", Icons.Default.Storage)
    }
}
