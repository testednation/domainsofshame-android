package com.domainsofshame.android

import android.app.Application
import android.net.Uri
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.domainsofshame.android.data.DomainsDatabase
import com.domainsofshame.android.data.DosPreferences
import com.domainsofshame.android.hardener.AndroidSystemHardener
import com.domainsofshame.android.hardener.DetectedTelemetryPackage
import com.domainsofshame.android.patcher.ApkPatchResult
import com.domainsofshame.android.patcher.ApkTelemetryPatcher
import com.domainsofshame.android.patcher.PatchMode
import com.domainsofshame.android.scanner.ApkTelemetryScanner
import com.domainsofshame.android.scanner.AppScanResult
import com.domainsofshame.android.vpn.DnsSinkholeState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File

data class DosUiState(
    val db: DomainsDatabase? = null,
    val heuristicEnabled: Boolean = true,
    val includeSystemApps: Boolean = true,
    val useLoopbackPatchMode: Boolean = false,
    val isScanningApps: Boolean = false,
    val scanProgressCurrent: Int = 0,
    val scanProgressTotal: Int = 0,
    val scanStatusText: String = "Ready to scan installed apps & APKs",
    val scanResults: List<AppScanResult> = emptyList(),
    val selectedApp: AppScanResult? = null,
    val isPatching: Boolean = false,
    val patchStatusText: String = "",
    val lastPatchResult: ApkPatchResult? = null,
    val detectedBloatPackages: List<DetectedTelemetryPackage> = emptyList(),
    val isRootAvailable: Boolean = false,
    val hardenerLog: String = "",
    val isRunningHardener: Boolean = false,
    val snackbarMessage: String? = null
)

class DosViewModel(application: Application) : AndroidViewModel(application) {

    private val prefs = DosPreferences(application)
    private val _uiState = MutableStateFlow(DosUiState())
    val uiState: StateFlow<DosUiState> = _uiState.asStateFlow()

    val dnsState = DnsSinkholeState.snapshot

    private var scanJob: Job? = null

    init {
        viewModelScope.launch(Dispatchers.IO) {
            val loadedDb = prefs.loadDatabase()
            DnsSinkholeState.setDatabase(loadedDb)
            DnsSinkholeState.setUpstreamDns(prefs.upstreamDns)
            DnsSinkholeState.setHeuristicBlocking(prefs.heuristicEnabled)

            val bloat = AndroidSystemHardener.detectInstalledTelemetryPackages(getApplication())
            val root = AndroidSystemHardener.isRootAvailable()

            _uiState.update {
                it.copy(
                    db = loadedDb,
                    heuristicEnabled = prefs.heuristicEnabled,
                    includeSystemApps = prefs.includeSystemApps,
                    useLoopbackPatchMode = prefs.useLoopbackPatchMode,
                    detectedBloatPackages = bloat,
                    isRootAvailable = root
                )
            }
        }
    }

    fun clearSnackbar() {
        _uiState.update { it.copy(snackbarMessage = null) }
    }

    fun showMessage(msg: String) {
        _uiState.update { it.copy(snackbarMessage = msg) }
    }

    fun setHeuristicEnabled(enabled: Boolean) {
        prefs.heuristicEnabled = enabled
        DnsSinkholeState.setHeuristicBlocking(enabled)
        _uiState.update { it.copy(heuristicEnabled = enabled) }
    }

    fun setIncludeSystemApps(include: Boolean) {
        prefs.includeSystemApps = include
        _uiState.update { it.copy(includeSystemApps = include) }
    }

    fun setUseLoopbackPatchMode(loopback: Boolean) {
        prefs.useLoopbackPatchMode = loopback
        _uiState.update { it.copy(useLoopbackPatchMode = loopback) }
    }

    fun setUpstreamDns(ip: String) {
        prefs.upstreamDns = ip
        DnsSinkholeState.setUpstreamDns(ip)
    }

    fun selectApp(result: AppScanResult?) {
        _uiState.update { it.copy(selectedApp = result, lastPatchResult = null, patchStatusText = "") }
    }

    fun startInstalledAppsScan() {
        val db = _uiState.value.db ?: return
        if (_uiState.value.isScanningApps) return

        scanJob = viewModelScope.launch(Dispatchers.IO) {
            _uiState.update {
                it.copy(
                    isScanningApps = true,
                    scanProgressCurrent = 0,
                    scanProgressTotal = 0,
                    scanStatusText = "Enumerating installed packages...",
                    scanResults = emptyList()
                )
            }

            val apps = ApkTelemetryScanner.listInstalledApps(
                getApplication(),
                includeSystem = _uiState.value.includeSystemApps
            )
            val total = apps.size
            val results = ArrayList<AppScanResult>(total)
            val enableHeur = _uiState.value.heuristicEnabled

            _uiState.update {
                it.copy(scanProgressTotal = total, scanStatusText = "Scanning 0 / $total APKs...")
            }

            for ((idx, meta) in apps.withIndex()) {
                if (!isActive) break
                val safeBackup = File(
                    prefs.backupsDir,
                    "${File(meta.apkPath).nameWithoutExtension.replace(Regex("[^a-zA-Z0-9._-]"), "_")}.apk.bak"
                )
                val res = ApkTelemetryScanner.scanApkFile(
                    apkFile = File(meta.apkPath),
                    db = db,
                    enableHeuristic = enableHeur,
                    packageName = meta.packageName,
                    appName = meta.appName,
                    versionName = meta.versionName,
                    isSystemApp = meta.isSystemApp,
                    splitApkPaths = meta.splitApkPaths,
                    packageInfo = meta.packageInfo,
                    hasBackup = safeBackup.exists()
                )
                results.add(res)

                if ((idx + 1) % 3 == 0 || idx + 1 == total) {
                    val sorted = results.sortedWith(
                        compareByDescending<AppScanResult> { it.shameScore }
                            .thenByDescending { it.hits.size }
                            .thenBy { it.appName.lowercase() }
                    )
                    _uiState.update {
                        it.copy(
                            scanProgressCurrent = idx + 1,
                            scanStatusText = "Scanned ${idx + 1} / $total — ${meta.appName}",
                            scanResults = sorted
                        )
                    }
                }
            }

            val offenders = results.count { it.shameScore > 0 }
            val totalEndpoints = results.sumOf { it.hits.size }
            _uiState.update {
                it.copy(
                    isScanningApps = false,
                    scanStatusText = "Done: ${results.size} apps scanned · $offenders with telemetry · $totalEndpoints endpoints"
                )
            }
        }
    }

    fun cancelScan() {
        scanJob?.cancel()
        _uiState.update { it.copy(isScanningApps = false, scanStatusText = "Scan cancelled") }
    }

    fun scanExternalApkUri(uri: Uri) {
        val db = _uiState.value.db ?: return
        viewModelScope.launch(Dispatchers.IO) {
            _uiState.update { it.copy(isScanningApps = true, scanStatusText = "Importing & scanning external APK...") }
            try {
                val app = getApplication<Application>()
                val importedFile = File(prefs.exportsDir, "imported_${System.currentTimeMillis()}.apk")
                app.contentResolver.openInputStream(uri)?.use { input ->
                    importedFile.outputStream().use { output -> input.copyTo(output) }
                } ?: throw IllegalStateException("Cannot read selected APK file")

                val res = ApkTelemetryScanner.scanApkFile(
                    apkFile = importedFile,
                    db = db,
                    enableHeuristic = _uiState.value.heuristicEnabled,
                    packageName = importedFile.nameWithoutExtension,
                    appName = importedFile.name,
                    versionName = "External APK",
                    isSystemApp = false
                )

                _uiState.update { cur ->
                    val merged = (listOf(res) + cur.scanResults).sortedByDescending { it.shameScore }
                    cur.copy(
                        isScanningApps = false,
                        scanResults = merged,
                        selectedApp = res,
                        scanStatusText = "External APK scanned: ${res.hits.size} telemetry hits (Grade ${res.grade})"
                    )
                }
            } catch (e: Exception) {
                _uiState.update {
                    it.copy(
                        isScanningApps = false,
                        snackbarMessage = "Failed scanning APK: ${e.message}"
                    )
                }
            }
        }
    }

    fun patchSelectedApp(app: AppScanResult) {
        val db = _uiState.value.db ?: return
        if (_uiState.value.isPatching) return

        viewModelScope.launch(Dispatchers.IO) {
            _uiState.update {
                it.copy(
                    isPatching = true,
                    patchStatusText = "Preparing to patch ${app.appName}...",
                    lastPatchResult = null
                )
            }

            val safePkg = app.packageName.replace(Regex("[^a-zA-Z0-9._-]"), "_")
            val outApk = File(prefs.patchedApksDir, "${safePkg}_patched.apk")
            val mode = if (_uiState.value.useLoopbackPatchMode) {
                PatchMode.LOOPBACK_ZERO
            } else {
                PatchMode.ANDROID_SAFE_INVALID
            }

            val result = ApkTelemetryPatcher.patchApk(
                sourceApk = File(app.apkPath),
                outputApk = outApk,
                backupDir = prefs.backupsDir,
                keyDir = prefs.keysDir,
                db = db,
                enableHeuristic = _uiState.value.heuristicEnabled,
                patchMode = mode,
                onProgress = { msg ->
                    _uiState.update { it.copy(patchStatusText = msg) }
                }
            )

            _uiState.update {
                it.copy(
                    isPatching = false,
                    lastPatchResult = result,
                    patchStatusText = if (result.success) {
                        "Patched ${result.endpointsPatched} endpoints across ${result.entriesModified} files (${result.dexFilesRepaired} DEX repaired) in ${result.durationMs} ms"
                    } else {
                        "Patch failed: ${result.errorMessage}"
                    },
                    snackbarMessage = if (result.success) {
                        "Patched & v1+v2 signed: ${outApk.name}"
                    } else {
                        "Patch failed: ${result.errorMessage}"
                    }
                )
            }
        }
    }

    fun saveDiscoveredHostsToYaml(hosts: Collection<String>) {
        val db = _uiState.value.db ?: return
        viewModelScope.launch(Dispatchers.IO) {
            val (updatedDb, added) = db.appendDiscoveredHosts(hosts)
            if (added > 0) {
                prefs.saveDatabase(updatedDb)
                DnsSinkholeState.setDatabase(updatedDb)
                _uiState.update {
                    it.copy(
                        db = updatedDb,
                        snackbarMessage = "Saved $added newly discovered hosts into domains.yml"
                    )
                }
            } else {
                _uiState.update { it.copy(snackbarMessage = "All discovered hosts are already in domains.yml") }
            }
        }
    }

    fun toggleCategory(name: String, enabled: Boolean) {
        val db = _uiState.value.db ?: return
        viewModelScope.launch(Dispatchers.IO) {
            val updated = db.withCategoryToggled(name, enabled)
            prefs.saveDatabase(updated)
            DnsSinkholeState.setDatabase(updated)
            _uiState.update { it.copy(db = updated) }
        }
    }

    fun addCustomRule(host: String, isAllow: Boolean) {
        val db = _uiState.value.db ?: return
        val clean = host.trim().lowercase()
        if (!clean.contains('.')) {
            showMessage("Enter a valid domain (e.g. telemetry.example.com)")
            return
        }
        viewModelScope.launch(Dispatchers.IO) {
            val updated = if (isAllow) db.withCustomAllowed(clean) else db.withCustomBlocked(clean)
            prefs.saveDatabase(updated)
            DnsSinkholeState.setDatabase(updated)
            _uiState.update {
                it.copy(
                    db = updated,
                    snackbarMessage = if (isAllow) "Whitelisted $clean" else "Blocked $clean"
                )
            }
        }
    }

    fun removeCustomRule(host: String) {
        val db = _uiState.value.db ?: return
        viewModelScope.launch(Dispatchers.IO) {
            val updated = db.removeCustomRule(host)
            prefs.saveDatabase(updated)
            DnsSinkholeState.setDatabase(updated)
            _uiState.update { it.copy(db = updated, snackbarMessage = "Removed custom rule $host") }
        }
    }

    fun resetDatabaseToBundled() {
        viewModelScope.launch(Dispatchers.IO) {
            val fresh = prefs.resetToBundledYaml()
            DnsSinkholeState.setDatabase(fresh)
            _uiState.update { it.copy(db = fresh, snackbarMessage = "Reset domains.yml to bundled v2.3.0") }
        }
    }

    fun refreshHardenerPackages() {
        viewModelScope.launch(Dispatchers.IO) {
            val bloat = AndroidSystemHardener.detectInstalledTelemetryPackages(getApplication())
            val root = AndroidSystemHardener.isRootAvailable()
            _uiState.update { it.copy(detectedBloatPackages = bloat, isRootAvailable = root) }
        }
    }

    fun runRootDebloat(restore: Boolean) {
        viewModelScope.launch(Dispatchers.IO) {
            _uiState.update { it.copy(isRunningHardener = true, hardenerLog = "Executing via su...") }
            val cmds = AndroidSystemHardener.buildHardeningCommandsForPackages(
                detected = _uiState.value.detectedBloatPackages,
                includeSettings = true,
                restore = restore
            )
            val res = AndroidSystemHardener.executeRootCommands(cmds)
            val refreshed = AndroidSystemHardener.detectInstalledTelemetryPackages(getApplication())
            _uiState.update {
                it.copy(
                    isRunningHardener = false,
                    detectedBloatPackages = refreshed,
                    hardenerLog = res.log,
                    snackbarMessage = if (res.success) {
                        if (restore) "Restored telemetry packages & settings" else "Hardened ${cmds.size} system telemetry rules"
                    } else {
                        "Root execution failed — check su grant or export ADB script"
                    }
                )
            }
        }
    }

    fun runRootHosts(remove: Boolean) {
        val db = _uiState.value.db ?: return
        viewModelScope.launch(Dispatchers.IO) {
            _uiState.update { it.copy(isRunningHardener = true, hardenerLog = "Updating system hosts via su...") }
            val res = if (remove) {
                AndroidSystemHardener.removeRootHostsBlocklist()
            } else {
                AndroidSystemHardener.applyRootHostsBlocklist(db, BuildConfig.VERSION_NAME)
            }
            _uiState.update {
                it.copy(
                    isRunningHardener = false,
                    hardenerLog = res.log,
                    snackbarMessage = if (res.success) {
                        if (remove) "Removed managed hosts blocklist" else "Applied ${db.dnsSafeDomains.size} hosts rules"
                    } else {
                        "Hosts update failed — Magisk Systemless Hosts recommended"
                    }
                )
            }
        }
    }

    suspend fun writeExportFile(fileName: String, content: String): File = withContext(Dispatchers.IO) {
        val out = File(prefs.exportsDir, fileName)
        out.writeText(content, Charsets.UTF_8)
        out
    }
}
