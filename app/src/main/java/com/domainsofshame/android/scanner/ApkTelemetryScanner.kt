package com.domainsofshame.android.scanner

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import com.domainsofshame.android.data.AndroidTrackerSignatures
import com.domainsofshame.android.data.DomainsDatabase
import com.domainsofshame.android.data.TrackerSdkSignature
import com.domainsofshame.android.data.TrackingPermissionInfo
import java.io.File
import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.zip.ZipFile

data class AppScanResult(
    val packageName: String,
    val appName: String,
    val versionName: String,
    val apkPath: String,
    val splitApkPaths: List<String>,
    val apkSizeBytes: Long,
    val isSystemApp: Boolean,
    val isPatchedBackupPresent: Boolean,
    val hits: List<BinaryHit>,
    val uniqueKnownHosts: List<String>,
    val uniqueDiscoveredHosts: List<String>,
    val detectedSdks: List<TrackerSdkSignature>,
    val trackingPermissions: List<TrackingPermissionInfo>,
    val telemetryComponents: List<String>,
    val shameScore: Int,
    val grade: String,
    val scanDurationMs: Long
)

/**
 * Deep multi-layer Android APK telemetry scanner.
 * Works completely without root on any installed app (via PackageManager sourceDir)
 * or any external .apk file.
 */
object ApkTelemetryScanner {

    private const val MAX_ENTRY_BYTES = 48 * 1024 * 1024 // 48 MB cap per single entry

    fun listInstalledApps(context: Context, includeSystem: Boolean): List<InstalledAppMeta> {
        val pm = context.packageManager
        val packages = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getInstalledPackages(
                PackageManager.PackageInfoFlags.of(
                    (PackageManager.GET_PERMISSIONS or
                        PackageManager.GET_SERVICES or
                        PackageManager.GET_RECEIVERS or
                        PackageManager.GET_PROVIDERS).toLong()
                )
            )
        } else {
            @Suppress("DEPRECATION")
            pm.getInstalledPackages(
                PackageManager.GET_PERMISSIONS or
                    PackageManager.GET_SERVICES or
                    PackageManager.GET_RECEIVERS or
                    PackageManager.GET_PROVIDERS
            )
        }

        val out = ArrayList<InstalledAppMeta>(packages.size)
        for (pi in packages) {
            val ai = pi.applicationInfo ?: continue
            val isSystem = (ai.flags and ApplicationInfo.FLAG_SYSTEM) != 0
            if (!includeSystem && isSystem) continue
            val src = ai.sourceDir ?: continue
            val apkFile = File(src)
            if (!apkFile.canRead()) continue
            val label = try {
                pm.getApplicationLabel(ai).toString()
            } catch (_: Exception) {
                pi.packageName
            }
            val splits = ai.splitSourceDirs?.filter { File(it).canRead() } ?: emptyList()
            out.add(
                InstalledAppMeta(
                    packageName = pi.packageName,
                    appName = label,
                    versionName = pi.versionName ?: "?",
                    apkPath = src,
                    splitApkPaths = splits,
                    apkSizeBytes = apkFile.length() + splits.sumOf { File(it).length() },
                    isSystemApp = isSystem,
                    packageInfo = pi
                )
            )
        }
        return out.sortedBy { it.appName.lowercase() }
    }

    data class InstalledAppMeta(
        val packageName: String,
        val appName: String,
        val versionName: String,
        val apkPath: String,
        val splitApkPaths: List<String>,
        val apkSizeBytes: Long,
        val isSystemApp: Boolean,
        val packageInfo: PackageInfo? = null
    )

    fun scanApkFile(
        apkFile: File,
        db: DomainsDatabase,
        enableHeuristic: Boolean,
        packageName: String = apkFile.nameWithoutExtension,
        appName: String = apkFile.nameWithoutExtension,
        versionName: String = "external",
        isSystemApp: Boolean = false,
        splitApkPaths: List<String> = emptyList(),
        packageInfo: PackageInfo? = null,
        hasBackup: Boolean = false
    ): AppScanResult {
        val t0 = System.currentTimeMillis()
        val allHits = ArrayList<BinaryHit>()
        val foundSdkIds = LinkedHashSet<String>()
        val manifestStrings = LinkedHashSet<String>()

        val filesToScan = ArrayList<File>().apply {
            add(apkFile)
            splitApkPaths.forEach { add(File(it)) }
        }

        for (file in filesToScan) {
            if (!file.exists() || !file.canRead()) continue
            try {
                ZipFile(file).use { zip ->
                    val entries = zip.entries()
                    while (entries.hasMoreElements()) {
                        val entry = entries.nextElement()
                        if (entry.isDirectory) continue
                        val name = entry.name
                        if (!shouldScanApkEntry(name)) continue
                        if (entry.size > MAX_ENTRY_BYTES) continue

                        val bytes = zip.getInputStream(entry).use { readBounded(it, MAX_ENTRY_BYTES) }
                        if (bytes.isEmpty()) continue

                        if (name == "AndroidManifest.xml") {
                            extractAxmlStrings(bytes, manifestStrings)
                        } else {
                            val isDex = name.endsWith(".dex")
                            val entryHits = BinaryTelemetryScanner.scanBuffer(
                                data = bytes,
                                entryName = name,
                                db = db,
                                enableHeuristic = enableHeuristic,
                                scanBareHosts = isDex || name.endsWith(".so") || name.endsWith(".json") || name.endsWith(".js")
                            )
                            if (entryHits.isNotEmpty()) {
                                allHits.addAll(entryHits)
                            }
                            if (isDex) {
                                detectTrackerSdksInDex(bytes, foundSdkIds)
                            }
                        }
                    }
                }
            } catch (_: Exception) {
                // Skip unreadable/corrupt split safely
            }
        }

        // Gather permissions & telemetry components from PackageInfo (installed) or AXML string pool (external APK)
        val trackingPerms = ArrayList<TrackingPermissionInfo>()
        val telemetryComponents = LinkedHashSet<String>()

        if (packageInfo != null) {
            val reqPerms = packageInfo.requestedPermissions?.toSet() ?: emptySet()
            for (tp in AndroidTrackerSignatures.TRACKING_PERMISSIONS) {
                if (tp.permission in reqPerms) trackingPerms.add(tp)
            }
            val compNames = buildList {
                packageInfo.services?.forEach { add(it.name) }
                packageInfo.receivers?.forEach { add(it.name) }
                packageInfo.providers?.forEach { add(it.name) }
            }
            for (comp in compNames) {
                for (pat in AndroidTrackerSignatures.TELEMETRY_COMPONENT_PATTERNS) {
                    if (comp.contains(pat, ignoreCase = true)) {
                        telemetryComponents.add(comp)
                        break
                    }
                }
                for (sdk in AndroidTrackerSignatures.SDK_SIGNATURES) {
                    if (sdk.componentHints.any { comp.contains(it, ignoreCase = true) }) {
                        foundSdkIds.add(sdk.id)
                    }
                }
            }
        } else if (manifestStrings.isNotEmpty()) {
            for (tp in AndroidTrackerSignatures.TRACKING_PERMISSIONS) {
                if (tp.permission in manifestStrings) trackingPerms.add(tp)
            }
            for (s in manifestStrings) {
                if (s.contains('.')) {
                    for (pat in AndroidTrackerSignatures.TELEMETRY_COMPONENT_PATTERNS) {
                        if (s.contains(pat, ignoreCase = true)) {
                            telemetryComponents.add(s)
                            break
                        }
                    }
                }
            }
        }

        val detectedSdks = AndroidTrackerSignatures.SDK_SIGNATURES.filter { it.id in foundSdkIds }
        val knownHosts = allHits.filter { !it.isHeuristic }.map { it.host }.distinct().sorted()
        val discoveredHosts = allHits.filter { it.isHeuristic }.map { it.host }.distinct().sorted()

        val score = computeShameScore(knownHosts.size, discoveredHosts.size, detectedSdks, trackingPerms, telemetryComponents.size)
        val grade = scoreToGrade(score)

        return AppScanResult(
            packageName = packageName,
            appName = appName,
            versionName = versionName,
            apkPath = apkFile.absolutePath,
            splitApkPaths = splitApkPaths,
            apkSizeBytes = filesToScan.sumOf { if (it.exists()) it.length() else 0L },
            isSystemApp = isSystemApp,
            isPatchedBackupPresent = hasBackup,
            hits = allHits,
            uniqueKnownHosts = knownHosts,
            uniqueDiscoveredHosts = discoveredHosts,
            detectedSdks = detectedSdks,
            trackingPermissions = trackingPerms,
            telemetryComponents = telemetryComponents.toList().sorted(),
            shameScore = score,
            grade = grade,
            scanDurationMs = System.currentTimeMillis() - t0
        )
    }

    fun shouldScanApkEntry(entryName: String): Boolean {
        val lower = entryName.lowercase()
        if (lower == "androidmanifest.xml") return true
        if (lower.endsWith(".dex")) return true
        if (lower.startsWith("lib/") && lower.endsWith(".so")) return true
        if (lower.startsWith("assets/") || lower.startsWith("res/raw/") || lower.startsWith("res/xml/")) {
            return lower.endsWith(".json") || lower.endsWith(".js") || lower.endsWith(".xml") ||
                lower.endsWith(".properties") || lower.endsWith(".cfg") || lower.endsWith(".conf") ||
                lower.endsWith(".txt") || lower.endsWith(".plist") || lower.endsWith(".yml") ||
                lower.endsWith(".yaml") || lower.endsWith(".ini") || lower.endsWith(".html")
        }
        return false
    }

    /**
     * Scans DEX bytes for tracker SDK class descriptor prefixes (e.g. "Lcom/appsflyer/").
     */
    fun detectTrackerSdksInDex(dexBytes: ByteArray, outIds: MutableSet<String>) {
        val text = String(dexBytes, Charsets.ISO_8859_1)
        for (sdk in AndroidTrackerSignatures.SDK_SIGNATURES) {
            if (sdk.id in outIds) continue
            for (prefix in sdk.dexPrefixes) {
                if (text.contains(prefix)) {
                    outIds.add(sdk.id)
                    break
                }
            }
        }
    }

    /**
     * Extracts UTF-8 and UTF-16LE strings from Android binary XML (AXML) StringPool chunk
     * (chunk type 0x0001 inside AndroidManifest.xml).
     */
    fun extractAxmlStrings(axml: ByteArray, outStrings: MutableSet<String>) {
        if (axml.size < 36) return
        val buf = ByteBuffer.wrap(axml).order(ByteOrder.LITTLE_ENDIAN)
        val rootType = buf.getShort(0).toInt() and 0xFFFF
        if (rootType != 0x0003) return // RES_XML_TYPE

        val spStart = 8
        if (spStart + 28 > axml.size) return
        val spType = buf.getShort(spStart).toInt() and 0xFFFF
        if (spType != 0x0001) return // RES_STRING_POOL_TYPE

        val stringCount = buf.getInt(spStart + 8)
        val flags = buf.getInt(spStart + 16)
        val stringsStart = spStart + buf.getInt(spStart + 20)
        val isUtf8 = (flags and (1 shl 8)) != 0
        val offsetsBase = spStart + 28

        if (stringCount <= 0 || stringCount > 100_000) return
        if (offsetsBase + stringCount * 4 > axml.size) return

        for (idx in 0 until stringCount) {
            val relOff = buf.getInt(offsetsBase + idx * 4)
            var p = stringsStart + relOff
            if (p < 0 || p >= axml.size - 2) continue

            if (isUtf8) {
                // Skip UTF-16 char length (1 or 2 bytes)
                val c1 = axml[p].toInt() and 0xFF
                p += if ((c1 and 0x80) != 0) 2 else 1
                if (p >= axml.size) continue
                // Read UTF-8 byte length (1 or 2 bytes)
                val b1 = axml[p].toInt() and 0xFF
                val byteLen = if ((b1 and 0x80) != 0 && p + 1 < axml.size) {
                    val v = ((b1 and 0x7F) shl 8) or (axml[p + 1].toInt() and 0xFF)
                    p += 2
                    v
                } else {
                    p += 1
                    b1
                }
                if (byteLen in 1..512 && p + byteLen <= axml.size) {
                    outStrings.add(String(axml, p, byteLen, Charsets.UTF_8))
                }
            } else {
                val u1 = buf.getShort(p).toInt() and 0xFFFF
                val charLen = if ((u1 and 0x8000) != 0 && p + 3 < axml.size) {
                    val u2 = buf.getShort(p + 2).toInt() and 0xFFFF
                    p += 4
                    ((u1 and 0x7FFF) shl 16) or u2
                } else {
                    p += 2
                    u1
                }
                val byteLen = charLen * 2
                if (charLen in 1..512 && p + byteLen <= axml.size) {
                    outStrings.add(String(axml, p, byteLen, Charsets.UTF_16LE))
                }
            }
        }
    }

    fun computeShameScore(
        knownHostCount: Int,
        discoveredHostCount: Int,
        sdks: List<TrackerSdkSignature>,
        perms: List<TrackingPermissionInfo>,
        telemetryComponentCount: Int
    ): Int {
        var score = 0
        score += (knownHostCount * 5).coerceAtMost(45)
        score += (discoveredHostCount * 3).coerceAtMost(15)
        score += sdks.sumOf { it.riskWeight }.coerceAtMost(35)
        score += perms.sumOf { it.riskWeight }.coerceAtMost(20)
        score += (telemetryComponentCount * 2).coerceAtMost(10)
        return score.coerceIn(0, 100)
    }

    fun scoreToGrade(score: Int): String = when {
        score == 0 -> "A+"
        score <= 12 -> "A"
        score <= 28 -> "B"
        score <= 48 -> "C"
        score <= 72 -> "D"
        else -> "F"
    }

    private fun readBounded(input: InputStream, maxBytes: Int): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        val buf = ByteArray(16384)
        var total = 0
        while (true) {
            val n = input.read(buf)
            if (n <= 0) break
            val toWrite = minOf(n, maxBytes - total)
            if (toWrite > 0) {
                out.write(buf, 0, toWrite)
                total += toWrite
            }
            if (total >= maxBytes) break
        }
        return out.toByteArray()
    }
}
