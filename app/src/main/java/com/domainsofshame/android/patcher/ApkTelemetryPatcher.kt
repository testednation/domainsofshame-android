package com.domainsofshame.android.patcher

import com.domainsofshame.android.data.DomainsDatabase
import com.domainsofshame.android.scanner.ApkTelemetryScanner
import com.domainsofshame.android.scanner.BinaryTelemetryScanner
import java.io.File
import java.util.zip.ZipEntry
import java.util.zip.ZipFile

data class ApkPatchResult(
    val success: Boolean,
    val outputApk: File?,
    val backupApk: File?,
    val entriesScanned: Int,
    val entriesModified: Int,
    val endpointsPatched: Int,
    val endpointsSkippedOrderConflict: Int,
    val dexFilesRepaired: Int,
    val patchedHosts: List<String>,
    val durationMs: Long,
    val errorMessage: String? = null
)

/**
 * End-to-end on-device APK Telemetry Patcher:
 * 1. Saves an unmodified .bak backup copy before patching
 * 2. Scans & neutralizes telemetry endpoints in DEX bytecode (order-safe + Adler-32/SHA-1 repair),
 *    native ELF .so libraries, and plaintext config assets/resources
 * 3. Rebuilds ZIP with 4-byte / 4096-byte alignment and signs with APK v1 + v2 signatures
 */
object ApkTelemetryPatcher {

    fun patchApk(
        sourceApk: File,
        outputApk: File,
        backupDir: File,
        keyDir: File,
        db: DomainsDatabase,
        enableHeuristic: Boolean,
        patchMode: PatchMode = PatchMode.ANDROID_SAFE_INVALID,
        onProgress: ((String) -> Unit)? = null
    ): ApkPatchResult {
        val t0 = System.currentTimeMillis()
        if (!sourceApk.exists() || !sourceApk.canRead()) {
            return ApkPatchResult(
                success = false, outputApk = null, backupApk = null,
                entriesScanned = 0, entriesModified = 0, endpointsPatched = 0,
                endpointsSkippedOrderConflict = 0, dexFilesRepaired = 0,
                patchedHosts = emptyList(), durationMs = 0L,
                errorMessage = "Source APK not readable: ${sourceApk.absolutePath}"
            )
        }

        return try {
            backupDir.mkdirs()
            outputApk.parentFile?.mkdirs()

            // Save original .bak backup if not already backed up
            val safeName = sourceApk.nameWithoutExtension.replace(Regex("[^a-zA-Z0-9._-]"), "_")
            val bakFile = File(backupDir, "$safeName.apk.bak")
            if (!bakFile.exists()) {
                onProgress?.invoke("Creating original backup (${bakFile.name})...")
                sourceApk.copyTo(bakFile, overwrite = false)
            }

            val rebuiltEntries = ArrayList<ApkSigner.ZipEntryPayload>()
            var entriesScanned = 0
            var entriesModified = 0
            var totalPatched = 0
            var totalSkipped = 0
            var dexRepaired = 0
            val patchedHosts = LinkedHashSet<String>()

            ZipFile(sourceApk).use { zip ->
                val list = zip.entries().toList()
                for ((idx, entry) in list.withIndex()) {
                    if (entry.isDirectory) continue
                    val name = entry.name
                    if (ApkSigner.isOldSignatureFile(name)) continue

                    val data = zip.getInputStream(entry).use { it.readBytes() }
                    val keepStored = entry.method == ZipEntry.STORED ||
                        name == "resources.arsc" ||
                        (name.startsWith("lib/") && name.endsWith(".so"))

                    val shouldPatchEntry = name != "AndroidManifest.xml" &&
                        ApkTelemetryScanner.shouldScanApkEntry(name)

                    if (shouldPatchEntry) {
                        entriesScanned++
                        if (idx % 12 == 0) {
                            onProgress?.invoke("Scanning & patching ${entry.name}...")
                        }
                        val isDex = name.endsWith(".dex")
                        val hits = BinaryTelemetryScanner.scanBuffer(
                            data = data,
                            entryName = name,
                            db = db,
                            enableHeuristic = enableHeuristic,
                            scanBareHosts = isDex || name.endsWith(".so") || name.endsWith(".json") || name.endsWith(".js")
                        )

                        if (hits.isNotEmpty()) {
                            if (isDex) {
                                val res = DexOrderSafePatcher.patchDexInPlace(data, hits, patchMode)
                                if (res.patchedCount > 0) {
                                    entriesModified++
                                    totalPatched += res.patchedCount
                                    if (res.checksumRepaired) dexRepaired++
                                    hits.forEach { patchedHosts.add(it.host) }
                                }
                                totalSkipped += res.skippedOrderConflict
                            } else {
                                val count = DexOrderSafePatcher.patchRawBufferInPlace(data, hits, patchMode)
                                if (count > 0) {
                                    entriesModified++
                                    totalPatched += count
                                    hits.forEach { patchedHosts.add(it.host) }
                                }
                            }
                        }
                    }

                    rebuiltEntries.add(ApkSigner.ZipEntryPayload(name, data, stored = keepStored))
                }
            }

            onProgress?.invoke("Aligning ZIP (4B/4KB) & signing APK v1 + v2...")
            val identity = ApkSigner.loadOrCreateIdentity(keyDir)
            ApkSigner.buildAlignedAndSignedApk(rebuiltEntries, identity, outputApk)

            ApkPatchResult(
                success = true,
                outputApk = outputApk,
                backupApk = bakFile,
                entriesScanned = entriesScanned,
                entriesModified = entriesModified,
                endpointsPatched = totalPatched,
                endpointsSkippedOrderConflict = totalSkipped,
                dexFilesRepaired = dexRepaired,
                patchedHosts = patchedHosts.toList().sorted(),
                durationMs = System.currentTimeMillis() - t0
            )
        } catch (e: Exception) {
            ApkPatchResult(
                success = false, outputApk = null, backupApk = null,
                entriesScanned = 0, entriesModified = 0, endpointsPatched = 0,
                endpointsSkippedOrderConflict = 0, dexFilesRepaired = 0,
                patchedHosts = emptyList(), durationMs = System.currentTimeMillis() - t0,
                errorMessage = e.message ?: e.javaClass.simpleName
            )
        }
    }
}
