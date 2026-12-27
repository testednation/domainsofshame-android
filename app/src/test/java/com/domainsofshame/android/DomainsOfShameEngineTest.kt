package com.domainsofshame.android

import com.domainsofshame.android.data.AndroidTrackerSignatures
import com.domainsofshame.android.data.DomainsDatabase
import com.domainsofshame.android.hardener.AndroidSystemHardener
import com.domainsofshame.android.hardener.DetectedTelemetryPackage
import com.domainsofshame.android.patcher.ApkSigner
import com.domainsofshame.android.patcher.ApkTelemetryPatcher
import com.domainsofshame.android.patcher.DexOrderSafePatcher
import com.domainsofshame.android.patcher.PatchMode
import com.domainsofshame.android.scanner.ApkTelemetryScanner
import com.domainsofshame.android.scanner.BinaryTelemetryScanner
import com.domainsofshame.android.vpn.DnsPacketCodec
import org.junit.Assert.*
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.util.zip.Adler32
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class DomainsOfShameEngineTest {

    private fun loadBundledDb(): DomainsDatabase {
        val candidates = listOf(
            File("src/main/assets/domains.yml"),
            File("app/src/main/assets/domains.yml")
        )
        val file = candidates.first { it.exists() }
        return DomainsDatabase.parseYaml(file.readText(Charsets.UTF_8))
    }

    @Test
    fun testBundledDomainsYmlParityAndAllowlistPrecedence() {
        val db = loadBundledDb()
        assertEquals("Expected 45 categories from v2.3.0 domains.yml", 45, db.categories.size)
        assertTrue("Expected >= 940 blocked rules, got ${db.totalBlockedEntries}", db.totalBlockedEntries >= 940)
        assertTrue("Expected >= 900 DNS-safe domains, got ${db.dnsSafeDomains.size}", db.dnsSafeDomains.size >= 900)
        assertTrue("Expected >= 100 allowed rules, got ${db.totalAllowedEntries}", db.totalAllowedEntries >= 100)

        // Known Android & browser telemetry matches
        assertNotNull(db.matchBlockedUrl("app-measurement.com", "app-measurement.com/a"))
        assertNotNull(db.matchBlockedUrl("log.tiktokv.com", "log.tiktokv.com/service/2/app_log"))
        assertNotNull(db.matchBlockedUrl("udc.lenovo.com", "udc.lenovo.com/api"))
        assertNotNull(db.matchBlockedUrl("api.fpjs.io", "api.fpjs.io/v3"))
        assertNotNull(db.matchBlockedUrl("usage-ping.brave.com", "usage-ping.brave.com/p3a"))

        // Subdomain DNS matching
        val subMatch = db.matchDnsHost("edge-sub.app-measurement.com", enableHeuristic = false)
        assertNotNull("Expected subdomain match for app-measurement.com", subMatch)
        assertEquals("app-measurement.com", subMatch!!.rule)

        // Allowed hosts MUST NEVER be blocked
        assertNull(db.matchBlockedUrl("accounts.google.com", "accounts.google.com/o/oauth2"))
        assertNull(db.matchDnsHost("search.brave.com", enableHeuristic = true))
        assertNull(db.matchDnsHost("gitlab.com", enableHeuristic = true))

        // Heuristic discovery on unknown tracker host
        val heur = db.matchDnsHost("telemetry.unknown-spyware-vendor.com", enableHeuristic = true)
        assertNotNull(heur)
        assertTrue(heur!!.isHeuristic)

        // Append discovered hosts into YAML and re-parse
        val (updatedDb, added) = db.appendDiscoveredHosts(listOf("telemetry.unknown-spyware-vendor.com", "accounts.google.com"))
        assertEquals(1, added)
        assertNotNull(updatedDb.matchBlockedUrl("telemetry.unknown-spyware-vendor.com", "telemetry.unknown-spyware-vendor.com"))
        assertNull(updatedDb.matchBlockedUrl("accounts.google.com", "accounts.google.com"))

        // Export formats
        val hosts = db.generateHostsFile("1.0.0")
        assertTrue(hosts.contains(DomainsDatabase.HOSTS_START_MARKER))
        assertTrue(hosts.contains("0.0.0.0 app-measurement.com"))
        val adguard = db.generateAdGuardList("1.0.0")
        assertTrue(adguard.contains("||app-measurement.com^"))
    }

    @Test
    fun testBinaryScannerDetectsAsciiBareAndUtf16Endpoints() {
        val db = loadBundledDb()
        val payload = ByteArrayOutputStream().apply {
            write("prefix\u0000https://app-measurement.com/v1/events\u0000".toByteArray(Charsets.US_ASCII))
            write("safe https://accounts.google.com/signin\u0000".toByteArray(Charsets.US_ASCII))
            write("\u0000api.appsflyer.com\u0000".toByteArray(Charsets.US_ASCII))
            write("\u0000https://metrics.brandnewtracker.io/ping\u0000".toByteArray(Charsets.US_ASCII))
            // UTF-16LE URL
            write("https://log.tiktokv.com/u16".toByteArray(Charsets.UTF_16LE))
            write(byteArrayOf(0, 0))
        }.toByteArray()

        val hits = BinaryTelemetryScanner.scanBuffer(payload, "classes.dex", db, enableHeuristic = true)
        val hosts = hits.map { it.host }.toSet()
        assertTrue("Expected app-measurement.com", "app-measurement.com" in hosts)
        assertTrue("Expected bare api.appsflyer.com", "api.appsflyer.com" in hosts)
        assertTrue("Expected heuristic metrics.brandnewtracker.io", "metrics.brandnewtracker.io" in hosts)
        assertTrue("Expected UTF-16LE log.tiktokv.com", "log.tiktokv.com" in hosts)
        assertFalse("Allowed host accounts.google.com must not be matched", "accounts.google.com" in hosts)
    }

    @Test
    fun testDexOrderSafePatcherPreservesSortOrderAndRepairsChecksums() {
        val db = loadBundledDb()
        val sortedStrings = listOf(
            "Lcom/appsflyer/AppsFlyerLib;",
            "Lcom/google/firebase/analytics/FirebaseAnalytics;",
            "https://accounts.google.com/oauth",
            "https://app-measure.example.com/ok",
            "https://app-measurement.com/a",
            "https://app-measurements.example.com/ok",
            "https://ingest.sentry.io/api/123/store/",
            "https://log.tiktokv.com/service/2/app_log/"
        ).sorted()

        val dex = buildSyntheticValidDex(sortedStrings)
        val hits = BinaryTelemetryScanner.scanBuffer(dex, "classes.dex", db, enableHeuristic = true)
        assertTrue("Expected >= 3 telemetry hits in synthetic DEX, got ${hits.size}", hits.size >= 3)

        val summary = DexOrderSafePatcher.patchDexInPlace(dex, hits, PatchMode.ANDROID_SAFE_INVALID)
        assertEquals(hits.size, summary.patchedCount)
        assertEquals(0, summary.skippedOrderConflict)
        assertTrue(summary.checksumRepaired)

        // Verify strict DEX string_ids ascending sort order is STILL intact!
        val patchedStrings = readDexStrings(dex)
        assertEquals(sortedStrings.size, patchedStrings.size)
        for (i in 1 until patchedStrings.size) {
            assertTrue(
                "DEX string_ids order broken between '${patchedStrings[i - 1]}' and '${patchedStrings[i]}'",
                patchedStrings[i - 1] < patchedStrings[i]
            )
        }

        // Verify telemetry hosts are neutralized & allowed host untouched
        val remainingHits = BinaryTelemetryScanner.scanBuffer(dex, "classes.dex", db, enableHeuristic = true)
        assertEquals("Expected 0 remaining telemetry hits after patching", 0, remainingHits.size)
        assertTrue(patchedStrings.contains("https://accounts.google.com/oauth"))

        // Verify recomputed DEX SHA-1 signature & Adler-32 checksum
        val sha1 = MessageDigest.getInstance("SHA-1").apply { update(dex, 32, dex.size - 32) }.digest()
        assertArrayEquals("DEX SHA-1 mismatch", sha1, dex.copyOfRange(12, 32))
        val adler = Adler32().apply { update(dex, 12, dex.size - 12) }.value.toInt()
        val storedAdler = ByteBuffer.wrap(dex, 8, 4).order(ByteOrder.LITTLE_ENDIAN).int
        assertEquals("DEX Adler-32 mismatch", adler, storedAdler)
    }

    @Test
    fun testEndToEndApkPatchAndOfficialApksignerVerify() {
        val db = loadBundledDb()
        val tmpDir = java.nio.file.Files.createTempDirectory("dos_apk_test_").toFile()
        try {
            val srcApk = File(tmpDir, "sample_tracker.apk")
            val outApk = File(tmpDir, "sample_tracker_patched.apk")
            val bakDir = File(tmpDir, "backups")
            val keyDir = File(tmpDir, "keys")

            val dexStrings = listOf(
                "Lcom/appsflyer/AppsFlyerLib;",
                "Lcom/fingerprintjs/android/Fingerprint;",
                "https://accounts.google.com/auth",
                "https://api.fpjs.io/v3/collect",
                "https://app-measurement.com/v2/log",
                "https://beacons.glance.inmobi.com/track"
            ).sorted()
            val dexBytes = buildSyntheticValidDex(dexStrings)
            val nativeSoBytes = ("\u007fELFnative-lib\u0000https://ingest.sentry.io/api/99/envelope/\u0000").toByteArray(Charsets.ISO_8859_1)
            val jsonAsset = """{"endpoint":"https://log.tiktokv.com/log","safe":"https://gitlab.com"}""".toByteArray(Charsets.UTF_8)
            val dummyResArsc = ByteArray(128) { it.toByte() }
            val dummyManifest = byteArrayOf(0x03, 0x00, 0x08, 0x00, 0x10, 0x00, 0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, 0)

            ZipOutputStream(srcApk.outputStream()).use { zos ->
                fun put(name: String, data: ByteArray) {
                    zos.putNextEntry(ZipEntry(name))
                    zos.write(data)
                    zos.closeEntry()
                }
                put("AndroidManifest.xml", dummyManifest)
                put("classes.dex", dexBytes)
                put("lib/arm64-v8a/libtelemetry.so", nativeSoBytes)
                put("assets/telemetry_config.json", jsonAsset)
                put("resources.arsc", dummyResArsc)
            }

            // 1. Scan before patching
            val beforeScan = ApkTelemetryScanner.scanApkFile(srcApk, db, enableHeuristic = true)
            assertTrue("Expected >= 5 telemetry hits before patch, got ${beforeScan.hits.size}", beforeScan.hits.size >= 5)
            assertTrue("Expected AppsFlyer SDK detected", beforeScan.detectedSdks.any { it.id == "appsflyer" })
            assertTrue("Expected FingerprintJS SDK detected", beforeScan.detectedSdks.any { it.id == "fingerprintjs" })
            assertTrue("Expected Shame Score > 30, got ${beforeScan.shameScore}", beforeScan.shameScore > 30)

            // 2. Patch & sign APK
            val patchRes = ApkTelemetryPatcher.patchApk(
                sourceApk = srcApk,
                outputApk = outApk,
                backupDir = bakDir,
                keyDir = keyDir,
                db = db,
                enableHeuristic = true,
                patchMode = PatchMode.ANDROID_SAFE_INVALID
            )
            assertTrue("APK patch failed: ${patchRes.errorMessage}", patchRes.success)
            assertTrue("Expected >= 5 endpoints patched", patchRes.endpointsPatched >= 5)
            assertEquals("Expected 1 DEX repaired", 1, patchRes.dexFilesRepaired)
            assertTrue("Expected backup APK created", patchRes.backupApk?.exists() == true)
            assertTrue("Expected patched APK created", outApk.exists())

            // 3. Re-scan patched APK -> 0 remaining telemetry endpoints!
            val afterScan = ApkTelemetryScanner.scanApkFile(outApk, db, enableHeuristic = true)
            assertEquals("Expected 0 telemetry endpoint hits after patching", 0, afterScan.hits.size)

            // 4. Cryptographically verify patched APK with official Android SDK apksigner (both v1 & v2!)
            val apksigner = File("/opt/android-sdk/build-tools/35.0.0/apksigner")
            if (apksigner.exists()) {
                val proc = ProcessBuilder(
                    apksigner.absolutePath, "verify", "--verbose", "--min-sdk-version", "21", outApk.absolutePath
                ).redirectErrorStream(true).start()
                val verifyOut = proc.inputStream.bufferedReader().use { it.readText() }
                val exitCode = proc.waitFor()
                assertEquals("Official apksigner verify failed:\n$verifyOut", 0, exitCode)
                assertTrue("Expected v1 verified:\n$verifyOut", verifyOut.contains("Verified using v1 scheme (JAR signing): true"))
                assertTrue("Expected v2 verified:\n$verifyOut", verifyOut.contains("Verified using v2 scheme (APK Signature Scheme v2): true"))
            }
        } finally {
            tmpDir.deleteRecursively()
        }
    }

    @Test
    fun testDnsPacketCodecParseAndSinkholeReply() {
        val queryPkt = buildTestIpv4UdpDnsQuery("app-measurement.com", DnsPacketCodec.QTYPE_A, txId = 0x42AB)
        val parsed = DnsPacketCodec.parseIpv4UdpDnsQuery(queryPkt, queryPkt.size)
        assertNotNull(parsed)
        assertEquals("app-measurement.com", parsed!!.domain)
        assertEquals(0x42AB, parsed.txId)
        assertEquals(DnsPacketCodec.QTYPE_A, parsed.qtype)

        val sinkholeDns = DnsPacketCodec.buildSinkholeDnsPayload(parsed, useNxDomain = false)
        // Check QR=1, ANCOUNT=1, and last 4 bytes == 0.0.0.0
        assertTrue((sinkholeDns[2].toInt() and 0x80) != 0)
        assertEquals(1, ((sinkholeDns[6].toInt() and 0xFF) shl 8) or (sinkholeDns[7].toInt() and 0xFF))
        assertArrayEquals(byteArrayOf(0, 0, 0, 0), sinkholeDns.copyOfRange(sinkholeDns.size - 4, sinkholeDns.size))

        val wrapped = DnsPacketCodec.wrapIpv4UdpResponse(parsed, sinkholeDns)
        assertEquals(0x45.toByte(), wrapped[0])
        assertEquals(17.toByte(), wrapped[9])
        // Verify src/dst ports swapped (srcPort == 53, dstPort == original client port 54321)
        val respSrcPort = ((wrapped[20].toInt() and 0xFF) shl 8) or (wrapped[21].toInt() and 0xFF)
        val respDstPort = ((wrapped[22].toInt() and 0xFF) shl 8) or (wrapped[23].toInt() and 0xFF)
        assertEquals(53, respSrcPort)
        assertEquals(54321, respDstPort)
    }

    @Test
    fun testSystemHardenerScriptGenerationAndCoverage() {
        assertTrue("Expected >= 55 OEM/telemetry package rules", AndroidSystemHardener.TELEMETRY_PACKAGES.size >= 55)
        assertTrue("Expected >= 60 Android tracker SDK signatures", AndroidTrackerSignatures.SDK_SIGNATURES.size >= 60)

        val sampleDetected = AndroidSystemHardener.TELEMETRY_PACKAGES.take(4).map {
            DetectedTelemetryPackage(rule = it, isInstalled = true, isEnabled = true)
        }
        val bash = AndroidSystemHardener.generateAdbBashScript(sampleDetected, restore = false)
        assertTrue(bash.contains("adb shell pm disable-user --user 0 com.inmobi.installer"))
        assertTrue(bash.contains("settings put global upload_log_pref 0"))
        assertTrue(bash.contains("settings put global private_dns_mode hostname"))

        val restorePs = AndroidSystemHardener.generateAdbPowerShellScript(sampleDetected, restore = true)
        assertTrue(restorePs.contains("pm enable com.inmobi.installer"))
        assertTrue(restorePs.contains("private_dns_mode opportunistic"))
    }

    // --- Synthetic valid DEX builder & reader helpers ---

    private fun buildSyntheticValidDex(sortedStrings: List<String>): ByteArray {
        val headerSize = 112
        val stringIdsOff = headerSize
        val stringDataBase = stringIdsOff + sortedStrings.size * 4
        val dataOut = ByteArrayOutputStream()
        val offsets = IntArray(sortedStrings.size)
        for ((idx, s) in sortedStrings.withIndex()) {
            offsets[idx] = stringDataBase + dataOut.size()
            val utf8 = s.toByteArray(Charsets.UTF_8)
            writeUleb128(dataOut, s.length)
            dataOut.write(utf8)
            dataOut.write(0)
        }
        val dataBytes = dataOut.toByteArray()
        val totalSize = stringDataBase + dataBytes.size
        val dex = ByteArray(totalSize)
        val bb = ByteBuffer.wrap(dex).order(ByteOrder.LITTLE_ENDIAN)

        // Magic: dex\n035\0
        System.arraycopy("dex\n035\u0000".toByteArray(Charsets.US_ASCII), 0, dex, 0, 8)
        bb.putInt(32, totalSize) // file_size
        bb.putInt(36, headerSize) // header_size
        bb.putInt(40, 0x12345678) // endian_tag
        bb.putInt(56, sortedStrings.size) // string_ids_size
        bb.putInt(60, stringIdsOff) // string_ids_off
        bb.putInt(104, dataBytes.size) // data_size
        bb.putInt(108, stringDataBase) // data_off

        for ((idx, off) in offsets.withIndex()) {
            bb.putInt(stringIdsOff + idx * 4, off)
        }
        System.arraycopy(dataBytes, 0, dex, stringDataBase, dataBytes.size)
        DexOrderSafePatcher.repairDexHeader(dex)
        return dex
    }

    private fun readDexStrings(dex: ByteArray): List<String> {
        val bb = ByteBuffer.wrap(dex).order(ByteOrder.LITTLE_ENDIAN)
        val count = bb.getInt(56)
        val off = bb.getInt(60)
        val res = ArrayList<String>(count)
        for (i in 0 until count) {
            var p = bb.getInt(off + i * 4)
            while ((dex[p].toInt() and 0x80) != 0) p++
            p++
            val start = p
            while (p < dex.size && dex[p] != 0.toByte()) p++
            res.add(String(dex, start, p - start, Charsets.UTF_8))
        }
        return res
    }

    private fun writeUleb128(out: ByteArrayOutputStream, value: Int) {
        var v = value
        do {
            var b = v and 0x7F
            v = v ushr 7
            if (v != 0) b = b or 0x80
            out.write(b)
        } while (v != 0)
    }

    private fun buildTestIpv4UdpDnsQuery(domain: String, qtype: Int, txId: Int): ByteArray {
        val dns = ByteArrayOutputStream().apply {
            write((txId ushr 8) and 0xFF); write(txId and 0xFF)
            write(0x01); write(0x00) // Standard query, RD=1
            write(0x00); write(0x01) // QDCOUNT=1
            write(0); write(0); write(0); write(0); write(0); write(0)
            for (label in domain.split('.')) {
                write(label.length)
                write(label.toByteArray(Charsets.US_ASCII))
            }
            write(0)
            write((qtype ushr 8) and 0xFF); write(qtype and 0xFF)
            write(0x00); write(0x01) // IN
        }.toByteArray()

        val udpLen = 8 + dns.size
        val totalLen = 20 + udpLen
        val pkt = ByteArray(totalLen)
        pkt[0] = 0x45
        pkt[2] = ((totalLen ushr 8) and 0xFF).toByte()
        pkt[3] = (totalLen and 0xFF).toByte()
        pkt[8] = 64
        pkt[9] = 17 // UDP
        // src 10.111.222.1 -> dst 10.111.222.2
        pkt[12] = 10; pkt[13] = 111; pkt[14] = 222.toByte(); pkt[15] = 1
        pkt[16] = 10; pkt[17] = 111; pkt[18] = 222.toByte(); pkt[19] = 2
        // srcPort 54321 -> dstPort 53
        pkt[20] = (54321 ushr 8).toByte(); pkt[21] = (54321 and 0xFF).toByte()
        pkt[22] = 0; pkt[23] = 53
        pkt[24] = (udpLen ushr 8).toByte(); pkt[25] = (udpLen and 0xFF).toByte()
        System.arraycopy(dns, 0, pkt, 28, dns.size)
        return pkt
    }
}
