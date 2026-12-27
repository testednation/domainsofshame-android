package com.domainsofshame.android.patcher

import com.domainsofshame.android.scanner.BinaryHit
import com.domainsofshame.android.scanner.HitEncoding
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.util.zip.Adler32

enum class PatchMode {
    ANDROID_SAFE_INVALID, // Exact-length RFC 2606 .invalid / non-existent TLD (DEX string_ids order-safe & OkHttp-safe)
    LOOPBACK_ZERO         // Exact-length 0.0.0.0... (desktop parity; falls back to order-safe inside DEX)
}

data class DexPatchSummary(
    val patchedCount: Int,
    val skippedOrderConflict: Int,
    val checksumRepaired: Boolean
)

/**
 * In-place binary patcher with full Android DEX string_ids lexicographic order preservation,
 * SHA-1 signature recalculation, and Adler-32 checksum repair so ART / dex2oat accepts every patched DEX.
 */
object DexOrderSafePatcher {

    fun isDexFile(data: ByteArray): Boolean {
        return data.size >= 112 &&
            data[0] == 'd'.code.toByte() &&
            data[1] == 'e'.code.toByte() &&
            data[2] == 'x'.code.toByte() &&
            data[3] == '\n'.code.toByte() &&
            data[7] == 0.toByte()
    }

    /**
     * Patches matched telemetry endpoints inside a DEX byte array while strictly preserving
     * DEX string_ids UTF-16 code-point sort order, then recomputes DEX SHA-1 and Adler-32.
     */
    fun patchDexInPlace(
        dex: ByteArray,
        hits: List<BinaryHit>,
        mode: PatchMode
    ): DexPatchSummary {
        if (hits.isEmpty()) return DexPatchSummary(0, 0, false)
        if (!isDexFile(dex)) {
            val count = patchRawBufferInPlace(dex, hits, mode)
            return DexPatchSummary(count, 0, false)
        }

        val bb = ByteBuffer.wrap(dex).order(ByteOrder.LITTLE_ENDIAN)
        val stringIdsSize = bb.getInt(56)
        val stringIdsOff = bb.getInt(60)
        val validTable = stringIdsSize > 0 && stringIdsOff >= 112 &&
            stringIdsOff.toLong() + stringIdsSize.toLong() * 4L <= dex.size

        if (!validTable) {
            val count = patchRawBufferInPlace(dex, hits, mode)
            val repaired = repairDexHeader(dex)
            return DexPatchSummary(count, 0, repaired)
        }

        // Map each string_ids entry to its string_data byte span [dataStart, dataEnd)
        val spans = ArrayList<StringSpan>(stringIdsSize)
        for (idx in 0 until stringIdsSize) {
            val itemOff = bb.getInt(stringIdsOff + idx * 4)
            if (itemOff <= 0 || itemOff >= dex.size) {
                spans.add(StringSpan(idx, -1, -1))
                continue
            }
            var p = itemOff
            // Skip ULEB128 utf16_size
            while (p < dex.size && (dex[p].toInt() and 0x80) != 0) p++
            p++ // last byte of ULEB128
            val dataStart = p
            while (p < dex.size && dex[p] != 0.toByte()) p++
            spans.add(StringSpan(idx, dataStart, p))
        }

        // Build offset -> string_id index lookup sorted by dataStart
        val byOffset = spans.filter { it.dataStart >= 0 }.sortedBy { it.dataStart }

        // Group hits by string_id index so multiple hits in the same string are verified together
        val hitsByStringIdx = LinkedHashMap<Int, MutableList<BinaryHit>>()
        val outsidePoolHits = ArrayList<BinaryHit>()

        for (hit in hits) {
            val found = findSpanContaining(byOffset, hit.domainStart, hit.domainStart + hit.domainLen)
            if (found != null) {
                hitsByStringIdx.getOrPut(found.index) { ArrayList() }.add(hit)
            } else {
                outsidePoolHits.add(hit)
            }
        }

        var patched = 0
        var skipped = 0

        for ((strIdx, strHits) in hitsByStringIdx) {
            val span = spans[strIdx]
            val originalStr = readSpanString(dex, span)
            val prevStr = if (strIdx > 0) readSpanString(dex, spans[strIdx - 1]) else null
            val nextStr = if (strIdx + 1 < stringIdsSize) readSpanString(dex, spans[strIdx + 1]) else null

            // Try candidate replacements in priority order that satisfy prevStr < candidate < nextStr
            var appliedForString = false
            for (strategy in 0..4) {
                val backup = dex.copyOfRange(span.dataStart, span.dataEnd)
                var allApplied = true
                for (h in strHits) {
                    val rep = generateReplacement(h, mode, strategy)
                    if (rep == null || rep.size != h.domainLen) {
                        allApplied = false
                        break
                    }
                    System.arraycopy(rep, 0, dex, h.domainStart, h.domainLen)
                }
                if (allApplied) {
                    val mutatedStr = readSpanString(dex, span)
                    val orderOk = (prevStr == null || compareMutf8Order(prevStr, mutatedStr) < 0) &&
                        (nextStr == null || compareMutf8Order(mutatedStr, nextStr) < 0) &&
                        mutatedStr != originalStr
                    if (orderOk) {
                        patched += strHits.size
                        appliedForString = true
                        break
                    }
                }
                // Roll back and try next gentler strategy
                System.arraycopy(backup, 0, dex, span.dataStart, backup.size)
            }
            if (!appliedForString) {
                skipped += strHits.size
            }
        }

        // Patch any hits outside the string pool (rare)
        if (outsidePoolHits.isNotEmpty()) {
            patched += patchRawBufferInPlace(dex, outsidePoolHits, mode)
        }

        val repaired = if (patched > 0) repairDexHeader(dex) else false
        return DexPatchSummary(patched, skipped, repaired)
    }

    /**
     * Patches raw non-DEX buffers (ELF .so libraries, JSON/XML/JS assets, configs).
     */
    fun patchRawBufferInPlace(
        buf: ByteArray,
        hits: List<BinaryHit>,
        mode: PatchMode
    ): Int {
        var count = 0
        for (h in hits) {
            if (h.domainStart < 0 || h.domainStart + h.domainLen > buf.size) continue
            val rep = generateReplacement(h, mode, strategy = 0) ?: continue
            if (rep.size != h.domainLen) continue
            System.arraycopy(rep, 0, buf, h.domainStart, h.domainLen)
            count++
        }
        return count
    }

    /**
     * Recomputes DEX SHA-1 signature (bytes 12..31 over 32..EOF) and
     * Adler-32 checksum (bytes 8..11 over 12..EOF).
     */
    fun repairDexHeader(dex: ByteArray): Boolean {
        if (!isDexFile(dex)) return false
        val sha1 = MessageDigest.getInstance("SHA-1")
        sha1.update(dex, 32, dex.size - 32)
        val digest = sha1.digest()
        System.arraycopy(digest, 0, dex, 12, 20)

        val adler = Adler32()
        adler.update(dex, 12, dex.size - 12)
        val csum = adler.value.toInt()
        dex[8] = (csum and 0xFF).toByte()
        dex[9] = ((csum ushr 8) and 0xFF).toByte()
        dex[10] = ((csum ushr 16) and 0xFF).toByte()
        dex[11] = ((csum ushr 24) and 0xFF).toByte()
        return true
    }

    /**
     * Generates exact-length replacement bytes for a matched domain.
     *
     * Strategies (from strongest neutralization to maximum prefix-preserving for tight DEX neighbors):
     * 0: Mode default (RFC 2606 .invalid or 0.0.0.0... loopback)
     * 1: Keep host prefix + ".invalid" (preserves sorting prefix in DEX!)
     * 2: Keep host prefix + ".inval" / ".nx0" / ".000" (guaranteed non-existent TLD)
     * 3: Replace only the TLD with guaranteed non-existent numeric TLD (e.g. ".000", ".00")
     * 4: Replace only the last 2 chars of TLD with "0z" or "z0" (guaranteed non-IANA TLD, minimal sort shift)
     */
    fun generateReplacement(hit: BinaryHit, mode: PatchMode, strategy: Int): ByteArray? {
        val isUtf16 = hit.encoding == HitEncoding.UTF16LE_URL
        val charLen = if (isUtf16) hit.domainLen / 2 else hit.domainLen
        if (charLen < 4) return null

        val orig = hit.host
        val repStr: String = when (strategy) {
            0 -> {
                if (mode == PatchMode.LOOPBACK_ZERO) {
                    buildLoopbackString(charLen)
                } else {
                    buildRfc2606Invalid(orig, charLen, preservePrefix = false)
                }
            }
            1 -> buildRfc2606Invalid(orig, charLen, preservePrefix = true)
            2 -> buildPrefixWithDeadTld(orig, charLen, ".000")
            3 -> buildTldOnlyNeutralized(orig, charLen, useDigits = true)
            else -> buildMinimalSuffixNeutralized(orig, charLen)
        }

        if (repStr.length != charLen) return null
        return if (isUtf16) {
            val out = ByteArray(charLen * 2)
            for (k in 0 until charLen) {
                out[k * 2] = repStr[k].code.toByte()
                out[k * 2 + 1] = 0
            }
            out
        } else {
            repStr.toByteArray(Charsets.US_ASCII)
        }
    }

    private fun buildLoopbackString(len: Int): String {
        return if (len <= 7) {
            "0".repeat(len)
        } else {
            "0.0.0.0" + ".".repeat(len - 7)
        }
    }

    private fun buildRfc2606Invalid(orig: String, len: Int, preservePrefix: Boolean): String {
        val suffix = ".invalid"
        if (len >= suffix.length + 1) {
            val prefixLen = len - suffix.length
            val prefix = if (preservePrefix && orig.length >= prefixLen) {
                orig.substring(0, prefixLen).let { p ->
                    // Ensure valid DNS label char right before ".invalid" (no trailing '.' or '-')
                    if (p.endsWith('.') || p.endsWith('-')) p.dropLast(1) + 'x' else p
                }
            } else {
                "0".repeat(prefixLen)
            }
            return prefix + suffix
        }
        return buildTldOnlyNeutralized(orig, len, useDigits = true)
    }

    private fun buildPrefixWithDeadTld(orig: String, len: Int, deadTld: String): String {
        if (len <= deadTld.length) return buildTldOnlyNeutralized(orig, len, useDigits = true)
        val prefixLen = len - deadTld.length
        val base = if (orig.length >= prefixLen) orig.substring(0, prefixLen) else orig.padEnd(prefixLen, 'x')
        val cleanBase = if (base.endsWith('.') || base.endsWith('-')) base.dropLast(1) + 'x' else base
        return cleanBase + deadTld
    }

    private fun buildTldOnlyNeutralized(orig: String, len: Int, useDigits: Boolean): String {
        val lastDot = orig.lastIndexOf('.')
        if (lastDot > 0 && lastDot < len - 1) {
            val tldLen = len - lastDot - 1
            val deadTld = if (useDigits) "0".repeat(tldLen) else "z".repeat(tldLen)
            return orig.substring(0, lastDot + 1) + deadTld
        }
        return "0.0.0.0".take(len).padEnd(len, '0')
    }

    private fun buildMinimalSuffixNeutralized(orig: String, len: Int): String {
        val lastDot = orig.lastIndexOf('.')
        if (lastDot > 0 && lastDot < len - 1) {
            val chars = orig.substring(0, len).toCharArray()
            // Flip last char of TLD to a digit '0' (or '1' if already '0') -> invalid DNS TLD
            val lastIdx = len - 1
            chars[lastIdx] = if (chars[lastIdx] != '0') '0' else '1'
            return String(chars)
        }
        return buildTldOnlyNeutralized(orig, len, useDigits = true)
    }

    private data class StringSpan(val index: Int, val dataStart: Int, val dataEnd: Int)

    private fun findSpanContaining(sortedByOffset: List<StringSpan>, start: Int, end: Int): StringSpan? {
        var lo = 0
        var hi = sortedByOffset.size - 1
        while (lo <= hi) {
            val mid = (lo + hi) ushr 1
            val s = sortedByOffset[mid]
            when {
                start < s.dataStart -> hi = mid - 1
                start >= s.dataEnd -> lo = mid + 1
                else -> return if (end <= s.dataEnd) s else null
            }
        }
        return null
    }

    private fun readSpanString(dex: ByteArray, span: StringSpan): String {
        if (span.dataStart < 0 || span.dataEnd < span.dataStart) return ""
        return String(dex, span.dataStart, span.dataEnd - span.dataStart, Charsets.UTF_8)
    }

    /**
     * DEX string_ids are sorted by unsigned UTF-16 code units (same as Kotlin/Java String.compareTo).
     */
    private fun compareMutf8Order(a: String, b: String): Int = a.compareTo(b)
}
