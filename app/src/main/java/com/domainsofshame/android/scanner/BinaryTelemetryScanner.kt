package com.domainsofshame.android.scanner

import com.domainsofshame.android.data.DomainsDatabase
import java.util.Locale

enum class HitEncoding {
    ASCII_URL,
    ASCII_BARE_HOST,
    UTF16LE_URL
}

data class BinaryHit(
    val entryName: String,
    val offset: Int,
    val domainStart: Int,
    val domainLen: Int,
    val host: String,
    val fullMatch: String,
    val rule: String,
    val category: String,
    val isHeuristic: Boolean,
    val encoding: HitEncoding
)

/**
 * High-speed byte-level telemetry scanner ported from gui-patcher/src/scanner.cpp
 * and extended for Android DEX string pools (MUTF-8 bare hosts + URLs), ELF .so libraries,
 * and UTF-16LE embedded endpoints.
 */
object BinaryTelemetryScanner {

    fun scanBuffer(
        data: ByteArray,
        entryName: String,
        db: DomainsDatabase,
        enableHeuristic: Boolean,
        scanBareHosts: Boolean = true
    ): List<BinaryHit> {
        val len = data.size
        if (len < 8) return emptyList()

        val hits = ArrayList<BinaryHit>()
        val coveredDomainStarts = HashSet<Int>()

        // Pass 1: ASCII http:// and https:// URLs (exact port of gui-patcher/src/scanner.cpp)
        var i = 0
        while (i + 10 < len) {
            if (data[i] == 'h'.code.toByte() &&
                data[i + 1] == 't'.code.toByte() &&
                data[i + 2] == 't'.code.toByte() &&
                data[i + 3] == 'p'.code.toByte()
            ) {
                val schemeLen = when {
                    i + 8 < len &&
                        data[i + 4] == 's'.code.toByte() &&
                        data[i + 5] == ':'.code.toByte() &&
                        data[i + 6] == '/'.code.toByte() &&
                        data[i + 7] == '/'.code.toByte() -> 8
                    i + 7 < len &&
                        data[i + 4] == ':'.code.toByte() &&
                        data[i + 5] == '/'.code.toByte() &&
                        data[i + 6] == '/'.code.toByte() -> 7
                    else -> 0
                }

                if (schemeLen > 0) {
                    val start = i
                    var end = i + schemeLen
                    while (end < len && (end - start) < 320) {
                        val b = data[end].toInt() and 0xFF
                        if (b < 0x21 || b > 0x7E) break
                        if (b == '"'.code || b == '\''.code || b == '<'.code || b == '>'.code ||
                            b == '\\'.code || b == '{'.code || b == '}'.code
                        ) break
                        if (end > start + schemeLen + 3 && b == 'h'.code && end + 6 < len &&
                            data[end + 1] == 't'.code.toByte() &&
                            data[end + 2] == 't'.code.toByte() &&
                            data[end + 3] == 'p'.code.toByte() &&
                            ((data[end + 4] == ':'.code.toByte() && data[end + 5] == '/'.code.toByte() && data[end + 6] == '/'.code.toByte()) ||
                                (end + 7 < len && data[end + 4] == 's'.code.toByte() && data[end + 5] == ':'.code.toByte() && data[end + 6] == '/'.code.toByte() && data[end + 7] == '/'.code.toByte()))
                        ) {
                            break
                        }
                        end++
                    }

                    val urlLen = end - start
                    if (urlLen > schemeLen + 3) {
                        val url = String(data, start, urlLen, Charsets.US_ASCII)
                        if (!url.contains("has_same_origin_collector") &&
                            !url.contains("success_sample_rate") &&
                            !url.contains("\"collectors\"")
                        ) {
                            var domEnd = schemeLen
                            while (domEnd < url.length && isHostChar(url[domEnd])) {
                                domEnd++
                            }
                            val domLen = domEnd - schemeLen
                            if (domLen >= 4) {
                                val host = url.substring(schemeLen, domEnd)
                                    .lowercase(Locale.ROOT)
                                    .trimEnd('.')
                                if (host.contains('.') && !isIpAddress(host)) {
                                    val hostAndPath = url.substring(schemeLen).lowercase(Locale.ROOT)
                                    val match = db.matchBlockedUrl(host, hostAndPath)
                                        ?: if (enableHeuristic) db.matchHeuristicTelemetry(host, hostAndPath) else null
                                    if (match != null) {
                                        val domainOffset = start + schemeLen
                                        coveredDomainStarts.add(domainOffset)
                                        hits.add(
                                            BinaryHit(
                                                entryName = entryName,
                                                offset = start,
                                                domainStart = domainOffset,
                                                domainLen = domLen,
                                                host = host,
                                                fullMatch = url,
                                                rule = match.rule,
                                                category = match.category,
                                                isHeuristic = match.isHeuristic,
                                                encoding = HitEncoding.ASCII_URL
                                            )
                                        )
                                    }
                                }
                            }
                        }
                    }
                    i = end
                    continue
                }
            }
            i++
        }

        // Pass 2: Bare known telemetry hostnames (very common in Android DEX string pools & .so libraries,
        // e.g. "app-measurement.com", "api.appsflyer.com", "ingest.sentry.io")
        if (scanBareHosts) {
            scanBareTelemetryHosts(data, entryName, db, enableHeuristic, coveredDomainStarts, hits)
        }

        // Pass 3: UTF-16LE https:// / http:// URLs (found in Unity/C#/Flutter/cross-platform libs)
        scanUtf16LeUrls(data, entryName, db, enableHeuristic, hits)

        return hits
    }

    private fun scanBareTelemetryHosts(
        data: ByteArray,
        entryName: String,
        db: DomainsDatabase,
        enableHeuristic: Boolean,
        coveredDomainStarts: HashSet<Int>,
        hits: MutableList<BinaryHit>
    ) {
        val len = data.size
        var i = 0
        while (i < len) {
            // Look for start of a valid hostname token preceded by a safe string boundary
            val b = data[i].toInt() and 0xFF
            if (!isAsciiAlphaNum(b)) {
                i++
                continue
            }
            val prevOk = i == 0 || isSafePrecedingBoundary(data[i - 1].toInt() and 0xFF)
            if (!prevOk) {
                while (i < len && isHostByte(data[i].toInt() and 0xFF)) i++
                continue
            }

            val start = i
            var dotCount = 0
            var lastDot = -1
            while (i < len && (i - start) < 120) {
                val c = data[i].toInt() and 0xFF
                if (isHostByte(c)) {
                    if (c == '.'.code) {
                        dotCount++
                        lastDot = i
                    }
                    i++
                } else {
                    break
                }
            }
            val tokLen = i - start
            if (tokLen < 7 || dotCount == 0 || lastDot <= start || lastDot >= i - 2) continue
            if (start in coveredDomainStarts) continue

            val nextOk = i >= len || isSafeTrailingBoundary(data[i].toInt() and 0xFF)
            if (!nextOk) continue

            // Reject Java/DEX package/class paths (preceded by 'L' or '/' or followed by ';')
            if (start > 0 && (data[start - 1] == '/'.code.toByte() || data[start - 1] == 'L'.code.toByte())) continue
            if (i < len && data[i] == ';'.code.toByte()) continue

            val candidate = String(data, start, tokLen, Charsets.US_ASCII).lowercase(Locale.ROOT)
            if (candidate.startsWith('.') || candidate.endsWith('.') || candidate.contains("..")) continue
            if (!hasValidTld(candidate)) continue
            if (isIpAddress(candidate)) continue

            // Match exact known host first, or strict heuristic only on well-formed domain strings
            val match = db.matchBlockedUrl(candidate, candidate)
                ?: if (enableHeuristic && isLikelyRealHostname(candidate)) {
                    db.matchHeuristicTelemetry(candidate, candidate)
                } else null

            if (match != null) {
                coveredDomainStarts.add(start)
                hits.add(
                    BinaryHit(
                        entryName = entryName,
                        offset = start,
                        domainStart = start,
                        domainLen = tokLen,
                        host = candidate,
                        fullMatch = candidate,
                        rule = match.rule,
                        category = match.category,
                        isHeuristic = match.isHeuristic,
                        encoding = HitEncoding.ASCII_BARE_HOST
                    )
                )
            }
        }
    }

    private fun scanUtf16LeUrls(
        data: ByteArray,
        entryName: String,
        db: DomainsDatabase,
        enableHeuristic: Boolean,
        hits: MutableList<BinaryHit>
    ) {
        val len = data.size
        var i = 0
        while (i + 20 < len) {
            if (data[i] == 'h'.code.toByte() && data[i + 1] == 0.toByte() &&
                data[i + 2] == 't'.code.toByte() && data[i + 3] == 0.toByte() &&
                data[i + 4] == 't'.code.toByte() && data[i + 5] == 0.toByte() &&
                data[i + 6] == 'p'.code.toByte() && data[i + 7] == 0.toByte()
            ) {
                val schemeChars = when {
                    i + 16 < len &&
                        data[i + 8] == 's'.code.toByte() && data[i + 9] == 0.toByte() &&
                        data[i + 10] == ':'.code.toByte() && data[i + 11] == 0.toByte() &&
                        data[i + 12] == '/'.code.toByte() && data[i + 13] == 0.toByte() &&
                        data[i + 14] == '/'.code.toByte() && data[i + 15] == 0.toByte() -> 8
                    i + 14 < len &&
                        data[i + 8] == ':'.code.toByte() && data[i + 9] == 0.toByte() &&
                        data[i + 10] == '/'.code.toByte() && data[i + 11] == 0.toByte() &&
                        data[i + 12] == '/'.code.toByte() && data[i + 13] == 0.toByte() -> 7
                    else -> 0
                }
                if (schemeChars > 0) {
                    val sb = StringBuilder()
                    var pos = i
                    while (pos + 1 < len && sb.length < 240) {
                        val lo = data[pos].toInt() and 0xFF
                        val hi = data[pos + 1].toInt() and 0xFF
                        if (hi != 0 || lo < 0x21 || lo > 0x7E) break
                        if (lo == '"'.code || lo == '\''.code || lo == '<'.code || lo == '>'.code) break
                        sb.append(lo.toChar())
                        pos += 2
                    }
                    val url = sb.toString()
                    if (url.length > schemeChars + 3) {
                        var domEnd = schemeChars
                        while (domEnd < url.length && isHostChar(url[domEnd])) domEnd++
                        val domChars = domEnd - schemeChars
                        if (domChars >= 4) {
                            val host = url.substring(schemeChars, domEnd).lowercase(Locale.ROOT).trimEnd('.')
                            if (host.contains('.') && !isIpAddress(host)) {
                                val hostAndPath = url.substring(schemeChars).lowercase(Locale.ROOT)
                                val match = db.matchBlockedUrl(host, hostAndPath)
                                    ?: if (enableHeuristic) db.matchHeuristicTelemetry(host, hostAndPath) else null
                                if (match != null) {
                                    hits.add(
                                        BinaryHit(
                                            entryName = entryName,
                                            offset = i,
                                            domainStart = i + schemeChars * 2,
                                            domainLen = domChars * 2,
                                            host = host,
                                            fullMatch = url,
                                            rule = match.rule,
                                            category = match.category,
                                            isHeuristic = match.isHeuristic,
                                            encoding = HitEncoding.UTF16LE_URL
                                        )
                                    )
                                }
                            }
                        }
                    }
                    i = pos
                    continue
                }
            }
            i++
        }
    }

    private fun isHostChar(c: Char): Boolean =
        (c in 'a'..'z') || (c in 'A'..'Z') || (c in '0'..'9') || c == '.' || c == '-' || c == '_'

    private fun isHostByte(b: Int): Boolean =
        (b in 'a'.code..'z'.code) || (b in 'A'.code..'Z'.code) || (b in '0'.code..'9'.code) ||
            b == '.'.code || b == '-'.code

    private fun isAsciiAlphaNum(b: Int): Boolean =
        (b in 'a'.code..'z'.code) || (b in 'A'.code..'Z'.code) || (b in '0'.code..'9'.code)

    private fun isSafePrecedingBoundary(b: Int): Boolean =
        b == 0 || b == '"'.code || b == '\''.code || b == ' '.code || b == '\n'.code ||
            b == '\r'.code || b == '\t'.code || b == '='.code || b == ':'.code ||
            b < 0x20 // includes DEX MUTF-8 ULEB128 string length byte right before string

    private fun isSafeTrailingBoundary(b: Int): Boolean =
        b == 0 || b == '"'.code || b == '\''.code || b == ' '.code || b == '\n'.code ||
            b == '\r'.code || b == '\t'.code || b == '/'.code || b == ':'.code ||
            b == ','.code || b == '}'.code || b == ']'.code || b == ')'.code

    private fun isIpAddress(host: String): Boolean =
        host.all { it in '0'..'9' || it == '.' }

    private fun hasValidTld(host: String): Boolean {
        val tld = host.substringAfterLast('.')
        if (tld.length !in 2..10) return false
        return tld in COMMON_TLDS
    }

    private fun isLikelyRealHostname(host: String): Boolean {
        // Avoid matching Java package names like "com.google.android.analytics"
        val first = host.substringBefore('.')
        if (first in REVERSE_DNS_PREFIXES) return false
        return true
    }

    private val REVERSE_DNS_PREFIXES = setOf("com", "org", "net", "io", "cn", "ru", "de", "uk", "jp", "kr")

    private val COMMON_TLDS = setOf(
        "com", "net", "org", "io", "ai", "app", "co", "cn", "ru", "de", "fr", "uk",
        "us", "ms", "me", "tv", "mobi", "info", "biz", "cloud", "dev", "xyz", "top",
        "sg", "jp", "kr", "in", "au", "ca", "br", "eu", "nl", "se", "ch", "hk", "tw",
        "games", "news", "software", "digital", "services", "network", "online", "site", "gov"
    )
}
