package com.domainsofshame.android.data

import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

data class DomainCategory(
    val name: String,
    val displayName: String,
    val domains: List<String>,
    val enabled: Boolean = true
)

data class DomainMatch(
    val rule: String,
    val category: String,
    val isHeuristic: Boolean
)

/**
 * Full Kotlin port of Domains of Shame v2.3.0 domains.yml parser, matcher,
 * heuristic telemetry discoverer, and hosts/AdGuard/YAML exporter.
 */
class DomainsDatabase private constructor(
    val categories: List<DomainCategory>,
    val allowedHosts: Set<String>,
    val allowedPaths: List<String>,
    val customBlockedHosts: Set<String>,
    val customAllowedHosts: Set<String>,
    val rawYaml: String
) {
    private val blockedHostToCategory: Map<String, String>
    private val blockedPaths: List<Pair<String, String>>
    private val allAllowedHostRoots: Set<String>
    val dnsSafeDomains: List<String>

    val totalBlockedEntries: Int
    val activeCategoryCount: Int
    val totalAllowedEntries: Int get() = allowedHosts.size + allowedPaths.size + customAllowedHosts.size

    init {
        val hostMap = LinkedHashMap<String, String>(1200)
        val pathList = ArrayList<Pair<String, String>>(64)
        val allowedRoots = HashSet<String>(allowedHosts.size + allowedPaths.size + customAllowedHosts.size)
        allowedRoots.addAll(allowedHosts)
        allowedRoots.addAll(customAllowedHosts)
        for (ap in allowedPaths) {
            val slash = ap.indexOf('/')
            if (slash > 0) allowedRoots.add(ap.substring(0, slash))
        }
        allAllowedHostRoots = allowedRoots

        var activeCats = 0
        for (cat in categories) {
            if (!cat.enabled) continue
            activeCats++
            for (rawEntry in cat.domains) {
                val entry = rawEntry.lowercase(Locale.ROOT)
                if (entry.contains('/')) {
                    pathList.add(entry to cat.name)
                } else {
                    hostMap.putIfAbsent(entry, cat.name)
                }
            }
        }
        for (custom in customBlockedHosts) {
            val entry = custom.lowercase(Locale.ROOT)
            if (entry.contains('/')) {
                pathList.add(entry to "custom_user_rules")
            } else {
                hostMap.putIfAbsent(entry, "custom_user_rules")
            }
        }

        blockedHostToCategory = hostMap
        blockedPaths = pathList
        activeCategoryCount = activeCats
        totalBlockedEntries = hostMap.size + pathList.size

        dnsSafeDomains = hostMap.keys
            .filter { it !in allowedRoots }
            .sorted()
    }

    fun isAllowedUrl(hostLower: String, hostAndPathLower: String): Boolean {
        for (ap in allowedPaths) {
            if (hostAndPathLower.startsWith(ap)) return true
        }
        if (hostLower in allowedHosts || hostLower in customAllowedHosts) return true
        return false
    }

    fun matchBlockedUrl(hostLower: String, hostAndPathLower: String): DomainMatch? {
        for (ap in allowedPaths) {
            if (hostAndPathLower.startsWith(ap)) return null
        }
        for ((bp, cat) in blockedPaths) {
            if (hostAndPathLower.startsWith(bp)) {
                return DomainMatch(rule = bp, category = cat, isHeuristic = false)
            }
        }
        if (hostLower in allowedHosts || hostLower in customAllowedHosts) return null

        val exactCat = blockedHostToCategory[hostLower]
        if (exactCat != null) {
            return DomainMatch(rule = hostLower, category = exactCat, isHeuristic = false)
        }
        return null
    }

    /**
     * DNS-level matching also checks parent domains (e.g., sub.telemetry.example.com
     * matches telemetry.example.com) unless explicitly allowed.
     */
    fun matchDnsHost(hostRaw: String, enableHeuristic: Boolean): DomainMatch? {
        val host = hostRaw.trim().trimEnd('.').lowercase(Locale.ROOT)
        if (host.isEmpty() || !host.contains('.')) return null
        if (host in allowedHosts || host in customAllowedHosts) return null

        // Exact match
        blockedHostToCategory[host]?.let { cat ->
            return DomainMatch(rule = host, category = cat, isHeuristic = false)
        }

        // Parent domain suffix match for DNS sinkholing
        var dot = host.indexOf('.')
        while (dot > 0 && dot < host.length - 1) {
            val parent = host.substring(dot + 1)
            if (parent in allowedHosts || parent in customAllowedHosts) {
                return null
            }
            blockedHostToCategory[parent]?.let { cat ->
                return DomainMatch(rule = parent, category = cat, isHeuristic = false)
            }
            dot = host.indexOf('.', dot + 1)
        }

        if (enableHeuristic) {
            return matchHeuristicTelemetry(host, host)
        }
        return null
    }

    fun matchHeuristicTelemetry(hostLower: String, hostAndPathLower: String): DomainMatch? {
        if (isAllowedUrl(hostLower, hostAndPathLower)) return null
        if (isBenignHostForHeuristic(hostLower)) return null

        for (pat in HEURISTIC_HOST_PATTERNS) {
            if (hostLower.contains(pat)) {
                return DomainMatch(
                    rule = "heuristic:$pat",
                    category = "heuristic_discovered",
                    isHeuristic = true
                )
            }
        }

        for (pat in HEURISTIC_PATH_PATTERNS) {
            if (hostAndPathLower.contains(pat)) {
                return DomainMatch(
                    rule = "heuristic-path:$pat",
                    category = "heuristic_discovered",
                    isHeuristic = true
                )
            }
        }
        return null
    }

    fun withCategoryToggled(categoryName: String, enabled: Boolean): DomainsDatabase {
        val updated = categories.map {
            if (it.name == categoryName) it.copy(enabled = enabled) else it
        }
        return DomainsDatabase(updated, allowedHosts, allowedPaths, customBlockedHosts, customAllowedHosts, rawYaml)
    }

    fun withCustomBlocked(host: String): DomainsDatabase {
        val clean = host.trim().lowercase(Locale.ROOT)
        if (clean.isEmpty()) return this
        return DomainsDatabase(
            categories, allowedHosts, allowedPaths,
            customBlockedHosts + clean, customAllowedHosts - clean, rawYaml
        )
    }

    fun withCustomAllowed(host: String): DomainsDatabase {
        val clean = host.trim().lowercase(Locale.ROOT)
        if (clean.isEmpty()) return this
        return DomainsDatabase(
            categories, allowedHosts, allowedPaths,
            customBlockedHosts - clean, customAllowedHosts + clean, rawYaml
        )
    }

    fun removeCustomRule(host: String): DomainsDatabase {
        val clean = host.trim().lowercase(Locale.ROOT)
        return DomainsDatabase(
            categories, allowedHosts, allowedPaths,
            customBlockedHosts - clean, customAllowedHosts - clean, rawYaml
        )
    }

    fun appendDiscoveredHosts(discoveredHosts: Collection<String>): Pair<DomainsDatabase, Int> {
        val toAdd = discoveredHosts
            .map { it.trim().trimEnd('.').lowercase(Locale.ROOT) }
            .filter { it.isNotEmpty() && !it.contains('/') && it.contains('.') }
            .filter { it !in blockedHostToCategory && it !in allowedHosts && it !in customAllowedHosts }
            .distinct()
            .sorted()

        if (toAdd.isEmpty()) return this to 0

        val updatedYaml = insertDiscoveredIntoYaml(rawYaml, toAdd)
        val reparsed = parseYaml(updatedYaml, customBlockedHosts, customAllowedHosts, disabledCategoryNames())
        return reparsed to toAdd.size
    }

    fun disabledCategoryNames(): Set<String> =
        categories.filter { !it.enabled }.map { it.name }.toSet()

    fun generateHostsFile(version: String = "1.0.0"): String {
        val sb = StringBuilder(dnsSafeDomains.size * 34 + 512)
        sb.append("# Domains of Shame Android v").append(version).append(" - DNS-safe hosts blocklist\n")
        sb.append("# ").append(dnsSafeDomains.size).append(" domains | Android OEM + Mobile SDKs + Browsers + AI Agents\n")
        sb.append("#\n\n")
        sb.append(HOSTS_START_MARKER).append('\n')
        for (d in dnsSafeDomains) {
            sb.append("0.0.0.0 ").append(d).append('\n')
        }
        sb.append(HOSTS_END_MARKER).append('\n')
        return sb.toString()
    }

    fun generateAdGuardList(version: String = "1.0.0"): String {
        val df = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US).apply {
            timeZone = TimeZone.getTimeZone("UTC")
        }
        val sb = StringBuilder(dnsSafeDomains.size * 28 + 512)
        sb.append("! Title: Domains of Shame Android v").append(version).append('\n')
        sb.append("! Description: Curated Android & cross-platform telemetry, spyware, adware, and tracker blocklist.\n")
        sb.append("! Version: ").append(version).append('\n')
        sb.append("! Syntax: AdBlock / AdGuard DNS\n")
        sb.append("! Entries: ").append(dnsSafeDomains.size).append('\n')
        sb.append("! Last modified: ").append(df.format(Date())).append('\n')
        sb.append("!\n")
        for (d in dnsSafeDomains) {
            sb.append("||").append(d).append("^\n")
        }
        return sb.toString()
    }

    fun generateFlatBlocklist(version: String = "1.0.0"): String {
        val all = (blockedHostToCategory.keys + blockedPaths.map { it.first }).distinct().sorted()
        val sb = StringBuilder(all.size * 28 + 256)
        sb.append("# Domains of Shame Android v").append(version).append(" - flat blocklist (").append(all.size).append(" entries)\n")
        for (entry in all) {
            sb.append(entry).append('\n')
        }
        return sb.toString()
    }

    companion object {
        const val HOSTS_START_MARKER = "# >>> DOMAINS OF SHAME BLOCKLIST START >>>"
        const val HOSTS_END_MARKER = "# <<< DOMAINS OF SHAME BLOCKLIST END <<<"
        private const val DISCOVERED_SECTION = "discovered_android_telemetry:"

        fun parseYaml(
            yamlContent: String,
            customBlocked: Set<String> = emptySet(),
            customAllowed: Set<String> = emptySet(),
            disabledCategories: Set<String> = emptySet()
        ): DomainsDatabase {
            val catOrder = LinkedHashMap<String, MutableList<String>>()
            val allowedHosts = LinkedHashSet<String>()
            val allowedPaths = ArrayList<String>()
            val seenBlocked = HashSet<String>(1200)

            var currentCategory = ""
            for (rawLine in yamlContent.lineSequence()) {
                val line = rawLine.trimEnd('\r')
                val trimmed = line.trim()
                if (trimmed.isEmpty() || trimmed.startsWith('#')) continue

                if (trimmed.endsWith(':') && line.isNotEmpty() && line[0] != ' ' && line[0] != '\t') {
                    currentCategory = trimmed.dropLast(1).trim()
                    if (currentCategory != "allowed" && currentCategory !in catOrder) {
                        catOrder[currentCategory] = ArrayList()
                    }
                } else if (trimmed.startsWith("- ") && currentCategory.isNotEmpty()) {
                    val value = trimmed.substring(2).trim().lowercase(Locale.ROOT)
                    if (value.isEmpty()) continue
                    if (currentCategory == "allowed") {
                        if (value.contains('/')) {
                            allowedPaths.add(value)
                        } else {
                            allowedHosts.add(value)
                        }
                    } else {
                        if (seenBlocked.add(value)) {
                            catOrder.getOrPut(currentCategory) { ArrayList() }.add(value)
                        }
                    }
                }
            }

            val categories = catOrder.map { (name, list) ->
                DomainCategory(
                    name = name,
                    displayName = formatCategoryName(name),
                    domains = list,
                    enabled = name !in disabledCategories
                )
            }

            return DomainsDatabase(
                categories = categories,
                allowedHosts = allowedHosts,
                allowedPaths = allowedPaths,
                customBlockedHosts = customBlocked,
                customAllowedHosts = customAllowed,
                rawYaml = yamlContent
            )
        }

        private fun formatCategoryName(raw: String): String =
            raw.split('_').joinToString(" ") { part ->
                when (part.lowercase(Locale.ROOT)) {
                    "ai" -> "AI"
                    "oem" -> "OEM"
                    "p3a" -> "P3A"
                    "sdks" -> "SDKs"
                    "os" -> "OS"
                    "msn" -> "MSN"
                    "avg" -> "AVG"
                    else -> part.replaceFirstChar { it.uppercaseChar() }
                }
            }

        private fun insertDiscoveredIntoYaml(content: String, toAdd: List<String>): String {
            val block = StringBuilder()
            val secIdx = content.indexOf("\n$DISCOVERED_SECTION")
            if (secIdx == -1 && !content.startsWith(DISCOVERED_SECTION)) {
                block.append('\n').append(DISCOVERED_SECTION).append('\n')
                for (h in toAdd) block.append("  - ").append(h).append('\n')
                val allowedIdx = content.indexOf("\nallowed:")
                return if (allowedIdx != -1) {
                    val bannerIdx = content.lastIndexOf("\n# ══", allowedIdx)
                    val insertPos = if (bannerIdx != -1 && allowedIdx - bannerIdx < 300) bannerIdx else allowedIdx
                    content.substring(0, insertPos) + block.toString() + content.substring(insertPos)
                } else {
                    content + block.toString()
                }
            } else {
                val start = if (secIdx != -1) secIdx + 1 else 0
                val eol = content.indexOf('\n', start).let { if (it == -1) content.length else it + 1 }
                for (h in toAdd) block.append("  - ").append(h).append('\n')
                return content.substring(0, eol) + block.toString() + content.substring(eol)
            }
        }

        private val BENIGN_EXACT = setOf(
            "w3.org", "www.w3.org", "github.com", "gitlab.com", "mozilla.org", "www.mozilla.org",
            "developer.mozilla.org", "bugzilla.mozilla.org", "hg.mozilla.org", "chromium.org",
            "blog.chromium.org", "chromium.googlesource.com", "perfetto.dev", "ietf.org",
            "datatracker.ietf.org", "www.microsoft.com", "docs.microsoft.com", "learn.microsoft.com",
            "support.microsoft.com", "login.microsoft.com", "login.microsoftonline.com",
            "login.live.com", "login.windows.net", "www.google.com", "developers.google.com",
            "www.googleapis.com", "type.googleapis.com", "storage.googleapis.com",
            "www.gstatic.com", "www.webrtc.org", "example.com", "example.org", "example.net",
            "schemas.android.com", "developer.android.com", "source.android.com",
            "android.googlesource.com", "play.google.com", "accounts.google.com",
            "clients3.google.com", "www.apache.org", "opensource.org", "spdx.org",
            "creativecommons.org", "xmlns.com", "purl.org", "xml.org", "unicode.org"
        )

        private val BENIGN_SUFFIX = listOf(
            ".w3.org", ".digicert.com", ".sectigo.com", ".usertrust.com", ".verisign.com",
            ".ssl.com", ".github.io", ".readthedocs.io", ".whatwg.org", ".apache.org",
            ".gnu.org", ".creativecommons.org", ".wikipedia.org", ".invalid", ".local",
            ".android.com", ".example", ".test", ".arpa",
            ".exe", ".dll", ".so", ".dex", ".apk", ".jar", ".js", ".json", ".png",
            ".jpg", ".svg", ".css", ".html", ".xml", ".proto", ".class", ".kt", ".java"
        )

        fun isBenignHostForHeuristic(host: String): Boolean {
            if (host.isEmpty() || !host.contains('.')) return true
            if (host.startsWith("localhost") || host.startsWith("127.") || host.startsWith("0.0.0.0")) return true
            if (host in BENIGN_EXACT) return true
            for (sfx in BENIGN_SUFFIX) {
                if (host.endsWith(sfx)) return true
            }
            return false
        }

        private val HEURISTIC_HOST_PATTERNS = listOf(
            "telemetry.", ".telemetry.", "metrics.", ".metrics.", "analytics.", ".analytics.",
            "beacon", "crashpad.", "crash-report", "crash.", "ingest.sentry.io", "ingest.us.sentry.io",
            "sentry.io", "bugsnag.com", "posthog.com", "statsig", "mixpanel.com",
            "segment.io", "segment.com", "datadoghq.com", "amplitude.com", "appsflyer.com",
            "doubleclick.net", "googlesyndication.com", "google-analytics.com", "adservice.",
            "ads.", ".ads.", "adbroker.", "smartscreen.", "vortex.", "vortex-win.",
            "events.data.", "pipe.aria.", "watson.", "sqm.", "oca.telemetry", "telecommand.",
            "usage-ping.", "collector.", "wdp.", "p3a.", "variations.", "normandy.",
            "contile.", "merino.", "fakespot.", "inmobi.", "glance.", "byteoversea.",
            "tiktokv.", "fpjs.io", "quantummetric.", "rudderstack.", "launchdarkly.",
            "qualtrics.", "diagnostics.", "app-measurement.com", "crashlytics.com",
            "adjust.com", "flurry.com", "kochava.com", "taboola.com", "vungle.com",
            "applovin.com", "ironsrc.com", "unityads.", "pangle.io", "tiktokpangle.",
            "singular.net", "branch.io", "onesignal.com", "braze.com", "clevertap",
            "moengage.com", "outbrain.com", "pubmatic.com", "criteo.com", "startappservice.",
            "umeng.com", "appmetrica.", "mytracker.", "hicloud.com", "udc.lenovo.com",
            "volces.com", "volccdn.com", "applog.", "rtlog.", "xlog.", "bugly.qq.com",
            "radar.io", "instabug.com", "cobrowse.io", "adobedtm.com", "omtrdc.net"
        )

        private val HEURISTIC_PATH_PATTERNS = listOf(
            "/onecollector/", "/clientreport/", "/domainreliability/", "/chrome-variations",
            "/telemetry/", "/event/report", "/api/v1/telemetry", "/v1/telemetry",
            "/api/v2/telemetry", "/analytics/collect", "/crash/report", "/log/event"
        )
    }
}
