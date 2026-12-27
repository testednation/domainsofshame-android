package com.domainsofshame.android.vpn

import com.domainsofshame.android.data.DomainsDatabase
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import java.util.concurrent.atomic.AtomicReference

enum class DnsAction {
    BLOCKED_KNOWN,
    BLOCKED_HEURISTIC,
    ALLOWED
}

data class LiveDnsEvent(
    val timestampMs: Long,
    val domain: String,
    val qtype: String,
    val action: DnsAction,
    val rule: String,
    val category: String
)

data class DnsMonitorSnapshot(
    val isRunning: Boolean = false,
    val upstreamDns: String = "1.1.1.1",
    val heuristicBlockingEnabled: Boolean = true,
    val totalQueries: Long = 0,
    val totalBlocked: Long = 0,
    val knownBlocked: Long = 0,
    val heuristicBlocked: Long = 0,
    val discoveredHosts: Set<String> = emptySet(),
    val recentEvents: List<LiveDnsEvent> = emptyList()
)

/**
 * Shared live telemetry hub between DnsSinkholeVpnService and UI screens.
 */
object DnsSinkholeState {

    private const val MAX_LOG_EVENTS = 400

    private val activeDatabaseRef = AtomicReference<DomainsDatabase?>(null)
    private val _snapshot = MutableStateFlow(DnsMonitorSnapshot())
    val snapshot: StateFlow<DnsMonitorSnapshot> = _snapshot.asStateFlow()

    fun setDatabase(db: DomainsDatabase) {
        activeDatabaseRef.set(db)
    }

    fun getDatabase(): DomainsDatabase? = activeDatabaseRef.get()

    fun setRunning(running: Boolean) {
        _snapshot.update { it.copy(isRunning = running) }
    }

    fun setUpstreamDns(ip: String) {
        _snapshot.update { it.copy(upstreamDns = ip) }
    }

    fun setHeuristicBlocking(enabled: Boolean) {
        _snapshot.update { it.copy(heuristicBlockingEnabled = enabled) }
    }

    fun recordEvent(event: LiveDnsEvent) {
        _snapshot.update { cur ->
            val updatedEvents = ArrayList<LiveDnsEvent>(minOf(cur.recentEvents.size + 1, MAX_LOG_EVENTS)).apply {
                add(event)
                val limit = minOf(cur.recentEvents.size, MAX_LOG_EVENTS - 1)
                for (i in 0 until limit) add(cur.recentEvents[i])
            }
            val isBlocked = event.action != DnsAction.ALLOWED
            val isHeur = event.action == DnsAction.BLOCKED_HEURISTIC
            cur.copy(
                totalQueries = cur.totalQueries + 1,
                totalBlocked = cur.totalBlocked + if (isBlocked) 1 else 0,
                knownBlocked = cur.knownBlocked + if (event.action == DnsAction.BLOCKED_KNOWN) 1 else 0,
                heuristicBlocked = cur.heuristicBlocked + if (isHeur) 1 else 0,
                discoveredHosts = if (isHeur) cur.discoveredHosts + event.domain else cur.discoveredHosts,
                recentEvents = updatedEvents
            )
        }
    }

    fun clearLogs() {
        _snapshot.update {
            it.copy(
                totalQueries = 0,
                totalBlocked = 0,
                knownBlocked = 0,
                heuristicBlocked = 0,
                discoveredHosts = emptySet(),
                recentEvents = emptyList()
            )
        }
    }
}
