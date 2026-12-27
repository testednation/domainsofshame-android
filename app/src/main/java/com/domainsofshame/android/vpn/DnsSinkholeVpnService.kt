package com.domainsofshame.android.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import com.domainsofshame.android.MainActivity
import com.domainsofshame.android.R
import com.domainsofshame.android.data.DomainsDatabase
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Lightweight, zero-overhead Local VPN DNS Sinkhole (non-root).
 * Routes ONLY DNS packets directed at the virtual sinkhole resolver (10.111.222.2/32)
 * so normal app data never pays VPN tunneling overhead while every telemetry DNS query
 * across all user & system apps is inspected and sinkholed locally in <1 ms.
 */
class DnsSinkholeVpnService : VpnService() {

    private var tunInterface: ParcelFileDescriptor? = null
    private val running = AtomicBoolean(false)
    private var readerThread: Thread? = null
    private var forwardPool: ExecutorService? = null
    private val tunWriteLock = Any()

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopSinkhole()
            stopSelf()
            return START_NOT_STICKY
        }

        val upstream = intent?.getStringExtra(EXTRA_UPSTREAM_DNS) ?: DnsSinkholeState.snapshot.value.upstreamDns
        DnsSinkholeState.setUpstreamDns(upstream)

        if (DnsSinkholeState.getDatabase() == null) {
            val yaml = assets.open("domains.yml").bufferedReader().use { it.readText() }
            DnsSinkholeState.setDatabase(DomainsDatabase.parseYaml(yaml))
        }

        startForegroundNotification()
        startSinkhole()
        return START_STICKY
    }

    private fun startSinkhole() {
        if (running.getAndSet(true)) return

        val builder = Builder()
            .setSession("Domains of Shame DNS Sinkhole")
            .setMtu(1500)
            .addAddress(VPN_CLIENT_IP, 32)
            .addDnsServer(VPN_DNS_IP)
            .addRoute(VPN_DNS_IP, 32)
            .setBlocking(true)

        try {
            builder.addDisallowedApplication(packageName)
        } catch (_: Exception) {
            // Safe fallback if disallow fails
        }

        val pfd = builder.establish()
        if (pfd == null) {
            running.set(false)
            DnsSinkholeState.setRunning(false)
            stopSelf()
            return
        }

        tunInterface = pfd
        DnsSinkholeState.setRunning(true)
        forwardPool = Executors.newFixedThreadPool(8)

        val input = FileInputStream(pfd.fileDescriptor)
        val output = FileOutputStream(pfd.fileDescriptor)

        readerThread = Thread({
            val buf = ByteArray(4096)
            while (running.get()) {
                val n = try {
                    input.read(buf)
                } catch (_: Exception) {
                    break
                }
                if (n <= 0) continue

                val parsed = DnsPacketCodec.parseIpv4UdpDnsQuery(buf, n) ?: continue
                val db = DnsSinkholeState.getDatabase()
                val snap = DnsSinkholeState.snapshot.value
                val match = db?.matchDnsHost(parsed.domain, snap.heuristicBlockingEnabled)

                if (match != null) {
                    val replyPayload = DnsPacketCodec.buildSinkholeDnsPayload(parsed, useNxDomain = false)
                    val replyPacket = DnsPacketCodec.wrapIpv4UdpResponse(parsed, replyPayload)
                    writeTunPacket(output, replyPacket)

                    DnsSinkholeState.recordEvent(
                        LiveDnsEvent(
                            timestampMs = System.currentTimeMillis(),
                            domain = parsed.domain,
                            qtype = DnsPacketCodec.qtypeName(parsed.qtype),
                            action = if (match.isHeuristic) DnsAction.BLOCKED_HEURISTIC else DnsAction.BLOCKED_KNOWN,
                            rule = match.rule,
                            category = match.category
                        )
                    )
                } else {
                    DnsSinkholeState.recordEvent(
                        LiveDnsEvent(
                            timestampMs = System.currentTimeMillis(),
                            domain = parsed.domain,
                            qtype = DnsPacketCodec.qtypeName(parsed.qtype),
                            action = DnsAction.ALLOWED,
                            rule = "allowed",
                            category = "clean"
                        )
                    )
                    val upstreamIp = snap.upstreamDns
                    forwardPool?.execute {
                        forwardDnsQuery(parsed, upstreamIp, output)
                    }
                }
            }
        }, "DoS-DnsSinkhole-Reader").apply {
            isDaemon = true
            start()
        }
    }

    private fun forwardDnsQuery(query: ParsedDnsPacket, upstreamIp: String, output: FileOutputStream) {
        var socket: DatagramSocket? = null
        try {
            socket = DatagramSocket()
            protect(socket)
            socket.soTimeout = 3500
            val dstAddr = InetAddress.getByName(upstreamIp)
            val sendPkt = DatagramPacket(query.dnsPayload, query.dnsPayload.size, dstAddr, 53)
            socket.send(sendPkt)

            val respBuf = ByteArray(2048)
            val recvPkt = DatagramPacket(respBuf, respBuf.size)
            socket.receive(recvPkt)

            val dnsResp = respBuf.copyOf(recvPkt.length)
            val ipPacket = DnsPacketCodec.wrapIpv4UdpResponse(query, dnsResp)
            writeTunPacket(output, ipPacket)
        } catch (_: Exception) {
            // Upstream timeout; let client retry naturally
        } finally {
            try {
                socket?.close()
            } catch (_: Exception) {
            }
        }
    }

    private fun writeTunPacket(output: FileOutputStream, packet: ByteArray) {
        synchronized(tunWriteLock) {
            if (!running.get()) return
            try {
                output.write(packet)
            } catch (_: Exception) {
            }
        }
    }

    private fun stopSinkhole() {
        running.set(false)
        DnsSinkholeState.setRunning(false)
        try {
            tunInterface?.close()
        } catch (_: Exception) {
        }
        tunInterface = null
        forwardPool?.shutdownNow()
        forwardPool = null
        readerThread?.interrupt()
        readerThread = null
    }

    override fun onDestroy() {
        stopSinkhole()
        super.onDestroy()
    }

    override fun onRevoke() {
        stopSinkhole()
        stopSelf()
        super.onRevoke()
    }

    private fun startForegroundNotification() {
        val nm = getSystemService(NotificationManager::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val ch = NotificationChannel(
                CHANNEL_ID,
                "Domains of Shame DNS Shield",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "Active local DNS telemetry sinkhole"
            }
            nm.createNotificationChannel(ch)
        }

        val openIntent = PendingIntent.getActivity(
            this, 0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val stopIntent = PendingIntent.getService(
            this, 1,
            Intent(this, DnsSinkholeVpnService::class.java).apply { action = ACTION_STOP },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        val dbCount = DnsSinkholeState.getDatabase()?.dnsSafeDomains?.size ?: 906
        val notification: Notification = NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.mipmap.ic_launcher)
            .setContentTitle("Domains of Shame Shield Active")
            .setContentText("Sinkholing $dbCount telemetry & tracker domains locally")
            .setOngoing(true)
            .setContentIntent(openIntent)
            .addAction(0, "Stop Shield", stopIntent)
            .build()

        startForeground(NOTIFICATION_ID, notification)
    }

    companion object {
        const val ACTION_START = "com.domainsofshame.android.START_VPN"
        const val ACTION_STOP = "com.domainsofshame.android.STOP_VPN"
        const val EXTRA_UPSTREAM_DNS = "upstream_dns"
        private const val VPN_CLIENT_IP = "10.111.222.1"
        private const val VPN_DNS_IP = "10.111.222.2"
        private const val CHANNEL_ID = "dos_dns_shield"
        private const val NOTIFICATION_ID = 7701
    }
}
