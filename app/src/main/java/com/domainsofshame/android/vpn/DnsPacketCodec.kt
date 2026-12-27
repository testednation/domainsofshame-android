package com.domainsofshame.android.vpn

import java.io.ByteArrayOutputStream
import java.util.Locale

data class ParsedDnsPacket(
    val srcIp: ByteArray,
    val dstIp: ByteArray,
    val srcPort: Int,
    val dstPort: Int,
    val dnsPayload: ByteArray,
    val txId: Int,
    val domain: String,
    val qtype: Int,
    val qclass: Int,
    val questionEndOffset: Int
)

/**
 * Pure-Kotlin IPv4 + UDP + RFC 1035 DNS packet parser and sinkhole responder.
 */
object DnsPacketCodec {

    const val QTYPE_A = 1
    const val QTYPE_AAAA = 28
    const val QTYPE_HTTPS = 65

    fun qtypeName(qtype: Int): String = when (qtype) {
        1 -> "A"
        2 -> "NS"
        5 -> "CNAME"
        12 -> "PTR"
        15 -> "MX"
        16 -> "TXT"
        28 -> "AAAA"
        33 -> "SRV"
        65 -> "HTTPS"
        else -> "T$qtype"
    }

    fun parseIpv4UdpDnsQuery(packet: ByteArray, length: Int): ParsedDnsPacket? {
        if (length < 20 + 8 + 12) return null
        val version = (packet[0].toInt() ushr 4) and 0x0F
        if (version != 4) return null

        val ihl = (packet[0].toInt() and 0x0F) * 4
        if (ihl < 20 || length < ihl + 8 + 12) return null

        val protocol = packet[9].toInt() and 0xFF
        if (protocol != 17) return null // UDP only

        val srcIp = packet.copyOfRange(12, 16)
        val dstIp = packet.copyOfRange(16, 20)

        val srcPort = ((packet[ihl].toInt() and 0xFF) shl 8) or (packet[ihl + 1].toInt() and 0xFF)
        val dstPort = ((packet[ihl + 2].toInt() and 0xFF) shl 8) or (packet[ihl + 3].toInt() and 0xFF)
        if (dstPort != 53) return null

        val udpLen = ((packet[ihl + 4].toInt() and 0xFF) shl 8) or (packet[ihl + 5].toInt() and 0xFF)
        val dnsStart = ihl + 8
        val dnsLen = minOf(udpLen - 8, length - dnsStart)
        if (dnsLen < 12) return null

        val dns = packet.copyOfRange(dnsStart, dnsStart + dnsLen)
        val txId = ((dns[0].toInt() and 0xFF) shl 8) or (dns[1].toInt() and 0xFF)
        val flags = ((dns[2].toInt() and 0xFF) shl 8) or (dns[3].toInt() and 0xFF)
        val isResponse = (flags and 0x8000) != 0
        if (isResponse) return null

        val qdCount = ((dns[4].toInt() and 0xFF) shl 8) or (dns[5].toInt() and 0xFF)
        if (qdCount < 1) return null

        val sb = StringBuilder()
        var pos = 12
        var guard = 0
        while (pos < dns.size && guard < 64) {
            val labelLen = dns[pos].toInt() and 0xFF
            if (labelLen == 0) {
                pos++
                break
            }
            if ((labelLen and 0xC0) != 0) return null // compressed question not expected in query
            pos++
            if (pos + labelLen > dns.size) return null
            if (sb.isNotEmpty()) sb.append('.')
            sb.append(String(dns, pos, labelLen, Charsets.US_ASCII))
            pos += labelLen
            guard++
        }
        if (pos + 4 > dns.size || sb.isEmpty()) return null

        val qtype = ((dns[pos].toInt() and 0xFF) shl 8) or (dns[pos + 1].toInt() and 0xFF)
        val qclass = ((dns[pos + 2].toInt() and 0xFF) shl 8) or (dns[pos + 3].toInt() and 0xFF)
        val qEnd = pos + 4

        return ParsedDnsPacket(
            srcIp = srcIp,
            dstIp = dstIp,
            srcPort = srcPort,
            dstPort = dstPort,
            dnsPayload = dns,
            txId = txId,
            domain = sb.toString().lowercase(Locale.ROOT),
            qtype = qtype,
            qclass = qclass,
            questionEndOffset = qEnd
        )
    }

    /**
     * Builds a DNS sinkhole reply payload:
     * - For A queries: returns 0.0.0.0 (TTL 60)
     * - For AAAA queries: returns :: (TTL 60)
     * - For other queries (HTTPS/SVCB/TXT): returns NOERROR with 0 answers (or NXDOMAIN if [useNxDomain] is true)
     */
    fun buildSinkholeDnsPayload(query: ParsedDnsPacket, useNxDomain: Boolean = false): ByteArray {
        val out = ByteArrayOutputStream(query.questionEndOffset + 32)
        // Header (12 bytes)
        out.write((query.txId ushr 8) and 0xFF)
        out.write(query.txId and 0xFF)

        val rd = query.dnsPayload[2].toInt() and 0x01
        val flagsHi = 0x81 or rd // QR=1, AA=0, TC=0, RD=copied
        val rcode = if (useNxDomain) 3 else 0 // NXDOMAIN vs NOERROR
        val flagsLo = 0x80 or rcode // RA=1
        out.write(flagsHi)
        out.write(flagsLo)

        val answerCount = if (!useNxDomain && (query.qtype == QTYPE_A || query.qtype == QTYPE_AAAA)) 1 else 0
        out.write(0); out.write(1) // QDCOUNT = 1
        out.write(0); out.write(answerCount) // ANCOUNT
        out.write(0); out.write(0) // NSCOUNT = 0
        out.write(0); out.write(0) // ARCOUNT = 0

        // Echo original question section
        out.write(query.dnsPayload, 12, query.questionEndOffset - 12)

        if (answerCount == 1) {
            out.write(0xC0); out.write(0x0C) // Name pointer to offset 12
            out.write((query.qtype ushr 8) and 0xFF); out.write(query.qtype and 0xFF)
            out.write(0); out.write(1) // CLASS IN
            out.write(0); out.write(0); out.write(0); out.write(60) // TTL = 60s
            if (query.qtype == QTYPE_A) {
                out.write(0); out.write(4) // RDLENGTH = 4
                out.write(0); out.write(0); out.write(0); out.write(0) // 0.0.0.0
            } else {
                out.write(0); out.write(16) // RDLENGTH = 16
                out.write(ByteArray(16)) // ::
            }
        }
        return out.toByteArray()
    }

    /**
     * Wraps a DNS response payload into a complete IPv4 + UDP reply packet addressed back to the original requester.
     */
    fun wrapIpv4UdpResponse(query: ParsedDnsPacket, dnsResponse: ByteArray): ByteArray {
        val ipHeaderLen = 20
        val udpLen = 8 + dnsResponse.size
        val totalLen = ipHeaderLen + udpLen
        val pkt = ByteArray(totalLen)

        // IPv4 Header
        pkt[0] = 0x45 // Version 4, IHL 5
        pkt[1] = 0x00 // DSCP/ECN
        pkt[2] = ((totalLen ushr 8) and 0xFF).toByte()
        pkt[3] = (totalLen and 0xFF).toByte()
        pkt[4] = ((query.txId ushr 8) and 0xFF).toByte()
        pkt[5] = (query.txId and 0xFF).toByte()
        pkt[6] = 0x40 // Don't Fragment
        pkt[7] = 0x00
        pkt[8] = 64 // TTL
        pkt[9] = 17 // Protocol UDP
        pkt[10] = 0; pkt[11] = 0 // Checksum placeholder
        // Swap src and dst IPs
        System.arraycopy(query.dstIp, 0, pkt, 12, 4)
        System.arraycopy(query.srcIp, 0, pkt, 16, 4)

        val ipCsum = computeChecksum(pkt, 0, ipHeaderLen)
        pkt[10] = ((ipCsum ushr 8) and 0xFF).toByte()
        pkt[11] = (ipCsum and 0xFF).toByte()

        // UDP Header (swap src and dst ports)
        pkt[20] = ((query.dstPort ushr 8) and 0xFF).toByte()
        pkt[21] = (query.dstPort and 0xFF).toByte()
        pkt[22] = ((query.srcPort ushr 8) and 0xFF).toByte()
        pkt[23] = (query.srcPort and 0xFF).toByte()
        pkt[24] = ((udpLen ushr 8) and 0xFF).toByte()
        pkt[25] = (udpLen and 0xFF).toByte()
        pkt[26] = 0; pkt[27] = 0

        System.arraycopy(dnsResponse, 0, pkt, 28, dnsResponse.size)

        val udpCsum = computeUdpChecksum(pkt, 12, 16, 20, udpLen)
        pkt[26] = ((udpCsum ushr 8) and 0xFF).toByte()
        pkt[27] = (udpCsum and 0xFF).toByte()

        return pkt
    }

    private fun computeChecksum(buf: ByteArray, offset: Int, len: Int): Int {
        var sum = 0L
        var i = offset
        val end = offset + len
        while (i + 1 < end) {
            sum += (((buf[i].toInt() and 0xFF) shl 8) or (buf[i + 1].toInt() and 0xFF))
            i += 2
        }
        if (i < end) {
            sum += (buf[i].toInt() and 0xFF) shl 8
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFF).toInt()
    }

    private fun computeUdpChecksum(
        pkt: ByteArray,
        srcIpOff: Int,
        dstIpOff: Int,
        udpOff: Int,
        udpLen: Int
    ): Int {
        var sum = 0L
        // Pseudo-header: srcIp (4) + dstIp (4) + proto (17) + udpLen
        sum += (((pkt[srcIpOff].toInt() and 0xFF) shl 8) or (pkt[srcIpOff + 1].toInt() and 0xFF))
        sum += (((pkt[srcIpOff + 2].toInt() and 0xFF) shl 8) or (pkt[srcIpOff + 3].toInt() and 0xFF))
        sum += (((pkt[dstIpOff].toInt() and 0xFF) shl 8) or (pkt[dstIpOff + 1].toInt() and 0xFF))
        sum += (((pkt[dstIpOff + 2].toInt() and 0xFF) shl 8) or (pkt[dstIpOff + 3].toInt() and 0xFF))
        sum += 17L // UDP protocol
        sum += udpLen.toLong()

        var i = udpOff
        val end = udpOff + udpLen
        while (i + 1 < end) {
            sum += (((pkt[i].toInt() and 0xFF) shl 8) or (pkt[i + 1].toInt() and 0xFF))
            i += 2
        }
        if (i < end) {
            sum += (pkt[i].toInt() and 0xFF) shl 8
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        val res = (sum.inv() and 0xFFFF).toInt()
        return if (res == 0) 0xFFFF else res
    }
}
