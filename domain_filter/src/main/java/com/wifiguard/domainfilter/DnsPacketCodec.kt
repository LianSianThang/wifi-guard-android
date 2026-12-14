package com.wifiguard.domainfilter

import java.nio.ByteBuffer

/**
 * Pure Kotlin RFC 1035 IPv4/UDP/DNS packet parser and blocked-response synthesizer.
 * Zero Android dependencies so it can be thoroughly unit-tested on the JVM.
 */
object DnsPacketCodec {

    private const val IP_PROTO_UDP = 17
    private const val DNS_PORT = 53

    data class ParsedDnsPacket(
        val ipHeaderLength: Int,
        val sourceIp: ByteArray,
        val destinationIp: ByteArray,
        val sourcePort: Int,
        val destinationPort: Int,
        val transactionId: Int,
        val qName: String,
        val qType: Int,
        val qClass: Int,
        val questionEndOffset: Int,
        val dnsPayloadOffset: Int,
        val dnsPayload: ByteArray
    ) {
        fun qTypeLabel(): String = when (qType) {
            1 -> "A"
            28 -> "AAAA"
            12 -> "PTR"
            16 -> "TXT"
            65 -> "HTTPS"
            else -> "TYPE$qType"
        }
    }

    fun parseIpv4UdpDnsQuery(packet: ByteArray, length: Int = packet.size): ParsedDnsPacket? {
        if (length < 28) return null
        val version = (packet[0].toInt() ushr 4) and 0x0F
        if (version != 4) return null

        val ihl = (packet[0].toInt() and 0x0F) * 4
        if (ihl < 20 || length < ihl + 8 + 12) return null

        val protocol = packet[9].toInt() and 0xFF
        if (protocol != IP_PROTO_UDP) return null

        val sourceIp = packet.copyOfRange(12, 16)
        val destIp = packet.copyOfRange(16, 20)

        val udpOffset = ihl
        val srcPort = ((packet[udpOffset].toInt() and 0xFF) shl 8) or (packet[udpOffset + 1].toInt() and 0xFF)
        val dstPort = ((packet[udpOffset + 2].toInt() and 0xFF) shl 8) or (packet[udpOffset + 3].toInt() and 0xFF)
        if (dstPort != DNS_PORT) return null

        val dnsOffset = udpOffset + 8
        val dnsLen = length - dnsOffset
        if (dnsLen < 12) return null

        val flags = ((packet[dnsOffset + 2].toInt() and 0xFF) shl 8) or (packet[dnsOffset + 3].toInt() and 0xFF)
        val isResponse = (flags and 0x8000) != 0
        if (isResponse) return null

        val qdCount = ((packet[dnsOffset + 4].toInt() and 0xFF) shl 8) or (packet[dnsOffset + 5].toInt() and 0xFF)
        if (qdCount < 1) return null

        val txId = ((packet[dnsOffset].toInt() and 0xFF) shl 8) or (packet[dnsOffset + 1].toInt() and 0xFF)

        var cursor = dnsOffset + 12
        val labels = mutableListOf<String>()
        while (cursor < length) {
            val labelLen = packet[cursor].toInt() and 0xFF
            cursor++
            if (labelLen == 0) break
            if ((labelLen and 0xC0) != 0) return null // compressed queries unexpected in standard single-question packet
            if (cursor + labelLen > length) return null
            labels += String(packet, cursor, labelLen, Charsets.US_ASCII)
            cursor += labelLen
        }
        if (labels.isEmpty() || cursor + 4 > length) return null

        val qType = ((packet[cursor].toInt() and 0xFF) shl 8) or (packet[cursor + 1].toInt() and 0xFF)
        val qClass = ((packet[cursor + 2].toInt() and 0xFF) shl 8) or (packet[cursor + 3].toInt() and 0xFF)
        val questionEnd = cursor + 4

        return ParsedDnsPacket(
            ipHeaderLength = ihl,
            sourceIp = sourceIp,
            destinationIp = destIp,
            sourcePort = srcPort,
            destinationPort = dstPort,
            transactionId = txId,
            qName = labels.joinToString("."),
            qType = qType,
            qClass = qClass,
            questionEndOffset = questionEnd,
            dnsPayloadOffset = dnsOffset,
            dnsPayload = packet.copyOfRange(dnsOffset, length)
        )
    }

    /**
     * Synthesizes a valid IPv4 + UDP + DNS NXDOMAIN (RCODE=3) response packet
     * ready to write back into the Android VPN TUN interface.
     */
    fun buildBlockedDnsResponsePacket(query: ParsedDnsPacket): ByteArray {
        val questionSectionLen = query.questionEndOffset - (query.dnsPayloadOffset + 12)
        val dnsRespLen = 12 + questionSectionLen
        val dnsResp = ByteArray(dnsRespLen)
        // Copy transaction ID + original question
        dnsResp[0] = ((query.transactionId ushr 8) and 0xFF).toByte()
        dnsResp[1] = (query.transactionId and 0xFF).toByte()
        // QR=1, Opcode=0, AA=0, TC=0, RD=1 -> 0x81 ; RA=1, Z=0, RCODE=3 (NXDOMAIN) -> 0x83
        dnsResp[2] = 0x81.toByte()
        dnsResp[3] = 0x83.toByte()
        // QDCOUNT = 1
        dnsResp[4] = 0x00
        dnsResp[5] = 0x01
        // ANCOUNT, NSCOUNT, ARCOUNT = 0
        System.arraycopy(query.dnsPayload, 12, dnsResp, 12, questionSectionLen)

        return wrapIpv4UdpResponse(
            srcIp = query.destinationIp,
            dstIp = query.sourceIp,
            srcPort = query.destinationPort,
            dstPort = query.sourcePort,
            udpPayload = dnsResp
        )
    }

    fun wrapIpv4UdpResponse(
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        udpPayload: ByteArray
    ): ByteArray {
        val ipHeaderLen = 20
        val udpLen = 8 + udpPayload.size
        val totalLen = ipHeaderLen + udpLen
        val packet = ByteArray(totalLen)
        val buf = ByteBuffer.wrap(packet)

        // IPv4 header
        buf.put(0x45.toByte()) // Version 4, IHL 5
        buf.put(0x00) // DSCP/ECN
        buf.putShort(totalLen.toShort())
        buf.putShort(0x0000) // Identification
        buf.putShort(0x4000) // Don't Fragment
        buf.put(64.toByte()) // TTL
        buf.put(IP_PROTO_UDP.toByte())
        buf.putShort(0) // Header checksum placeholder
        buf.put(srcIp, 0, 4)
        buf.put(dstIp, 0, 4)

        val ipChecksum = computeIpv4HeaderChecksum(packet, ipHeaderLen)
        packet[10] = ((ipChecksum ushr 8) and 0xFF).toByte()
        packet[11] = (ipChecksum and 0xFF).toByte()

        // UDP header
        buf.putShort(srcPort.toShort())
        buf.putShort(dstPort.toShort())
        buf.putShort(udpLen.toShort())
        buf.putShort(0) // UDP checksum placeholder
        buf.put(udpPayload)

        val udpChecksum = computeUdpChecksum(packet, ipHeaderLen, udpLen, srcIp, dstIp)
        packet[ipHeaderLen + 6] = ((udpChecksum ushr 8) and 0xFF).toByte()
        packet[ipHeaderLen + 7] = (udpChecksum and 0xFF).toByte()

        return packet
    }

    fun computeIpv4HeaderChecksum(packet: ByteArray, headerLen: Int = 20): Int {
        var sum = 0
        var i = 0
        while (i < headerLen) {
            if (i == 10) {
                i += 2
                continue
            }
            val word = ((packet[i].toInt() and 0xFF) shl 8) or (packet[i + 1].toInt() and 0xFF)
            sum += word
            i += 2
        }
        while ((sum ushr 16) != 0) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        return sum.inv() and 0xFFFF
    }

    fun computeUdpChecksum(
        packet: ByteArray,
        udpOffset: Int,
        udpLen: Int,
        srcIp: ByteArray,
        dstIp: ByteArray
    ): Int {
        var sum = 0
        for (i in 0 until 4 step 2) {
            sum += ((srcIp[i].toInt() and 0xFF) shl 8) or (srcIp[i + 1].toInt() and 0xFF)
            sum += ((dstIp[i].toInt() and 0xFF) shl 8) or (dstIp[i + 1].toInt() and 0xFF)
        }
        sum += IP_PROTO_UDP
        sum += udpLen

        var i = 0
        while (i + 1 < udpLen) {
            if (i == 6) {
                i += 2
                continue
            }
            val word = ((packet[udpOffset + i].toInt() and 0xFF) shl 8) or (packet[udpOffset + i + 1].toInt() and 0xFF)
            sum += word
            i += 2
        }
        if (udpLen % 2 != 0) {
            sum += (packet[udpOffset + udpLen - 1].toInt() and 0xFF) shl 8
        }
        while ((sum ushr 16) != 0) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        val checksum = sum.inv() and 0xFFFF
        return if (checksum == 0) 0xFFFF else checksum
    }
}
