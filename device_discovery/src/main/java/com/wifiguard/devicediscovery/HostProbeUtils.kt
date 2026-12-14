package com.wifiguard.devicediscovery

import java.io.ByteArrayOutputStream
import java.net.ConnectException

/**
 * Pure Kotlin probe helpers for LAN host liveness, NetBIOS (UDP/137) hostname discovery,
 * RFC 1035 reverse-DNS PTR queries (router DNS :53 & mDNS :5353), and UPnP/SSDP XML metadata.
 */
object HostProbeUtils {

    /**
     * When a TCP connect probe receives an immediate RST ("Connection refused" / ECONNREFUSED),
     * the remote LAN host is actively online and reachable even though that port is closed.
     * Timeouts ("timed out") or "No route to host" do NOT prove liveness.
     */
    fun isHostAliveFromConnectException(error: Throwable): Boolean {
        if (error !is ConnectException) return false
        val msg = error.message?.lowercase().orEmpty()
        return msg.contains("econnrefused") || msg.contains("connection refused")
    }

    /**
     * Builds a standard RFC 1002 NetBIOS Node Status (NBSTAT, wildcard '*') UDP/137 query packet.
     */
    fun buildNetBiosNameQueryPacket(transactionId: Int = 0x1337): ByteArray {
        val packet = ByteArray(50)
        packet[0] = ((transactionId ushr 8) and 0xFF).toByte()
        packet[1] = (transactionId and 0xFF).toByte()
        packet[4] = 0x00
        packet[5] = 0x01
        packet[12] = 32
        packet[13] = 'C'.code.toByte()
        packet[14] = 'K'.code.toByte()
        for (i in 15 until 45) {
            packet[i] = 'A'.code.toByte()
        }
        packet[45] = 0x00
        packet[46] = 0x00
        packet[47] = 0x21
        packet[48] = 0x00
        packet[49] = 0x01
        return packet
    }

    /**
     * Extracts the primary unique workstation/server NetBIOS name (record type 0x00 or 0x20, non-group)
     * from an RFC 1002 NBSTAT response packet.
     */
    fun parseNetBiosNameResponse(data: ByteArray, length: Int = data.size): String? {
        if (length < 57) return null
        val flags = ((data[2].toInt() and 0xFF) shl 8) or (data[3].toInt() and 0xFF)
        if ((flags and 0x8000) == 0) return null

        var cursor = 12
        while (cursor < length) {
            val labelLen = data[cursor].toInt() and 0xFF
            cursor++
            if (labelLen == 0) break
            if ((labelLen and 0xC0) != 0) {
                cursor++
                break
            }
            cursor += labelLen
        }
        cursor += 10
        if (cursor >= length) return null

        val numNames = data[cursor].toInt() and 0xFF
        cursor++
        for (i in 0 until numNames) {
            if (cursor + 18 > length) break
            val rawName = String(data, cursor, 15, Charsets.US_ASCII).trim()
            val suffix = data[cursor + 15].toInt() and 0xFF
            val nameFlags = ((data[cursor + 16].toInt() and 0xFF) shl 8) or (data[cursor + 17].toInt() and 0xFF)
            val isGroup = (nameFlags and 0x8000) != 0
            if (!isGroup && (suffix == 0x00 || suffix == 0x20) && rawName.isNotEmpty() && !rawName.startsWith("__")) {
                return rawName
            }
            cursor += 18
        }
        return null
    }

    /**
     * Builds an RFC 1035 DNS PTR query for d.c.b.a.in-addr.arpa.
     */
    fun buildReverseDnsPtrQuery(ipv4: String, transactionId: Int = 0x2468): ByteArray? {
        val parts = ipv4.trim().split('.')
        if (parts.size != 4) return null
        val octets = parts.map { it.toIntOrNull()?.takeIf { v -> v in 0..255 } ?: return null }
        val labels = listOf(
            octets[3].toString(),
            octets[2].toString(),
            octets[1].toString(),
            octets[0].toString(),
            "in-addr",
            "arpa"
        )
        val out = ByteArrayOutputStream()
        out.write((transactionId ushr 8) and 0xFF)
        out.write(transactionId and 0xFF)
        out.write(0x01) // RD=1
        out.write(0x00)
        out.write(0x00); out.write(0x01) // QDCOUNT = 1
        out.write(0x00); out.write(0x00) // ANCOUNT
        out.write(0x00); out.write(0x00) // NSCOUNT
        out.write(0x00); out.write(0x00) // ARCOUNT
        for (label in labels) {
            val bytes = label.toByteArray(Charsets.US_ASCII)
            out.write(bytes.size)
            out.write(bytes)
        }
        out.write(0x00)
        out.write(0x00); out.write(0x0C) // QTYPE = PTR (12)
        out.write(0x00); out.write(0x01) // QCLASS = IN (1)
        return out.toByteArray()
    }

    /**
     * Parses an RFC 1035 DNS / mDNS PTR response (handling compression pointers 0xC0)
     * and strips local domain suffixes (.local, .lan, .home, .arpa).
     */
    fun parseReverseDnsPtrResponse(data: ByteArray, length: Int = data.size): String? {
        if (length < 12) return null
        val flags = ((data[2].toInt() and 0xFF) shl 8) or (data[3].toInt() and 0xFF)
        if ((flags and 0x8000) == 0) return null
        val qdCount = ((data[4].toInt() and 0xFF) shl 8) or (data[5].toInt() and 0xFF)
        val anCount = ((data[6].toInt() and 0xFF) shl 8) or (data[7].toInt() and 0xFF)
        if (anCount <= 0) return null

        var cursor = 12
        repeat(qdCount) {
            cursor = skipDnsName(data, length, cursor) ?: return null
            if (cursor + 4 > length) return null
            cursor += 4
        }

        repeat(anCount) {
            cursor = skipDnsName(data, length, cursor) ?: return null
            if (cursor + 10 > length) return null
            val rType = ((data[cursor].toInt() and 0xFF) shl 8) or (data[cursor + 1].toInt() and 0xFF)
            val rdLength = ((data[cursor + 8].toInt() and 0xFF) shl 8) or (data[cursor + 9].toInt() and 0xFF)
            cursor += 10
            if (cursor + rdLength > length) return null
            if (rType == 12 && rdLength > 0) {
                val rawPtr = readDnsName(data, length, cursor)
                val cleaned = cleanLocalHostname(rawPtr)
                if (cleaned != null) return cleaned
            }
            cursor += rdLength
        }
        return null
    }

    fun extractXmlTagValue(xml: String, tagName: String): String? {
        val regex = Regex("<(?:[a-zA-Z0-9_-]+:)?$tagName>([^<]+)</(?:[a-zA-Z0-9_-]+:)?$tagName>", RegexOption.IGNORE_CASE)
        return regex.find(xml)?.groupValues?.getOrNull(1)?.trim()?.takeIf { it.isNotEmpty() }
    }

    /**
     * Detects when a VPN TUN interface or transparent proxy replies to every IP in a /24
     * subnet (e.g., 254 IPs appearing alive with almost zero resolved local hostnames).
     */
    fun isLikelyVpnSweepFalsePositive(
        subnetCandidateCount: Int,
        resolvedHostnameCount: Int,
        isVpnActive: Boolean
    ): Boolean {
        if (isVpnActive && subnetCandidateCount >= 64 && resolvedHostnameCount < (subnetCandidateCount / 10)) {
            return true
        }
        return subnetCandidateCount >= 220 && resolvedHostnameCount < 5
    }

    private fun cleanLocalHostname(raw: String?): String? {
        val trimmed = raw?.trim()?.trimEnd('.') ?: return null
        if (trimmed.isEmpty() || trimmed.endsWith(".in-addr.arpa", ignoreCase = true)) return null
        val stripped = trimmed
            .removeSuffix(".local")
            .removeSuffix(".lan")
            .removeSuffix(".home")
            .removeSuffix(".localdomain")
            .trim()
        return stripped.takeIf { it.isNotEmpty() }
    }

    private fun skipDnsName(data: ByteArray, length: Int, start: Int): Int? {
        var cursor = start
        while (cursor < length) {
            val len = data[cursor].toInt() and 0xFF
            if (len == 0) return cursor + 1
            if ((len and 0xC0) == 0xC0) {
                return if (cursor + 2 <= length) cursor + 2 else null
            }
            cursor += 1 + len
        }
        return null
    }

    private fun readDnsName(data: ByteArray, length: Int, start: Int, depth: Int = 0): String? {
        if (depth > 8) return null
        val labels = mutableListOf<String>()
        var cursor = start
        while (cursor < length) {
            val len = data[cursor].toInt() and 0xFF
            if (len == 0) break
            if ((len and 0xC0) == 0xC0) {
                if (cursor + 1 >= length) break
                val ptr = ((len and 0x3F) shl 8) or (data[cursor + 1].toInt() and 0xFF)
                readDnsName(data, length, ptr, depth + 1)?.let { if (it.isNotEmpty()) labels += it }
                break
            }
            cursor++
            if (cursor + len > length) break
            labels += String(data, cursor, len, Charsets.UTF_8)
            cursor += len
        }
        return labels.joinToString(".").takeIf { it.isNotEmpty() }
    }
}
