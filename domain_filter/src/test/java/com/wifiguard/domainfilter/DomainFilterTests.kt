package com.wifiguard.domainfilter

import com.wifiguard.core.model.BlockedDomain
import com.wifiguard.core.model.DomainCategory
import com.wifiguard.core.model.FamilyDnsPreset
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.ByteBuffer

class DomainFilterTests {

    @Test
    fun `matcher matches exact and subdomains without over-matching sibling names`() {
        val rules = listOf(
            BlockedDomain("1", "tracker.example.com", DomainCategory.TRACKERS, "Default", true, 1L),
            BlockedDomain("2", "disabled.example.org", DomainCategory.ADS, "Default", false, 1L)
        )
        assertTrue(DomainFilterMatcher.isBlocked("tracker.example.com", rules))
        assertTrue(DomainFilterMatcher.isBlocked("metrics.tracker.example.com", rules))
        assertFalse(DomainFilterMatcher.isBlocked("nottracker.example.com", rules))
        assertFalse(DomainFilterMatcher.isBlocked("disabled.example.org", rules))
    }

    @Test
    fun `dns packet codec parses ipv4 udp query and builds valid nxdomain response`() {
        val dnsQueryPayload = buildDnsQueryPayload(txId = 0x1A2B, domain = "ads.example.com")
        val rawQueryPacket = DnsPacketCodec.wrapIpv4UdpResponse(
            srcIp = byteArrayOf(10, 215.toByte(), 0, 1),
            dstIp = byteArrayOf(10, 215.toByte(), 0, 2),
            srcPort = 54321,
            dstPort = 53,
            udpPayload = dnsQueryPayload
        )

        val parsed = DnsPacketCodec.parseIpv4UdpDnsQuery(rawQueryPacket)
        assertNotNull(parsed)
        assertEquals("ads.example.com", parsed!!.qName)
        assertEquals(0x1A2B, parsed.transactionId)
        assertEquals("A", parsed.qTypeLabel())

        val response = DnsPacketCodec.buildBlockedDnsResponsePacket(parsed)
        // Verify swapped IPv4 source/destination and NXDOMAIN RCODE=3
        assertEquals(10, response[12].toInt() and 0xFF)
        assertEquals(2, response[15].toInt() and 0xFF)
        assertEquals(53, ((response[20].toInt() and 0xFF) shl 8) or (response[21].toInt() and 0xFF))
        val dnsOffset = 28
        assertEquals(0x1A, response[dnsOffset].toInt() and 0xFF)
        assertEquals(0x2B, response[dnsOffset + 1].toInt() and 0xFF)
        val flagsLo = response[dnsOffset + 3].toInt() and 0xFF
        assertEquals(3, flagsLo and 0x0F) // RCODE = 3 (NXDOMAIN)
        // Verify IPv4 header checksum validates to 0
        assertEquals(0, computeFullIpChecksumCheck(response))
    }

    @Test
    fun `serializer imports hosts plain text and json bundles`() {
        val hosts = """
            # comment
            0.0.0.0 tracker.example.com
            127.0.0.1 ads.example.net
            bad..domain
        """.trimIndent()
        val imported = DomainListSerializer.importFromText(hosts, DomainCategory.ADS, "TestList", 123L)
        assertEquals(2, imported.size)

        val json = DomainListSerializer.exportAsJson(imported)
        val reimported = DomainListSerializer.importFromText(json, nowEpochMs = 456L)
        assertEquals(2, reimported.size)
        assertEquals("tracker.example.com", reimported[0].domain)
    }

    @Test
    fun `category block presets and family dns presets cover adult and exam shields`() {
        assertTrue(CategoryBlockPresets.domainsFor(DomainCategory.ADULT).isNotEmpty())
        assertTrue(CategoryBlockPresets.domainsFor(DomainCategory.SOCIAL).isNotEmpty())
        assertTrue(FamilyDnsPreset.CLOUDFLARE_FAMILY.blocksAdultContent)
        assertEquals("1.1.1.3", FamilyDnsPreset.CLOUDFLARE_FAMILY.dnsIp)
    }

    private fun buildDnsQueryPayload(txId: Int, domain: String): ByteArray {
        val labels = domain.split('.')
        val size = 12 + labels.sumOf { 1 + it.length } + 1 + 4
        val buf = ByteBuffer.allocate(size)
        buf.putShort(txId.toShort())
        buf.putShort(0x0100.toShort()) // standard query, RD=1
        buf.putShort(1) // QDCOUNT
        buf.putShort(0)
        buf.putShort(0)
        buf.putShort(0)
        labels.forEach { label ->
            buf.put(label.length.toByte())
            buf.put(label.toByteArray(Charsets.US_ASCII))
        }
        buf.put(0)
        buf.putShort(1) // QTYPE A
        buf.putShort(1) // QCLASS IN
        return buf.array()
    }

    private fun computeFullIpChecksumCheck(packet: ByteArray): Int {
        var sum = 0
        for (i in 0 until 20 step 2) {
            sum += ((packet[i].toInt() and 0xFF) shl 8) or (packet[i + 1].toInt() and 0xFF)
        }
        while ((sum ushr 16) != 0) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        return sum.inv() and 0xFFFF
    }
}
