package com.wifiguard.devicediscovery

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.net.ConnectException
import java.net.SocketTimeoutException

class HostProbeUtilsTests {

    @Test
    fun `connect exception econnrefused counts as live host while timeout does not`() {
        assertTrue(HostProbeUtils.isHostAliveFromConnectException(ConnectException("failed to connect: ECONNREFUSED (Connection refused)")))
        assertTrue(HostProbeUtils.isHostAliveFromConnectException(ConnectException("Connection refused")))
        assertFalse(HostProbeUtils.isHostAliveFromConnectException(SocketTimeoutException("connect timed out")))
        assertFalse(HostProbeUtils.isHostAliveFromConnectException(ConnectException("No route to host")))
    }

    @Test
    fun `netbios query builder and response parser extract workstation name`() {
        val query = HostProbeUtils.buildNetBiosNameQueryPacket(0x4242)
        assertEquals(50, query.size)
        assertEquals(0x42, query[0].toInt() and 0xFF)
        assertEquals(0x21, query[47].toInt() and 0xFF)

        val out = ByteArrayOutputStream()
        // Header (12 bytes): QR=1 response
        out.write(byteArrayOf(0x42, 0x42, 0x84.toByte(), 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00))
        // Compressed/root name pointer (0xC0 0x0C)
        out.write(byteArrayOf(0xC0.toByte(), 0x0C))
        // TYPE=NBSTAT (00 21), CLASS=IN (00 01), TTL=0 (4 bytes), RDLENGTH=37 (00 25)
        out.write(byteArrayOf(0x00, 0x21, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x25))
        // NUM_NAMES = 2
        out.write(2)
        // Entry 1: group workgroup name (should skip)
        out.write("WORKGROUP      ".toByteArray(Charsets.US_ASCII))
        out.write(byteArrayOf(0x00, 0x84.toByte(), 0x00))
        // Entry 2: unique workstation name
        out.write("DEV-LAPTOP     ".toByteArray(Charsets.US_ASCII))
        out.write(byteArrayOf(0x00, 0x04, 0x00))

        val resp = out.toByteArray()
        assertEquals("DEV-LAPTOP", HostProbeUtils.parseNetBiosNameResponse(resp, resp.size))
    }

    @Test
    fun `reverse dns ptr builder and parser extract cleaned local hostname`() {
        val query = HostProbeUtils.buildReverseDnsPtrQuery("192.168.1.13", 0x2468)
        assertNotNull(query)
        assertNull(HostProbeUtils.buildReverseDnsPtrQuery("not-an-ip"))

        // Build DNS response mirroring the query + 1 PTR answer ("Sisters-Phone.local")
        val out = ByteArrayOutputStream()
        // Header: ID=0x2468, Flags=0x8180, QD=1, AN=1, NS=0, AR=0
        out.write(byteArrayOf(0x24, 0x68, 0x81.toByte(), 0x80.toByte(), 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00))
        // Copy question section from query (offset 12..end)
        out.write(query!!, 12, query.size - 12)
        // Answer: name pointer 0xC00C, TYPE=PTR(12), CLASS=IN(1), TTL=60, RDLENGTH=21
        val label1 = "Sisters-Phone".toByteArray(Charsets.US_ASCII)
        val label2 = "local".toByteArray(Charsets.US_ASCII)
        val rdLen = 1 + label1.size + 1 + label2.size + 1
        out.write(byteArrayOf(0xC0.toByte(), 0x0C, 0x00, 0x0C, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, rdLen.toByte()))
        out.write(label1.size); out.write(label1)
        out.write(label2.size); out.write(label2)
        out.write(0)

        val resp = out.toByteArray()
        assertEquals("Sisters-Phone", HostProbeUtils.parseReverseDnsPtrResponse(resp, resp.size))
    }

    @Test
    fun `xml tag extractor reads ssdp friendlyName and manufacturer`() {
        val xml = "<root><device><friendlyName>Living Room TV</friendlyName><manufacturer>Sony</manufacturer></device></root>"
        assertEquals("Living Room TV", HostProbeUtils.extractXmlTagValue(xml, "friendlyName"))
        assertEquals("Sony", HostProbeUtils.extractXmlTagValue(xml, "manufacturer"))
        assertNull(HostProbeUtils.extractXmlTagValue(xml, "missingTag"))
    }

    @Test
    fun `vpn sweep false positive detector catches 254 phantom hosts under vpn`() {
        assertTrue(HostProbeUtils.isLikelyVpnSweepFalsePositive(254, 1, isVpnActive = true))
        assertTrue(HostProbeUtils.isLikelyVpnSweepFalsePositive(250, 2, isVpnActive = false))
        assertFalse(HostProbeUtils.isLikelyVpnSweepFalsePositive(12, 2, isVpnActive = true))
        assertFalse(HostProbeUtils.isLikelyVpnSweepFalsePositive(20, 12, isVpnActive = false))
    }
}
