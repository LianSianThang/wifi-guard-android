package com.wifiguard.providers

import com.wifiguard.core.model.FirewallAction
import com.wifiguard.core.model.GatewayCapability
import com.wifiguard.core.model.NetworkDevice
import com.wifiguard.core.model.OperationStatus
import com.wifiguard.core.util.TimeProvider
import com.wifiguard.gateway.GatewayConfig
import com.wifiguard.gateway.GatewayCredentials
import kotlinx.coroutines.test.runTest
import mockwebserver3.MockResponse
import mockwebserver3.MockWebServer
import okhttp3.OkHttpClient
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ProviderAdaptersTests {

    private val fixedTime = object : TimeProvider {
        override fun nowEpochMs(): Long = 1_700_000_000_000L
    }

    @Test
    fun `local only provider marks all gateway capabilities unsupported`() = runTest {
        val provider = LocalOnlyGatewayProvider(fixedTime)
        val session = provider.connectAndInspect(
            GatewayConfig("local", "local_only", "Local", "192.168.1.1", 0, false),
            GatewayCredentials()
        ).getOrThrow()

        GatewayCapability.entries.forEach { cap ->
            assertFalse(session.capabilityMatrix.isSupported(cap))
        }
        val outcome = provider.disconnectDevice(
            session,
            NetworkDevice("d1", "Phone", firstSeenEpochMs = 1L, lastSeenEpochMs = 1L)
        )
        assertEquals(OperationStatus.UNSUPPORTED, outcome.status)
        assertFalse(outcome.appliedAtGateway)
    }

    @Test
    fun `upnp soap extractor and url resolver parse standard responses`() {
        val resolved = UpnpIgdXmlParser.resolveUrl("http://192.168.1.1:5000/rootDesc.xml", "/ctl/CmnIfCfg")
        assertEquals("http://192.168.1.1:5000/ctl/CmnIfCfg", resolved)

        val soap = """
            <s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/">
              <s:Body>
                <u:GetTotalBytesReceivedResponse xmlns:u="urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1">
                  <NewTotalBytesReceived>987654321</NewTotalBytesReceived>
                </u:GetTotalBytesReceivedResponse>
              </s:Body>
            </s:Envelope>
        """.trimIndent()
        assertEquals("987654321", UpnpIgdXmlParser.extractSoapTagValue(soap, "NewTotalBytesReceived"))
    }

    @Test
    fun `snmp codec encodes get request and parses get response varbinds`() {
        val req = SnmpCodec.encodeGetRequest("public_ro", 42, "1.3.6.1.2.1.1.1.0", getNext = false)
        assertTrue(req.isNotEmpty())
        assertEquals(0x30, req[0].toInt() and 0xFF)

        // Synthetic minimal SNMPv2c GetResponse packet for sysDescr = "RouterOS"
        val oid = byteArrayOf(0x06, 0x08, 0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00)
        val valBytes = "RouterOS".toByteArray(Charsets.UTF_8)
        val valTlv = byteArrayOf(0x04, valBytes.size.toByte()) + valBytes
        val vb = byteArrayOf(0x30, (oid.size + valTlv.size).toByte()) + oid + valTlv
        val vbl = byteArrayOf(0x30, vb.size.toByte()) + vb
        val pduBody = byteArrayOf(0x02, 0x01, 0x2A, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00) + vbl
        val pdu = byteArrayOf(0xA2.toByte(), pduBody.size.toByte()) + pduBody
        val comm = "public_ro".toByteArray(Charsets.UTF_8)
        val msgBody = byteArrayOf(0x02, 0x01, 0x01, 0x04, comm.size.toByte()) + comm + pdu
        val full = byteArrayOf(0x30, msgBody.size.toByte()) + msgBody

        val decoded = SnmpCodec.decodeResponse(full)
        assertEquals(1, decoded.size)
        assertEquals("1.3.6.1.2.1.1.1.0", decoded[0].oid)
        assertEquals("RouterOS", decoded[0].stringValue)
    }

    @Test
    fun `linux gateway rest adapter inspects dynamic capability manifest`() = runTest {
        val server = MockWebServer()
        server.enqueue(
            MockResponse.Builder()
                .code(200)
                .body(
                    """
                    {
                      "gatewayName": "OpenLinuxGW",
                      "deviceDiscovery": true,
                      "deviceDisconnection": false,
                      "macFiltering": true,
                      "whitelist": true,
                      "blacklist": true,
                      "dnsFiltering": true,
                      "trafficStatistics": true
                    }
                    """.trimIndent()
                )
                .build()
        )
        server.enqueue(MockResponse.Builder().code(200).body("""{"status":"ok"}""").build())
        server.start()

        try {
            val provider = LinuxGatewayRestProvider(OkHttpClient(), fixedTime)
            val cfg = GatewayConfig(
                profileId = "p1",
                providerId = provider.providerId,
                name = "LinuxGW",
                host = server.hostName,
                port = server.port,
                useTls = false
            )
            val session = provider.connectAndInspect(cfg, GatewayCredentials(secret = "tok-123")).getOrThrow()
            assertTrue(session.capabilityMatrix.isSupported(GatewayCapability.DEVICE_DISCOVERY))
            assertTrue(session.capabilityMatrix.isSupported(GatewayCapability.BLACKLIST))
            assertFalse(session.capabilityMatrix.isSupported(GatewayCapability.DEVICE_DISCONNECTION))

            val ruleResult = provider.applyAccessRule(
                session,
                FirewallAction.BLOCK,
                NetworkDevice("d1", "Guest", ipAddress = "192.168.1.40", macAddress = "AA:BB:CC:DD:EE:FF", firstSeenEpochMs = 1L, lastSeenEpochMs = 1L)
            )
            assertEquals(OperationStatus.SUCCEEDED, ruleResult.status)
            assertTrue(ruleResult.appliedAtGateway)
        } finally {
            server.close()
        }
    }
}
