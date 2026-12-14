package com.wifiguard.providers

import com.wifiguard.core.model.DomainFilterAction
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
import org.junit.Assert.assertTrue
import org.junit.Test

class AdGuardHomeProviderTests {

    private val fixedTime = object : TimeProvider {
        override fun nowEpochMs(): Long = 1_700_000_000_000L
    }

    @Test
    fun `adguard home adapter reads live dns query log toggles adult filter and pauses device`() = runTest {
        val server = MockWebServer()
        // 1. /control/status
        server.enqueue(MockResponse.Builder().code(200).body("""{"protection_enabled":true}""").build())
        // 2. /control/querylog
        server.enqueue(
            MockResponse.Builder()
                .code(200)
                .body(
                    """
                    {
                      "data": [
                        {
                          "client": "192.168.1.4",
                          "client_info": { "name": "Sister Phone" },
                          "question": { "name": "www.example.com", "type": "A" },
                          "answer": [{ "value": "93.184.216.34" }],
                          "reason": "NotFilteredNotFound",
                          "time": "2026-12-14T07:00:00Z"
                        },
                        {
                          "client": "192.168.1.13",
                          "question": { "name": "blocked-adult.example", "type": "A" },
                          "reason": "FilteredParental",
                          "time": "2026-12-14T07:00:05Z"
                        }
                      ]
                    }
                    """.trimIndent()
                )
                .build()
        )
        // 3. /control/parental/enable
        server.enqueue(MockResponse.Builder().code(200).body("OK").build())
        // 4. /control/access/list (before pausing)
        server.enqueue(
            MockResponse.Builder()
                .code(200)
                .body("""{"allowed_clients":[],"disallowed_clients":[],"blocked_hosts":[]}""")
                .build()
        )
        // 5. /control/access/set (pausing)
        server.enqueue(MockResponse.Builder().code(200).body("OK").build())
        server.start()

        try {
            val provider = AdGuardHomeGatewayProvider(OkHttpClient(), fixedTime)
            val cfg = GatewayConfig(
                profileId = "ag1",
                providerId = provider.providerId,
                name = "AdGuard",
                host = server.hostName,
                port = server.port,
                useTls = false,
                username = "admin"
            )
            val session = provider.connectAndInspect(cfg, GatewayCredentials("admin", "pass")).getOrThrow()
            assertTrue(session.capabilityMatrix.isSupported(GatewayCapability.DNS_QUERY_LOG))
            assertTrue(session.capabilityMatrix.isSupported(GatewayCapability.DNS_FILTERING))
            assertTrue(session.capabilityMatrix.isSupported(GatewayCapability.BLACKLIST))

            val logs = provider.fetchDnsQueryLog(session, 50).getOrThrow()
            assertEquals(2, logs.size)
            assertEquals("www.example.com", logs[0].domain)
            assertEquals("93.184.216.34", logs[0].resolvedIp)
            assertEquals("Sister Phone", logs[0].clientName)
            assertEquals(DomainFilterAction.ALLOWED_FORWARDED, logs[0].action)
            assertEquals(DomainFilterAction.BLOCKED_GATEWAY_DNS, logs[1].action)

            val adultResult = provider.setWholeNetworkAdultFilter(session, true)
            assertEquals(OperationStatus.SUCCEEDED, adultResult.status)
            assertTrue(adultResult.appliedAtGateway)

            val pauseResult = provider.setDevicePaused(
                session,
                NetworkDevice("d4", "Sister Phone", ipAddress = "192.168.1.4", firstSeenEpochMs = 1L, lastSeenEpochMs = 1L),
                paused = true
            )
            assertEquals(OperationStatus.SUCCEEDED, pauseResult.status)
            assertTrue(pauseResult.appliedAtGateway)
        } finally {
            server.close()
        }
    }
}
