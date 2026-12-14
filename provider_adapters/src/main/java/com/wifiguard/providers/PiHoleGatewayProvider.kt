package com.wifiguard.providers

import com.wifiguard.core.model.BlockedDomain
import com.wifiguard.core.model.CapabilityEntry
import com.wifiguard.core.model.CapabilityStatus
import com.wifiguard.core.model.DomainFilterAction
import com.wifiguard.core.model.FirewallAction
import com.wifiguard.core.model.FirewallRule
import com.wifiguard.core.model.GatewayCapability
import com.wifiguard.core.model.GatewayCapabilityMatrix
import com.wifiguard.core.model.GatewayDnsQueryEntry
import com.wifiguard.core.model.NetworkDevice
import com.wifiguard.core.model.OperationStatus
import com.wifiguard.core.util.TimeProvider
import com.wifiguard.gateway.GatewayConfig
import com.wifiguard.gateway.GatewayCredentials
import com.wifiguard.gateway.GatewayDeviceSnapshot
import com.wifiguard.gateway.GatewayOperationOutcome
import com.wifiguard.gateway.GatewayProbeResult
import com.wifiguard.gateway.GatewayProvider
import com.wifiguard.gateway.GatewaySession
import com.wifiguard.gateway.GatewayTrafficSnapshot
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.OkHttpClient
import okhttp3.Request

/**
 * Manufacturer-independent Pi-hole DNS gateway adapter (admin API).
 * Reads live whole-network DNS query logs when authenticated with an authorized API token.
 */
class PiHoleGatewayProvider(
    private val httpClient: OkHttpClient,
    private val timeProvider: TimeProvider
) : GatewayProvider {

    override val providerId: String = "pihole"
    override val displayName: String = "Pi-hole DNS Server"
    override val protocolFamily: String = "Pi-hole API"
    override val description: String =
        "Connects to a local Pi-hole DNS server to observe live network-wide domain lookups."
    override val requiresCredentials: Boolean = true
    override val defaultPort: Int = 80
    override val defaultUseTls: Boolean = false

    private val json = Json { ignoreUnknownKeys = true }

    override suspend fun probe(gatewayIp: String): GatewayProbeResult {
        val url = "http://$gatewayIp/admin/api.php?summaryRaw"
        val reachable = runCatching {
            httpClient.newCall(Request.Builder().url(url).get().build()).execute().use { resp ->
                resp.isSuccessful && (resp.body.string().contains("dns_queries_today", ignoreCase = true))
            }
        }.getOrDefault(false)

        return GatewayProbeResult(
            providerId = providerId,
            providerName = displayName,
            protocolFamily = protocolFamily,
            reachable = reachable,
            requiresAuth = true,
            summary = if (reachable) "Pi-hole API detected at $url" else "No Pi-hole API detected on $gatewayIp.",
            suggestedPort = defaultPort,
            suggestedBasePath = "/admin/api.php"
        )
    }

    override suspend fun connectAndInspect(
        config: GatewayConfig,
        credentials: GatewayCredentials
    ): Result<GatewaySession> = runCatching {
        val token = credentials.secret?.takeIf { it.isNotBlank() }
            ?: throw IllegalArgumentException("Pi-hole API token is required.")
        val baseApi = buildApiUrl(config)
        val checkUrl = "$baseApi?getAllQueries=5&auth=$token"
        httpClient.newCall(Request.Builder().url(checkUrl).get().build()).execute().use { resp ->
            if (!resp.isSuccessful) {
                throw IllegalStateException("Pi-hole API returned HTTP ${resp.code}.")
            }
            val body = resp.body.string()
            if (!body.contains("data", ignoreCase = true)) {
                throw IllegalStateException("Pi-hole API token rejected or query log unavailable.")
            }
        }

        val entries = GatewayCapability.entries.map { cap ->
            when (cap) {
                GatewayCapability.DNS_QUERY_LOG ->
                    CapabilityEntry(cap, CapabilityStatus.SUPPORTED, "Live network-wide DNS query logs via Pi-hole getAllQueries.")
                else ->
                    CapabilityEntry(cap, CapabilityStatus.UNSUPPORTED, "Pi-hole adapter provides read-only DNS telemetry; manage blocklists via Pi-hole admin.")
            }
        }

        GatewaySession(
            config = config,
            capabilityMatrix = GatewayCapabilityMatrix(
                providerId = providerId,
                providerName = displayName,
                gatewayIp = config.host,
                entries = entries,
                detectedAtEpochMs = timeProvider.nowEpochMs()
            ),
            sessionToken = token,
            metadata = mapOf("apiUrl" to baseApi)
        )
    }

    override suspend fun fetchDevices(session: GatewaySession): Result<List<GatewayDeviceSnapshot>> =
        Result.success(emptyList())

    override suspend fun applyAccessRule(
        session: GatewaySession,
        action: FirewallAction,
        device: NetworkDevice
    ): GatewayOperationOutcome = GatewayOperationOutcome(
        OperationStatus.UNSUPPORTED,
        "Pi-hole adapter does not enforce client MAC/IP access rules.",
        false
    )

    override suspend fun removeAccessRule(
        session: GatewaySession,
        rule: FirewallRule
    ): GatewayOperationOutcome = GatewayOperationOutcome(
        OperationStatus.UNSUPPORTED,
        "Pi-hole adapter does not manage firewall rules.",
        false
    )

    override suspend fun disconnectDevice(
        session: GatewaySession,
        device: NetworkDevice
    ): GatewayOperationOutcome = GatewayOperationOutcome(
        OperationStatus.UNSUPPORTED,
        "Pi-hole cannot disconnect Wi-Fi clients.",
        false
    )

    override suspend fun syncBlockedDomains(
        session: GatewaySession,
        domains: List<BlockedDomain>
    ): GatewayOperationOutcome = GatewayOperationOutcome(
        OperationStatus.UNSUPPORTED,
        "Legacy Pi-hole API does not support bulk custom-rule replacement.",
        false
    )

    override suspend fun fetchTrafficStats(session: GatewaySession): Result<GatewayTrafficSnapshot?> =
        Result.success(null)

    override suspend fun fetchDnsQueryLog(
        session: GatewaySession,
        limit: Int
    ): Result<List<GatewayDnsQueryEntry>> = runCatching {
        val token = session.sessionToken ?: return@runCatching emptyList()
        val apiUrl = session.metadata["apiUrl"] ?: buildApiUrl(session.config)
        val url = "$apiUrl?getAllQueries=$limit&auth=$token"
        val body = httpClient.newCall(Request.Builder().url(url).get().build()).execute().use { resp ->
            if (resp.isSuccessful) resp.body.string() else return@runCatching emptyList()
        }
        val root = json.parseToJsonElement(body) as? JsonObject ?: return@runCatching emptyList()
        val rows = root["data"] as? JsonArray ?: return@runCatching emptyList()

        rows.mapIndexedNotNull { idx, elem ->
            val arr = elem as? JsonArray ?: return@mapIndexedNotNull null
            if (arr.size < 5) return@mapIndexedNotNull null
            val tsSec = arr[0].jsonPrimitive.content.toLongOrNull() ?: 0L
            val qType = arr[1].jsonPrimitive.content
            val domain = arr[2].jsonPrimitive.content
            val client = arr[3].jsonPrimitive.content
            val status = arr[4].jsonPrimitive.content.toIntOrNull() ?: 2
            val isBlocked = status in listOf(1, 4, 5, 6, 7, 8, 9, 10, 11)
            GatewayDnsQueryEntry(
                id = "${tsSec}_${idx}_${domain}",
                clientIp = client,
                clientName = null,
                domain = domain,
                resolvedIp = null,
                action = if (isBlocked) DomainFilterAction.BLOCKED_GATEWAY_DNS else DomainFilterAction.ALLOWED_FORWARDED,
                queryType = qType,
                timestampEpochMs = if (tsSec > 0) tsSec * 1000L else timeProvider.nowEpochMs(),
                providerName = displayName
            )
        }
    }

    private fun buildApiUrl(config: GatewayConfig): String {
        val scheme = if (config.useTls) "https" else "http"
        val path = config.basePath?.takeIf { it.isNotBlank() } ?: "/admin/api.php"
        val clean = if (path.startsWith("/")) path else "/$path"
        return "$scheme://${config.host}:${config.port}$clean"
    }
}
