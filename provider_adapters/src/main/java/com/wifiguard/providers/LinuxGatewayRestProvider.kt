package com.wifiguard.providers

import com.wifiguard.core.identity.MacAddressUtils
import com.wifiguard.core.model.BlockedDomain
import com.wifiguard.core.model.CapabilityEntry
import com.wifiguard.core.model.CapabilityStatus
import com.wifiguard.core.model.DiscoverySource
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
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.ResponseBody
import retrofit2.Response
import retrofit2.Retrofit
import retrofit2.http.Body
import retrofit2.http.GET
import retrofit2.http.Header
import retrofit2.http.POST

@Serializable
data class LinuxGatewayCapabilitiesResponse(
    val gatewayName: String? = null,
    val deviceDiscovery: Boolean = false,
    val deviceDisconnection: Boolean = false,
    val macFiltering: Boolean = false,
    val whitelist: Boolean = false,
    val blacklist: Boolean = false,
    val dnsFiltering: Boolean = false,
    val dnsQueryLog: Boolean = false,
    val trafficStatistics: Boolean = false
)

@Serializable
data class LinuxDnsQueryDto(
    val clientIp: String = "",
    val clientName: String? = null,
    val domain: String = "",
    val resolvedIp: String? = null,
    val blocked: Boolean = false,
    val queryType: String = "A",
    val timestampEpochMs: Long = 0L
)

@Serializable
data class LinuxGatewayDeviceDto(
    val ip: String? = null,
    val mac: String? = null,
    val hostname: String? = null,
    val rxBytes: Long? = null,
    val txBytes: Long? = null,
    val online: Boolean = true
)

@Serializable
data class LinuxGatewayTrafficDto(
    val totalInboundBytes: Long = 0L,
    val totalOutboundBytes: Long = 0L
)

@Serializable
data class LinuxFirewallRuleRequest(
    val action: String,
    val mac: String?,
    val ip: String?
)

@Serializable
data class LinuxDnsSyncRequest(
    val domains: List<String>
)

interface LinuxGatewayApi {
    @GET("api/v1/capabilities")
    suspend fun getCapabilities(@Header("Authorization") auth: String?): Response<ResponseBody>

    @GET("api/v1/devices")
    suspend fun getDevices(@Header("Authorization") auth: String?): Response<ResponseBody>

    @POST("api/v1/firewall/rules")
    suspend fun applyRule(
        @Header("Authorization") auth: String?,
        @Body body: RequestBody
    ): Response<ResponseBody>

    @POST("api/v1/devices/disconnect")
    suspend fun disconnectDevice(
        @Header("Authorization") auth: String?,
        @Body body: RequestBody
    ): Response<ResponseBody>

    @POST("api/v1/dns/blocklist")
    suspend fun syncDns(
        @Header("Authorization") auth: String?,
        @Body body: RequestBody
    ): Response<ResponseBody>

    @GET("api/v1/traffic")
    suspend fun getTraffic(@Header("Authorization") auth: String?): Response<ResponseBody>

    @GET("api/v1/dns/queries")
    suspend fun getDnsQueries(@Header("Authorization") auth: String?): Response<ResponseBody>
}

/**
 * Manufacturer-independent REST adapter for Linux-based routers, Raspberry Pi gateways,
 * or self-hosted network firewall agents implementing the open /api/v1/capabilities contract.
 */
class LinuxGatewayRestProvider(
    private val httpClient: OkHttpClient,
    private val timeProvider: TimeProvider
) : GatewayProvider {

    override val providerId: String = "linux_gateway_rest"
    override val displayName: String = "Linux / Open Gateway REST API"
    override val protocolFamily: String = "HTTPS / HTTP REST"
    override val description: String =
        "Connects to user-operated Linux gateways or firewall controllers exposing /api/v1/capabilities."
    override val requiresCredentials: Boolean = true
    override val defaultPort: Int = 8443
    override val defaultUseTls: Boolean = true

    private val json = Json { ignoreUnknownKeys = true }
    private val jsonMedia = "application/json; charset=utf-8".toMediaType()

    override suspend fun probe(gatewayIp: String): GatewayProbeResult {
        val probeUrls = listOf(
            Triple("https://$gatewayIp:$defaultPort/api/v1/capabilities", defaultPort, true),
            Triple("http://$gatewayIp:8080/api/v1/capabilities", 8080, false)
        )
        for ((url, port, tls) in probeUrls) {
            val hit = runCatching {
                httpClient.newCall(Request.Builder().url(url).get().build()).execute().use { resp ->
                    resp.code in listOf(200, 401, 403)
                }
            }.getOrDefault(false)
            if (hit) {
                return GatewayProbeResult(
                    providerId = providerId,
                    providerName = displayName,
                    protocolFamily = protocolFamily,
                    reachable = true,
                    requiresAuth = true,
                    summary = "Linux gateway REST endpoint detected at $url",
                    suggestedPort = port,
                    suggestedUseTls = tls
                )
            }
        }
        return GatewayProbeResult(
            providerId = providerId,
            providerName = displayName,
            protocolFamily = protocolFamily,
            reachable = false,
            requiresAuth = true,
            summary = "No /api/v1/capabilities REST agent responded on $gatewayIp.",
            suggestedPort = defaultPort,
            suggestedUseTls = true
        )
    }

    override suspend fun connectAndInspect(
        config: GatewayConfig,
        credentials: GatewayCredentials
    ): Result<GatewaySession> = runCatching {
        val api = createApi(config)
        val auth = credentials.secret?.takeIf { it.isNotBlank() }?.let { "Bearer $it" }
        val resp = api.getCapabilities(auth)
        if (resp.code() == 401 || resp.code() == 403) {
            throw IllegalStateException("Linux gateway rejected API token (HTTP ${resp.code()}).")
        }
        if (!resp.isSuccessful) {
            throw IllegalStateException("Linux gateway returned HTTP ${resp.code()}.")
        }
        val body = resp.body()?.string().orEmpty()
        val caps = json.decodeFromString(LinuxGatewayCapabilitiesResponse.serializer(), body)

        val entries = listOf(
            capEntry(GatewayCapability.DEVICE_DISCOVERY, caps.deviceDiscovery),
            capEntry(GatewayCapability.DEVICE_DISCONNECTION, caps.deviceDisconnection),
            capEntry(GatewayCapability.MAC_FILTERING, caps.macFiltering),
            capEntry(GatewayCapability.WHITELIST, caps.whitelist),
            capEntry(GatewayCapability.BLACKLIST, caps.blacklist),
            capEntry(GatewayCapability.DNS_FILTERING, caps.dnsFiltering),
            capEntry(GatewayCapability.DNS_QUERY_LOG, caps.dnsQueryLog),
            capEntry(GatewayCapability.TRAFFIC_STATISTICS, caps.trafficStatistics)
        )

        GatewaySession(
            config = config,
            capabilityMatrix = GatewayCapabilityMatrix(
                providerId = providerId,
                providerName = caps.gatewayName ?: displayName,
                gatewayIp = config.host,
                entries = entries,
                detectedAtEpochMs = timeProvider.nowEpochMs()
            ),
            sessionToken = auth
        )
    }

    override suspend fun fetchDevices(session: GatewaySession): Result<List<GatewayDeviceSnapshot>> = runCatching {
        val api = createApi(session.config)
        val resp = api.getDevices(session.sessionToken)
        if (!resp.isSuccessful) return@runCatching emptyList()
        val list = json.decodeFromString<List<LinuxGatewayDeviceDto>>(resp.body()?.string().orEmpty())
        list.map { dto ->
            val mac = MacAddressUtils.normalize(dto.mac)
            GatewayDeviceSnapshot(
                ipAddress = dto.ip,
                macAddress = mac,
                hostname = dto.hostname,
                vendor = MacAddressUtils.lookupVendor(mac),
                rxBytes = dto.rxBytes,
                txBytes = dto.txBytes,
                isOnline = dto.online,
                source = DiscoverySource.GATEWAY_API
            )
        }
    }

    override suspend fun applyAccessRule(
        session: GatewaySession,
        action: FirewallAction,
        device: NetworkDevice
    ): GatewayOperationOutcome = runCatching {
        val api = createApi(session.config)
        val body = json.encodeToString(
            LinuxFirewallRuleRequest.serializer(),
            LinuxFirewallRuleRequest(action.name, device.macAddress, device.ipAddress)
        ).toRequestBody(jsonMedia)
        val resp = api.applyRule(session.sessionToken, body)
        if (resp.isSuccessful) {
            GatewayOperationOutcome(OperationStatus.SUCCEEDED, "Applied $action on Linux gateway.", true)
        } else {
            GatewayOperationOutcome(OperationStatus.FAILED, "Linux gateway returned HTTP ${resp.code()}.", false)
        }
    }.getOrElse { err ->
        GatewayOperationOutcome(OperationStatus.FAILED, "Gateway call failed: ${err.message}", false)
    }

    override suspend fun removeAccessRule(
        session: GatewaySession,
        rule: FirewallRule
    ): GatewayOperationOutcome = runCatching {
        val api = createApi(session.config)
        val body = json.encodeToString(
            LinuxFirewallRuleRequest.serializer(),
            LinuxFirewallRuleRequest("REMOVE", rule.targetMac, rule.targetIp)
        ).toRequestBody(jsonMedia)
        val resp = api.applyRule(session.sessionToken, body)
        if (resp.isSuccessful) {
            GatewayOperationOutcome(OperationStatus.SUCCEEDED, "Removed rule on Linux gateway.", true)
        } else {
            GatewayOperationOutcome(OperationStatus.FAILED, "Linux gateway returned HTTP ${resp.code()}.", false)
        }
    }.getOrElse { err ->
        GatewayOperationOutcome(OperationStatus.FAILED, "Gateway call failed: ${err.message}", false)
    }

    override suspend fun disconnectDevice(
        session: GatewaySession,
        device: NetworkDevice
    ): GatewayOperationOutcome = runCatching {
        val api = createApi(session.config)
        val body = json.encodeToString(
            LinuxFirewallRuleRequest.serializer(),
            LinuxFirewallRuleRequest("DISCONNECT", device.macAddress, device.ipAddress)
        ).toRequestBody(jsonMedia)
        val resp = api.disconnectDevice(session.sessionToken, body)
        if (resp.isSuccessful) {
            GatewayOperationOutcome(OperationStatus.SUCCEEDED, "Disconnected device via Linux gateway.", true)
        } else {
            GatewayOperationOutcome(OperationStatus.FAILED, "Disconnect failed: HTTP ${resp.code()}.", false)
        }
    }.getOrElse { err ->
        GatewayOperationOutcome(OperationStatus.FAILED, "Disconnect failed: ${err.message}", false)
    }

    override suspend fun syncBlockedDomains(
        session: GatewaySession,
        domains: List<BlockedDomain>
    ): GatewayOperationOutcome = runCatching {
        val api = createApi(session.config)
        val enabledDomains = domains.filter { it.isEnabled }.map { it.domain }
        val body = json.encodeToString(
            LinuxDnsSyncRequest.serializer(),
            LinuxDnsSyncRequest(enabledDomains)
        ).toRequestBody(jsonMedia)
        val resp = api.syncDns(session.sessionToken, body)
        if (resp.isSuccessful) {
            GatewayOperationOutcome(
                OperationStatus.SUCCEEDED,
                "Synced ${enabledDomains.size} domains to Linux gateway DNS.",
                true
            )
        } else {
            GatewayOperationOutcome(OperationStatus.FAILED, "DNS sync failed: HTTP ${resp.code()}.", false)
        }
    }.getOrElse { err ->
        GatewayOperationOutcome(OperationStatus.FAILED, "DNS sync failed: ${err.message}", false)
    }

    override suspend fun fetchTrafficStats(session: GatewaySession): Result<GatewayTrafficSnapshot?> = runCatching {
        val api = createApi(session.config)
        val resp = api.getTraffic(session.sessionToken)
        if (!resp.isSuccessful) return@runCatching null
        val dto = json.decodeFromString(LinuxGatewayTrafficDto.serializer(), resp.body()?.string().orEmpty())
        GatewayTrafficSnapshot(
            totalInboundBytes = dto.totalInboundBytes,
            totalOutboundBytes = dto.totalOutboundBytes,
            capturedAtEpochMs = timeProvider.nowEpochMs()
        )
    }

    override suspend fun fetchDnsQueryLog(
        session: GatewaySession,
        limit: Int
    ): Result<List<GatewayDnsQueryEntry>> = runCatching {
        val api = createApi(session.config)
        val resp = api.getDnsQueries(session.sessionToken)
        if (!resp.isSuccessful) return@runCatching emptyList()
        val list = json.decodeFromString<List<LinuxDnsQueryDto>>(resp.body()?.string().orEmpty())
        list.take(limit).mapIndexed { idx, dto ->
            val ts = if (dto.timestampEpochMs > 0L) dto.timestampEpochMs else timeProvider.nowEpochMs()
            GatewayDnsQueryEntry(
                id = "${ts}_${idx}_${dto.domain}",
                clientIp = dto.clientIp,
                clientName = dto.clientName,
                domain = dto.domain,
                resolvedIp = dto.resolvedIp,
                action = if (dto.blocked) DomainFilterAction.BLOCKED_GATEWAY_DNS else DomainFilterAction.ALLOWED_FORWARDED,
                queryType = dto.queryType,
                timestampEpochMs = ts,
                providerName = displayName
            )
        }
    }

    private fun createApi(config: GatewayConfig): LinuxGatewayApi =
        Retrofit.Builder()
            .baseUrl(config.baseUrl())
            .client(httpClient)
            .build()
            .create(LinuxGatewayApi::class.java)

    private fun capEntry(cap: GatewayCapability, supported: Boolean): CapabilityEntry =
        CapabilityEntry(
            capability = cap,
            status = if (supported) CapabilityStatus.SUPPORTED else CapabilityStatus.UNSUPPORTED,
            detail = if (supported) "Reported as supported by gateway /api/v1/capabilities." else "Not enabled on gateway."
        )
}
