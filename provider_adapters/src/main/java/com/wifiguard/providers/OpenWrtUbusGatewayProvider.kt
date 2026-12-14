package com.wifiguard.providers

import com.wifiguard.core.identity.MacAddressUtils
import com.wifiguard.core.model.BlockedDomain
import com.wifiguard.core.model.CapabilityEntry
import com.wifiguard.core.model.CapabilityStatus
import com.wifiguard.core.model.DiscoverySource
import com.wifiguard.core.model.FirewallAction
import com.wifiguard.core.model.FirewallRule
import com.wifiguard.core.model.GatewayCapability
import com.wifiguard.core.model.GatewayCapabilityMatrix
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
import com.wifiguard.security.RedactingLogger
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody

/**
 * Standards-based OpenWrt ubus JSON-RPC 2.0 adapter (/ubus).
 * Inspects ACL-permitted ubus objects dynamically after authenticating with
 * user-supplied credentials (never uses hardcoded credentials or logs secrets).
 */
class OpenWrtUbusGatewayProvider(
    private val httpClient: OkHttpClient,
    private val timeProvider: TimeProvider
) : GatewayProvider {

    override val providerId: String = "openwrt_ubus"
    override val displayName: String = "OpenWrt ubus JSON-RPC"
    override val protocolFamily: String = "OpenWrt /ubus"
    override val description: String =
        "Connects to OpenWrt-compatible routers exposing JSON-RPC 2.0 at /ubus with ACL-inspected capabilities."
    override val requiresCredentials: Boolean = true
    override val defaultPort: Int = 80
    override val defaultUseTls: Boolean = false

    private val json = Json { ignoreUnknownKeys = true }

    override suspend fun probe(gatewayIp: String): GatewayProbeResult {
        val candidateUrls = listOf(
            Triple("https://$gatewayIp/ubus", 443, true),
            Triple("http://$gatewayIp/ubus", 80, false)
        )
        for ((url, port, tls) in candidateUrls) {
            val probePayload = """{"jsonrpc":"2.0","id":1,"method":"call","params":["00000000000000000000000000000000","session","login",{}]}"""
            val ok = runCatching {
                val req = Request.Builder()
                    .url(url)
                    .post(probePayload.toRequestBody("application/json".toMediaType()))
                    .build()
                httpClient.newCall(req).execute().use { resp ->
                    resp.code in listOf(200, 401, 403) &&
                        (resp.body?.string()?.contains("jsonrpc", ignoreCase = true) == true)
                }
            }.getOrDefault(false)
            if (ok) {
                return GatewayProbeResult(
                    providerId = providerId,
                    providerName = displayName,
                    protocolFamily = protocolFamily,
                    reachable = true,
                    requiresAuth = true,
                    summary = "OpenWrt ubus JSON-RPC endpoint detected at $url",
                    suggestedPort = port,
                    suggestedUseTls = tls,
                    suggestedBasePath = "/ubus"
                )
            }
        }
        return GatewayProbeResult(
            providerId = providerId,
            providerName = displayName,
            protocolFamily = protocolFamily,
            reachable = false,
            requiresAuth = true,
            summary = "No OpenWrt /ubus JSON-RPC endpoint detected on $gatewayIp.",
            suggestedPort = defaultPort
        )
    }

    override suspend fun connectAndInspect(
        config: GatewayConfig,
        credentials: GatewayCredentials
    ): Result<GatewaySession> = runCatching {
        val user = credentials.username?.takeIf { it.isNotBlank() }
            ?: throw IllegalArgumentException("Username is required for OpenWrt ubus.")
        val pass = credentials.secret?.takeIf { it.isNotEmpty() }
            ?: throw IllegalArgumentException("Password is required for OpenWrt ubus.")

        val ubusUrl = buildUbusUrl(config)
        val api = OpenWrtUbusCodec.createApi(httpClient, config.baseUrl())

        val loginBody = OpenWrtUbusCodec.buildRpcBody(
            id = 1,
            method = "call",
            sessionToken = ZERO_SESSION,
            objectName = "session",
            procedure = "login",
            params = buildJsonObject {
                put("username", user)
                put("password", pass)
            }
        )
        val loginResp = api.call(ubusUrl, loginBody)
        if (!loginResp.isSuccessful) {
            throw IllegalStateException("ubus login HTTP ${loginResp.code()}")
        }
        val loginJson = json.parseToJsonElement(loginResp.body()?.string().orEmpty())
        val (loginCode, loginResult) = OpenWrtUbusCodec.extractUbusResult(loginJson)
        if (loginCode != 0 || loginResult !is JsonObject) {
            throw IllegalStateException("ubus authentication rejected (code $loginCode).")
        }
        val token = loginResult["ubus_rpc_session"]?.jsonPrimitive?.content
            ?: throw IllegalStateException("Missing ubus_rpc_session token.")

        // Inspect available ubus objects under this session's ACL
        val listResp = api.call(ubusUrl, OpenWrtUbusCodec.buildListBody(2, token))
        val availableObjects = if (listResp.isSuccessful) {
            val listJson = runCatching { json.parseToJsonElement(listResp.body()?.string().orEmpty()) }.getOrNull()
            (listJson as? JsonObject)?.get("result")?.let { it as? JsonObject }?.keys ?: emptySet()
        } else {
            emptySet()
        }

        val hasLuciRpc = availableObjects.contains("luci-rpc")
        val hasNetworkDev = availableObjects.contains("network.device")
        val hasUci = availableObjects.contains("uci")
        val hostapdObjects = availableObjects.filter { it.startsWith("hostapd.") }

        val entries = listOf(
            CapabilityEntry(
                GatewayCapability.DEVICE_DISCOVERY,
                if (hasLuciRpc) CapabilityStatus.SUPPORTED else CapabilityStatus.UNSUPPORTED,
                if (hasLuciRpc) "luci-rpc host hints and DHCP leases available." else "Install luci-mod-rpc / grant luci-rpc ACL."
            ),
            CapabilityEntry(
                GatewayCapability.DEVICE_DISCONNECTION,
                if (hostapdObjects.isNotEmpty()) CapabilityStatus.SUPPORTED else CapabilityStatus.UNSUPPORTED,
                if (hostapdObjects.isNotEmpty()) {
                    "hostapd del_client available on ${hostapdObjects.joinToString()}."
                } else {
                    "No hostapd.* ubus objects exposed to this account."
                }
            ),
            CapabilityEntry(
                GatewayCapability.MAC_FILTERING,
                if (hasUci) CapabilityStatus.SUPPORTED else CapabilityStatus.UNSUPPORTED,
                if (hasUci) "UCI firewall rule writes permitted." else "UCI ubus access not granted."
            ),
            CapabilityEntry(
                GatewayCapability.WHITELIST,
                if (hasUci) CapabilityStatus.SUPPORTED else CapabilityStatus.UNSUPPORTED,
                if (hasUci) "UCI firewall allow rules permitted." else "UCI ubus access not granted."
            ),
            CapabilityEntry(
                GatewayCapability.BLACKLIST,
                if (hasUci) CapabilityStatus.SUPPORTED else CapabilityStatus.UNSUPPORTED,
                if (hasUci) "UCI firewall drop rules permitted." else "UCI ubus access not granted."
            ),
            CapabilityEntry(
                GatewayCapability.DNS_FILTERING,
                if (hasUci) CapabilityStatus.SUPPORTED else CapabilityStatus.UNSUPPORTED,
                if (hasUci) "UCI dhcp/dnsmasq address rules permitted." else "UCI ubus access not granted."
            ),
            CapabilityEntry(
                GatewayCapability.TRAFFIC_STATISTICS,
                if (hasNetworkDev) CapabilityStatus.SUPPORTED else CapabilityStatus.UNSUPPORTED,
                if (hasNetworkDev) "network.device status counters available." else "network.device ubus object unavailable."
            )
        )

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
            metadata = mapOf(
                "ubusUrl" to ubusUrl,
                "hostapdObjects" to hostapdObjects.joinToString(",")
            )
        )
    }

    override suspend fun fetchDevices(session: GatewaySession): Result<List<GatewayDeviceSnapshot>> = runCatching {
        val token = session.sessionToken ?: return@runCatching emptyList()
        val ubusUrl = session.metadata["ubusUrl"] ?: buildUbusUrl(session.config)
        val api = OpenWrtUbusCodec.createApi(httpClient, session.config.baseUrl())
        val resp = api.call(
            ubusUrl,
            OpenWrtUbusCodec.buildRpcBody(3, "call", token, "luci-rpc", "getHostHints")
        )
        if (!resp.isSuccessful) return@runCatching emptyList()
        val root = json.parseToJsonElement(resp.body()?.string().orEmpty())
        val (code, data) = OpenWrtUbusCodec.extractUbusResult(root)
        if (code != 0 || data !is JsonObject) return@runCatching emptyList()

        data.entries.mapNotNull { (macKey, value) ->
            val obj = value as? JsonObject ?: return@mapNotNull null
            val normMac = MacAddressUtils.normalize(macKey) ?: return@mapNotNull null
            val ipv4 = (obj["ipaddrs"] as? kotlinx.serialization.json.JsonArray)
                ?.firstOrNull()?.jsonPrimitive?.content
            val name = obj["name"]?.jsonPrimitive?.content
            GatewayDeviceSnapshot(
                ipAddress = ipv4,
                macAddress = normMac,
                hostname = name,
                vendor = MacAddressUtils.lookupVendor(normMac),
                rxBytes = null,
                txBytes = null,
                isOnline = true,
                source = DiscoverySource.GATEWAY_API
            )
        }
    }

    override suspend fun applyAccessRule(
        session: GatewaySession,
        action: FirewallAction,
        device: NetworkDevice
    ): GatewayOperationOutcome {
        val token = session.sessionToken
            ?: return GatewayOperationOutcome(OperationStatus.FAILED, "Missing OpenWrt ubus session.", false)
        val mac = device.macAddress
            ?: return GatewayOperationOutcome(
                OperationStatus.FAILED,
                "Cannot enforce OpenWrt firewall rule without device MAC address.",
                false
            )
        if (!session.capabilityMatrix.isSupported(GatewayCapability.MAC_FILTERING)) {
            return GatewayOperationOutcome(
                OperationStatus.UNSUPPORTED,
                "OpenWrt account lacks UCI firewall write ACL.",
                false
            )
        }

        val ubusUrl = session.metadata["ubusUrl"] ?: buildUbusUrl(session.config)
        val api = OpenWrtUbusCodec.createApi(httpClient, session.config.baseUrl())
        val ruleName = "wifiguard_${device.id.take(10)}"
        val targetAction = if (action == FirewallAction.ALLOW) "ACCEPT" else "DROP"

        return runCatching {
            val addResp = api.call(
                ubusUrl,
                OpenWrtUbusCodec.buildRpcBody(
                    id = 10,
                    method = "call",
                    sessionToken = token,
                    objectName = "uci",
                    procedure = "add",
                    params = buildJsonObject {
                        put("config", "firewall")
                        put("type", "rule")
                        put("name", ruleName)
                        put("values", buildJsonObject {
                            put("name", ruleName)
                            put("src", "lan")
                            put("dest", "wan")
                            put("src_mac", mac)
                            put("target", targetAction)
                            put("enabled", "1")
                        })
                    }
                )
            )
            if (!addResp.isSuccessful) {
                throw IllegalStateException("UCI add returned HTTP ${addResp.code()}")
            }
            api.call(
                ubusUrl,
                OpenWrtUbusCodec.buildRpcBody(
                    id = 11,
                    method = "call",
                    sessionToken = token,
                    objectName = "uci",
                    procedure = "commit",
                    params = buildJsonObject { put("config", "firewall") }
                )
            )
            GatewayOperationOutcome(
                status = OperationStatus.SUCCEEDED,
                message = "OpenWrt firewall rule '$ruleName' ($targetAction for $mac) committed via ubus.",
                appliedAtGateway = true
            )
        }.getOrElse { err ->
            RedactingLogger.w(TAG, "OpenWrt applyAccessRule failed: ${err.message}")
            GatewayOperationOutcome(
                status = OperationStatus.FAILED,
                message = "OpenWrt rule failed: ${err.message}",
                appliedAtGateway = false
            )
        }
    }

    override suspend fun removeAccessRule(
        session: GatewaySession,
        rule: FirewallRule
    ): GatewayOperationOutcome {
        val token = session.sessionToken
            ?: return GatewayOperationOutcome(OperationStatus.FAILED, "Missing OpenWrt ubus session.", false)
        val ubusUrl = session.metadata["ubusUrl"] ?: buildUbusUrl(session.config)
        val api = OpenWrtUbusCodec.createApi(httpClient, session.config.baseUrl())
        val ruleName = "wifiguard_${rule.deviceId.take(10)}"
        return runCatching {
            api.call(
                ubusUrl,
                OpenWrtUbusCodec.buildRpcBody(
                    id = 12,
                    method = "call",
                    sessionToken = token,
                    objectName = "uci",
                    procedure = "delete",
                    params = buildJsonObject {
                        put("config", "firewall")
                        put("section", ruleName)
                    }
                )
            )
            api.call(
                ubusUrl,
                OpenWrtUbusCodec.buildRpcBody(
                    id = 13,
                    method = "call",
                    sessionToken = token,
                    objectName = "uci",
                    procedure = "commit",
                    params = buildJsonObject { put("config", "firewall") }
                )
            )
            GatewayOperationOutcome(OperationStatus.SUCCEEDED, "Removed OpenWrt rule '$ruleName'.", true)
        }.getOrElse { err ->
            GatewayOperationOutcome(OperationStatus.FAILED, "Failed removing OpenWrt rule: ${err.message}", false)
        }
    }

    override suspend fun disconnectDevice(
        session: GatewaySession,
        device: NetworkDevice
    ): GatewayOperationOutcome {
        val token = session.sessionToken
            ?: return GatewayOperationOutcome(OperationStatus.FAILED, "Missing OpenWrt session.", false)
        val mac = device.macAddress
            ?: return GatewayOperationOutcome(OperationStatus.FAILED, "Device MAC required for hostapd del_client.", false)
        val hostapdList = session.metadata["hostapdObjects"]
            ?.split(',')?.map { it.trim() }?.filter { it.isNotEmpty() }.orEmpty()
        if (hostapdList.isEmpty()) {
            return GatewayOperationOutcome(OperationStatus.UNSUPPORTED, "No hostapd.* ubus object available.", false)
        }
        val ubusUrl = session.metadata["ubusUrl"] ?: buildUbusUrl(session.config)
        val api = OpenWrtUbusCodec.createApi(httpClient, session.config.baseUrl())

        var kicked = false
        for (iface in hostapdList) {
            val resp = runCatching {
                api.call(
                    ubusUrl,
                    OpenWrtUbusCodec.buildRpcBody(
                        id = 20,
                        method = "call",
                        sessionToken = token,
                        objectName = iface,
                        procedure = "del_client",
                        params = buildJsonObject {
                            put("addr", mac)
                            put("reason", 5)
                            put("deauth", true)
                            put("ban_time", 5000)
                        }
                    )
                )
            }.getOrNull()
            if (resp?.isSuccessful == true) {
                kicked = true
            }
        }
        return if (kicked) {
            GatewayOperationOutcome(OperationStatus.SUCCEEDED, "Sent hostapd deauth for $mac.", true)
        } else {
            GatewayOperationOutcome(OperationStatus.FAILED, "hostapd del_client rejected or failed for $mac.", false)
        }
    }

    override suspend fun syncBlockedDomains(
        session: GatewaySession,
        domains: List<BlockedDomain>
    ): GatewayOperationOutcome {
        val token = session.sessionToken
            ?: return GatewayOperationOutcome(OperationStatus.FAILED, "Missing OpenWrt session.", false)
        if (!session.capabilityMatrix.isSupported(GatewayCapability.DNS_FILTERING)) {
            return GatewayOperationOutcome(OperationStatus.UNSUPPORTED, "UCI DNS config ACL unavailable.", false)
        }
        val ubusUrl = session.metadata["ubusUrl"] ?: buildUbusUrl(session.config)
        val api = OpenWrtUbusCodec.createApi(httpClient, session.config.baseUrl())
        val entries = domains.filter { it.isEnabled }.take(500).map { "/${it.domain}/0.0.0.0" }
        return runCatching {
            val resp = api.call(
                ubusUrl,
                OpenWrtUbusCodec.buildRpcBody(
                    id = 30,
                    method = "call",
                    sessionToken = token,
                    objectName = "uci",
                    procedure = "set",
                    params = buildJsonObject {
                        put("config", "dhcp")
                        put("section", "@dnsmasq[0]")
                        put("values", buildJsonObject {
                            put("address", buildJsonArray {
                                entries.forEach { add(JsonPrimitive(it)) }
                            })
                        })
                    }
                )
            )
            if (!resp.isSuccessful) {
                throw IllegalStateException("UCI dhcp set HTTP ${resp.code()}")
            }
            api.call(
                ubusUrl,
                OpenWrtUbusCodec.buildRpcBody(
                    id = 31,
                    method = "call",
                    sessionToken = token,
                    objectName = "uci",
                    procedure = "commit",
                    params = buildJsonObject { put("config", "dhcp") }
                )
            )
            GatewayOperationOutcome(
                OperationStatus.SUCCEEDED,
                "Synced ${entries.size} blocked domain rules to OpenWrt dnsmasq.",
                true
            )
        }.getOrElse { err ->
            GatewayOperationOutcome(OperationStatus.FAILED, "OpenWrt DNS sync failed: ${err.message}", false)
        }
    }

    override suspend fun setWholeNetworkAdultFilter(
        session: GatewaySession,
        enabled: Boolean
    ): GatewayOperationOutcome {
        val token = session.sessionToken
            ?: return GatewayOperationOutcome(OperationStatus.FAILED, "Missing OpenWrt session.", false)
        if (!session.capabilityMatrix.isSupported(GatewayCapability.DNS_FILTERING)) {
            return GatewayOperationOutcome(OperationStatus.UNSUPPORTED, "UCI DNS config ACL unavailable.", false)
        }
        val ubusUrl = session.metadata["ubusUrl"] ?: buildUbusUrl(session.config)
        val api = OpenWrtUbusCodec.createApi(httpClient, session.config.baseUrl())
        return runCatching {
            val servers = if (enabled) listOf("1.1.1.3", "1.0.0.3") else emptyList()
            val resp = api.call(
                ubusUrl,
                OpenWrtUbusCodec.buildRpcBody(
                    id = 35,
                    method = "call",
                    sessionToken = token,
                    objectName = "uci",
                    procedure = "set",
                    params = buildJsonObject {
                        put("config", "dhcp")
                        put("section", "@dnsmasq[0]")
                        put("values", buildJsonObject {
                            put("server", buildJsonArray {
                                servers.forEach { add(JsonPrimitive(it)) }
                            })
                            put("noresolv", if (enabled) "1" else "0")
                        })
                    }
                )
            )
            if (!resp.isSuccessful) {
                throw IllegalStateException("UCI dhcp adult DNS update HTTP ${resp.code()}")
            }
            api.call(
                ubusUrl,
                OpenWrtUbusCodec.buildRpcBody(
                    id = 36,
                    method = "call",
                    sessionToken = token,
                    objectName = "uci",
                    procedure = "commit",
                    params = buildJsonObject { put("config", "dhcp") }
                )
            )
            GatewayOperationOutcome(
                OperationStatus.SUCCEEDED,
                if (enabled) {
                    "Whole-network Family DNS (1.1.1.3) enforced via OpenWrt dnsmasq."
                } else {
                    "Removed OpenWrt Family DNS override."
                },
                true
            )
        }.getOrElse { err ->
            GatewayOperationOutcome(OperationStatus.FAILED, "OpenWrt adult filter failed: ${err.message}", false)
        }
    }

    override suspend fun fetchTrafficStats(session: GatewaySession): Result<GatewayTrafficSnapshot?> = runCatching {
        val token = session.sessionToken ?: return@runCatching null
        val ubusUrl = session.metadata["ubusUrl"] ?: buildUbusUrl(session.config)
        val api = OpenWrtUbusCodec.createApi(httpClient, session.config.baseUrl())
        val resp = api.call(
            ubusUrl,
            OpenWrtUbusCodec.buildRpcBody(40, "call", token, "network.device", "status")
        )
        if (!resp.isSuccessful) return@runCatching null
        val root = json.parseToJsonElement(resp.body()?.string().orEmpty())
        val (code, data) = OpenWrtUbusCodec.extractUbusResult(root)
        if (code != 0 || data !is JsonObject) return@runCatching null

        var totalRx = 0L
        var totalTx = 0L
        data.values.forEach { devElem ->
            val stats = (devElem as? JsonObject)?.get("statistics") as? JsonObject ?: return@forEach
            totalRx += stats["rx_bytes"]?.jsonPrimitive?.longOrNull ?: 0L
            totalTx += stats["tx_bytes"]?.jsonPrimitive?.longOrNull ?: 0L
        }
        GatewayTrafficSnapshot(
            totalInboundBytes = totalRx,
            totalOutboundBytes = totalTx,
            capturedAtEpochMs = timeProvider.nowEpochMs()
        )
    }

    private fun buildUbusUrl(config: GatewayConfig): String {
        val scheme = if (config.useTls) "https" else "http"
        val path = config.basePath?.takeIf { it.isNotBlank() } ?: "/ubus"
        val cleanPath = if (path.startsWith("/")) path else "/$path"
        return "$scheme://${config.host}:${config.port}$cleanPath"
    }

    companion object {
        private const val ZERO_SESSION = "00000000000000000000000000000000"
        private const val TAG = "OpenWrtUbusProvider"
    }
}
