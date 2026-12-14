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
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import okhttp3.Credentials
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.time.Instant

/**
 * Manufacturer-independent AdGuard Home REST adapter (/control API).
 * Provides whole-network DNS filtering, one-tap parental/adult shield,
 * per-client access blocking/pausing, and live network-wide DNS query log streaming.
 */
class AdGuardHomeGatewayProvider(
    private val httpClient: OkHttpClient,
    private val timeProvider: TimeProvider
) : GatewayProvider {

    override val providerId: String = "adguard_home"
    override val displayName: String = "AdGuard Home DNS Gateway"
    override val protocolFamily: String = "AdGuard Home API"
    override val description: String =
        "Network-wide DNS filtering, one-tap adult/parental block, client pause/block, and live whole-network DNS query log."
    override val requiresCredentials: Boolean = true
    override val defaultPort: Int = 3000
    override val defaultUseTls: Boolean = false

    private val json = Json { ignoreUnknownKeys = true }
    private val jsonMedia = "application/json; charset=utf-8".toMediaType()

    override suspend fun probe(gatewayIp: String): GatewayProbeResult {
        val candidates = listOf(
            Triple("http://$gatewayIp:3000/control/status", 3000, false),
            Triple("http://$gatewayIp:80/control/status", 80, false),
            Triple("https://$gatewayIp:443/control/status", 443, true)
        )
        for ((url, port, tls) in candidates) {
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
                    summary = "AdGuard Home API detected at $url",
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
            summary = "No AdGuard Home /control/status endpoint responded on $gatewayIp.",
            suggestedPort = defaultPort
        )
    }

    override suspend fun connectAndInspect(
        config: GatewayConfig,
        credentials: GatewayCredentials
    ): Result<GatewaySession> = runCatching {
        val authHeader = buildBasicAuth(credentials)
        val statusUrl = buildControlUrl(config, "/control/status")
        val req = Request.Builder()
            .url(statusUrl)
            .get()
            .apply { authHeader?.let { header("Authorization", it) } }
            .build()

        httpClient.newCall(req).execute().use { resp ->
            if (resp.code == 401 || resp.code == 403) {
                throw IllegalStateException("AdGuard Home rejected credentials (HTTP ${resp.code}).")
            }
            if (!resp.isSuccessful) {
                throw IllegalStateException("AdGuard Home returned HTTP ${resp.code}.")
            }
        }

        val entries = listOf(
            CapabilityEntry(GatewayCapability.DEVICE_DISCOVERY, CapabilityStatus.SUPPORTED, "Reads known & auto-discovered clients via /control/clients."),
            CapabilityEntry(GatewayCapability.DEVICE_DISCONNECTION, CapabilityStatus.UNSUPPORTED, "AdGuard Home controls DNS access; Wi-Fi radio kick requires a router adapter."),
            CapabilityEntry(GatewayCapability.MAC_FILTERING, CapabilityStatus.UNSUPPORTED, "Controls DNS access by client IP/MAC/ClientID."),
            CapabilityEntry(GatewayCapability.WHITELIST, CapabilityStatus.SUPPORTED, "Supports allowed_clients via /control/access/set."),
            CapabilityEntry(GatewayCapability.BLACKLIST, CapabilityStatus.SUPPORTED, "Supports disallowed_clients (Pause/Block) via /control/access/set."),
            CapabilityEntry(GatewayCapability.DNS_FILTERING, CapabilityStatus.SUPPORTED, "Syncs custom rules & one-tap Parental/Adult DNS filter."),
            CapabilityEntry(GatewayCapability.DNS_QUERY_LOG, CapabilityStatus.SUPPORTED, "Streams live whole-network DNS lookups via /control/querylog."),
            CapabilityEntry(GatewayCapability.TRAFFIC_STATISTICS, CapabilityStatus.UNSUPPORTED, "AdGuard Home tracks DNS query counts rather than WAN byte counters.")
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
            sessionToken = authHeader
        )
    }

    override suspend fun fetchDevices(session: GatewaySession): Result<List<GatewayDeviceSnapshot>> = runCatching {
        val body = getJson(buildControlUrl(session.config, "/control/clients"), session.sessionToken)
            ?: return@runCatching emptyList()
        val root = json.parseToJsonElement(body).jsonObject
        val out = mutableListOf<GatewayDeviceSnapshot>()

        val autoClients = root["auto_clients"] as? JsonArray
        autoClients?.forEach { elem ->
            val obj = elem as? JsonObject ?: return@forEach
            val ip = obj["ip"]?.jsonPrimitive?.content
            val name = obj["name"]?.jsonPrimitive?.content?.takeIf { it.isNotBlank() }
            if (ip != null) {
                out += GatewayDeviceSnapshot(
                    ipAddress = ip,
                    macAddress = null,
                    hostname = name,
                    vendor = null,
                    rxBytes = null,
                    txBytes = null,
                    isOnline = true,
                    source = DiscoverySource.GATEWAY_API
                )
            }
        }

        val manualClients = root["clients"] as? JsonArray
        manualClients?.forEach { elem ->
            val obj = elem as? JsonObject ?: return@forEach
            val name = obj["name"]?.jsonPrimitive?.content?.takeIf { it.isNotBlank() }
            val ids = (obj["ids"] as? JsonArray)?.mapNotNull { it.jsonPrimitive.content }.orEmpty()
            val mac = ids.firstNotNullOfOrNull { MacAddressUtils.normalize(it) }
            val ip = ids.firstOrNull { !it.contains(':') && it.count { c -> c == '.' } == 3 }
            if (ip != null || mac != null) {
                out += GatewayDeviceSnapshot(
                    ipAddress = ip,
                    macAddress = mac,
                    hostname = name,
                    vendor = MacAddressUtils.lookupVendor(mac),
                    rxBytes = null,
                    txBytes = null,
                    isOnline = true,
                    source = DiscoverySource.GATEWAY_API
                )
            }
        }
        out
    }

    override suspend fun applyAccessRule(
        session: GatewaySession,
        action: FirewallAction,
        device: NetworkDevice
    ): GatewayOperationOutcome {
        val targetId = device.macAddress ?: device.ipAddress
            ?: return GatewayOperationOutcome(OperationStatus.FAILED, "Device IP or MAC required for AdGuard Home access list.", false)
        return updateAccessList(
            session = session,
            targetId = targetId,
            addToDisallowed = action == FirewallAction.BLOCK,
            addToAllowed = action == FirewallAction.ALLOW
        )
    }

    override suspend fun removeAccessRule(
        session: GatewaySession,
        rule: FirewallRule
    ): GatewayOperationOutcome {
        val targetId = rule.targetMac ?: rule.targetIp
            ?: return GatewayOperationOutcome(OperationStatus.FAILED, "Missing target IP/MAC to clear rule.", false)
        return updateAccessList(
            session = session,
            targetId = targetId,
            addToDisallowed = false,
            addToAllowed = false
        )
    }

    override suspend fun disconnectDevice(
        session: GatewaySession,
        device: NetworkDevice
    ): GatewayOperationOutcome = GatewayOperationOutcome(
        status = OperationStatus.UNSUPPORTED,
        message = "AdGuard Home blocks DNS resolution rather than disconnecting Wi-Fi radios.",
        appliedAtGateway = false
    )

    override suspend fun syncBlockedDomains(
        session: GatewaySession,
        domains: List<BlockedDomain>
    ): GatewayOperationOutcome = runCatching {
        val rules = domains.filter { it.isEnabled }.map { "||${it.domain}^" }
        val payload = buildJsonObject {
            put("rules", buildJsonArray { rules.forEach { add(JsonPrimitive(it)) } })
        }.toString()
        val ok = postJson(buildControlUrl(session.config, "/control/filtering/set_rules"), session.sessionToken, payload)
        if (ok) {
            GatewayOperationOutcome(OperationStatus.SUCCEEDED, "Synced ${rules.size} domain rules to AdGuard Home.", true)
        } else {
            GatewayOperationOutcome(OperationStatus.FAILED, "AdGuard Home rejected /control/filtering/set_rules.", false)
        }
    }.getOrElse { err ->
        GatewayOperationOutcome(OperationStatus.FAILED, "AdGuard DNS sync failed: ${err.message}", false)
    }

    override suspend fun setWholeNetworkAdultFilter(
        session: GatewaySession,
        enabled: Boolean
    ): GatewayOperationOutcome = runCatching {
        val path = if (enabled) "/control/parental/enable" else "/control/parental/disable"
        val ok = postJson(buildControlUrl(session.config, path), session.sessionToken, "{}")
        if (ok) {
            GatewayOperationOutcome(
                OperationStatus.SUCCEEDED,
                if (enabled) "Whole-network Adult/Parental DNS Shield enabled on AdGuard Home." else "Whole-network Adult/Parental DNS Shield disabled on AdGuard Home.",
                true
            )
        } else {
            GatewayOperationOutcome(OperationStatus.FAILED, "AdGuard Home parental toggle failed.", false)
        }
    }.getOrElse { err ->
        GatewayOperationOutcome(OperationStatus.FAILED, "AdGuard parental toggle error: ${err.message}", false)
    }

    override suspend fun fetchDnsQueryLog(
        session: GatewaySession,
        limit: Int
    ): Result<List<GatewayDnsQueryEntry>> = runCatching {
        val body = getJson(buildControlUrl(session.config, "/control/querylog?limit=$limit"), session.sessionToken)
            ?: return@runCatching emptyList()
        val root = json.parseToJsonElement(body).jsonObject
        val data = root["data"] as? JsonArray ?: return@runCatching emptyList()

        data.mapIndexedNotNull { idx, elem ->
            val obj = elem as? JsonObject ?: return@mapIndexedNotNull null
            val question = obj["question"] as? JsonObject
            val domain = question?.get("name")?.jsonPrimitive?.content ?: return@mapIndexedNotNull null
            val qType = question["type"]?.jsonPrimitive?.content ?: "A"
            val clientIp = obj["client"]?.jsonPrimitive?.content ?: "Unknown"
            val clientName = (obj["client_info"] as? JsonObject)?.get("name")?.jsonPrimitive?.content?.takeIf { it.isNotBlank() }
            val reason = obj["reason"]?.jsonPrimitive?.content.orEmpty()
            val isBlocked = !reason.startsWith("NotFiltered", ignoreCase = true) && (
                reason.startsWith("Filtered", ignoreCase = true) ||
                    reason.contains("Blocked", ignoreCase = true) ||
                    reason.contains("Parental", ignoreCase = true)
                )
            val resolvedIp = (obj["answer"] as? JsonArray)
                ?.firstOrNull()?.let { it as? JsonObject }
                ?.get("value")?.jsonPrimitive?.content
            val timeStr = obj["time"]?.jsonPrimitive?.content
            val tsMs = timeStr?.let { runCatching { Instant.parse(it).toEpochMilli() }.getOrNull() }
                ?: timeProvider.nowEpochMs()

            GatewayDnsQueryEntry(
                id = "${tsMs}_${idx}_${domain}",
                clientIp = clientIp,
                clientName = clientName,
                domain = domain,
                resolvedIp = resolvedIp,
                action = if (isBlocked) DomainFilterAction.BLOCKED_GATEWAY_DNS else DomainFilterAction.ALLOWED_FORWARDED,
                queryType = qType,
                timestampEpochMs = tsMs,
                providerName = displayName
            )
        }
    }

    override suspend fun fetchTrafficStats(session: GatewaySession): Result<GatewayTrafficSnapshot?> =
        Result.success(null)

    private fun updateAccessList(
        session: GatewaySession,
        targetId: String,
        addToDisallowed: Boolean,
        addToAllowed: Boolean
    ): GatewayOperationOutcome = runCatching {
        val currentBody = getJson(buildControlUrl(session.config, "/control/access/list"), session.sessionToken)
            ?: throw IllegalStateException("Failed reading /control/access/list")
        val root = json.parseToJsonElement(currentBody).jsonObject
        val allowed = (root["allowed_clients"] as? JsonArray)
            ?.mapNotNull { it.jsonPrimitive.content }?.toMutableSet() ?: mutableSetOf()
        val disallowed = (root["disallowed_clients"] as? JsonArray)
            ?.mapNotNull { it.jsonPrimitive.content }?.toMutableSet() ?: mutableSetOf()
        val blockedHosts = (root["blocked_hosts"] as? JsonArray)
            ?.mapNotNull { it.jsonPrimitive.content }.orEmpty()

        allowed.remove(targetId)
        disallowed.remove(targetId)
        if (addToDisallowed) disallowed.add(targetId)
        if (addToAllowed) allowed.add(targetId)

        val payload = buildJsonObject {
            put("allowed_clients", buildJsonArray { allowed.forEach { add(JsonPrimitive(it)) } })
            put("disallowed_clients", buildJsonArray { disallowed.forEach { add(JsonPrimitive(it)) } })
            put("blocked_hosts", buildJsonArray { blockedHosts.forEach { add(JsonPrimitive(it)) } })
        }.toString()

        val ok = postJson(buildControlUrl(session.config, "/control/access/set"), session.sessionToken, payload)
        if (ok) {
            GatewayOperationOutcome(
                OperationStatus.SUCCEEDED,
                "Updated AdGuard Home access list for $targetId.",
                true
            )
        } else {
            GatewayOperationOutcome(OperationStatus.FAILED, "AdGuard Home rejected /control/access/set.", false)
        }
    }.getOrElse { err ->
        GatewayOperationOutcome(OperationStatus.FAILED, "AdGuard access update failed: ${err.message}", false)
    }

    private fun getJson(url: String, authHeader: String?): String? {
        val req = Request.Builder()
            .url(url)
            .get()
            .apply { authHeader?.let { header("Authorization", it) } }
            .build()
        return httpClient.newCall(req).execute().use { resp ->
            if (resp.isSuccessful) resp.body.string() else null
        }
    }

    private fun postJson(url: String, authHeader: String?, jsonBody: String): Boolean {
        val req = Request.Builder()
            .url(url)
            .post(jsonBody.toRequestBody(jsonMedia))
            .apply { authHeader?.let { header("Authorization", it) } }
            .build()
        return httpClient.newCall(req).execute().use { it.isSuccessful }
    }

    private fun buildControlUrl(config: GatewayConfig, path: String): String {
        val scheme = if (config.useTls) "https" else "http"
        val cleanPath = if (path.startsWith("/")) path else "/$path"
        return "$scheme://${config.host}:${config.port}$cleanPath"
    }

    private fun buildBasicAuth(credentials: GatewayCredentials): String? {
        val user = credentials.username?.takeIf { it.isNotBlank() } ?: return null
        val secret = credentials.secret ?: ""
        return Credentials.basic(user, secret)
    }
}
