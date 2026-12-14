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
import okhttp3.Credentials
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody

/**
 * Manufacturer-independent DSL Forum TR-064 gateway adapter (standard port 49000 / 49443).
 * Inspects tr64desc.xml dynamically and reports capabilities strictly according to advertised services.
 */
class Tr064GatewayProvider(
    private val httpClient: OkHttpClient,
    private val timeProvider: TimeProvider
) : GatewayProvider {

    override val providerId: String = "tr064"
    override val displayName: String = "TR-064 Gateway Interface"
    override val protocolFamily: String = "DSL Forum TR-064 / SOAP"
    override val description: String =
        "Standard TR-064 gateway control & LAN host enumeration (standard /tr64desc.xml endpoint)."
    override val requiresCredentials: Boolean = true
    override val defaultPort: Int = 49000
    override val defaultUseTls: Boolean = false

    override suspend fun probe(gatewayIp: String): GatewayProbeResult {
        val url = "http://$gatewayIp:$defaultPort/tr64desc.xml"
        val reachable = runCatching {
            httpClient.newCall(Request.Builder().url(url).get().build()).execute().use { resp ->
                resp.code in listOf(200, 401)
            }
        }.getOrDefault(false)

        return GatewayProbeResult(
            providerId = providerId,
            providerName = displayName,
            protocolFamily = protocolFamily,
            reachable = reachable,
            requiresAuth = true,
            summary = if (reachable) {
                "TR-064 descriptor detected at $url"
            } else {
                "No TR-064 endpoint detected on $gatewayIp:$defaultPort"
            },
            suggestedPort = defaultPort,
            suggestedUseTls = false,
            suggestedBasePath = "/tr64desc.xml"
        )
    }

    override suspend fun connectAndInspect(
        config: GatewayConfig,
        credentials: GatewayCredentials
    ): Result<GatewaySession> = runCatching {
        val scheme = if (config.useTls) "https" else "http"
        val descPath = config.basePath?.takeIf { it.isNotBlank() } ?: "/tr64desc.xml"
        val normalizedPath = if (descPath.startsWith("/")) descPath else "/$descPath"
        val url = "$scheme://${config.host}:${config.port}$normalizedPath"

        val authHeader = buildBasicAuth(credentials)
        val reqBuilder = Request.Builder().url(url).get()
        authHeader?.let { reqBuilder.header("Authorization", it) }

        val xml = httpClient.newCall(reqBuilder.build()).execute().use { resp ->
            if (resp.code == 401) {
                throw IllegalStateException("TR-064 authentication failed (HTTP 401). Check username/password.")
            }
            if (!resp.isSuccessful) {
                throw IllegalStateException("TR-064 endpoint returned HTTP ${resp.code}.")
            }
            resp.body?.string() ?: throw IllegalStateException("Empty TR-064 descriptor response.")
        }

        val inspected = Tr064XmlParser.parseDescription(xml, url)
        val hostsSvc = inspected.services.firstOrNull { it.serviceType.contains(":Hosts:", ignoreCase = true) }
        val wanSvc = inspected.services.firstOrNull {
            it.serviceType.contains(":WANCommonInterfaceConfig:", ignoreCase = true)
        }

        val entries = GatewayCapability.entries.map { cap ->
            when (cap) {
                GatewayCapability.DEVICE_DISCOVERY -> if (hostsSvc != null) {
                    CapabilityEntry(cap, CapabilityStatus.SUPPORTED, "TR-064 Hosts service available.")
                } else {
                    CapabilityEntry(cap, CapabilityStatus.UNSUPPORTED, "TR-064 Hosts service not advertised.")
                }
                GatewayCapability.TRAFFIC_STATISTICS -> if (wanSvc != null) {
                    CapabilityEntry(cap, CapabilityStatus.SUPPORTED, "TR-064 WANCommonInterfaceConfig available.")
                } else {
                    CapabilityEntry(cap, CapabilityStatus.UNSUPPORTED, "TR-064 WANCommonInterfaceConfig not advertised.")
                }
                else -> CapabilityEntry(
                    cap,
                    CapabilityStatus.UNSUPPORTED,
                    "Generic TR-064 core profile does not guarantee ${cap.label.lowercase()}."
                )
            }
        }

        val metadata = buildMap {
            hostsSvc?.let {
                put("hostsControlUrl", it.controlUrl)
                put("hostsServiceType", it.serviceType)
            }
            wanSvc?.let {
                put("wanControlUrl", it.controlUrl)
                put("wanServiceType", it.serviceType)
            }
            authHeader?.let { put("authHeader", it) }
        }

        GatewaySession(
            config = config,
            capabilityMatrix = GatewayCapabilityMatrix(
                providerId = providerId,
                providerName = inspected.friendlyName ?: displayName,
                gatewayIp = config.host,
                entries = entries,
                detectedAtEpochMs = timeProvider.nowEpochMs()
            ),
            metadata = metadata
        )
    }

    override suspend fun fetchDevices(session: GatewaySession): Result<List<GatewayDeviceSnapshot>> = runCatching {
        val controlUrl = session.metadata["hostsControlUrl"] ?: return@runCatching emptyList()
        val serviceType = session.metadata["hostsServiceType"] ?: return@runCatching emptyList()
        val authHeader = session.metadata["authHeader"]

        val countXml = executeSoap(controlUrl, serviceType, "GetHostNumberOfEntries", "", authHeader)
            ?: return@runCatching emptyList()
        val count = Tr064XmlParser.extractHostCount(countXml)?.coerceAtMost(128) ?: 0
        val devices = mutableListOf<GatewayDeviceSnapshot>()
        for (index in 0 until count) {
            val hostXml = executeSoap(
                controlUrl = controlUrl,
                serviceType = serviceType,
                action = "GetGenericHostEntry",
                innerArgs = "<NewIndex>$index</NewIndex>",
                authHeader = authHeader
            ) ?: continue
            val parsed = Tr064XmlParser.extractHostEntry(hostXml) ?: continue
            val mac = MacAddressUtils.normalize(parsed.mac)
            devices += GatewayDeviceSnapshot(
                ipAddress = parsed.ip,
                macAddress = mac,
                hostname = parsed.hostName,
                vendor = MacAddressUtils.lookupVendor(mac),
                rxBytes = null,
                txBytes = null,
                isOnline = parsed.active,
                source = DiscoverySource.GATEWAY_API
            )
        }
        devices
    }

    override suspend fun applyAccessRule(
        session: GatewaySession,
        action: FirewallAction,
        device: NetworkDevice
    ): GatewayOperationOutcome = GatewayOperationOutcome(
        status = OperationStatus.UNSUPPORTED,
        message = "Generic TR-064 does not provide universal $action commands.",
        appliedAtGateway = false
    )

    override suspend fun removeAccessRule(
        session: GatewaySession,
        rule: FirewallRule
    ): GatewayOperationOutcome = GatewayOperationOutcome(
        status = OperationStatus.UNSUPPORTED,
        message = "Generic TR-064 does not support access-rule removal.",
        appliedAtGateway = false
    )

    override suspend fun disconnectDevice(
        session: GatewaySession,
        device: NetworkDevice
    ): GatewayOperationOutcome = GatewayOperationOutcome(
        status = OperationStatus.UNSUPPORTED,
        message = "Generic TR-064 does not provide client disconnection.",
        appliedAtGateway = false
    )

    override suspend fun syncBlockedDomains(
        session: GatewaySession,
        domains: List<BlockedDomain>
    ): GatewayOperationOutcome = GatewayOperationOutcome(
        status = OperationStatus.UNSUPPORTED,
        message = "Generic TR-064 does not provide DNS filtering rules.",
        appliedAtGateway = false
    )

    override suspend fun fetchTrafficStats(session: GatewaySession): Result<GatewayTrafficSnapshot?> = runCatching {
        val controlUrl = session.metadata["wanControlUrl"] ?: return@runCatching null
        val serviceType = session.metadata["wanServiceType"] ?: return@runCatching null
        val authHeader = session.metadata["authHeader"]
        val rxXml = executeSoap(controlUrl, serviceType, "GetTotalBytesReceived", "", authHeader)
        val txXml = executeSoap(controlUrl, serviceType, "GetTotalBytesSent", "", authHeader)
        val rx = rxXml?.let { UpnpIgdXmlParser.extractSoapTagValue(it, "NewTotalBytesReceived")?.toLongOrNull() }
        val tx = txXml?.let { UpnpIgdXmlParser.extractSoapTagValue(it, "NewTotalBytesSent")?.toLongOrNull() }
        if (rx == null && tx == null) return@runCatching null
        GatewayTrafficSnapshot(
            totalInboundBytes = rx ?: 0L,
            totalOutboundBytes = tx ?: 0L,
            capturedAtEpochMs = timeProvider.nowEpochMs()
        )
    }

    private fun executeSoap(
        controlUrl: String,
        serviceType: String,
        action: String,
        innerArgs: String,
        authHeader: String?
    ): String? {
        val body = """
            <?xml version="1.0" encoding="utf-8"?>
            <s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">
              <s:Body>
                <u:$action xmlns:u="$serviceType">$innerArgs</u:$action>
              </s:Body>
            </s:Envelope>
        """.trimIndent()
        val req = Request.Builder()
            .url(controlUrl)
            .post(body.toRequestBody("text/xml; charset=\"utf-8\"".toMediaType()))
            .header("SOAPACTION", "\"$serviceType#$action\"")
            .apply { authHeader?.let { header("Authorization", it) } }
            .build()
        return runCatching {
            httpClient.newCall(req).execute().use { resp ->
                if (resp.isSuccessful) resp.body?.string() else null
            }
        }.getOrNull()
    }

    private fun buildBasicAuth(credentials: GatewayCredentials): String? {
        val user = credentials.username?.takeIf { it.isNotBlank() } ?: return null
        val secret = credentials.secret ?: ""
        return Credentials.basic(user, secret)
    }
}
