package com.wifiguard.providers

import com.wifiguard.core.model.BlockedDomain
import com.wifiguard.core.model.CapabilityEntry
import com.wifiguard.core.model.CapabilityStatus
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
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.URI

/**
 * Manufacturer-independent UPnP IGD (Internet Gateway Device) adapter.
 * Discovers standard SSDP IGD endpoints and queries WANCommonInterfaceConfig
 * SOAP actions for WAN inbound/outbound byte counters.
 */
class UpnpIgdGatewayProvider(
    private val httpClient: OkHttpClient,
    private val timeProvider: TimeProvider
) : GatewayProvider {

    override val providerId: String = "upnp_igd"
    override val displayName: String = "UPnP Internet Gateway Device (IGD)"
    override val protocolFamily: String = "UPnP / SSDP / SOAP"
    override val description: String =
        "Standards-based UPnP IGD discovery and WANCommonInterfaceConfig traffic counter telemetry."
    override val requiresCredentials: Boolean = false
    override val defaultPort: Int = 1900
    override val defaultUseTls: Boolean = false

    override suspend fun probe(gatewayIp: String): GatewayProbeResult {
        val location = discoverIgdLocation(gatewayIp)
        return if (location != null) {
            val uri = runCatching { URI(location) }.getOrNull()
            GatewayProbeResult(
                providerId = providerId,
                providerName = displayName,
                protocolFamily = protocolFamily,
                reachable = true,
                requiresAuth = false,
                summary = "UPnP IGD responded at $location",
                suggestedPort = uri?.port?.takeIf { it > 0 } ?: 5000,
                suggestedUseTls = uri?.scheme.equals("https", ignoreCase = true),
                suggestedBasePath = uri?.path?.takeIf { it.isNotBlank() }
            )
        } else {
            GatewayProbeResult(
                providerId = providerId,
                providerName = displayName,
                protocolFamily = protocolFamily,
                reachable = false,
                requiresAuth = false,
                summary = "No UPnP IGD SSDP response from $gatewayIp.",
                suggestedPort = defaultPort
            )
        }
    }

    override suspend fun connectAndInspect(
        config: GatewayConfig,
        credentials: GatewayCredentials
    ): Result<GatewaySession> = runCatching {
        val descriptionUrl = if (!config.basePath.isNullOrBlank() && config.port in 1..65535 && config.port != 1900) {
            val scheme = if (config.useTls) "https" else "http"
            val path = if (config.basePath!!.startsWith("/")) config.basePath else "/${config.basePath}"
            "$scheme://${config.host}:${config.port}$path"
        } else {
            discoverIgdLocation(config.host)
                ?: throw IllegalStateException("No UPnP IGD description URL found on ${config.host}.")
        }

        val xml = fetchText(descriptionUrl)
            ?: throw IllegalStateException("Unable to fetch UPnP IGD XML from $descriptionUrl.")
        val parsed = UpnpIgdXmlParser.parseDeviceDescription(xml, descriptionUrl)
        val wanService = parsed.services.firstOrNull {
            it.serviceType.contains("WANCommonInterfaceConfig", ignoreCase = true)
        }

        val entries = GatewayCapability.entries.map { cap ->
            when (cap) {
                GatewayCapability.TRAFFIC_STATISTICS -> if (wanService != null) {
                    CapabilityEntry(
                        cap,
                        CapabilityStatus.SUPPORTED,
                        "WANCommonInterfaceConfig SOAP counters available at ${wanService.controlUrl}"
                    )
                } else {
                    CapabilityEntry(
                        cap,
                        CapabilityStatus.UNSUPPORTED,
                        "IGD description does not expose WANCommonInterfaceConfig."
                    )
                }
                else -> CapabilityEntry(
                    cap,
                    CapabilityStatus.UNSUPPORTED,
                    "Standard UPnP IGD does not define ${cap.label.lowercase()}."
                )
            }
        }

        val meta = buildMap {
            put("descriptionUrl", descriptionUrl)
            parsed.friendlyName?.let { put("friendlyName", it) }
            wanService?.let {
                put("wanControlUrl", it.controlUrl)
                put("wanServiceType", it.serviceType)
            }
        }

        GatewaySession(
            config = config,
            capabilityMatrix = GatewayCapabilityMatrix(
                providerId = providerId,
                providerName = parsed.friendlyName ?: displayName,
                gatewayIp = config.host,
                entries = entries,
                detectedAtEpochMs = timeProvider.nowEpochMs()
            ),
            metadata = meta
        )
    }

    override suspend fun fetchDevices(session: GatewaySession): Result<List<GatewayDeviceSnapshot>> =
        Result.success(emptyList())

    override suspend fun applyAccessRule(
        session: GatewaySession,
        action: FirewallAction,
        device: NetworkDevice
    ): GatewayOperationOutcome = GatewayOperationOutcome(
        status = OperationStatus.UNSUPPORTED,
        message = "UPnP IGD does not support client access control ($action).",
        appliedAtGateway = false
    )

    override suspend fun removeAccessRule(
        session: GatewaySession,
        rule: FirewallRule
    ): GatewayOperationOutcome = GatewayOperationOutcome(
        status = OperationStatus.UNSUPPORTED,
        message = "UPnP IGD does not manage access rules.",
        appliedAtGateway = false
    )

    override suspend fun disconnectDevice(
        session: GatewaySession,
        device: NetworkDevice
    ): GatewayOperationOutcome = GatewayOperationOutcome(
        status = OperationStatus.UNSUPPORTED,
        message = "UPnP IGD does not provide client disconnection.",
        appliedAtGateway = false
    )

    override suspend fun syncBlockedDomains(
        session: GatewaySession,
        domains: List<BlockedDomain>
    ): GatewayOperationOutcome = GatewayOperationOutcome(
        status = OperationStatus.UNSUPPORTED,
        message = "UPnP IGD does not support DNS domain filtering.",
        appliedAtGateway = false
    )

    override suspend fun fetchTrafficStats(session: GatewaySession): Result<GatewayTrafficSnapshot?> = runCatching {
        val controlUrl = session.metadata["wanControlUrl"] ?: return@runCatching null
        val serviceType = session.metadata["wanServiceType"] ?: return@runCatching null
        val rx = querySoapCounter(controlUrl, serviceType, "GetTotalBytesReceived", "NewTotalBytesReceived")
        val tx = querySoapCounter(controlUrl, serviceType, "GetTotalBytesSent", "NewTotalBytesSent")
        if (rx == null && tx == null) return@runCatching null
        GatewayTrafficSnapshot(
            totalInboundBytes = rx ?: 0L,
            totalOutboundBytes = tx ?: 0L,
            capturedAtEpochMs = timeProvider.nowEpochMs()
        )
    }

    private fun querySoapCounter(
        controlUrl: String,
        serviceType: String,
        action: String,
        responseTag: String
    ): Long? {
        val bodyXml = """
            <?xml version="1.0" encoding="utf-8"?>
            <s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">
              <s:Body>
                <u:$action xmlns:u="$serviceType"/>
              </s:Body>
            </s:Envelope>
        """.trimIndent()

        val request = Request.Builder()
            .url(controlUrl)
            .post(bodyXml.toRequestBody("text/xml; charset=\"utf-8\"".toMediaType()))
            .header("SOAPACTION", "\"$serviceType#$action\"")
            .build()

        return runCatching {
            httpClient.newCall(request).execute().use { resp ->
                if (!resp.isSuccessful) return null
                val xml = resp.body?.string() ?: return null
                UpnpIgdXmlParser.extractSoapTagValue(xml, responseTag)?.toLongOrNull()
            }
        }.getOrNull()
    }

    private fun fetchText(url: String): String? = runCatching {
        httpClient.newCall(Request.Builder().url(url).get().build()).execute().use { resp ->
            if (resp.isSuccessful) resp.body?.string() else null
        }
    }.getOrNull()

    private fun discoverIgdLocation(gatewayIp: String): String? {
        val targets = listOf(
            "urn:schemas-upnp-org:device:InternetGatewayDevice:2",
            "urn:schemas-upnp-org:device:InternetGatewayDevice:1"
        )
        return runCatching {
            DatagramSocket().use { socket ->
                socket.soTimeout = 1100
                val multicastAddr = InetAddress.getByName("239.255.255.250")
                for (st in targets) {
                    val payload = buildString {
                        append("M-SEARCH * HTTP/1.1\r\n")
                        append("HOST: 239.255.255.250:1900\r\n")
                        append("MAN: \"ssdp:discover\"\r\n")
                        append("MX: 1\r\n")
                        append("ST: $st\r\n\r\n")
                    }.toByteArray(Charsets.UTF_8)
                    socket.send(DatagramPacket(payload, payload.size, multicastAddr, 1900))
                }
                val buf = ByteArray(4096)
                val deadline = System.currentTimeMillis() + 1400L
                while (System.currentTimeMillis() < deadline) {
                    val packet = DatagramPacket(buf, buf.size)
                    try {
                        socket.receive(packet)
                        val response = String(packet.data, 0, packet.length, Charsets.UTF_8)
                        val location = response.lineSequence()
                            .firstOrNull { it.startsWith("LOCATION:", ignoreCase = true) }
                            ?.substringAfter(":")?.trim()
                        if (!location.isNullOrBlank()) {
                            val hostMatch = runCatching { URI(location).host == gatewayIp }.getOrDefault(false)
                            if (hostMatch || packet.address?.hostAddress == gatewayIp) {
                                return@use location
                            }
                        }
                    } catch (_: Exception) {
                        break
                    }
                }
                null
            }
        }.getOrNull()
    }
}
