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
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress

/**
 * Authorized read-only SNMPv2c gateway adapter (MIB-II).
 * Requires an authorized community string supplied by the user — never probes with guessed defaults.
 */
class SnmpGatewayProvider(
    private val timeProvider: TimeProvider
) : GatewayProvider {

    override val providerId: String = "snmp_v2c"
    override val displayName: String = "SNMPv2c (Read-Only MIB-II)"
    override val protocolFamily: String = "SNMPv2c / UDP 161"
    override val description: String =
        "Queries authorized SNMPv2c agents for ARP neighbor tables (ipNetToMedia) and interface byte counters (ifInOctets/ifOutOctets)."
    override val requiresCredentials: Boolean = true
    override val defaultPort: Int = 161
    override val defaultUseTls: Boolean = false

    override suspend fun probe(gatewayIp: String): GatewayProbeResult = GatewayProbeResult(
        providerId = providerId,
        providerName = displayName,
        protocolFamily = protocolFamily,
        reachable = false,
        requiresAuth = true,
        summary = "SNMPv2c requires an authorized community string configured in Settings before querying UDP 161.",
        suggestedPort = defaultPort
    )

    override suspend fun connectAndInspect(
        config: GatewayConfig,
        credentials: GatewayCredentials
    ): Result<GatewaySession> = runCatching {
        val community = credentials.secret?.takeIf { it.isNotBlank() }
            ?: throw IllegalArgumentException("SNMPv2c community string is required.")
        val sysDescr = querySingle(config.host, config.port, community, OID_SYS_DESCR, getNext = false)
            ?.stringValue
            ?: throw IllegalStateException("No SNMPv2c response from ${config.host}:${config.port} with the supplied community.")

        val hasArp = walkOid(config.host, config.port, community, OID_IP_NET_TO_MEDIA_MAC, maxSteps = 2).isNotEmpty()
        val hasIf = walkOid(config.host, config.port, community, OID_IF_IN_OCTETS, maxSteps = 2).isNotEmpty()

        val entries = GatewayCapability.entries.map { cap ->
            when (cap) {
                GatewayCapability.DEVICE_DISCOVERY -> if (hasArp) {
                    CapabilityEntry(cap, CapabilityStatus.SUPPORTED, "MIB-II ipNetToMediaPhysAddress table readable.")
                } else {
                    CapabilityEntry(cap, CapabilityStatus.UNSUPPORTED, "ipNetToMedia table empty or inaccessible.")
                }
                GatewayCapability.TRAFFIC_STATISTICS -> if (hasIf) {
                    CapabilityEntry(cap, CapabilityStatus.SUPPORTED, "MIB-II ifInOctets/ifOutOctets counters readable.")
                } else {
                    CapabilityEntry(cap, CapabilityStatus.UNSUPPORTED, "Interface octet counters inaccessible.")
                }
                else -> CapabilityEntry(
                    cap,
                    CapabilityStatus.UNSUPPORTED,
                    "Read-only SNMPv2c does not enforce ${cap.label.lowercase()}."
                )
            }
        }

        GatewaySession(
            config = config,
            capabilityMatrix = GatewayCapabilityMatrix(
                providerId = providerId,
                providerName = sysDescr.take(48).ifBlank { displayName },
                gatewayIp = config.host,
                entries = entries,
                detectedAtEpochMs = timeProvider.nowEpochMs()
            ),
            sessionToken = community
        )
    }

    override suspend fun fetchDevices(session: GatewaySession): Result<List<GatewayDeviceSnapshot>> = runCatching {
        val community = session.sessionToken ?: return@runCatching emptyList()
        val entries = walkOid(session.config.host, session.config.port, community, OID_IP_NET_TO_MEDIA_MAC, maxSteps = 128)
        entries.mapNotNull { vb ->
            val ip = vb.oid.removePrefix("$OID_IP_NET_TO_MEDIA_MAC.").substringAfter('.').takeIf { it.count { c -> c == '.' } == 3 }
            val mac = vb.rawBytes.takeIf { it.size == 6 }
                ?.joinToString(":") { "%02X".format(it) }
                ?.let { MacAddressUtils.normalize(it) }
            if (ip == null && mac == null) return@mapNotNull null
            GatewayDeviceSnapshot(
                ipAddress = ip,
                macAddress = mac,
                hostname = null,
                vendor = MacAddressUtils.lookupVendor(mac),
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
    ): GatewayOperationOutcome = GatewayOperationOutcome(
        OperationStatus.UNSUPPORTED,
        "Read-only SNMPv2c adapter cannot modify access control lists.",
        false
    )

    override suspend fun removeAccessRule(
        session: GatewaySession,
        rule: FirewallRule
    ): GatewayOperationOutcome = GatewayOperationOutcome(
        OperationStatus.UNSUPPORTED,
        "Read-only SNMPv2c adapter cannot modify access control lists.",
        false
    )

    override suspend fun disconnectDevice(
        session: GatewaySession,
        device: NetworkDevice
    ): GatewayOperationOutcome = GatewayOperationOutcome(
        OperationStatus.UNSUPPORTED,
        "SNMPv2c does not support disconnecting active Wi-Fi clients.",
        false
    )

    override suspend fun syncBlockedDomains(
        session: GatewaySession,
        domains: List<BlockedDomain>
    ): GatewayOperationOutcome = GatewayOperationOutcome(
        OperationStatus.UNSUPPORTED,
        "SNMPv2c does not manage DNS filtering.",
        false
    )

    override suspend fun fetchTrafficStats(session: GatewaySession): Result<GatewayTrafficSnapshot?> = runCatching {
        val community = session.sessionToken ?: return@runCatching null
        val rxList = walkOid(session.config.host, session.config.port, community, OID_IF_IN_OCTETS, maxSteps = 16)
        val txList = walkOid(session.config.host, session.config.port, community, OID_IF_OUT_OCTETS, maxSteps = 16)
        if (rxList.isEmpty() && txList.isEmpty()) return@runCatching null
        GatewayTrafficSnapshot(
            totalInboundBytes = rxList.sumOf { it.longValue ?: 0L },
            totalOutboundBytes = txList.sumOf { it.longValue ?: 0L },
            capturedAtEpochMs = timeProvider.nowEpochMs()
        )
    }

    private fun querySingle(
        host: String,
        port: Int,
        community: String,
        oid: String,
        getNext: Boolean
    ): SnmpCodec.SnmpVarBind? {
        return runCatching {
            DatagramSocket().use { socket ->
                socket.soTimeout = 1200
                val payload = SnmpCodec.encodeGetRequest(community, 1001, oid, getNext)
                val addr = InetAddress.getByName(host)
                socket.send(DatagramPacket(payload, payload.size, addr, port))
                val buf = ByteArray(4096)
                val packet = DatagramPacket(buf, buf.size)
                socket.receive(packet)
                SnmpCodec.decodeResponse(packet.data.copyOf(packet.length)).firstOrNull()
            }
        }.getOrNull()
    }

    private fun walkOid(
        host: String,
        port: Int,
        community: String,
        baseOid: String,
        maxSteps: Int
    ): List<SnmpCodec.SnmpVarBind> {
        val results = mutableListOf<SnmpCodec.SnmpVarBind>()
        var currentOid = baseOid
        for (i in 0 until maxSteps) {
            val vb = querySingle(host, port, community, currentOid, getNext = true) ?: break
            if (!vb.oid.startsWith("$baseOid.") || vb.oid == currentOid) break
            results += vb
            currentOid = vb.oid
        }
        return results
    }

    companion object {
        private const val OID_SYS_DESCR = "1.3.6.1.2.1.1.1.0"
        private const val OID_IF_IN_OCTETS = "1.3.6.1.2.1.2.2.1.10"
        private const val OID_IF_OUT_OCTETS = "1.3.6.1.2.1.2.2.1.16"
        private const val OID_IP_NET_TO_MEDIA_MAC = "1.3.6.1.2.1.4.22.1.2"
    }
}
