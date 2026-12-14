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
import com.wifiguard.gateway.LocalOnlyConstants

/**
 * Fallback adapter when no router/gateway management API is connected.
 * Clearly marks gateway-level capabilities as UNSUPPORTED so the UI never overclaims.
 */
class LocalOnlyGatewayProvider(
    private val timeProvider: TimeProvider
) : GatewayProvider {

    override val providerId: String = LocalOnlyConstants.PROVIDER_ID
    override val displayName: String = LocalOnlyConstants.PROVIDER_NAME
    override val protocolFamily: String = "Local Android"
    override val description: String =
        "Uses Android network discovery, local TrafficStats, and optional VpnService DNS shield without router credentials."
    override val requiresCredentials: Boolean = false
    override val defaultPort: Int = 0
    override val defaultUseTls: Boolean = false

    override suspend fun probe(gatewayIp: String): GatewayProbeResult = GatewayProbeResult(
        providerId = providerId,
        providerName = displayName,
        protocolFamily = protocolFamily,
        reachable = true,
        requiresAuth = false,
        summary = "Always available as local-only mode.",
        suggestedPort = 0
    )

    override suspend fun connectAndInspect(
        config: GatewayConfig,
        credentials: GatewayCredentials
    ): Result<GatewaySession> {
        val entries = listOf(
            CapabilityEntry(
                GatewayCapability.DEVICE_DISCOVERY,
                CapabilityStatus.UNSUPPORTED,
                "Gateway client table unavailable; using local mDNS, SSDP, and subnet reachability probes."
            ),
            CapabilityEntry(
                GatewayCapability.DEVICE_DISCONNECTION,
                CapabilityStatus.UNSUPPORTED,
                "Cannot kick/disconnect LAN devices without an authenticated compatible gateway."
            ),
            CapabilityEntry(
                GatewayCapability.MAC_FILTERING,
                CapabilityStatus.UNSUPPORTED,
                "Router MAC filtering requires a connected compatible gateway adapter."
            ),
            CapabilityEntry(
                GatewayCapability.WHITELIST,
                CapabilityStatus.UNSUPPORTED,
                "Whitelist classifications are stored locally; router enforcement requires a compatible gateway."
            ),
            CapabilityEntry(
                GatewayCapability.BLACKLIST,
                CapabilityStatus.UNSUPPORTED,
                "Blacklist entries are tracked locally only; router enforcement requires a compatible gateway."
            ),
            CapabilityEntry(
                GatewayCapability.DNS_FILTERING,
                CapabilityStatus.UNSUPPORTED,
                "Network-wide DNS filtering unavailable; use Local Android VPN DNS Shield for this device."
            ),
            CapabilityEntry(
                GatewayCapability.TRAFFIC_STATISTICS,
                CapabilityStatus.UNSUPPORTED,
                "Gateway WAN/per-device counters unavailable; displaying local Android TrafficStats."
            )
        )
        return Result.success(
            GatewaySession(
                config = config,
                capabilityMatrix = GatewayCapabilityMatrix(
                    providerId = providerId,
                    providerName = displayName,
                    gatewayIp = config.host.takeIf { it.isNotBlank() },
                    entries = entries,
                    detectedAtEpochMs = timeProvider.nowEpochMs()
                )
            )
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
        message = "Recorded locally only. Connect a compatible gateway to enforce $action on the network.",
        appliedAtGateway = false
    )

    override suspend fun removeAccessRule(
        session: GatewaySession,
        rule: FirewallRule
    ): GatewayOperationOutcome = GatewayOperationOutcome(
        status = OperationStatus.UNSUPPORTED,
        message = "Removed local rule record; no gateway session connected.",
        appliedAtGateway = false
    )

    override suspend fun disconnectDevice(
        session: GatewaySession,
        device: NetworkDevice
    ): GatewayOperationOutcome = GatewayOperationOutcome(
        status = OperationStatus.UNSUPPORTED,
        message = "Device disconnection is unsupported in Local Android mode.",
        appliedAtGateway = false
    )

    override suspend fun syncBlockedDomains(
        session: GatewaySession,
        domains: List<BlockedDomain>
    ): GatewayOperationOutcome = GatewayOperationOutcome(
        status = OperationStatus.UNSUPPORTED,
        message = "No gateway DNS filter connected. Enable Local Android VPN DNS Shield in Domains.",
        appliedAtGateway = false
    )

    override suspend fun fetchTrafficStats(session: GatewaySession): Result<GatewayTrafficSnapshot?> =
        Result.success(null)
}
