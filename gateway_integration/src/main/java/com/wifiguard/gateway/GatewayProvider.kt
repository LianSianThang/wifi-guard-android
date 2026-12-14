package com.wifiguard.gateway

import com.wifiguard.core.model.BlockedDomain
import com.wifiguard.core.model.DiscoverySource
import com.wifiguard.core.model.FirewallAction
import com.wifiguard.core.model.FirewallRule
import com.wifiguard.core.model.GatewayCapabilityMatrix
import com.wifiguard.core.model.GatewayDnsQueryEntry
import com.wifiguard.core.model.NetworkDevice
import com.wifiguard.core.model.OperationStatus

data class GatewayConfig(
    val profileId: String,
    val providerId: String,
    val name: String,
    val host: String,
    val port: Int,
    val useTls: Boolean,
    val basePath: String? = null,
    val username: String? = null
) {
    fun baseUrl(): String {
        val scheme = if (useTls) "https" else "http"
        val cleanPath = basePath?.trim()?.trimStart('/')?.takeIf { it.isNotEmpty() }
        return if (cleanPath != null) {
            "$scheme://$host:$port/$cleanPath/"
        } else {
            "$scheme://$host:$port/"
        }
    }
}

/**
 * Ephemeral in-memory credentials. Never log or serialize in plaintext.
 */
data class GatewayCredentials(
    val username: String? = null,
    val secret: String? = null
) {
    override fun toString(): String = "GatewayCredentials(***)"
}

data class GatewayProbeResult(
    val providerId: String,
    val providerName: String,
    val protocolFamily: String,
    val reachable: Boolean,
    val requiresAuth: Boolean,
    val summary: String,
    val suggestedPort: Int,
    val suggestedUseTls: Boolean = false,
    val suggestedBasePath: String? = null
)

data class GatewayDeviceSnapshot(
    val ipAddress: String?,
    val macAddress: String?,
    val hostname: String?,
    val vendor: String?,
    val rxBytes: Long?,
    val txBytes: Long?,
    val isOnline: Boolean = true,
    val source: DiscoverySource = DiscoverySource.GATEWAY_API
)

data class GatewayTrafficSnapshot(
    val totalInboundBytes: Long,
    val totalOutboundBytes: Long,
    val perDeviceBytes: Map<String, Pair<Long, Long>> = emptyMap(),
    val capturedAtEpochMs: Long
)

data class GatewaySession(
    val config: GatewayConfig,
    val capabilityMatrix: GatewayCapabilityMatrix,
    val sessionToken: String? = null,
    val metadata: Map<String, String> = emptyMap()
) {
    override fun toString(): String =
        "GatewaySession(providerId=${config.providerId}, host=${config.host}, token=[REDACTED])"
}

data class GatewayOperationOutcome(
    val status: OperationStatus,
    val message: String,
    val appliedAtGateway: Boolean
)

/**
 * Manufacturer-independent gateway adapter contract.
 * Every protocol adapter (UPnP IGD, TR-064, OpenWrt ubus, SNMP, Linux REST, Local-only)
 * implements this interface and reports honest runtime capability detection.
 */
interface GatewayProvider {
    val providerId: String
    val displayName: String
    val protocolFamily: String
    val description: String
    val requiresCredentials: Boolean
    val defaultPort: Int
    val defaultUseTls: Boolean

    suspend fun probe(gatewayIp: String): GatewayProbeResult

    suspend fun connectAndInspect(
        config: GatewayConfig,
        credentials: GatewayCredentials
    ): Result<GatewaySession>

    suspend fun fetchDevices(session: GatewaySession): Result<List<GatewayDeviceSnapshot>>

    suspend fun applyAccessRule(
        session: GatewaySession,
        action: FirewallAction,
        device: NetworkDevice
    ): GatewayOperationOutcome

    suspend fun removeAccessRule(
        session: GatewaySession,
        rule: FirewallRule
    ): GatewayOperationOutcome

    suspend fun disconnectDevice(
        session: GatewaySession,
        device: NetworkDevice
    ): GatewayOperationOutcome

    suspend fun syncBlockedDomains(
        session: GatewaySession,
        domains: List<BlockedDomain>
    ): GatewayOperationOutcome

    suspend fun fetchTrafficStats(session: GatewaySession): Result<GatewayTrafficSnapshot?>

    suspend fun setDevicePaused(
        session: GatewaySession,
        device: NetworkDevice,
        paused: Boolean
    ): GatewayOperationOutcome {
        return if (paused) {
            applyAccessRule(session, FirewallAction.BLOCK, device)
        } else {
            removeAccessRule(
                session,
                FirewallRule(
                    id = "rule_${device.id}",
                    deviceId = device.id,
                    deviceName = device.effectiveName,
                    targetMac = device.macAddress,
                    targetIp = device.ipAddress,
                    action = FirewallAction.BLOCK,
                    scope = com.wifiguard.core.model.EnforcementScope.LOCAL_RECORD_ONLY,
                    state = com.wifiguard.core.model.RuleEnforcementState.LOCAL_ONLY,
                    statusDetail = "Resume",
                    createdAtEpochMs = 0L,
                    updatedAtEpochMs = 0L
                )
            )
        }
    }

    suspend fun setWholeNetworkAdultFilter(
        session: GatewaySession,
        enabled: Boolean
    ): GatewayOperationOutcome = GatewayOperationOutcome(
        status = OperationStatus.UNSUPPORTED,
        message = "$displayName does not support one-tap whole-network adult DNS filtering.",
        appliedAtGateway = false
    )

    suspend fun fetchDnsQueryLog(
        session: GatewaySession,
        limit: Int = 100
    ): Result<List<GatewayDnsQueryEntry>> = Result.success(emptyList())
}
