package com.wifiguard.core.model

enum class GatewayCapability(val label: String, val description: String) {
    DEVICE_DISCOVERY(
        label = "Device discovery",
        description = "Enumerate connected DHCP/ARP clients directly from the gateway"
    ),
    DEVICE_DISCONNECTION(
        label = "Device disconnection",
        description = "Deauthenticate or kick active client sessions from the network"
    ),
    MAC_FILTERING(
        label = "MAC filtering",
        description = "Enforce MAC-level access control rules on the gateway"
    ),
    WHITELIST(
        label = "Whitelist",
        description = "Enforce router-level allowlists or default-deny policies"
    ),
    BLACKLIST(
        label = "Blacklist",
        description = "Enforce router-level client blocks"
    ),
    DNS_FILTERING(
        label = "DNS filtering",
        description = "Apply domain blocking network-wide via gateway DNS"
    ),
    DNS_QUERY_LOG(
        label = "Live DNS query log",
        description = "Observe real-time network-wide domain and IP lookups per client"
    ),
    TRAFFIC_STATISTICS(
        label = "Traffic statistics",
        description = "Read WAN or per-client traffic counters from the gateway"
    )
}

enum class CapabilityStatus {
    SUPPORTED,
    UNSUPPORTED,
    REQUIRES_AUTH,
    UNKNOWN
}

data class CapabilityEntry(
    val capability: GatewayCapability,
    val status: CapabilityStatus,
    val detail: String
)

/**
 * Per-gateway capability matrix queried dynamically from the active provider adapter.
 */
data class GatewayCapabilityMatrix(
    val providerId: String,
    val providerName: String,
    val gatewayIp: String?,
    val entries: List<CapabilityEntry>,
    val detectedAtEpochMs: Long
) {
    fun statusFor(capability: GatewayCapability): CapabilityStatus =
        entries.firstOrNull { it.capability == capability }?.status ?: CapabilityStatus.UNKNOWN

    fun isSupported(capability: GatewayCapability): Boolean =
        statusFor(capability) == CapabilityStatus.SUPPORTED

    fun detailFor(capability: GatewayCapability): String =
        entries.firstOrNull { it.capability == capability }?.detail
            ?: "Capability was not reported by the provider."

    companion object {
        fun unsupportedAll(
            providerId: String,
            providerName: String,
            gatewayIp: String?,
            reason: String,
            detectedAtEpochMs: Long
        ): GatewayCapabilityMatrix = GatewayCapabilityMatrix(
            providerId = providerId,
            providerName = providerName,
            gatewayIp = gatewayIp,
            entries = GatewayCapability.entries.map { cap ->
                CapabilityEntry(
                    capability = cap,
                    status = CapabilityStatus.UNSUPPORTED,
                    detail = reason
                )
            },
            detectedAtEpochMs = detectedAtEpochMs
        )
    }
}

enum class EnforcementScope(val label: String) {
    LOCAL_RECORD_ONLY("Local Record Only"),
    LOCAL_DEVICE_VPN("Local Device (Android VPN)"),
    GATEWAY_ENFORCED("Network-Wide (Gateway Enforced)")
}

enum class OperationStatus {
    PENDING,
    SUCCEEDED,
    FAILED,
    UNSUPPORTED
}
