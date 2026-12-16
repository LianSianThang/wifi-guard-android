package com.wifiguard.core.model

import com.wifiguard.core.identity.DeviceIdentityKey
import kotlinx.serialization.Serializable

/**
 * Current Wi-Fi link state observed by Android ConnectivityManager / WifiManager.
 */
enum class NetworkConnectionState {
    CONNECTED_WIFI,
    DISCONNECTED,
    NO_WIFI_TRANSPORT
}

/**
 * Real-time summary of the active Wi-Fi network without fabricating unavailable values.
 */
data class NetworkSummary(
    val connectionState: NetworkConnectionState = NetworkConnectionState.DISCONNECTED,
    val ssid: String? = null,
    val ssidAvailabilityNote: String = "Location / Nearby Wi-Fi permission required to read SSID",
    val bssid: String? = null,
    val gatewayIp: String? = null,
    val localIp: String? = null,
    val subnetPrefixLength: Int? = null,
    val dnsServers: List<String> = emptyList(),
    val linkSpeedMbps: Int? = null,
    val frequencyMhz: Int? = null,
    val isExternalVpnActive: Boolean = false,
    val lastUpdatedEpochMs: Long = 0L
) {
    val isWifiConnected: Boolean
        get() = connectionState == NetworkConnectionState.CONNECTED_WIFI

    val wifiNetworkKey: String?
        get() = if (isWifiConnected) {
            DeviceIdentityKey.wifiNetworkKey(ssid, bssid, gatewayIp, subnetPrefixLength)
        } else {
            null
        }
}

enum class DeviceTrustStatus {
    TRUSTED,
    PENDING_APPROVAL,
    UNKNOWN,
    BLACKLISTED
}

enum class WhitelistCategory {
    FAMILY,
    TRUSTED,
    MANUALLY_APPROVED
}

enum class BlacklistReason {
    UNWANTED,
    UNAUTHORIZED,
    MANUALLY_BLOCKED
}

enum class DeviceType {
    ROUTER,
    PHONE,
    TABLET,
    COMPUTER,
    SMART_TV,
    PRINTER,
    IOT,
    UNKNOWN
}

enum class ConnectionStatus {
    ONLINE,
    OFFLINE,
    STALE
}

@Serializable
enum class DiscoverySource {
    LOCAL_DEVICE,
    GATEWAY_ROUTE,
    SUBNET_PROBE,
    MDNS,
    SSDP,
    NEIGHBOR_CACHE,
    GATEWAY_API
}

/**
 * Represents a discovered LAN host.
 * Both IP and MAC are nullable because modern OS privacy protections or router limitations
 * can prevent resolving or stabilizing either identifier.
 */
data class NetworkDevice(
    val id: String,
    val displayName: String,
    val customName: String? = null,
    val hostname: String? = null,
    val ipAddress: String? = null,
    val macAddress: String? = null,
    val isMacRandomized: Boolean = false,
    val macAvailabilityNote: String? = null,
    val vendor: String? = null,
    val deviceType: DeviceType = DeviceType.UNKNOWN,
    val trustStatus: DeviceTrustStatus = DeviceTrustStatus.UNKNOWN,
    val whitelistCategory: WhitelistCategory? = null,
    val blacklistReason: BlacklistReason? = null,
    val connectionStatus: ConnectionStatus = ConnectionStatus.ONLINE,
    val firstSeenEpochMs: Long,
    val lastSeenEpochMs: Long,
    val rxBytes: Long? = null,
    val txBytes: Long? = null,
    val isLocalDevice: Boolean = false,
    val isGateway: Boolean = false,
    val discoverySources: Set<DiscoverySource> = emptySet(),
    val subnetSignature: String? = null,
    val wifiNetworkKey: String? = null,
    val pausedUntilEpochMs: Long? = null
) {
    fun isPausedAt(nowEpochMs: Long): Boolean =
        pausedUntilEpochMs != null && pausedUntilEpochMs > nowEpochMs

    val effectiveName: String
        get() = customName?.takeIf { it.isNotBlank() }
            ?: displayName.takeIf { it.isNotBlank() }
            ?: hostname?.takeIf { it.isNotBlank() }
            ?: ipAddress
            ?: macAddress
            ?: "Unidentified Host"
}

data class DeviceCounts(
    val total: Int = 0,
    val online: Int = 0,
    val trusted: Int = 0,
    val pending: Int = 0,
    val unknown: Int = 0,
    val blacklisted: Int = 0
)
