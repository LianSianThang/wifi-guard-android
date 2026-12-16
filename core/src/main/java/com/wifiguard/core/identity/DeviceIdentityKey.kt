package com.wifiguard.core.identity

import java.security.MessageDigest

/**
 * Generates resilient device identity keys when IP or MAC may be absent or ephemeral.
 * Priority:
 * 1. Valid non-randomized MAC address (stable hardware identifier).
 * 2. Local Android host flag on current subnet.
 * 3. Gateway flag on current subnet.
 * 4. Hostname / mDNS instance name scoped to subnet.
 * 5. IP address scoped to subnet (plus randomized MAC suffix if present).
 */
object DeviceIdentityKey {

    fun build(
        macAddress: String?,
        ipAddress: String?,
        hostname: String?,
        subnetSignature: String?,
        isLocalDevice: Boolean = false,
        isGateway: Boolean = false
    ): String {
        val normalizedMac = MacAddressUtils.normalize(macAddress)
        val isRandomized = normalizedMac != null && MacAddressUtils.isLocallyAdministeredOrRandomized(normalizedMac)
        val subnet = subnetSignature?.trim()?.lowercase()?.ifEmpty { "default-lan" } ?: "default-lan"

        val rawKey = when {
            normalizedMac != null && !isRandomized -> "mac:$subnet:$normalizedMac"
            isLocalDevice -> "local:$subnet"
            isGateway -> "gw:$subnet:${ipAddress?.trim().orEmpty()}"
            !hostname.isNullOrBlank() -> "host:$subnet:${hostname.trim().lowercase()}"
            normalizedMac != null -> "rmac:$subnet:$normalizedMac"
            !ipAddress.isNullOrBlank() -> "ip:$subnet:${ipAddress.trim()}"
            else -> "anon:$subnet:${System.nanoTime()}"
        }
        return sha256Short(rawKey)
    }

    fun wifiNetworkKey(
        ssid: String?,
        bssid: String?,
        gatewayIp: String?,
        prefixLength: Int?
    ): String? {
        val subnet = subnetSignature(gatewayIp, prefixLength)
        val cleanSsid = ssid
            ?.trim()
            ?.trim('"')
            ?.trim()
            ?.takeIf { it.isNotEmpty() && !it.equals("<unknown ssid>", ignoreCase = true) }
            ?.lowercase()
        val cleanBssid = MacAddressUtils.normalize(bssid)?.takeIf { it != "02:00:00:00:00:00" }
        return when {
            cleanSsid != null && subnet != null -> "ssid:$cleanSsid|$subnet"
            cleanSsid != null -> "ssid:$cleanSsid"
            cleanBssid != null && subnet != null -> "bssid:$cleanBssid|$subnet"
            cleanBssid != null -> "bssid:$cleanBssid"
            subnet != null -> "subnet:$subnet"
            else -> null
        }
    }

    fun subnetSignature(gatewayIp: String?, prefixLength: Int?): String? {
        val gw = gatewayIp?.trim()?.takeIf { it.isNotEmpty() } ?: return null
        return "$gw/${prefixLength ?: 24}"
    }

    private fun sha256Short(input: String): String {
        val bytes = MessageDigest.getInstance("SHA-256").digest(input.toByteArray(Charsets.UTF_8))
        return bytes.take(12).joinToString("") { "%02x".format(it) }
    }
}
