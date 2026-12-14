package com.wifiguard.devicediscovery

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import android.os.Build
import androidx.core.content.ContextCompat
import com.wifiguard.core.model.NetworkConnectionState
import com.wifiguard.core.model.NetworkSummary
import com.wifiguard.core.util.TimeProvider
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.net.Inet4Address

/**
 * Observes live Android Wi-Fi connectivity, separating the underlying physical Wi-Fi Network
 * from any active VPN TUN interface so LAN scans bind to Wi-Fi rather than VPN tunnels.
 */
class NetworkEnvironmentMonitor(
    private val context: Context,
    private val timeProvider: TimeProvider
) {
    private val connectivityManager =
        context.applicationContext.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
    private val wifiManager =
        context.applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager

    private val _networkSummary = MutableStateFlow(NetworkSummary())
    val networkSummary: StateFlow<NetworkSummary> = _networkSummary.asStateFlow()

    @Volatile
    private var wifiNetworkRef: Network? = null
    private var registered = false

    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            val caps = connectivityManager.getNetworkCapabilities(network)
            if (caps != null &&
                caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) &&
                !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
            ) {
                wifiNetworkRef = network
            }
            refreshNow()
        }

        override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
            if (networkCapabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) &&
                !networkCapabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
            ) {
                wifiNetworkRef = network
            }
            refreshNow()
        }

        override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
            refreshNow()
        }

        override fun onLost(network: Network) {
            if (wifiNetworkRef == network) {
                wifiNetworkRef = null
            }
            refreshNow()
        }
    }

    fun getPhysicalWifiNetwork(): Network? {
        val current = wifiNetworkRef
        if (current != null) {
            val caps = connectivityManager.getNetworkCapabilities(current)
            if (caps != null &&
                caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) &&
                !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
            ) {
                return current
            }
        }
        return findPhysicalWifiNetwork().also { wifiNetworkRef = it }
    }

    fun start() {
        if (registered) {
            refreshNow()
            return
        }
        val request = NetworkRequest.Builder()
            .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
            .build()
        runCatching {
            connectivityManager.registerNetworkCallback(request, callback)
            registered = true
        }
        refreshNow()
    }

    fun stop() {
        if (registered) {
            runCatching { connectivityManager.unregisterNetworkCallback(callback) }
            registered = false
        }
    }

    fun refreshNow() {
        val activeNetwork = connectivityManager.activeNetwork
        val activeCaps = activeNetwork?.let { connectivityManager.getNetworkCapabilities(it) }
        val isVpnActive = activeCaps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true

        // Always prefer the underlying physical Wi-Fi network over a VPN TUN network
        val physicalWifi = getPhysicalWifiNetwork()
        val targetNetwork = physicalWifi ?: activeNetwork
        val targetCaps = targetNetwork?.let { connectivityManager.getNetworkCapabilities(it) }
        val isWifi = targetCaps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true &&
            !targetCaps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
        val linkProps = targetNetwork?.let { connectivityManager.getLinkProperties(it) }

        if (!isWifi || linkProps == null) {
            val state = if (activeNetwork != null) {
                NetworkConnectionState.NO_WIFI_TRANSPORT
            } else {
                NetworkConnectionState.DISCONNECTED
            }
            _networkSummary.value = NetworkSummary(
                connectionState = state,
                isExternalVpnActive = isVpnActive,
                ssidAvailabilityNote = if (state == NetworkConnectionState.NO_WIFI_TRANSPORT) {
                    "Device is currently not connected over Wi-Fi."
                } else {
                    "No active network connection."
                },
                lastUpdatedEpochMs = timeProvider.nowEpochMs()
            )
            return
        }

        val ipv4Link = linkProps.linkAddresses.firstOrNull { it.address is Inet4Address }
        val localIp = ipv4Link?.address?.hostAddress
        val prefixLen = ipv4Link?.prefixLength
        val gatewayIp = linkProps.routes
            .firstOrNull { it.isDefaultRoute && it.gateway is Inet4Address }
            ?.gateway?.hostAddress
            ?: linkProps.routes.firstOrNull { it.gateway is Inet4Address }?.gateway?.hostAddress
        val dnsServers = linkProps.dnsServers.mapNotNull { it.hostAddress }

        val (ssid, bssid, linkSpeed, freq, note) = readWifiMetadata(targetCaps)

        _networkSummary.value = NetworkSummary(
            connectionState = NetworkConnectionState.CONNECTED_WIFI,
            ssid = ssid,
            ssidAvailabilityNote = note,
            bssid = bssid,
            gatewayIp = gatewayIp,
            localIp = localIp,
            subnetPrefixLength = prefixLen,
            dnsServers = dnsServers,
            linkSpeedMbps = linkSpeed,
            frequencyMhz = freq,
            isExternalVpnActive = isVpnActive,
            lastUpdatedEpochMs = timeProvider.nowEpochMs()
        )
    }

    @Suppress("DEPRECATION")
    private fun findPhysicalWifiNetwork(): Network? {
        val networks = runCatching { connectivityManager.allNetworks }.getOrNull() ?: return null
        return networks.firstOrNull { net ->
            val caps = connectivityManager.getNetworkCapabilities(net) ?: return@firstOrNull false
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) &&
                !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
        }
    }

    private data class WifiMeta(
        val ssid: String?,
        val bssid: String?,
        val linkSpeedMbps: Int?,
        val frequencyMhz: Int?,
        val note: String
    )

    @Suppress("DEPRECATION")
    private fun readWifiMetadata(caps: NetworkCapabilities?): WifiMeta {
        val hasFineLocation = ContextCompat.checkSelfPermission(
            context,
            Manifest.permission.ACCESS_FINE_LOCATION
        ) == PackageManager.PERMISSION_GRANTED
        val hasNearbyWifi = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.NEARBY_WIFI_DEVICES
            ) == PackageManager.PERMISSION_GRANTED
        } else {
            true
        }

        if (!hasFineLocation && !hasNearbyWifi) {
            return WifiMeta(
                ssid = null,
                bssid = null,
                linkSpeedMbps = null,
                frequencyMhz = null,
                note = "Grant Location / Nearby Wi-Fi permission to display SSID."
            )
        }

        val transportWifiInfo: WifiInfo? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            caps?.transportInfo as? WifiInfo
        } else {
            null
        }
        val info = transportWifiInfo ?: runCatching { wifiManager.connectionInfo }.getOrNull()
        val rawSsid = info?.ssid?.trim('"')?.takeIf {
            it.isNotBlank() && it != "<unknown ssid>"
        }
        val rawBssid = info?.bssid?.takeIf {
            it.isNotBlank() && it != "02:00:00:00:00:00"
        }
        val linkSpeed = info?.linkSpeed?.takeIf { it > 0 }
        val freq = info?.frequency?.takeIf { it > 0 }

        val note = when {
            rawSsid != null -> "SSID verified from Android Wi-Fi transport."
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && !hasFineLocation ->
                "Android requires Location Services + Fine Location permission to read SSID."
            else -> "SSID hidden by OS location/privacy setting."
        }

        return WifiMeta(rawSsid, rawBssid, linkSpeed, freq, note)
    }
}
