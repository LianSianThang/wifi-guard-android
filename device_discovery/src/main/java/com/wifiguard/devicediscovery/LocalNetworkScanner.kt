package com.wifiguard.devicediscovery

import android.content.Context
import android.net.Network
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.os.Build
import com.wifiguard.core.identity.DeviceIdentityKey
import com.wifiguard.core.identity.MacAddressUtils
import com.wifiguard.core.model.ConnectionStatus
import com.wifiguard.core.model.DeviceTrustStatus
import com.wifiguard.core.model.DeviceType
import com.wifiguard.core.model.DiscoverySource
import com.wifiguard.core.model.EventCategory
import com.wifiguard.core.model.EventSeverity
import com.wifiguard.core.model.NetworkDevice
import com.wifiguard.core.util.AppDispatchers
import com.wifiguard.core.util.TimeProvider
import com.wifiguard.database.SettingKeys
import com.wifiguard.database.dao.DeviceDao
import com.wifiguard.database.dao.SecurityEventDao
import com.wifiguard.database.dao.SettingDao
import com.wifiguard.database.entity.SecurityEventEntity
import com.wifiguard.database.mapper.toDomain
import com.wifiguard.database.mapper.toEntity
import com.wifiguard.gateway.GatewayConnectionManager
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import java.io.File
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.HttpURLConnection
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL

data class ScanProgressState(
    val isScanning: Boolean = false,
    val lastScanEpochMs: Long? = null,
    val discoveredCount: Int = 0,
    val statusNote: String = "Ready to scan connected Wi-Fi subnet."
)

/**
 * Performs multi-method LAN discovery without fabricating device data:
 * 1. Local Android host + active default gateway
 * 2. Bounded IPv4 subnet reachability + TCP service port probes
 * 3. Android NsdManager mDNS/DNS-SD discovery
 * 4. SSDP multicast M-SEARCH discovery
 * 5. Best-effort /proc/net/arp neighbor lookup (respecting Android 10+ SELinux limits)
 * 6. Authenticated Gateway API device enrichment when supported
 */
class LocalNetworkScanner(
    private val context: Context,
    private val networkMonitor: NetworkEnvironmentMonitor,
    private val deviceDao: DeviceDao,
    private val securityEventDao: SecurityEventDao,
    private val settingDao: SettingDao,
    private val gatewayManager: GatewayConnectionManager,
    private val dispatchers: AppDispatchers,
    private val timeProvider: TimeProvider
) {
    private val _scanState = MutableStateFlow(ScanProgressState())
    val scanState: StateFlow<ScanProgressState> = _scanState.asStateFlow()

    suspend fun scanNow(): Result<List<NetworkDevice>> = withContext(dispatchers.io) {
        networkMonitor.refreshNow()
        val summary = networkMonitor.networkSummary.value
        val networkKey = summary.wifiNetworkKey
        if (!summary.isWifiConnected || summary.localIp == null || networkKey == null) {
            _scanState.value = ScanProgressState(
                isScanning = false,
                lastScanEpochMs = timeProvider.nowEpochMs(),
                discoveredCount = 0,
                statusNote = "Connect to a Wi-Fi network to scan local devices."
            )
            return@withContext Result.failure(IllegalStateException("Not connected to Wi-Fi"))
        }

        _scanState.value = _scanState.value.copy(
            isScanning = true,
            statusNote = "Scanning subnet, mDNS services, SSDP, and gateway..."
        )

        val now = timeProvider.nowEpochMs()
        val wifiNetwork = networkMonitor.getPhysicalWifiNetwork()
        val subnetSig = DeviceIdentityKey.subnetSignature(summary.gatewayIp, summary.subnetPrefixLength)
        val candidates = mutableListOf<RawHostCandidate>()

        // 1. Local Android device
        candidates += RawHostCandidate(
            ip = summary.localIp,
            mac = null,
            hostname = Build.MODEL?.takeIf { it.isNotBlank() } ?: "This Android Device",
            deviceType = DeviceType.PHONE,
            isLocalDevice = true,
            isGateway = false,
            sources = setOf(DiscoverySource.LOCAL_DEVICE),
            macNote = "Android OS restricts apps from reading the hardware Wi-Fi MAC."
        )

        // 2. Gateway host (with optional router reverse-DNS name)
        summary.gatewayIp?.let { gwIp ->
            val gwName = queryReverseDnsPtr(gwIp, gwIp, 53, wifiNetwork) ?: "Default Gateway"
            candidates += RawHostCandidate(
                ip = gwIp,
                mac = null,
                hostname = gwName,
                deviceType = DeviceType.ROUTER,
                isLocalDevice = false,
                isGateway = true,
                sources = setOf(DiscoverySource.GATEWAY_ROUTE)
            )
        }

        var vpnSweepFiltered = false
        val skipSubnetForUnboundVpn = summary.isExternalVpnActive && wifiNetwork == null

        // 3. Parallel mDNS, SSDP, subnet probe, and gateway API query
        coroutineScope {
            val mdnsDeferred = async { discoverMdnsHosts(timeoutMs = 1500L) }
            val ssdpDeferred = async { discoverSsdpHosts(timeoutMs = 1300L, wifiNetwork = wifiNetwork) }
            val subnetDeferred = async {
                if (skipSubnetForUnboundVpn) {
                    emptyList()
                } else {
                    probeSubnet(
                        localIp = summary.localIp!!,
                        gatewayIp = summary.gatewayIp,
                        wifiNetwork = wifiNetwork,
                        isVpnActive = summary.isExternalVpnActive
                    )
                }
            }
            val gatewayDeferred = async { gatewayManager.fetchDevices() }

            candidates += mdnsDeferred.await()
            candidates += ssdpDeferred.await()
            val subnetHosts = subnetDeferred.await()
            val namedSubnetHosts = subnetHosts.count { !it.hostname.isNullOrBlank() }
            if (HostProbeUtils.isLikelyVpnSweepFalsePositive(subnetHosts.size, namedSubnetHosts, summary.isExternalVpnActive)) {
                vpnSweepFiltered = true
            } else {
                candidates += subnetHosts
            }
            gatewayDeferred.await().forEach { gwDev ->
                candidates += RawHostCandidate(
                    ip = gwDev.ipAddress,
                    mac = gwDev.macAddress,
                    hostname = gwDev.hostname,
                    vendor = gwDev.vendor,
                    rxBytes = gwDev.rxBytes,
                    txBytes = gwDev.txBytes,
                    sources = setOf(gwDev.source)
                )
            }
        }

        // 4. Best-effort neighbor/ARP cache (blocked on Android 10+ by SELinux; never crashes)
        val arpMap = readBestEffortArpTable()

        // Merge candidates by IP first, then fallback by hostname/MAC
        val mergedByKey = linkedMapOf<String, RawHostCandidate>()
        for (cand in candidates) {
            val arpMac = cand.ip?.let { arpMap[it] }
            val resolvedMac = MacAddressUtils.normalize(cand.mac ?: arpMac)
            val mergeKey = cand.ip ?: resolvedMac ?: cand.hostname ?: continue
            val existing = mergedByKey[mergeKey]
            val enriched = cand.copy(
                mac = resolvedMac,
                vendor = cand.vendor ?: MacAddressUtils.lookupVendor(resolvedMac),
                sources = if (arpMac != null) cand.sources + DiscoverySource.NEIGHBOR_CACHE else cand.sources
            )
            if (existing == null) {
                mergedByKey[mergeKey] = enriched
            } else {
                mergedByKey[mergeKey] = existing.mergeWith(enriched)
            }
        }

        val existingEntities = deviceDao.getAllByNetworkKeyOnce(networkKey).associateBy { it.id }
        val existingByIp = existingEntities.values.filter { it.ipAddress != null }.associateBy { it.ipAddress!! }
        val autoClassifyPending = settingDao.getValue(SettingKeys.AUTO_CLASSIFY_PENDING)?.toBooleanStrictOrNull() ?: true

        val resolvedDevices = mutableListOf<NetworkDevice>()
        for (item in mergedByKey.values) {
            val mac = item.mac
            val isRandomized = mac != null && MacAddressUtils.isLocallyAdministeredOrRandomized(mac)
            val deterministicId = DeviceIdentityKey.build(
                macAddress = mac,
                ipAddress = item.ip,
                hostname = item.hostname,
                subnetSignature = networkKey,
                isLocalDevice = item.isLocalDevice,
                isGateway = item.isGateway
            )
            val previous = existingEntities[deterministicId]?.toDomain()
                ?: item.ip?.let { existingByIp[it]?.toDomain() }

            val defaultTrust = when {
                item.isLocalDevice || item.isGateway -> DeviceTrustStatus.TRUSTED
                autoClassifyPending -> DeviceTrustStatus.PENDING_APPROVAL
                else -> DeviceTrustStatus.UNKNOWN
            }

            val macNote = when {
                item.macNote != null -> item.macNote
                mac != null && isRandomized -> "Randomized/locally-administered MAC (privacy address)."
                mac == null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q ->
                    "MAC unavailable via local scan (Android 10+ restricts ARP table access; connect a gateway adapter for MACs)."
                mac == null -> "MAC address not resolved by local probes."
                else -> null
            }

            val displayName = item.hostname
                ?: previous?.displayName?.takeIf { it.isNotBlank() }
                ?: item.vendor?.let { "$it Device" }
                ?: if (item.isGateway) "Wi-Fi Gateway (${item.ip})" else item.ip ?: "LAN Device"

            val device = NetworkDevice(
                id = previous?.id ?: deterministicId,
                displayName = displayName,
                customName = previous?.customName,
                hostname = item.hostname ?: previous?.hostname,
                ipAddress = item.ip ?: previous?.ipAddress,
                macAddress = mac ?: previous?.macAddress,
                isMacRandomized = isRandomized || (previous?.isMacRandomized == true),
                macAvailabilityNote = macNote,
                vendor = item.vendor ?: previous?.vendor ?: MacAddressUtils.lookupVendor(mac),
                deviceType = if (item.deviceType != DeviceType.UNKNOWN) item.deviceType else (previous?.deviceType ?: inferDeviceType(item.hostname, item.vendor)),
                trustStatus = previous?.trustStatus ?: defaultTrust,
                whitelistCategory = previous?.whitelistCategory,
                blacklistReason = previous?.blacklistReason,
                connectionStatus = ConnectionStatus.ONLINE,
                firstSeenEpochMs = previous?.firstSeenEpochMs ?: now,
                lastSeenEpochMs = now,
                rxBytes = item.rxBytes ?: previous?.rxBytes,
                txBytes = item.txBytes ?: previous?.txBytes,
                isLocalDevice = item.isLocalDevice || (previous?.isLocalDevice == true),
                isGateway = item.isGateway || (previous?.isGateway == true),
                discoverySources = (previous?.discoverySources.orEmpty()) + item.sources,
                subnetSignature = subnetSig,
                wifiNetworkKey = networkKey,
                pausedUntilEpochMs = previous?.pausedUntilEpochMs
            )
            resolvedDevices += device

            if (previous == null && !device.isLocalDevice && !device.isGateway) {
                securityEventDao.insert(
                    SecurityEventEntity(
                        timestampEpochMs = now,
                        severity = EventSeverity.WARNING.name,
                        category = EventCategory.DISCOVERY.name,
                        title = "New device discovered: ${device.effectiveName}",
                        description = "IP ${device.ipAddress ?: "unknown"} joined via ${device.discoverySources.joinToString()}. Status: ${device.trustStatus.name}.",
                        relatedDeviceId = device.id
                    )
                )
            }
        }

        deviceDao.upsertAll(resolvedDevices.map { it.toEntity() })
        if (resolvedDevices.isNotEmpty()) {
            deviceDao.markOfflineExceptForNetwork(networkKey, resolvedDevices.map { it.id })
        }
        if (!skipSubnetForUnboundVpn && !vpnSweepFiltered) {
            deviceDao.pruneStaleUnverifiedForNetwork(networkKey, now - 24L * 60L * 60L * 1000L)
        }

        val scanNote = when {
            skipSubnetForUnboundVpn ->
                "External VPN active: skipped subnet sweep to prevent VPN false positives. Pause VPN or use Clear to remove stale entries."
            vpnSweepFiltered ->
                "External VPN intercepted LAN probes (${resolvedDevices.size} verified via mDNS/SSDP/gateway). Pause VPN or enable LAN bypass for full scan."
            else ->
                "Discovered ${resolvedDevices.size} active host(s) on ${summary.ssid ?: "current Wi-Fi"}."
        }

        _scanState.value = ScanProgressState(
            isScanning = false,
            lastScanEpochMs = now,
            discoveredCount = resolvedDevices.size,
            statusNote = scanNote
        )
        Result.success(resolvedDevices)
    }

    private suspend fun probeSubnet(
        localIp: String,
        gatewayIp: String?,
        wifiNetwork: Network?,
        isVpnActive: Boolean
    ): List<RawHostCandidate> =
        coroutineScope {
            val parts = localIp.split('.')
            if (parts.size != 4) return@coroutineScope emptyList()
            val prefix = "${parts[0]}.${parts[1]}.${parts[2]}"
            val semaphore = Semaphore(32)
            val ports = listOf(80, 443, 135, 139, 445, 5357, 22, 53, 8080)

            (1..254).map { hostOctet ->
                async {
                    val targetIp = "$prefix.$hostOctet"
                    if (targetIp == localIp || targetIp == gatewayIp) return@async null
                    semaphore.withPermit {
                        val reachable = runCatching {
                            if (isVpnActive) {
                                // Only use Network-bound sockets when an external VPN is running so probes don't hit the VPN TUN
                                ports.any { port -> isTcpPortReachableOrRefused(targetIp, port, 180, wifiNetwork) }
                            } else {
                                val addr = InetAddress.getByName(targetIp)
                                if (addr.isReachable(220)) {
                                    true
                                } else if (ports.any { port -> isTcpPortReachableOrRefused(targetIp, port, 180, wifiNetwork) }) {
                                    true
                                } else {
                                    pingHost(targetIp)
                                }
                            }
                        }.getOrDefault(false)

                        if (reachable) {
                            val netbiosName = queryNetBiosName(targetIp, wifiNetwork)
                            val routerPtrName = if (netbiosName == null && gatewayIp != null) {
                                queryReverseDnsPtr(targetIp, gatewayIp, 53, wifiNetwork)
                            } else {
                                null
                            }
                            val mdnsPtrName = if (netbiosName == null && routerPtrName == null) {
                                queryReverseDnsPtr(targetIp, "224.0.0.251", 5353, wifiNetwork)
                            } else {
                                null
                            }
                            val resolvedHost = netbiosName ?: routerPtrName ?: mdnsPtrName ?: runCatching {
                                InetAddress.getByName(targetIp).canonicalHostName
                                    .takeIf { it != targetIp && it.isNotBlank() }
                            }.getOrNull()
                            RawHostCandidate(
                                ip = targetIp,
                                hostname = resolvedHost,
                                deviceType = if (netbiosName != null) DeviceType.COMPUTER else DeviceType.UNKNOWN,
                                sources = setOf(DiscoverySource.SUBNET_PROBE)
                            )
                        } else {
                            null
                        }
                    }
                }
            }.awaitAll().filterNotNull()
        }

    private fun isTcpPortReachableOrRefused(
        ip: String,
        port: Int,
        timeoutMs: Int,
        wifiNetwork: Network?
    ): Boolean =
        try {
            Socket().use { socket ->
                wifiNetwork?.bindSocket(socket)
                socket.connect(InetSocketAddress(ip, port), timeoutMs)
                true
            }
        } catch (err: Exception) {
            HostProbeUtils.isHostAliveFromConnectException(err)
        }

    private fun pingHost(ip: String): Boolean =
        runCatching {
            val proc = ProcessBuilder("/system/bin/ping", "-c", "1", "-W", "1", ip)
                .redirectErrorStream(true)
                .start()
            proc.waitFor() == 0
        }.getOrDefault(false)

    private fun queryNetBiosName(ip: String, wifiNetwork: Network?): String? =
        runCatching {
            DatagramSocket().use { socket ->
                wifiNetwork?.bindSocket(socket)
                socket.soTimeout = 250
                val payload = HostProbeUtils.buildNetBiosNameQueryPacket()
                socket.send(DatagramPacket(payload, payload.size, InetAddress.getByName(ip), 137))
                val buf = ByteArray(1024)
                val packet = DatagramPacket(buf, buf.size)
                socket.receive(packet)
                HostProbeUtils.parseNetBiosNameResponse(packet.data, packet.length)
            }
        }.getOrNull()

    private fun queryReverseDnsPtr(
        targetIp: String,
        dnsServerIp: String,
        port: Int,
        wifiNetwork: Network?
    ): String? =
        runCatching {
            val query = HostProbeUtils.buildReverseDnsPtrQuery(targetIp) ?: return@runCatching null
            DatagramSocket().use { socket ->
                wifiNetwork?.bindSocket(socket)
                socket.soTimeout = 280
                socket.send(DatagramPacket(query, query.size, InetAddress.getByName(dnsServerIp), port))
                val buf = ByteArray(1024)
                val packet = DatagramPacket(buf, buf.size)
                socket.receive(packet)
                HostProbeUtils.parseReverseDnsPtrResponse(packet.data, packet.length)
            }
        }.getOrNull()

    private suspend fun discoverMdnsHosts(timeoutMs: Long): List<RawHostCandidate> {
        val nsdManager = context.applicationContext.getSystemService(Context.NSD_SERVICE) as? NsdManager
            ?: return emptyList()
        val found = java.util.Collections.synchronizedList(mutableListOf<RawHostCandidate>())
        val serviceTypes = listOf(
            "_http._tcp.",
            "_googlecast._tcp.",
            "_airplay._tcp.",
            "_companion-link._tcp.",
            "_workstation._tcp.",
            "_hap._tcp.",
            "_raop._tcp.",
            "_spotify-connect._tcp.",
            "_ipp._tcp.",
            "_smb._tcp."
        )
        val listeners = mutableListOf<NsdManager.DiscoveryListener>()

        for (type in serviceTypes) {
            val listener = object : NsdManager.DiscoveryListener {
                override fun onDiscoveryStarted(regType: String?) {}
                override fun onServiceFound(serviceInfo: NsdServiceInfo) {
                    runCatching {
                        nsdManager.resolveService(serviceInfo, object : NsdManager.ResolveListener {
                            override fun onResolveFailed(info: NsdServiceInfo?, errorCode: Int) {}
                            override fun onServiceResolved(resolved: NsdServiceInfo) {
                                @Suppress("DEPRECATION")
                                val hostAddr = resolved.host as? Inet4Address ?: return
                                val ip = hostAddr.hostAddress ?: return
                                found += RawHostCandidate(
                                    ip = ip,
                                    hostname = resolved.serviceName,
                                    deviceType = inferMdnsDeviceType(type),
                                    sources = setOf(DiscoverySource.MDNS)
                                )
                            }
                        })
                    }
                }
                override fun onServiceLost(serviceInfo: NsdServiceInfo?) {}
                override fun onDiscoveryStopped(serviceType: String?) {}
                override fun onStartDiscoveryFailed(serviceType: String?, errorCode: Int) {}
                override fun onStopDiscoveryFailed(serviceType: String?, errorCode: Int) {}
            }
            val started = runCatching {
                nsdManager.discoverServices(type, NsdManager.PROTOCOL_DNS_SD, listener)
                true
            }.getOrDefault(false)
            if (started) listeners += listener
        }

        delay(timeoutMs)
        listeners.forEach { runCatching { nsdManager.stopServiceDiscovery(it) } }
        return found.toList()
    }

    private fun discoverSsdpHosts(timeoutMs: Long, wifiNetwork: Network?): List<RawHostCandidate> {
        val results = mutableListOf<RawHostCandidate>()
        runCatching {
            DatagramSocket().use { socket ->
                wifiNetwork?.bindSocket(socket)
                socket.soTimeout = 450
                val payload = (
                    "M-SEARCH * HTTP/1.1\r\n" +
                        "HOST: 239.255.255.250:1900\r\n" +
                        "MAN: \"ssdp:discover\"\r\n" +
                        "MX: 1\r\n" +
                        "ST: ssdp:all\r\n\r\n"
                    ).toByteArray(Charsets.UTF_8)
                socket.send(DatagramPacket(payload, payload.size, InetAddress.getByName("239.255.255.250"), 1900))
                val deadline = System.currentTimeMillis() + timeoutMs
                val buf = ByteArray(2048)
                while (System.currentTimeMillis() < deadline) {
                    val packet = DatagramPacket(buf, buf.size)
                    try {
                        socket.receive(packet)
                        val ip = (packet.address as? Inet4Address)?.hostAddress ?: continue
                        val text = String(packet.data, 0, packet.length, Charsets.UTF_8)
                        val locationUrl = text.lineSequence()
                            .firstOrNull { it.startsWith("LOCATION:", ignoreCase = true) }
                            ?.substringAfter(":")?.trim()
                        val server = text.lineSequence()
                            .firstOrNull { it.startsWith("SERVER:", ignoreCase = true) }
                            ?.substringAfter(":")?.trim()

                        val xmlText = locationUrl?.let { fetchLanDescriptorXml(it) }
                        val friendlyName = xmlText?.let { HostProbeUtils.extractXmlTagValue(it, "friendlyName") }
                        val manufacturer = xmlText?.let { HostProbeUtils.extractXmlTagValue(it, "manufacturer") }
                        val modelName = xmlText?.let { HostProbeUtils.extractXmlTagValue(it, "modelName") }

                        val resolvedName = friendlyName ?: modelName ?: server?.substringBefore('/')?.trim()
                        results += RawHostCandidate(
                            ip = ip,
                            hostname = resolvedName,
                            vendor = manufacturer,
                            deviceType = inferDeviceType(resolvedName, manufacturer),
                            sources = setOf(DiscoverySource.SSDP)
                        )
                    } catch (_: Exception) {
                        break
                    }
                }
            }
        }
        return results
    }

    private fun fetchLanDescriptorXml(locationUrl: String): String? =
        runCatching {
            val conn = (URL(locationUrl).openConnection() as HttpURLConnection).apply {
                connectTimeout = 600
                readTimeout = 600
                requestMethod = "GET"
            }
            try {
                if (conn.responseCode in 200..299) {
                    conn.inputStream.bufferedReader().use { it.readText() }
                } else {
                    null
                }
            } finally {
                conn.disconnect()
            }
        }.getOrNull()

    private fun readBestEffortArpTable(): Map<String, String> {
        val map = mutableMapOf<String, String>()
        runCatching {
            val file = File("/proc/net/arp")
            if (!file.canRead()) return@runCatching
            file.readLines().drop(1).forEach { line ->
                val cols = line.trim().split(Regex("\\s+"))
                if (cols.size >= 4) {
                    val ip = cols[0]
                    val mac = MacAddressUtils.normalize(cols[3])
                    if (mac != null) map[ip] = mac
                }
            }
        }
        return map
    }

    private fun inferMdnsDeviceType(serviceType: String): DeviceType = when {
        serviceType.contains("googlecast") || serviceType.contains("airplay") || serviceType.contains("raop") -> DeviceType.SMART_TV
        serviceType.contains("ipp") -> DeviceType.PRINTER
        serviceType.contains("smb") || serviceType.contains("workstation") -> DeviceType.COMPUTER
        serviceType.contains("hap") || serviceType.contains("spotify") -> DeviceType.IOT
        else -> DeviceType.UNKNOWN
    }

    private fun inferDeviceType(hostname: String?, vendor: String?): DeviceType {
        val hay = "${hostname.orEmpty()} ${vendor.orEmpty()}".lowercase()
        return when {
            hay.contains("router") || hay.contains("gateway") || hay.contains("ubiquiti") -> DeviceType.ROUTER
            hay.contains("iphone") || hay.contains("pixel") || hay.contains("galaxy") -> DeviceType.PHONE
            hay.contains("ipad") || hay.contains("tablet") -> DeviceType.TABLET
            hay.contains("macbook") || hay.contains("desktop") || hay.contains("laptop") || hay.contains("synology") -> DeviceType.COMPUTER
            hay.contains("tv") || hay.contains("chromecast") || hay.contains("roku") -> DeviceType.SMART_TV
            hay.contains("printer") || hay.contains("epson") || hay.contains("canon") -> DeviceType.PRINTER
            hay.contains("espressif") || hay.contains("nest") || hay.contains("philips") -> DeviceType.IOT
            else -> DeviceType.UNKNOWN
        }
    }

    private data class RawHostCandidate(
        val ip: String? = null,
        val mac: String? = null,
        val hostname: String? = null,
        val vendor: String? = null,
        val deviceType: DeviceType = DeviceType.UNKNOWN,
        val isLocalDevice: Boolean = false,
        val isGateway: Boolean = false,
        val rxBytes: Long? = null,
        val txBytes: Long? = null,
        val sources: Set<DiscoverySource> = emptySet(),
        val macNote: String? = null
    ) {
        fun mergeWith(other: RawHostCandidate): RawHostCandidate = RawHostCandidate(
            ip = ip ?: other.ip,
            mac = mac ?: other.mac,
            hostname = hostname ?: other.hostname,
            vendor = vendor ?: other.vendor,
            deviceType = if (deviceType != DeviceType.UNKNOWN) deviceType else other.deviceType,
            isLocalDevice = isLocalDevice || other.isLocalDevice,
            isGateway = isGateway || other.isGateway,
            rxBytes = rxBytes ?: other.rxBytes,
            txBytes = txBytes ?: other.txBytes,
            sources = sources + other.sources,
            macNote = macNote ?: other.macNote
        )
    }
}
