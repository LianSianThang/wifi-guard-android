package com.wifiguard.devicemanagement

import com.wifiguard.core.model.BlacklistReason
import com.wifiguard.core.model.FirewallOperationResult
import com.wifiguard.core.model.NetworkDevice
import com.wifiguard.core.model.NetworkSummary
import com.wifiguard.core.model.WhitelistCategory
import com.wifiguard.database.dao.DeviceDao
import com.wifiguard.database.mapper.toDomain
import com.wifiguard.devicediscovery.LocalNetworkScanner
import com.wifiguard.devicediscovery.ScanProgressState
import com.wifiguard.firewall.FirewallEngine
import com.wifiguard.gateway.ActiveGatewayState
import com.wifiguard.gateway.GatewayConnectionManager
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.flatMapLatest
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.flow.map

class DeviceRepository(
    private val deviceDao: DeviceDao,
    private val scanner: LocalNetworkScanner,
    private val firewallEngine: FirewallEngine,
    private val gatewayManager: GatewayConnectionManager,
    private val networkSummaryFlow: StateFlow<NetworkSummary>
) {
    val scanState: StateFlow<ScanProgressState> = scanner.scanState
    val gatewayState: StateFlow<ActiveGatewayState> = gatewayManager.state
    val networkSummary: StateFlow<NetworkSummary> = networkSummaryFlow

    @OptIn(ExperimentalCoroutinesApi::class)
    fun observeDevices(): Flow<List<NetworkDevice>> =
        networkSummaryFlow
            .map { it.wifiNetworkKey }
            .distinctUntilChanged()
            .flatMapLatest { key ->
                if (key == null) {
                    flowOf(emptyList())
                } else {
                    deviceDao.observeByNetworkKey(key).map { rows -> rows.map { it.toDomain() } }
                }
            }

    fun observeDevice(deviceId: String): Flow<NetworkDevice?> =
        deviceDao.observeById(deviceId).map { it?.toDomain() }

    suspend fun scanNetwork(): Result<List<NetworkDevice>> = scanner.scanNow()

    suspend fun renameDevice(deviceId: String, newName: String?) {
        val cleaned = newName?.trim()?.takeIf { it.isNotEmpty() }
        deviceDao.updateCustomName(deviceId, cleaned)
    }

    suspend fun addToWhitelist(deviceId: String, category: WhitelistCategory): FirewallOperationResult =
        firewallEngine.approveToWhitelist(deviceId, category)

    suspend fun removeFromTrusted(deviceId: String): FirewallOperationResult =
        firewallEngine.removeFromWhitelist(deviceId)

    suspend fun addToBlacklist(deviceId: String, reason: BlacklistReason): FirewallOperationResult =
        firewallEngine.blacklistDevice(deviceId, reason)

    suspend fun removeFromBlacklist(deviceId: String): FirewallOperationResult =
        firewallEngine.removeFromBlacklist(deviceId)

    suspend fun disconnectDevice(device: NetworkDevice): FirewallOperationResult =
        firewallEngine.disconnectDevice(device)

    suspend fun pauseDevice(deviceId: String, durationMinutes: Int?): FirewallOperationResult =
        firewallEngine.pauseDevice(deviceId, durationMinutes)

    suspend fun resumeDevice(deviceId: String): FirewallOperationResult =
        firewallEngine.resumeDevice(deviceId)

    suspend fun clearUnverifiedDevices(): Int =
        networkSummaryFlow.value.wifiNetworkKey?.let {
            deviceDao.clearUnverifiedDevicesForNetwork(it)
        } ?: deviceDao.clearUnverifiedDevices()
}
