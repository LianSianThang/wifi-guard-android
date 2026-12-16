package com.wifiguard.whitelist

import com.wifiguard.core.model.DeviceTrustStatus
import com.wifiguard.core.model.NetworkDevice
import com.wifiguard.core.model.WhitelistCategory
import com.wifiguard.database.dao.DeviceDao
import com.wifiguard.database.mapper.toDomain
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map

class WhitelistRepository(
    private val deviceDao: DeviceDao
) {
    fun observeWhitelistedDevices(): Flow<List<NetworkDevice>> =
        deviceDao.observeByTrustStatus(DeviceTrustStatus.TRUSTED.name)
            .map { list -> list.map { it.toDomain() } }

    fun observeWhitelistedDevicesForNetwork(networkKey: String): Flow<List<NetworkDevice>> =
        deviceDao.observeByNetworkAndTrustStatus(networkKey, DeviceTrustStatus.TRUSTED.name)
            .map { list -> list.map { it.toDomain() } }

    fun observePendingApprovalDevices(): Flow<List<NetworkDevice>> =
        deviceDao.observeByTrustStatus(DeviceTrustStatus.PENDING_APPROVAL.name)
            .map { list -> list.map { it.toDomain() } }

    fun observePendingApprovalDevicesForNetwork(networkKey: String): Flow<List<NetworkDevice>> =
        deviceDao.observeByNetworkAndTrustStatus(networkKey, DeviceTrustStatus.PENDING_APPROVAL.name)
            .map { list -> list.map { it.toDomain() } }

    suspend fun approveDevice(deviceId: String, category: WhitelistCategory) {
        deviceDao.updateTrustStatus(
            id = deviceId,
            trustStatus = DeviceTrustStatus.TRUSTED.name,
            whitelistCategory = category.name,
            blacklistReason = null
        )
    }

    suspend fun removeFromWhitelist(deviceId: String) {
        deviceDao.updateTrustStatus(
            id = deviceId,
            trustStatus = DeviceTrustStatus.UNKNOWN.name,
            whitelistCategory = null,
            blacklistReason = null
        )
    }
}
