package com.wifiguard.blacklist

import com.wifiguard.core.model.BlacklistReason
import com.wifiguard.core.model.DeviceTrustStatus
import com.wifiguard.core.model.NetworkDevice
import com.wifiguard.database.dao.DeviceDao
import com.wifiguard.database.mapper.toDomain
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map

class BlacklistRepository(
    private val deviceDao: DeviceDao
) {
    fun observeBlacklistedDevices(): Flow<List<NetworkDevice>> =
        deviceDao.observeByTrustStatus(DeviceTrustStatus.BLACKLISTED.name)
            .map { list -> list.map { it.toDomain() } }

    fun observeBlacklistedDevicesForNetwork(networkKey: String): Flow<List<NetworkDevice>> =
        deviceDao.observeByNetworkAndTrustStatus(networkKey, DeviceTrustStatus.BLACKLISTED.name)
            .map { list -> list.map { it.toDomain() } }

    suspend fun blacklistDevice(deviceId: String, reason: BlacklistReason) {
        deviceDao.updateTrustStatus(
            id = deviceId,
            trustStatus = DeviceTrustStatus.BLACKLISTED.name,
            whitelistCategory = null,
            blacklistReason = reason.name
        )
    }

    suspend fun removeFromBlacklist(deviceId: String) {
        deviceDao.updateTrustStatus(
            id = deviceId,
            trustStatus = DeviceTrustStatus.UNKNOWN.name,
            whitelistCategory = null,
            blacklistReason = null
        )
    }
}
