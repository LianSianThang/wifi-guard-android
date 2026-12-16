package com.wifiguard.database.dao

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import com.wifiguard.database.entity.BlockedDomainEntity
import com.wifiguard.database.entity.DeviceEntity
import com.wifiguard.database.entity.DomainFilterLogEntity
import com.wifiguard.database.entity.FirewallRuleEntity
import com.wifiguard.database.entity.GatewayProfileEntity
import com.wifiguard.database.entity.SecurityEventEntity
import com.wifiguard.database.entity.SettingEntity
import com.wifiguard.database.entity.TrafficSampleEntity
import kotlinx.coroutines.flow.Flow

@Dao
interface DeviceDao {
    @Query("SELECT * FROM devices ORDER BY isGateway DESC, isLocalDevice DESC, connectionStatus ASC, lastSeenEpochMs DESC")
    fun observeAll(): Flow<List<DeviceEntity>>

    @Query("SELECT * FROM devices WHERE wifiNetworkKey = :networkKey ORDER BY isGateway DESC, isLocalDevice DESC, connectionStatus ASC, lastSeenEpochMs DESC")
    fun observeByNetworkKey(networkKey: String): Flow<List<DeviceEntity>>

    @Query("SELECT * FROM devices WHERE id = :id LIMIT 1")
    fun observeById(id: String): Flow<DeviceEntity?>

    @Query("SELECT * FROM devices WHERE id = :id LIMIT 1")
    suspend fun getById(id: String): DeviceEntity?

    @Query("SELECT * FROM devices")
    suspend fun getAllOnce(): List<DeviceEntity>

    @Query("SELECT * FROM devices WHERE wifiNetworkKey = :networkKey")
    suspend fun getAllByNetworkKeyOnce(networkKey: String): List<DeviceEntity>

    @Query("SELECT * FROM devices WHERE trustStatus = :status ORDER BY lastSeenEpochMs DESC")
    fun observeByTrustStatus(status: String): Flow<List<DeviceEntity>>

    @Query("SELECT * FROM devices WHERE wifiNetworkKey = :networkKey AND trustStatus = :status ORDER BY lastSeenEpochMs DESC")
    fun observeByNetworkAndTrustStatus(networkKey: String, status: String): Flow<List<DeviceEntity>>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertAll(devices: List<DeviceEntity>)

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(device: DeviceEntity)

    @Query("UPDATE devices SET customName = :customName WHERE id = :id")
    suspend fun updateCustomName(id: String, customName: String?)

    @Query("UPDATE devices SET trustStatus = :trustStatus, whitelistCategory = :whitelistCategory, blacklistReason = :blacklistReason WHERE id = :id")
    suspend fun updateTrustStatus(
        id: String,
        trustStatus: String,
        whitelistCategory: String?,
        blacklistReason: String?
    )

    @Query("UPDATE devices SET connectionStatus = :status WHERE id NOT IN (:activeIds) AND connectionStatus = 'ONLINE'")
    suspend fun markOfflineExcept(activeIds: List<String>, status: String = "OFFLINE")

    @Query("UPDATE devices SET connectionStatus = :status WHERE wifiNetworkKey = :networkKey AND id NOT IN (:activeIds) AND connectionStatus = 'ONLINE'")
    suspend fun markOfflineExceptForNetwork(networkKey: String, activeIds: List<String>, status: String = "OFFLINE")

    @Query("UPDATE devices SET pausedUntilEpochMs = :pausedUntilEpochMs WHERE id = :id")
    suspend fun updatePauseUntil(id: String, pausedUntilEpochMs: Long?)

    @Query("SELECT * FROM devices WHERE pausedUntilEpochMs IS NOT NULL AND pausedUntilEpochMs <= :nowMs")
    suspend fun getExpiredPausedDevices(nowMs: Long): List<DeviceEntity>

    @Query("DELETE FROM devices WHERE isLocalDevice = 0 AND isGateway = 0 AND trustStatus != 'TRUSTED' AND trustStatus != 'BLACKLISTED'")
    suspend fun clearUnverifiedDevices(): Int

    @Query("DELETE FROM devices WHERE wifiNetworkKey = :networkKey AND isLocalDevice = 0 AND isGateway = 0 AND trustStatus != 'TRUSTED' AND trustStatus != 'BLACKLISTED'")
    suspend fun clearUnverifiedDevicesForNetwork(networkKey: String): Int

    @Query("DELETE FROM devices WHERE wifiNetworkKey = :networkKey AND isLocalDevice = 0 AND isGateway = 0 AND connectionStatus != 'ONLINE' AND trustStatus != 'TRUSTED' AND trustStatus != 'BLACKLISTED' AND customName IS NULL AND lastSeenEpochMs < :olderThanEpochMs")
    suspend fun pruneStaleUnverifiedForNetwork(networkKey: String, olderThanEpochMs: Long): Int
}

@Dao
interface FirewallRuleDao {
    @Query("SELECT * FROM firewall_rules ORDER BY updatedAtEpochMs DESC")
    fun observeAll(): Flow<List<FirewallRuleEntity>>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(rule: FirewallRuleEntity)

    @Query("DELETE FROM firewall_rules WHERE id = :id")
    suspend fun deleteById(id: String)

    @Query("DELETE FROM firewall_rules WHERE deviceId = :deviceId")
    suspend fun deleteByDeviceId(deviceId: String)
}

@Dao
interface BlockedDomainDao {
    @Query("SELECT * FROM blocked_domains ORDER BY createdAtEpochMs DESC")
    fun observeAll(): Flow<List<BlockedDomainEntity>>

    @Query("SELECT * FROM blocked_domains WHERE isEnabled = 1")
    suspend fun getEnabledOnce(): List<BlockedDomainEntity>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(domain: BlockedDomainEntity)

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertAll(domains: List<BlockedDomainEntity>)

    @Query("UPDATE blocked_domains SET isEnabled = :enabled WHERE id = :id")
    suspend fun setEnabled(id: String, enabled: Boolean)

    @Query("DELETE FROM blocked_domains WHERE id = :id")
    suspend fun deleteById(id: String)

    @Query("DELETE FROM blocked_domains")
    suspend fun clearAll()
}

@Dao
interface DomainFilterLogDao {
    @Query("SELECT * FROM domain_filter_logs ORDER BY timestampEpochMs DESC LIMIT :limit")
    fun observeRecent(limit: Int = 200): Flow<List<DomainFilterLogEntity>>

    @Query("SELECT COUNT(*) FROM domain_filter_logs WHERE action != 'ALLOWED_FORWARDED' AND timestampEpochMs >= :sinceMs")
    fun observeBlockedCountSince(sinceMs: Long): Flow<Int>

    @Insert
    suspend fun insert(log: DomainFilterLogEntity)

    @Query("DELETE FROM domain_filter_logs WHERE timestampEpochMs < :olderThanMs")
    suspend fun pruneOlderThan(olderThanMs: Long)

    @Query("DELETE FROM domain_filter_logs")
    suspend fun clearAll()
}

@Dao
interface TrafficSampleDao {
    @Query("SELECT * FROM traffic_samples WHERE timestampEpochMs >= :sinceMs ORDER BY timestampEpochMs ASC")
    fun observeSince(sinceMs: Long): Flow<List<TrafficSampleEntity>>

    @Query("SELECT * FROM traffic_samples ORDER BY timestampEpochMs DESC LIMIT 1")
    fun observeLatest(): Flow<TrafficSampleEntity?>

    @Insert
    suspend fun insert(sample: TrafficSampleEntity)

    @Query("DELETE FROM traffic_samples WHERE timestampEpochMs < :olderThanMs")
    suspend fun pruneOlderThan(olderThanMs: Long)
}

@Dao
interface SecurityEventDao {
    @Query("SELECT * FROM security_events ORDER BY timestampEpochMs DESC LIMIT :limit")
    fun observeRecent(limit: Int = 100): Flow<List<SecurityEventEntity>>

    @Insert
    suspend fun insert(event: SecurityEventEntity)

    @Query("DELETE FROM security_events")
    suspend fun clearAll()
}

@Dao
interface GatewayProfileDao {
    @Query("SELECT * FROM gateway_profiles ORDER BY isActive DESC, name ASC")
    fun observeAll(): Flow<List<GatewayProfileEntity>>

    @Query("SELECT * FROM gateway_profiles WHERE isActive = 1 LIMIT 1")
    fun observeActive(): Flow<GatewayProfileEntity?>

    @Query("SELECT * FROM gateway_profiles WHERE isActive = 1 LIMIT 1")
    suspend fun getActiveOnce(): GatewayProfileEntity?

    @Query("UPDATE gateway_profiles SET isActive = 0")
    suspend fun deactivateAll()

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(profile: GatewayProfileEntity)

    @Query("DELETE FROM gateway_profiles WHERE id = :id")
    suspend fun deleteById(id: String)
}

@Dao
interface SettingDao {
    @Query("SELECT * FROM app_settings")
    fun observeAll(): Flow<List<SettingEntity>>

    @Query("SELECT value FROM app_settings WHERE `key` = :key LIMIT 1")
    fun observeValue(key: String): Flow<String?>

    @Query("SELECT value FROM app_settings WHERE `key` = :key LIMIT 1")
    suspend fun getValue(key: String): String?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun put(setting: SettingEntity)
}
