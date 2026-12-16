package com.wifiguard.database.entity

import androidx.room.Entity
import androidx.room.Index
import androidx.room.PrimaryKey

@Entity(
    tableName = "devices",
    indices = [
        Index(value = ["ipAddress"]),
        Index(value = ["macAddress"]),
        Index(value = ["trustStatus"]),
        Index(value = ["wifiNetworkKey"])
    ]
)
data class DeviceEntity(
    @PrimaryKey val id: String,
    val displayName: String,
    val customName: String?,
    val hostname: String?,
    val ipAddress: String?,
    val macAddress: String?,
    val isMacRandomized: Boolean,
    val macAvailabilityNote: String?,
    val vendor: String?,
    val deviceType: String,
    val trustStatus: String,
    val whitelistCategory: String?,
    val blacklistReason: String?,
    val connectionStatus: String,
    val firstSeenEpochMs: Long,
    val lastSeenEpochMs: Long,
    val rxBytes: Long?,
    val txBytes: Long?,
    val isLocalDevice: Boolean,
    val isGateway: Boolean,
    val discoverySourcesCsv: String,
    val subnetSignature: String?,
    val wifiNetworkKey: String? = null,
    val pausedUntilEpochMs: Long? = null
)

@Entity(
    tableName = "firewall_rules",
    indices = [Index(value = ["deviceId"])]
)
data class FirewallRuleEntity(
    @PrimaryKey val id: String,
    val deviceId: String,
    val deviceName: String,
    val targetMac: String?,
    val targetIp: String?,
    val action: String,
    val scope: String,
    val state: String,
    val statusDetail: String,
    val createdAtEpochMs: Long,
    val updatedAtEpochMs: Long
)

@Entity(
    tableName = "blocked_domains",
    indices = [Index(value = ["domain"], unique = true), Index(value = ["category"])]
)
data class BlockedDomainEntity(
    @PrimaryKey val id: String,
    val domain: String,
    val category: String,
    val listName: String,
    val isEnabled: Boolean,
    val createdAtEpochMs: Long
)

@Entity(
    tableName = "domain_filter_logs",
    indices = [Index(value = ["timestampEpochMs"])]
)
data class DomainFilterLogEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0L,
    val domain: String,
    val action: String,
    val scope: String,
    val queryType: String,
    val timestampEpochMs: Long
)

@Entity(
    tableName = "traffic_samples",
    indices = [Index(value = ["timestampEpochMs"])]
)
data class TrafficSampleEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0L,
    val timestampEpochMs: Long,
    val inboundBytesPerSec: Long,
    val outboundBytesPerSec: Long,
    val totalInboundBytes: Long,
    val totalOutboundBytes: Long,
    val source: String
)

@Entity(
    tableName = "security_events",
    indices = [Index(value = ["timestampEpochMs"])]
)
data class SecurityEventEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0L,
    val timestampEpochMs: Long,
    val severity: String,
    val category: String,
    val title: String,
    val description: String,
    val relatedDeviceId: String?
)

@Entity(tableName = "gateway_profiles")
data class GatewayProfileEntity(
    @PrimaryKey val id: String,
    val providerId: String,
    val name: String,
    val host: String,
    val port: Int,
    val useTls: Boolean,
    val basePath: String?,
    val username: String?,
    val credentialKey: String,
    val isActive: Boolean,
    val lastConnectedEpochMs: Long?
)

@Entity(tableName = "app_settings")
data class SettingEntity(
    @PrimaryKey val key: String,
    val value: String
)
