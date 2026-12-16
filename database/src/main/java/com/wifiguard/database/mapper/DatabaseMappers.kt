package com.wifiguard.database.mapper

import com.wifiguard.core.model.BlacklistReason
import com.wifiguard.core.model.BlockedDomain
import com.wifiguard.core.model.ConnectionStatus
import com.wifiguard.core.model.DeviceTrustStatus
import com.wifiguard.core.model.DeviceType
import com.wifiguard.core.model.DiscoverySource
import com.wifiguard.core.model.DomainCategory
import com.wifiguard.core.model.DomainFilterAction
import com.wifiguard.core.model.DomainFilterLog
import com.wifiguard.core.model.EnforcementScope
import com.wifiguard.core.model.EventCategory
import com.wifiguard.core.model.EventSeverity
import com.wifiguard.core.model.FirewallAction
import com.wifiguard.core.model.FirewallRule
import com.wifiguard.core.model.NetworkDevice
import com.wifiguard.core.model.RuleEnforcementState
import com.wifiguard.core.model.SecurityEvent
import com.wifiguard.core.model.TrafficDataSource
import com.wifiguard.core.model.TrafficSample
import com.wifiguard.core.model.WhitelistCategory
import com.wifiguard.database.entity.BlockedDomainEntity
import com.wifiguard.database.entity.DeviceEntity
import com.wifiguard.database.entity.DomainFilterLogEntity
import com.wifiguard.database.entity.FirewallRuleEntity
import com.wifiguard.database.entity.SecurityEventEntity
import com.wifiguard.database.entity.TrafficSampleEntity

fun DeviceEntity.toDomain(): NetworkDevice = NetworkDevice(
    id = id,
    displayName = displayName,
    customName = customName,
    hostname = hostname,
    ipAddress = ipAddress,
    macAddress = macAddress,
    isMacRandomized = isMacRandomized,
    macAvailabilityNote = macAvailabilityNote,
    vendor = vendor,
    deviceType = enumValueOrDefault(deviceType, DeviceType.UNKNOWN),
    trustStatus = enumValueOrDefault(trustStatus, DeviceTrustStatus.UNKNOWN),
    whitelistCategory = whitelistCategory?.let { enumValueOrNull<WhitelistCategory>(it) },
    blacklistReason = blacklistReason?.let { enumValueOrNull<BlacklistReason>(it) },
    connectionStatus = enumValueOrDefault(connectionStatus, ConnectionStatus.OFFLINE),
    firstSeenEpochMs = firstSeenEpochMs,
    lastSeenEpochMs = lastSeenEpochMs,
    rxBytes = rxBytes,
    txBytes = txBytes,
    isLocalDevice = isLocalDevice,
    isGateway = isGateway,
    discoverySources = discoverySourcesCsv
        .split(',')
        .mapNotNull { token -> enumValueOrNull<DiscoverySource>(token.trim()) }
        .toSet(),
    subnetSignature = subnetSignature,
    wifiNetworkKey = wifiNetworkKey,
    pausedUntilEpochMs = pausedUntilEpochMs
)

fun NetworkDevice.toEntity(): DeviceEntity = DeviceEntity(
    id = id,
    displayName = displayName,
    customName = customName,
    hostname = hostname,
    ipAddress = ipAddress,
    macAddress = macAddress,
    isMacRandomized = isMacRandomized,
    macAvailabilityNote = macAvailabilityNote,
    vendor = vendor,
    deviceType = deviceType.name,
    trustStatus = trustStatus.name,
    whitelistCategory = whitelistCategory?.name,
    blacklistReason = blacklistReason?.name,
    connectionStatus = connectionStatus.name,
    firstSeenEpochMs = firstSeenEpochMs,
    lastSeenEpochMs = lastSeenEpochMs,
    rxBytes = rxBytes,
    txBytes = txBytes,
    isLocalDevice = isLocalDevice,
    isGateway = isGateway,
    discoverySourcesCsv = discoverySources.joinToString(",") { it.name },
    subnetSignature = subnetSignature,
    wifiNetworkKey = wifiNetworkKey,
    pausedUntilEpochMs = pausedUntilEpochMs
)

fun FirewallRuleEntity.toDomain(): FirewallRule = FirewallRule(
    id = id,
    deviceId = deviceId,
    deviceName = deviceName,
    targetMac = targetMac,
    targetIp = targetIp,
    action = enumValueOrDefault(action, FirewallAction.BLOCK),
    scope = enumValueOrDefault(scope, EnforcementScope.LOCAL_RECORD_ONLY),
    state = enumValueOrDefault(state, RuleEnforcementState.LOCAL_ONLY),
    statusDetail = statusDetail,
    createdAtEpochMs = createdAtEpochMs,
    updatedAtEpochMs = updatedAtEpochMs
)

fun FirewallRule.toEntity(): FirewallRuleEntity = FirewallRuleEntity(
    id = id,
    deviceId = deviceId,
    deviceName = deviceName,
    targetMac = targetMac,
    targetIp = targetIp,
    action = action.name,
    scope = scope.name,
    state = state.name,
    statusDetail = statusDetail,
    createdAtEpochMs = createdAtEpochMs,
    updatedAtEpochMs = updatedAtEpochMs
)

fun BlockedDomainEntity.toDomain(): BlockedDomain = BlockedDomain(
    id = id,
    domain = domain,
    category = enumValueOrDefault(category, DomainCategory.CUSTOM),
    listName = listName,
    isEnabled = isEnabled,
    createdAtEpochMs = createdAtEpochMs
)

fun BlockedDomain.toEntity(): BlockedDomainEntity = BlockedDomainEntity(
    id = id,
    domain = domain,
    category = category.name,
    listName = listName,
    isEnabled = isEnabled,
    createdAtEpochMs = createdAtEpochMs
)

fun DomainFilterLogEntity.toDomain(): DomainFilterLog = DomainFilterLog(
    id = id,
    domain = domain,
    action = enumValueOrDefault(action, DomainFilterAction.ALLOWED_FORWARDED),
    scope = enumValueOrDefault(scope, EnforcementScope.LOCAL_DEVICE_VPN),
    queryType = queryType,
    timestampEpochMs = timestampEpochMs
)

fun TrafficSampleEntity.toDomain(): TrafficSample = TrafficSample(
    id = id,
    timestampEpochMs = timestampEpochMs,
    inboundBytesPerSec = inboundBytesPerSec,
    outboundBytesPerSec = outboundBytesPerSec,
    totalInboundBytes = totalInboundBytes,
    totalOutboundBytes = totalOutboundBytes,
    source = enumValueOrDefault(source, TrafficDataSource.LOCAL_ANDROID_STATS)
)

fun TrafficSample.toEntity(): TrafficSampleEntity = TrafficSampleEntity(
    id = id,
    timestampEpochMs = timestampEpochMs,
    inboundBytesPerSec = inboundBytesPerSec,
    outboundBytesPerSec = outboundBytesPerSec,
    totalInboundBytes = totalInboundBytes,
    totalOutboundBytes = totalOutboundBytes,
    source = source.name
)

fun SecurityEventEntity.toDomain(): SecurityEvent = SecurityEvent(
    id = id,
    timestampEpochMs = timestampEpochMs,
    severity = enumValueOrDefault(severity, EventSeverity.INFO),
    category = enumValueOrDefault(category, EventCategory.DISCOVERY),
    title = title,
    description = description,
    relatedDeviceId = relatedDeviceId
)

fun SecurityEvent.toEntity(): SecurityEventEntity = SecurityEventEntity(
    id = id,
    timestampEpochMs = timestampEpochMs,
    severity = severity.name,
    category = category.name,
    title = title,
    description = description,
    relatedDeviceId = relatedDeviceId
)

private inline fun <reified T : Enum<T>> enumValueOrDefault(name: String, default: T): T =
    enumValues<T>().firstOrNull { it.name == name } ?: default

private inline fun <reified T : Enum<T>> enumValueOrNull(name: String): T? =
    enumValues<T>().firstOrNull { it.name == name }
