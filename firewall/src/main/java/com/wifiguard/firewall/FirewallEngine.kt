package com.wifiguard.firewall

import com.wifiguard.blacklist.BlacklistRepository
import com.wifiguard.core.model.BlacklistReason
import com.wifiguard.core.model.EnforcementScope
import com.wifiguard.core.model.EventCategory
import com.wifiguard.core.model.EventSeverity
import com.wifiguard.core.model.FirewallAction
import com.wifiguard.core.model.FirewallOperationResult
import com.wifiguard.core.model.FirewallRule
import com.wifiguard.core.model.NetworkDevice
import com.wifiguard.core.model.OperationStatus
import com.wifiguard.core.model.RuleEnforcementState
import com.wifiguard.core.model.WhitelistCategory
import com.wifiguard.core.util.AppDispatchers
import com.wifiguard.core.util.TimeProvider
import com.wifiguard.database.SettingKeys
import com.wifiguard.database.dao.DeviceDao
import com.wifiguard.database.dao.FirewallRuleDao
import com.wifiguard.database.dao.SecurityEventDao
import com.wifiguard.database.dao.SettingDao
import com.wifiguard.database.entity.SecurityEventEntity
import com.wifiguard.database.entity.SettingEntity
import com.wifiguard.database.mapper.toDomain
import com.wifiguard.database.mapper.toEntity
import com.wifiguard.gateway.GatewayConnectionManager
import com.wifiguard.whitelist.WhitelistRepository
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.withContext

/**
 * Coordinates Whitelist, Blacklist, Default-Deny policy, and Disconnect operations,
 * persisting pending/applied/failed/local-only firewall rule state transparently.
 */
class FirewallEngine(
    private val deviceDao: DeviceDao,
    private val firewallRuleDao: FirewallRuleDao,
    private val securityEventDao: SecurityEventDao,
    private val settingDao: SettingDao,
    private val whitelistRepository: WhitelistRepository,
    private val blacklistRepository: BlacklistRepository,
    private val gatewayManager: GatewayConnectionManager,
    private val dispatchers: AppDispatchers,
    private val timeProvider: TimeProvider
) {
    fun observeRules(): Flow<List<FirewallRule>> =
        firewallRuleDao.observeAll().map { rows -> rows.map { it.toDomain() } }

    fun observeDefaultDenyEnabled(): Flow<Boolean> =
        settingDao.observeValue(SettingKeys.DEFAULT_DENY_ENABLED).map { it?.toBooleanStrictOrNull() ?: false }

    suspend fun approveToWhitelist(
        deviceId: String,
        category: WhitelistCategory
    ): FirewallOperationResult = withContext(dispatchers.io) {
        val device = deviceDao.getById(deviceId)?.toDomain()
            ?: return@withContext FirewallOperationResult(
                OperationStatus.FAILED,
                EnforcementScope.LOCAL_RECORD_ONLY,
                "Device record not found."
            )

        whitelistRepository.approveDevice(deviceId, category)
        val now = timeProvider.nowEpochMs()
        val ruleId = "rule_$deviceId"
        firewallRuleDao.upsert(
            FirewallRule(
                id = ruleId,
                deviceId = deviceId,
                deviceName = device.effectiveName,
                targetMac = device.macAddress,
                targetIp = device.ipAddress,
                action = FirewallAction.ALLOW,
                scope = EnforcementScope.LOCAL_RECORD_ONLY,
                state = RuleEnforcementState.PENDING,
                statusDetail = "Updating whitelist rule...",
                createdAtEpochMs = now,
                updatedAtEpochMs = now
            ).toEntity()
        )

        val outcome = gatewayManager.applyAccessRule(FirewallAction.ALLOW, device)
        val finalRule = FirewallPolicyEvaluator.buildRule(
            ruleId = ruleId,
            deviceId = deviceId,
            deviceName = device.effectiveName,
            targetMac = device.macAddress,
            targetIp = device.ipAddress,
            action = FirewallAction.ALLOW,
            outcome = outcome,
            nowMs = timeProvider.nowEpochMs()
        )
        firewallRuleDao.upsert(finalRule.toEntity())
        recordAuditEvent(
            severity = EventSeverity.INFO,
            title = "Whitelisted ${device.effectiveName} (${category.name})",
            description = finalRule.statusDetail,
            deviceId = deviceId
        )
        FirewallOperationResult(outcome.status, finalRule.scope, outcome.message, finalRule)
    }

    suspend fun removeFromWhitelist(deviceId: String): FirewallOperationResult = withContext(dispatchers.io) {
        val device = deviceDao.getById(deviceId)?.toDomain()
        whitelistRepository.removeFromWhitelist(deviceId)
        val existingRuleId = "rule_$deviceId"
        val existing = firewallRuleDao.observeAll()
        val tempRule = FirewallRule(
            id = existingRuleId,
            deviceId = deviceId,
            deviceName = device?.effectiveName ?: deviceId,
            targetMac = device?.macAddress,
            targetIp = device?.ipAddress,
            action = FirewallAction.ALLOW,
            scope = EnforcementScope.LOCAL_RECORD_ONLY,
            state = RuleEnforcementState.LOCAL_ONLY,
            statusDetail = "Removing",
            createdAtEpochMs = 0L,
            updatedAtEpochMs = 0L
        )
        val outcome = gatewayManager.removeAccessRule(tempRule)
        firewallRuleDao.deleteByDeviceId(deviceId)
        recordAuditEvent(
            severity = EventSeverity.INFO,
            title = "Removed ${device?.effectiveName ?: deviceId} from trusted list",
            description = outcome.message,
            deviceId = deviceId
        )
        FirewallOperationResult(
            status = outcome.status,
            scope = if (outcome.appliedAtGateway) EnforcementScope.GATEWAY_ENFORCED else EnforcementScope.LOCAL_RECORD_ONLY,
            message = outcome.message
        )
    }

    suspend fun blacklistDevice(
        deviceId: String,
        reason: BlacklistReason
    ): FirewallOperationResult = withContext(dispatchers.io) {
        val device = deviceDao.getById(deviceId)?.toDomain()
            ?: return@withContext FirewallOperationResult(
                OperationStatus.FAILED,
                EnforcementScope.LOCAL_RECORD_ONLY,
                "Device record not found."
            )
        if (device.isLocalDevice || device.isGateway) {
            return@withContext FirewallOperationResult(
                OperationStatus.FAILED,
                EnforcementScope.LOCAL_RECORD_ONLY,
                "Refusing to blacklist this Android device or the active default gateway."
            )
        }

        blacklistRepository.blacklistDevice(deviceId, reason)
        val now = timeProvider.nowEpochMs()
        val ruleId = "rule_$deviceId"
        firewallRuleDao.upsert(
            FirewallRule(
                id = ruleId,
                deviceId = deviceId,
                deviceName = device.effectiveName,
                targetMac = device.macAddress,
                targetIp = device.ipAddress,
                action = FirewallAction.BLOCK,
                scope = EnforcementScope.LOCAL_RECORD_ONLY,
                state = RuleEnforcementState.PENDING,
                statusDetail = "Submitting block rule...",
                createdAtEpochMs = now,
                updatedAtEpochMs = now
            ).toEntity()
        )

        val outcome = gatewayManager.applyAccessRule(FirewallAction.BLOCK, device)
        val finalRule = FirewallPolicyEvaluator.buildRule(
            ruleId = ruleId,
            deviceId = deviceId,
            deviceName = device.effectiveName,
            targetMac = device.macAddress,
            targetIp = device.ipAddress,
            action = FirewallAction.BLOCK,
            outcome = outcome,
            nowMs = timeProvider.nowEpochMs()
        )
        firewallRuleDao.upsert(finalRule.toEntity())
        recordAuditEvent(
            severity = if (finalRule.state == RuleEnforcementState.FAILED) EventSeverity.CRITICAL else EventSeverity.WARNING,
            title = "Blacklisted ${device.effectiveName} (${reason.name})",
            description = finalRule.statusDetail,
            deviceId = deviceId
        )
        FirewallOperationResult(outcome.status, finalRule.scope, outcome.message, finalRule)
    }

    suspend fun removeFromBlacklist(deviceId: String): FirewallOperationResult = withContext(dispatchers.io) {
        val device = deviceDao.getById(deviceId)?.toDomain()
        blacklistRepository.removeFromBlacklist(deviceId)
        val tempRule = FirewallRule(
            id = "rule_$deviceId",
            deviceId = deviceId,
            deviceName = device?.effectiveName ?: deviceId,
            targetMac = device?.macAddress,
            targetIp = device?.ipAddress,
            action = FirewallAction.BLOCK,
            scope = EnforcementScope.LOCAL_RECORD_ONLY,
            state = RuleEnforcementState.LOCAL_ONLY,
            statusDetail = "Removing",
            createdAtEpochMs = 0L,
            updatedAtEpochMs = 0L
        )
        val outcome = gatewayManager.removeAccessRule(tempRule)
        firewallRuleDao.deleteByDeviceId(deviceId)
        recordAuditEvent(
            severity = EventSeverity.INFO,
            title = "Removed ${device?.effectiveName ?: deviceId} from blacklist",
            description = outcome.message,
            deviceId = deviceId
        )
        FirewallOperationResult(
            status = outcome.status,
            scope = if (outcome.appliedAtGateway) EnforcementScope.GATEWAY_ENFORCED else EnforcementScope.LOCAL_RECORD_ONLY,
            message = outcome.message
        )
    }

    suspend fun disconnectDevice(device: NetworkDevice): FirewallOperationResult = withContext(dispatchers.io) {
        if (device.isLocalDevice || device.isGateway) {
            return@withContext FirewallOperationResult(
                OperationStatus.FAILED,
                EnforcementScope.LOCAL_RECORD_ONLY,
                "Cannot disconnect the local Android controller or default gateway."
            )
        }
        val outcome = gatewayManager.disconnectDevice(device)
        val scope = if (outcome.appliedAtGateway) {
            EnforcementScope.GATEWAY_ENFORCED
        } else {
            EnforcementScope.LOCAL_RECORD_ONLY
        }
        recordAuditEvent(
            severity = if (outcome.status == OperationStatus.SUCCEEDED) EventSeverity.WARNING else EventSeverity.INFO,
            title = "Disconnect request: ${device.effectiveName}",
            description = outcome.message,
            deviceId = device.id
        )
        FirewallOperationResult(outcome.status, scope, outcome.message)
    }

    suspend fun setDefaultDenyEnabled(enabled: Boolean): FirewallOperationResult = withContext(dispatchers.io) {
        settingDao.put(SettingEntity(SettingKeys.DEFAULT_DENY_ENABLED, enabled.toString()))
        val matrix = gatewayManager.state.value.capabilityMatrix
        val canEnforce = FirewallPolicyEvaluator.canEnforceAction(matrix, FirewallAction.DEFAULT_DENY_POLICY)
        val message = when {
            enabled && canEnforce ->
                "Default-deny policy enabled. Approved whitelist devices remain permitted on ${matrix.providerName}."
            enabled && !canEnforce ->
                "Default-deny policy recorded locally only. Active gateway (${matrix.providerName}) does not support router-wide whitelist enforcement."
            else ->
                "Default-deny policy disabled."
        }
        recordAuditEvent(
            severity = if (enabled) EventSeverity.WARNING else EventSeverity.INFO,
            title = if (enabled) "Default-deny policy enabled" else "Default-deny policy disabled",
            description = message,
            deviceId = null
        )
        FirewallOperationResult(
            status = if (!enabled || canEnforce) OperationStatus.SUCCEEDED else OperationStatus.UNSUPPORTED,
            scope = if (canEnforce) EnforcementScope.GATEWAY_ENFORCED else EnforcementScope.LOCAL_RECORD_ONLY,
            message = message
        )
    }

    suspend fun pauseDevice(deviceId: String, durationMinutes: Int?): FirewallOperationResult =
        withContext(dispatchers.io) {
            val device = deviceDao.getById(deviceId)?.toDomain()
                ?: return@withContext FirewallOperationResult(
                    OperationStatus.FAILED,
                    EnforcementScope.LOCAL_RECORD_ONLY,
                    "Device record not found."
                )
            if (device.isLocalDevice || device.isGateway) {
                return@withContext FirewallOperationResult(
                    OperationStatus.FAILED,
                    EnforcementScope.LOCAL_RECORD_ONLY,
                    "Cannot pause this Android controller or the active default gateway."
                )
            }
            val now = timeProvider.nowEpochMs()
            val pausedUntil = if (durationMinutes == null) {
                Long.MAX_VALUE
            } else {
                now + (durationMinutes.coerceAtLeast(1) * 60_000L)
            }
            deviceDao.updatePauseUntil(deviceId, pausedUntil)

            val ruleId = "rule_$deviceId"
            val outcome = gatewayManager.setDevicePaused(device, paused = true)
            val finalRule = FirewallPolicyEvaluator.buildRule(
                ruleId = ruleId,
                deviceId = deviceId,
                deviceName = device.effectiveName,
                targetMac = device.macAddress,
                targetIp = device.ipAddress,
                action = FirewallAction.BLOCK,
                outcome = outcome,
                nowMs = timeProvider.nowEpochMs()
            )
            firewallRuleDao.upsert(finalRule.toEntity())
            val durationLabel = if (durationMinutes == null) "until resumed" else "for ${durationMinutes}m"
            recordAuditEvent(
                severity = EventSeverity.WARNING,
                title = "Paused ${device.effectiveName} ($durationLabel)",
                description = finalRule.statusDetail,
                deviceId = deviceId
            )
            FirewallOperationResult(outcome.status, finalRule.scope, outcome.message, finalRule)
        }

    suspend fun resumeDevice(deviceId: String): FirewallOperationResult =
        withContext(dispatchers.io) {
            val device = deviceDao.getById(deviceId)?.toDomain()
                ?: return@withContext FirewallOperationResult(
                    OperationStatus.FAILED,
                    EnforcementScope.LOCAL_RECORD_ONLY,
                    "Device record not found."
                )
            deviceDao.updatePauseUntil(deviceId, null)
            val outcome = gatewayManager.setDevicePaused(device, paused = false)
            firewallRuleDao.deleteByDeviceId(deviceId)
            recordAuditEvent(
                severity = EventSeverity.INFO,
                title = "Resumed ${device.effectiveName}",
                description = outcome.message,
                deviceId = deviceId
            )
            FirewallOperationResult(
                status = outcome.status,
                scope = if (outcome.appliedAtGateway) EnforcementScope.GATEWAY_ENFORCED else EnforcementScope.LOCAL_RECORD_ONLY,
                message = outcome.message
            )
        }

    suspend fun resumeAllPausedDevices(): Int = withContext(dispatchers.io) {
        val now = timeProvider.nowEpochMs()
        val paused = deviceDao.getAllOnce()
            .map { it.toDomain() }
            .filter { it.isPausedAt(now) }
        paused.forEach { resumeDevice(it.id) }
        paused.size
    }

    suspend fun checkAndResumeExpiredPauses() = withContext(dispatchers.io) {
        val now = timeProvider.nowEpochMs()
        val expired = deviceDao.getExpiredPausedDevices(now)
        expired.forEach { entity ->
            resumeDevice(entity.id)
        }
    }

    private suspend fun recordAuditEvent(
        severity: EventSeverity,
        title: String,
        description: String,
        deviceId: String?
    ) {
        securityEventDao.insert(
            SecurityEventEntity(
                timestampEpochMs = timeProvider.nowEpochMs(),
                severity = severity.name,
                category = EventCategory.FIREWALL.name,
                title = title,
                description = description,
                relatedDeviceId = deviceId
            )
        )
    }
}
