package com.wifiguard.domainfilter

import com.wifiguard.core.model.BlockedDomain
import com.wifiguard.core.model.DomainCategory
import com.wifiguard.core.model.DomainFilterLog
import com.wifiguard.core.model.DomainFilterScope
import com.wifiguard.core.model.FamilyDnsPreset
import com.wifiguard.core.model.GatewayCapability
import com.wifiguard.core.model.GatewayDnsQueryEntry
import com.wifiguard.core.model.OperationStatus
import com.wifiguard.core.util.AppDispatchers
import com.wifiguard.core.util.TimeProvider
import com.wifiguard.core.validation.InputValidators
import com.wifiguard.database.SettingKeys
import com.wifiguard.database.dao.BlockedDomainDao
import com.wifiguard.database.dao.DomainFilterLogDao
import com.wifiguard.database.dao.SettingDao
import com.wifiguard.database.entity.SettingEntity
import com.wifiguard.database.mapper.toDomain
import com.wifiguard.database.mapper.toEntity
import com.wifiguard.gateway.GatewayConnectionManager
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.withContext
import java.util.UUID

class DomainFilterRepository(
    private val blockedDomainDao: BlockedDomainDao,
    private val logDao: DomainFilterLogDao,
    private val settingDao: SettingDao,
    private val gatewayManager: GatewayConnectionManager,
    private val dispatchers: AppDispatchers,
    private val timeProvider: TimeProvider
) {
    fun observeDomains(): Flow<List<BlockedDomain>> =
        blockedDomainDao.observeAll().map { rows -> rows.map { it.toDomain() } }

    fun observeLogs(limit: Int = 200): Flow<List<DomainFilterLog>> =
        logDao.observeRecent(limit).map { rows -> rows.map { it.toDomain() } }

    fun observeUpstreamDns(): Flow<String> =
        settingDao.observeValue(SettingKeys.UPSTREAM_DNS).map { it?.takeIf { s -> s.isNotBlank() } ?: "1.1.1.1" }

    fun observeCategoryShieldStates(): Flow<Map<DomainCategory, Boolean>> =
        observeDomains().map { list ->
            CategoryBlockPresets.shieldCategories().associateWith { cat ->
                list.any { it.category == cat && it.isEnabled }
            }
        }

    fun observeActiveScope(): Flow<DomainFilterScope> =
        combine(
            LocalDnsVpnService.vpnState,
            gatewayManager.state
        ) { vpnState, gwState ->
            val localOn = vpnState == LocalVpnState.ACTIVE
            val gwDnsSupported = gwState.capabilityMatrix.isSupported(GatewayCapability.DNS_FILTERING)
            when {
                localOn && gwDnsSupported -> DomainFilterScope.HYBRID_LOCAL_AND_GATEWAY
                localOn -> DomainFilterScope.LOCAL_DEVICE_ONLY
                gwDnsSupported -> DomainFilterScope.GATEWAY_NETWORK_WIDE
                else -> DomainFilterScope.INACTIVE
            }
        }

    suspend fun addDomain(
        rawDomain: String,
        category: DomainCategory,
        listName: String
    ): Result<BlockedDomain> = withContext(dispatchers.io) {
        val normalized = InputValidators.normalizeDomain(rawDomain)
            ?: return@withContext Result.failure(IllegalArgumentException("Enter a valid domain name (e.g., tracker.example.com)."))
        val entity = BlockedDomain(
            id = "dom_${UUID.nameUUIDFromBytes(normalized.toByteArray())}",
            domain = normalized,
            category = category,
            listName = listName.ifBlank { "Custom" },
            isEnabled = true,
            createdAtEpochMs = timeProvider.nowEpochMs()
        )
        blockedDomainDao.upsert(entity.toEntity())
        Result.success(entity)
    }

    suspend fun setDomainEnabled(id: String, enabled: Boolean) = withContext(dispatchers.io) {
        blockedDomainDao.setEnabled(id, enabled)
    }

    suspend fun deleteDomain(id: String) = withContext(dispatchers.io) {
        blockedDomainDao.deleteById(id)
    }

    suspend fun setCategoryShield(
        category: DomainCategory,
        enabled: Boolean
    ): Pair<OperationStatus, String> = withContext(dispatchers.io) {
        val now = timeProvider.nowEpochMs()
        val presetDomains = CategoryBlockPresets.domainsFor(category)
        if (enabled) {
            val entities = presetDomains.mapNotNull { raw ->
                val norm = InputValidators.normalizeDomain(raw) ?: return@mapNotNull null
                BlockedDomain(
                    id = "dom_${UUID.nameUUIDFromBytes(norm.toByteArray())}",
                    domain = norm,
                    category = category,
                    listName = "${category.label} Shield",
                    isEnabled = true,
                    createdAtEpochMs = now
                ).toEntity()
            }
            if (entities.isNotEmpty()) {
                blockedDomainDao.upsertAll(entities)
            }
            if (category == DomainCategory.ADULT) {
                settingDao.put(SettingEntity(SettingKeys.UPSTREAM_DNS, FamilyDnsPreset.CLOUDFLARE_FAMILY.dnsIp))
            }
        } else {
            presetDomains.forEach { raw ->
                val norm = InputValidators.normalizeDomain(raw) ?: return@forEach
                val id = "dom_${UUID.nameUUIDFromBytes(norm.toByteArray())}"
                blockedDomainDao.setEnabled(id, false)
            }
        }

        val gwDomains = blockedDomainDao.getEnabledOnce().map { it.toDomain() }
        val syncOutcome = gatewayManager.syncBlockedDomains(gwDomains)
        val adultOutcome = if (category == DomainCategory.ADULT) {
            gatewayManager.setWholeNetworkAdultFilter(enabled)
        } else {
            null
        }

        val message = when {
            adultOutcome != null && adultOutcome.appliedAtGateway -> adultOutcome.message
            syncOutcome.appliedAtGateway -> "${category.label} Shield ${if (enabled) "enabled" else "paused"} and synced to gateway."
            enabled -> "${category.label} Shield enabled for Local VPN (${presetDomains.size} starter domains${if (category == DomainCategory.ADULT) " + 1.1.1.3 Family DNS" else ""}). Link a compatible gateway in Settings for whole-Wi-Fi blocking."
            else -> "${category.label} Shield disabled."
        }
        val status = if (adultOutcome?.appliedAtGateway == true || syncOutcome.appliedAtGateway) {
            OperationStatus.SUCCEEDED
        } else {
            syncOutcome.status
        }
        status to message
    }

    suspend fun applyFamilyDnsPreset(preset: FamilyDnsPreset): Pair<OperationStatus, String> =
        withContext(dispatchers.io) {
            settingDao.put(SettingEntity(SettingKeys.UPSTREAM_DNS, preset.dnsIp))
            val outcome = gatewayManager.setWholeNetworkAdultFilter(preset.blocksAdultContent)
            val msg = if (outcome.appliedAtGateway) {
                "Applied ${preset.label} (${preset.dnsIp}) to gateway and Local VPN."
            } else {
                "Local VPN upstream DNS set to ${preset.label} (${preset.dnsIp}). Connect a compatible gateway to enforce network-wide."
            }
            outcome.status to msg
        }

    suspend fun importDomains(
        rawContent: String,
        category: DomainCategory,
        listName: String
    ): Int = withContext(dispatchers.io) {
        val parsed = DomainListSerializer.importFromText(
            content = rawContent,
            defaultCategory = category,
            defaultListName = listName,
            nowEpochMs = timeProvider.nowEpochMs()
        )
        if (parsed.isNotEmpty()) {
            blockedDomainDao.upsertAll(parsed.map { it.toEntity() })
        }
        parsed.size
    }

    suspend fun exportDomains(asHosts: Boolean): String = withContext(dispatchers.io) {
        val enabledOnly = blockedDomainDao.getEnabledOnce().map { it.toDomain() }
        if (asHosts) {
            DomainListSerializer.exportAsHosts(enabledOnly)
        } else {
            DomainListSerializer.exportAsJson(enabledOnly)
        }
    }

    suspend fun syncToGateway(): Pair<OperationStatus, String> = withContext(dispatchers.io) {
        val domains = blockedDomainDao.getEnabledOnce().map { it.toDomain() }
        val outcome = gatewayManager.syncBlockedDomains(domains)
        outcome.status to outcome.message
    }

    suspend fun fetchGatewayDnsQueries(limit: Int = 100): List<GatewayDnsQueryEntry> =
        gatewayManager.fetchDnsQueryLog(limit)

    suspend fun clearLogs() = withContext(dispatchers.io) {
        logDao.clearAll()
    }
}
