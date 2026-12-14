package com.wifiguard.gateway

import com.wifiguard.core.model.BlockedDomain
import com.wifiguard.core.model.EventCategory
import com.wifiguard.core.model.EventSeverity
import com.wifiguard.core.model.FirewallAction
import com.wifiguard.core.model.FirewallRule
import com.wifiguard.core.model.GatewayCapability
import com.wifiguard.core.model.GatewayCapabilityMatrix
import com.wifiguard.core.model.GatewayDnsQueryEntry
import com.wifiguard.core.model.NetworkDevice
import com.wifiguard.core.model.OperationStatus
import com.wifiguard.core.util.AppDispatchers
import com.wifiguard.core.util.TimeProvider
import com.wifiguard.database.dao.GatewayProfileDao
import com.wifiguard.database.dao.SecurityEventDao
import com.wifiguard.database.entity.GatewayProfileEntity
import com.wifiguard.database.entity.SecurityEventEntity
import com.wifiguard.security.RedactingLogger
import com.wifiguard.security.SecretVault
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.withContext

enum class GatewayConnectionState {
    LOCAL_ONLY,
    CONNECTING,
    CONNECTED,
    ERROR
}

enum class GatewayProbeState {
    IDLE,
    PROBING,
    COMPATIBLE_DETECTED,
    NO_COMPATIBLE_API
}

data class ActiveGatewayState(
    val connectionState: GatewayConnectionState = GatewayConnectionState.LOCAL_ONLY,
    val activeProviderId: String = LocalOnlyConstants.PROVIDER_ID,
    val activeProviderName: String = LocalOnlyConstants.PROVIDER_NAME,
    val activeProfile: GatewayConfig? = null,
    val capabilityMatrix: GatewayCapabilityMatrix = GatewayCapabilityMatrix.unsupportedAll(
        providerId = LocalOnlyConstants.PROVIDER_ID,
        providerName = LocalOnlyConstants.PROVIDER_NAME,
        gatewayIp = null,
        reason = LocalOnlyConstants.DEFAULT_REASON,
        detectedAtEpochMs = 0L
    ),
    val probeState: GatewayProbeState = GatewayProbeState.IDLE,
    val detectedCompatibleProviders: List<GatewayProbeResult> = emptyList(),
    val detectedGatewayIp: String? = null,
    val lastSyncedEpochMs: Long? = null,
    val statusMessage: String = "Operating in local Android mode (no external gateway connected)."
)

object LocalOnlyConstants {
    const val PROVIDER_ID = "local_only"
    const val PROVIDER_NAME = "Local Android Mode (No Gateway Connected)"
    const val DEFAULT_REASON = "No compatible gateway management session is connected."
}

/**
 * Central orchestrator for manufacturer-independent gateway providers.
 * Maintains the active GatewaySession, capability matrix, encrypted credentials,
 * and automatic capability probing across registered providers.
 */
class GatewayConnectionManager(
    private val providers: List<GatewayProvider>,
    private val secretVault: SecretVault,
    private val gatewayProfileDao: GatewayProfileDao,
    private val securityEventDao: SecurityEventDao,
    private val dispatchers: AppDispatchers,
    private val timeProvider: TimeProvider
) {
    private val _state = MutableStateFlow(ActiveGatewayState())
    val state: StateFlow<ActiveGatewayState> = _state.asStateFlow()

    private var activeSession: GatewaySession? = null

    @Volatile
    private var lastAutoProbedIp: String? = null

    fun registeredProviders(): List<GatewayProvider> = providers

    fun observeProfiles(): Flow<List<GatewayConfig>> =
        gatewayProfileDao.observeAll().map { entities ->
            entities.map { entity ->
                GatewayConfig(
                    profileId = entity.id,
                    providerId = entity.providerId,
                    name = entity.name,
                    host = entity.host,
                    port = entity.port,
                    useTls = entity.useTls,
                    basePath = entity.basePath,
                    username = entity.username
                )
            }
        }

    suspend fun restoreActiveProfile() = withContext(dispatchers.io) {
        val active = gatewayProfileDao.getActiveOnce() ?: run {
            switchToLocalOnly(null)
            return@withContext
        }
        val config = GatewayConfig(
            profileId = active.id,
            providerId = active.providerId,
            name = active.name,
            host = active.host,
            port = active.port,
            useTls = active.useTls,
            basePath = active.basePath,
            username = active.username
        )
        val secret = secretVault.getSecret(active.credentialKey)
        connect(config, GatewayCredentials(username = active.username, secret = secret), persistProfile = false)
    }

    suspend fun autoProbeGatewayIfNeeded(gatewayIp: String) {
        if (gatewayIp.isBlank()) return
        _state.value = _state.value.copy(detectedGatewayIp = gatewayIp)
        if (_state.value.connectionState == GatewayConnectionState.CONNECTED || lastAutoProbedIp == gatewayIp) {
            return
        }
        lastAutoProbedIp = gatewayIp
        probeAll(gatewayIp)
    }

    suspend fun probeAll(gatewayIp: String): List<GatewayProbeResult> = withContext(dispatchers.io) {
        _state.value = _state.value.copy(
            probeState = GatewayProbeState.PROBING,
            detectedGatewayIp = gatewayIp
        )
        val results = coroutineScope {
            providers
                .filter { it.providerId != LocalOnlyConstants.PROVIDER_ID }
                .map { provider ->
                    async {
                        runCatching { provider.probe(gatewayIp) }
                            .getOrElse { err ->
                                GatewayProbeResult(
                                    providerId = provider.providerId,
                                    providerName = provider.displayName,
                                    protocolFamily = provider.protocolFamily,
                                    reachable = false,
                                    requiresAuth = provider.requiresCredentials,
                                    summary = err.message ?: "Probe failed",
                                    suggestedPort = provider.defaultPort,
                                    suggestedUseTls = provider.defaultUseTls
                                )
                            }
                    }
                }
                .awaitAll()
        }
        val compatible = results.filter { it.reachable }
        _state.value = _state.value.copy(
            probeState = if (compatible.isNotEmpty()) {
                GatewayProbeState.COMPATIBLE_DETECTED
            } else {
                GatewayProbeState.NO_COMPATIBLE_API
            },
            detectedCompatibleProviders = compatible,
            detectedGatewayIp = gatewayIp
        )
        results
    }

    suspend fun connect(
        config: GatewayConfig,
        credentials: GatewayCredentials,
        persistProfile: Boolean = true
    ): Result<GatewaySession> = withContext(dispatchers.io) {
        val provider = providers.firstOrNull { it.providerId == config.providerId }
            ?: return@withContext Result.failure(IllegalArgumentException("Unknown provider: ${config.providerId}"))

        if (provider.providerId == LocalOnlyConstants.PROVIDER_ID) {
            if (persistProfile) {
                gatewayProfileDao.deactivateAll()
            }
            switchToLocalOnly(config.host.takeIf { it.isNotBlank() })
            val localSession = provider.connectAndInspect(config, credentials).getOrThrow()
            activeSession = localSession
            return@withContext Result.success(localSession)
        }

        _state.value = _state.value.copy(
            connectionState = GatewayConnectionState.CONNECTING,
            activeProviderId = provider.providerId,
            activeProviderName = provider.displayName,
            activeProfile = config,
            statusMessage = "Connecting to ${config.host}:${config.port} via ${provider.protocolFamily}..."
        )

        val credKey = "gw_cred_${config.profileId}"
        if (persistProfile) {
            if (!credentials.secret.isNullOrEmpty()) {
                secretVault.putSecret(credKey, credentials.secret)
            }
            gatewayProfileDao.deactivateAll()
            gatewayProfileDao.upsert(
                GatewayProfileEntity(
                    id = config.profileId,
                    providerId = config.providerId,
                    name = config.name,
                    host = config.host,
                    port = config.port,
                    useTls = config.useTls,
                    basePath = config.basePath,
                    username = config.username,
                    credentialKey = credKey,
                    isActive = true,
                    lastConnectedEpochMs = timeProvider.nowEpochMs()
                )
            )
        }

        val result = provider.connectAndInspect(config, credentials)
        result.fold(
            onSuccess = { session ->
                activeSession = session
                val now = timeProvider.nowEpochMs()
                _state.value = ActiveGatewayState(
                    connectionState = GatewayConnectionState.CONNECTED,
                    activeProviderId = provider.providerId,
                    activeProviderName = provider.displayName,
                    activeProfile = config,
                    capabilityMatrix = session.capabilityMatrix,
                    lastSyncedEpochMs = now,
                    statusMessage = "Connected via ${provider.displayName} (${config.host}:${config.port})."
                )
                securityEventDao.insert(
                    SecurityEventEntity(
                        timestampEpochMs = now,
                        severity = EventSeverity.INFO.name,
                        category = EventCategory.GATEWAY.name,
                        title = "Gateway connected (${provider.displayName})",
                        description = "Active adapter inspected ${config.host}:${config.port}.",
                        relatedDeviceId = null
                    )
                )
            },
            onFailure = { error ->
                RedactingLogger.w(TAG, "Gateway connection failed for ${provider.providerId}: ${error.message}")
                activeSession = null
                val now = timeProvider.nowEpochMs()
                _state.value = ActiveGatewayState(
                    connectionState = GatewayConnectionState.ERROR,
                    activeProviderId = provider.providerId,
                    activeProviderName = provider.displayName,
                    activeProfile = config,
                    capabilityMatrix = GatewayCapabilityMatrix.unsupportedAll(
                        providerId = provider.providerId,
                        providerName = provider.displayName,
                        gatewayIp = config.host,
                        reason = error.message ?: "Connection failed",
                        detectedAtEpochMs = now
                    ),
                    lastSyncedEpochMs = null,
                    statusMessage = "Connection failed: ${error.message ?: "Unable to reach gateway"}"
                )
            }
        )
        result
    }

    suspend fun switchToLocalOnly(gatewayIp: String?) = withContext(dispatchers.io) {
        gatewayProfileDao.deactivateAll()
        val now = timeProvider.nowEpochMs()
        val localProvider = providers.firstOrNull { it.providerId == LocalOnlyConstants.PROVIDER_ID }
        val matrix = localProvider?.connectAndInspect(
            GatewayConfig(
                profileId = "local",
                providerId = LocalOnlyConstants.PROVIDER_ID,
                name = LocalOnlyConstants.PROVIDER_NAME,
                host = gatewayIp ?: "",
                port = 0,
                useTls = false
            ),
            GatewayCredentials()
        )?.getOrNull()?.capabilityMatrix ?: GatewayCapabilityMatrix.unsupportedAll(
            providerId = LocalOnlyConstants.PROVIDER_ID,
            providerName = LocalOnlyConstants.PROVIDER_NAME,
            gatewayIp = gatewayIp,
            reason = LocalOnlyConstants.DEFAULT_REASON,
            detectedAtEpochMs = now
        )
        activeSession = null
        _state.value = ActiveGatewayState(
            connectionState = GatewayConnectionState.LOCAL_ONLY,
            activeProviderId = LocalOnlyConstants.PROVIDER_ID,
            activeProviderName = LocalOnlyConstants.PROVIDER_NAME,
            activeProfile = null,
            capabilityMatrix = matrix,
            lastSyncedEpochMs = null,
            statusMessage = "Operating locally on Android. Connect a compatible gateway in Settings for router-level control."
        )
    }

    suspend fun clearAllCredentials() = withContext(dispatchers.io) {
        secretVault.clearAll()
        switchToLocalOnly(_state.value.capabilityMatrix.gatewayIp)
    }

    suspend fun fetchDevices(): List<GatewayDeviceSnapshot> = withContext(dispatchers.io) {
        val session = activeSession ?: return@withContext emptyList()
        if (!session.capabilityMatrix.isSupported(GatewayCapability.DEVICE_DISCOVERY)) {
            return@withContext emptyList()
        }
        val provider = providers.firstOrNull { it.providerId == session.config.providerId }
            ?: return@withContext emptyList()
        provider.fetchDevices(session).getOrElse { emptyList() }
    }

    suspend fun applyAccessRule(action: FirewallAction, device: NetworkDevice): GatewayOperationOutcome =
        withContext(dispatchers.io) {
            val session = activeSession
                ?: return@withContext GatewayOperationOutcome(
                    status = OperationStatus.UNSUPPORTED,
                    message = "No active gateway connected; rule stored locally.",
                    appliedAtGateway = false
                )
            val provider = providers.firstOrNull { it.providerId == session.config.providerId }
                ?: return@withContext GatewayOperationOutcome(
                    status = OperationStatus.UNSUPPORTED,
                    message = "Active gateway adapter is unavailable.",
                    appliedAtGateway = false
                )
            provider.applyAccessRule(session, action, device)
        }

    suspend fun removeAccessRule(rule: FirewallRule): GatewayOperationOutcome =
        withContext(dispatchers.io) {
            val session = activeSession
                ?: return@withContext GatewayOperationOutcome(
                    status = OperationStatus.UNSUPPORTED,
                    message = "No active gateway connected; rule removed locally.",
                    appliedAtGateway = false
                )
            val provider = providers.firstOrNull { it.providerId == session.config.providerId }
                ?: return@withContext GatewayOperationOutcome(
                    status = OperationStatus.UNSUPPORTED,
                    message = "Active gateway adapter is unavailable.",
                    appliedAtGateway = false
                )
            provider.removeAccessRule(session, rule)
        }

    suspend fun disconnectDevice(device: NetworkDevice): GatewayOperationOutcome =
        withContext(dispatchers.io) {
            val session = activeSession
                ?: return@withContext GatewayOperationOutcome(
                    status = OperationStatus.UNSUPPORTED,
                    message = "Disconnection requires an authenticated gateway supporting client kick/deauth.",
                    appliedAtGateway = false
                )
            if (!session.capabilityMatrix.isSupported(GatewayCapability.DEVICE_DISCONNECTION)) {
                return@withContext GatewayOperationOutcome(
                    status = OperationStatus.UNSUPPORTED,
                    message = session.capabilityMatrix.detailFor(GatewayCapability.DEVICE_DISCONNECTION),
                    appliedAtGateway = false
                )
            }
            val provider = providers.firstOrNull { it.providerId == session.config.providerId }
                ?: return@withContext GatewayOperationOutcome(
                    status = OperationStatus.UNSUPPORTED,
                    message = "Active gateway adapter not found.",
                    appliedAtGateway = false
                )
            provider.disconnectDevice(session, device)
        }

    suspend fun syncBlockedDomains(domains: List<BlockedDomain>): GatewayOperationOutcome =
        withContext(dispatchers.io) {
            val session = activeSession
                ?: return@withContext GatewayOperationOutcome(
                    status = OperationStatus.UNSUPPORTED,
                    message = "No active gateway connected; domain rules apply only when Local Android VPN is enabled.",
                    appliedAtGateway = false
                )
            if (!session.capabilityMatrix.isSupported(GatewayCapability.DNS_FILTERING)) {
                return@withContext GatewayOperationOutcome(
                    status = OperationStatus.UNSUPPORTED,
                    message = session.capabilityMatrix.detailFor(GatewayCapability.DNS_FILTERING),
                    appliedAtGateway = false
                )
            }
            val provider = providers.firstOrNull { it.providerId == session.config.providerId }
                ?: return@withContext GatewayOperationOutcome(
                    status = OperationStatus.UNSUPPORTED,
                    message = "Active gateway adapter not found.",
                    appliedAtGateway = false
                )
            provider.syncBlockedDomains(session, domains)
        }

    suspend fun fetchTrafficStats(): GatewayTrafficSnapshot? = withContext(dispatchers.io) {
        val session = activeSession ?: return@withContext null
        if (!session.capabilityMatrix.isSupported(GatewayCapability.TRAFFIC_STATISTICS)) {
            return@withContext null
        }
        val provider = providers.firstOrNull { it.providerId == session.config.providerId }
            ?: return@withContext null
        provider.fetchTrafficStats(session).getOrNull()
    }

    suspend fun setDevicePaused(device: NetworkDevice, paused: Boolean): GatewayOperationOutcome =
        withContext(dispatchers.io) {
            val session = activeSession
                ?: return@withContext GatewayOperationOutcome(
                    status = OperationStatus.UNSUPPORTED,
                    message = "Recorded locally only. Connect a compatible gateway (OpenWrt, AdGuard Home, or Linux Gateway) to pause internet network-wide.",
                    appliedAtGateway = false
                )
            val provider = providers.firstOrNull { it.providerId == session.config.providerId }
                ?: return@withContext GatewayOperationOutcome(
                    status = OperationStatus.UNSUPPORTED,
                    message = "Active gateway adapter is unavailable.",
                    appliedAtGateway = false
                )
            provider.setDevicePaused(session, device, paused)
        }

    suspend fun setWholeNetworkAdultFilter(enabled: Boolean): GatewayOperationOutcome =
        withContext(dispatchers.io) {
            val session = activeSession
                ?: return@withContext GatewayOperationOutcome(
                    status = OperationStatus.UNSUPPORTED,
                    message = "No gateway connected. Adult filter applies to this Android phone when Local VPN is active.",
                    appliedAtGateway = false
                )
            val provider = providers.firstOrNull { it.providerId == session.config.providerId }
                ?: return@withContext GatewayOperationOutcome(
                    status = OperationStatus.UNSUPPORTED,
                    message = "Active gateway adapter is unavailable.",
                    appliedAtGateway = false
                )
            provider.setWholeNetworkAdultFilter(session, enabled)
        }

    suspend fun fetchDnsQueryLog(limit: Int = 100): List<GatewayDnsQueryEntry> =
        withContext(dispatchers.io) {
            val session = activeSession ?: return@withContext emptyList()
            if (!session.capabilityMatrix.isSupported(GatewayCapability.DNS_QUERY_LOG)) {
                return@withContext emptyList()
            }
            val provider = providers.firstOrNull { it.providerId == session.config.providerId }
                ?: return@withContext emptyList()
            provider.fetchDnsQueryLog(session, limit).getOrElse { emptyList() }
        }

    companion object {
        private const val TAG = "GatewayManager"
    }
}
