package com.wifiguard.settings

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.wifiguard.core.model.NetworkSummary
import com.wifiguard.core.validation.InputValidators
import com.wifiguard.database.SettingKeys
import com.wifiguard.database.dao.SettingDao
import com.wifiguard.database.entity.SettingEntity
import com.wifiguard.gateway.ActiveGatewayState
import com.wifiguard.gateway.GatewayConfig
import com.wifiguard.gateway.GatewayConnectionManager
import com.wifiguard.gateway.GatewayCredentials
import com.wifiguard.gateway.GatewayProbeResult
import com.wifiguard.gateway.GatewayProvider
import com.wifiguard.security.GatewayTransportValidator
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch

data class SettingsUiState(
    val gatewayState: ActiveGatewayState = ActiveGatewayState(),
    val providers: List<GatewayProvider> = emptyList(),
    val probeResults: List<GatewayProbeResult> = emptyList(),
    val isProbing: Boolean = false,
    val detectedGatewayIp: String? = null,
    val autoClassifyPending: Boolean = true,
    val upstreamDns: String = "1.1.1.1",
    val feedbackMessage: String? = null
)

class SettingsViewModel(
    private val gatewayManager: GatewayConnectionManager,
    networkSummaryFlow: StateFlow<NetworkSummary>,
    private val settingDao: SettingDao
) : ViewModel() {

    private val probeResults = MutableStateFlow<List<GatewayProbeResult>>(emptyList())
    private val isProbing = MutableStateFlow(false)
    private val feedback = MutableStateFlow<String?>(null)

    val uiState: StateFlow<SettingsUiState> = combine(
        gatewayManager.state,
        networkSummaryFlow,
        probeResults,
        isProbing,
        settingDao.observeValue(SettingKeys.AUTO_CLASSIFY_PENDING).map { it?.toBooleanStrictOrNull() ?: true }
    ) { gw, net, probes, probing, autoPending ->
        SettingsUiState(
            gatewayState = gw,
            providers = gatewayManager.registeredProviders(),
            probeResults = probes,
            isProbing = probing,
            detectedGatewayIp = net.gatewayIp,
            autoClassifyPending = autoPending
        )
    }.combine(settingDao.observeValue(SettingKeys.UPSTREAM_DNS)) { base, dns ->
        base.copy(upstreamDns = dns?.takeIf { it.isNotBlank() } ?: "1.1.1.1")
    }.combine(feedback) { base, msg ->
        base.copy(feedbackMessage = msg)
    }.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5_000),
        initialValue = SettingsUiState(providers = gatewayManager.registeredProviders())
    )

    fun probeGateway(targetIp: String) {
        if (!InputValidators.isValidIpv4(targetIp)) {
            feedback.value = "Connect to Wi-Fi or enter a valid gateway IPv4 address first."
            return
        }
        viewModelScope.launch {
            isProbing.value = true
            val results = gatewayManager.probeAll(targetIp)
            probeResults.value = results
            isProbing.value = false
            val reachableCount = results.count { it.reachable }
            feedback.value = "Probe finished: $reachableCount reachable protocol(s) on $targetIp."
        }
    }

    fun connectGateway(
        providerId: String,
        profileName: String,
        host: String,
        port: Int,
        useTls: Boolean,
        basePath: String?,
        username: String?,
        secret: String?
    ) {
        val assessment = GatewayTransportValidator.assess(host, port, useTls)
        if (!assessment.isValid) {
            feedback.value = assessment.warningMessage
            return
        }
        viewModelScope.launch {
            val config = GatewayConfig(
                profileId = "profile_$providerId",
                providerId = providerId,
                name = profileName.ifBlank { providerId },
                host = host.trim(),
                port = port,
                useTls = useTls,
                basePath = basePath?.trim()?.takeIf { it.isNotEmpty() },
                username = username?.trim()?.takeIf { it.isNotEmpty() }
            )
            val result = gatewayManager.connect(
                config = config,
                credentials = GatewayCredentials(username = config.username, secret = secret),
                persistProfile = true
            )
            feedback.value = result.fold(
                onSuccess = { session ->
                    val prefix = assessment.warningMessage?.let { "$it " } ?: ""
                    "${prefix}Connected to ${session.capabilityMatrix.providerName}."
                },
                onFailure = { err -> err.message ?: "Gateway connection failed." }
            )
        }
    }

    fun switchToLocalOnly() {
        viewModelScope.launch {
            gatewayManager.switchToLocalOnly(uiState.value.detectedGatewayIp)
            feedback.value = "Switched to Local Android mode."
        }
    }

    fun clearSavedCredentials() {
        viewModelScope.launch {
            gatewayManager.clearAllCredentials()
            feedback.value = "Cleared all encrypted gateway credentials from Android Keystore."
        }
    }

    fun setAutoClassifyPending(enabled: Boolean) {
        viewModelScope.launch {
            settingDao.put(SettingEntity(SettingKeys.AUTO_CLASSIFY_PENDING, enabled.toString()))
        }
    }

    fun updateUpstreamDns(dnsIp: String) {
        val trimmed = dnsIp.trim()
        if (!InputValidators.isValidIpv4(trimmed)) {
            feedback.value = "Enter a valid IPv4 DNS resolver address (e.g., 1.1.1.1 or 9.9.9.9)."
            return
        }
        viewModelScope.launch {
            settingDao.put(SettingEntity(SettingKeys.UPSTREAM_DNS, trimmed))
            feedback.value = "Updated Local VPN upstream DNS to $trimmed."
        }
    }

    fun clearFeedback() {
        feedback.value = null
    }
}
