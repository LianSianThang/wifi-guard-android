package com.wifiguard.firewall

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.wifiguard.blacklist.BlacklistRepository
import com.wifiguard.core.model.BlacklistReason
import com.wifiguard.core.model.FirewallRule
import com.wifiguard.core.model.NetworkDevice
import com.wifiguard.core.model.WhitelistCategory
import com.wifiguard.gateway.ActiveGatewayState
import com.wifiguard.gateway.GatewayConnectionManager
import com.wifiguard.whitelist.WhitelistRepository
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch

data class FirewallUiState(
    val whitelisted: List<NetworkDevice> = emptyList(),
    val pendingApproval: List<NetworkDevice> = emptyList(),
    val blacklisted: List<NetworkDevice> = emptyList(),
    val rules: List<FirewallRule> = emptyList(),
    val defaultDenyEnabled: Boolean = false,
    val gatewayState: ActiveGatewayState = ActiveGatewayState(),
    val statusBanner: String? = null
)

class FirewallViewModel(
    private val firewallEngine: FirewallEngine,
    whitelistRepository: WhitelistRepository,
    blacklistRepository: BlacklistRepository,
    gatewayManager: GatewayConnectionManager
) : ViewModel() {

    private val statusBanner = MutableStateFlow<String?>(null)

    val uiState: StateFlow<FirewallUiState> = combine(
        whitelistRepository.observeWhitelistedDevices(),
        whitelistRepository.observePendingApprovalDevices(),
        blacklistRepository.observeBlacklistedDevices(),
        firewallEngine.observeRules(),
        firewallEngine.observeDefaultDenyEnabled()
    ) { white, pending, black, rules, defaultDeny ->
        FirewallUiState(
            whitelisted = white,
            pendingApproval = pending,
            blacklisted = black,
            rules = rules,
            defaultDenyEnabled = defaultDeny
        )
    }.combine(gatewayManager.state) { base, gw ->
        base.copy(gatewayState = gw)
    }.combine(statusBanner) { base, banner ->
        base.copy(statusBanner = banner)
    }.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5_000),
        initialValue = FirewallUiState()
    )

    fun approveDevice(deviceId: String, category: WhitelistCategory) {
        viewModelScope.launch {
            val res = firewallEngine.approveToWhitelist(deviceId, category)
            statusBanner.value = res.message
        }
    }

    fun removeTrusted(deviceId: String) {
        viewModelScope.launch {
            val res = firewallEngine.removeFromWhitelist(deviceId)
            statusBanner.value = res.message
        }
    }

    fun blacklistDevice(deviceId: String, reason: BlacklistReason) {
        viewModelScope.launch {
            val res = firewallEngine.blacklistDevice(deviceId, reason)
            statusBanner.value = res.message
        }
    }

    fun removeBlacklisted(deviceId: String) {
        viewModelScope.launch {
            val res = firewallEngine.removeFromBlacklist(deviceId)
            statusBanner.value = res.message
        }
    }

    fun toggleDefaultDeny(enabled: Boolean) {
        viewModelScope.launch {
            val res = firewallEngine.setDefaultDenyEnabled(enabled)
            statusBanner.value = res.message
        }
    }

    fun clearBanner() {
        statusBanner.value = null
    }
}
