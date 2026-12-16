package com.wifiguard.devicemanagement

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.wifiguard.core.model.BlacklistReason
import com.wifiguard.core.model.ConnectionStatus
import com.wifiguard.core.model.DeviceTrustStatus
import com.wifiguard.core.model.FirewallOperationResult
import com.wifiguard.core.model.NetworkDevice
import com.wifiguard.core.model.WhitelistCategory
import com.wifiguard.devicediscovery.ScanProgressState
import com.wifiguard.gateway.ActiveGatewayState
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch

enum class DeviceFilter(val label: String) {
    ALL("All"),
    ONLINE("Online"),
    TRUSTED("Trusted"),
    PENDING("Pending"),
    UNKNOWN("Unknown"),
    BLACKLISTED("Blacklisted")
}

data class DevicesUiState(
    val devices: List<NetworkDevice> = emptyList(),
    val searchQuery: String = "",
    val selectedFilter: DeviceFilter = DeviceFilter.ALL,
    val scanState: ScanProgressState = ScanProgressState(),
    val gatewayState: ActiveGatewayState = ActiveGatewayState(),
    val currentWifiName: String? = null,
    val isWifiConnected: Boolean = false,
    val lastFeedbackMessage: String? = null
)

class DevicesViewModel(
    private val repository: DeviceRepository
) : ViewModel() {

    private val searchQuery = MutableStateFlow("")
    private val selectedFilter = MutableStateFlow(DeviceFilter.ALL)
    private val feedbackMessage = MutableStateFlow<String?>(null)

    val uiState: StateFlow<DevicesUiState> = combine(
        repository.observeDevices(),
        searchQuery,
        selectedFilter,
        repository.scanState,
        repository.gatewayState
    ) { allDevices, query, filter, scan, gw ->
        val filtered = allDevices.filter { dev ->
            val matchesFilter = when (filter) {
                DeviceFilter.ALL -> true
                DeviceFilter.ONLINE -> dev.connectionStatus == ConnectionStatus.ONLINE
                DeviceFilter.TRUSTED -> dev.trustStatus == DeviceTrustStatus.TRUSTED
                DeviceFilter.PENDING -> dev.trustStatus == DeviceTrustStatus.PENDING_APPROVAL
                DeviceFilter.UNKNOWN -> dev.trustStatus == DeviceTrustStatus.UNKNOWN ||
                    dev.trustStatus == DeviceTrustStatus.PENDING_APPROVAL
                DeviceFilter.BLACKLISTED -> dev.trustStatus == DeviceTrustStatus.BLACKLISTED
            }
            val q = query.trim().lowercase()
            val matchesQuery = q.isEmpty() || listOfNotNull(
                dev.effectiveName,
                dev.hostname,
                dev.ipAddress,
                dev.macAddress,
                dev.vendor
            ).any { it.lowercase().contains(q) }
            matchesFilter && matchesQuery
        }
        DevicesUiState(
            devices = filtered,
            searchQuery = query,
            selectedFilter = filter,
            scanState = scan,
            gatewayState = gw
        )
    }.combine(repository.networkSummary) { state, net ->
        state.copy(
            currentWifiName = net.ssid,
            isWifiConnected = net.isWifiConnected
        )
    }.combine(feedbackMessage) { state, msg ->
        state.copy(lastFeedbackMessage = msg)
    }.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5_000),
        initialValue = DevicesUiState()
    )

    fun observeDevice(deviceId: String) = repository.observeDevice(deviceId)

    fun updateSearch(query: String) {
        searchQuery.value = query
    }

    fun selectFilter(filter: DeviceFilter) {
        selectedFilter.value = filter
    }

    fun applyTrustFilter(status: DeviceTrustStatus?) {
        selectedFilter.value = when (status) {
            DeviceTrustStatus.TRUSTED -> DeviceFilter.TRUSTED
            DeviceTrustStatus.PENDING_APPROVAL -> DeviceFilter.PENDING
            DeviceTrustStatus.UNKNOWN -> DeviceFilter.UNKNOWN
            DeviceTrustStatus.BLACKLISTED -> DeviceFilter.BLACKLISTED
            null -> DeviceFilter.ALL
        }
    }

    fun scanNow() {
        viewModelScope.launch {
            repository.scanNetwork().onFailure { err ->
                feedbackMessage.value = err.message ?: "Network scan failed."
            }
        }
    }

    fun renameDevice(deviceId: String, newName: String?) {
        viewModelScope.launch {
            repository.renameDevice(deviceId, newName)
            feedbackMessage.value = "Updated device name."
        }
    }

    fun approveToWhitelist(deviceId: String, category: WhitelistCategory) {
        viewModelScope.launch {
            val res: FirewallOperationResult = repository.addToWhitelist(deviceId, category)
            feedbackMessage.value = res.message
        }
    }

    fun removeFromTrusted(deviceId: String) {
        viewModelScope.launch {
            val res = repository.removeFromTrusted(deviceId)
            feedbackMessage.value = res.message
        }
    }

    fun blacklistDevice(deviceId: String, reason: BlacklistReason) {
        viewModelScope.launch {
            val res = repository.addToBlacklist(deviceId, reason)
            feedbackMessage.value = res.message
        }
    }

    fun removeFromBlacklist(deviceId: String) {
        viewModelScope.launch {
            val res = repository.removeFromBlacklist(deviceId)
            feedbackMessage.value = res.message
        }
    }

    fun disconnectDevice(device: NetworkDevice) {
        viewModelScope.launch {
            val res = repository.disconnectDevice(device)
            feedbackMessage.value = res.message
        }
    }

    fun pauseDevice(deviceId: String, durationMinutes: Int?) {
        viewModelScope.launch {
            val res = repository.pauseDevice(deviceId, durationMinutes)
            feedbackMessage.value = res.message
        }
    }

    fun resumeDevice(deviceId: String) {
        viewModelScope.launch {
            val res = repository.resumeDevice(deviceId)
            feedbackMessage.value = res.message
        }
    }

    fun clearUnverifiedDevices() {
        viewModelScope.launch {
            val removed = repository.clearUnverifiedDevices()
            feedbackMessage.value = "Removed $removed unverified/stale device record(s)."
        }
    }

    fun clearFeedback() {
        feedbackMessage.value = null
    }
}
