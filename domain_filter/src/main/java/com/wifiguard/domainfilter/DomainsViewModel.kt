package com.wifiguard.domainfilter

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.wifiguard.core.model.BlockedDomain
import com.wifiguard.core.model.DomainCategory
import com.wifiguard.core.model.DomainFilterLog
import com.wifiguard.core.model.DomainFilterScope
import com.wifiguard.core.model.FamilyDnsPreset
import com.wifiguard.core.model.GatewayCapability
import com.wifiguard.core.model.GatewayDnsQueryEntry
import com.wifiguard.gateway.GatewayConnectionManager
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch

data class DomainsUiState(
    val domains: List<BlockedDomain> = emptyList(),
    val logs: List<DomainFilterLog> = emptyList(),
    val gatewayDnsQueries: List<GatewayDnsQueryEntry> = emptyList(),
    val categoryShields: Map<DomainCategory, Boolean> = emptyMap(),
    val upstreamDns: String = "1.1.1.1",
    val searchQuery: String = "",
    val selectedCategory: DomainCategory? = null,
    val vpnState: LocalVpnState = LocalVpnState.STOPPED,
    val activeScope: DomainFilterScope = DomainFilterScope.INACTIVE,
    val gatewayDnsSupported: Boolean = false,
    val gatewayQueryLogSupported: Boolean = false,
    val isRefreshingGatewayLog: Boolean = false,
    val statusMessage: String? = null
)

class DomainsViewModel(
    private val repository: DomainFilterRepository,
    gatewayManager: GatewayConnectionManager
) : ViewModel() {

    private val searchQuery = MutableStateFlow("")
    private val selectedCategory = MutableStateFlow<DomainCategory?>(null)
    private val statusMessage = MutableStateFlow<String?>(null)
    private val gatewayQueries = MutableStateFlow<List<GatewayDnsQueryEntry>>(emptyList())
    private val isRefreshingLog = MutableStateFlow(false)

    val uiState: StateFlow<DomainsUiState> = combine(
        repository.observeDomains(),
        repository.observeLogs(150),
        searchQuery,
        selectedCategory,
        LocalDnsVpnService.vpnState
    ) { allDomains, logs, query, category, vpn ->
        val q = query.trim().lowercase()
        val filtered = allDomains.filter { item ->
            (category == null || item.category == category) &&
                (q.isEmpty() || item.domain.contains(q) || item.listName.lowercase().contains(q))
        }
        DomainsUiState(
            domains = filtered,
            logs = logs,
            searchQuery = query,
            selectedCategory = category,
            vpnState = vpn
        )
    }.combine(repository.observeActiveScope()) { base, scope ->
        base.copy(activeScope = scope)
    }.combine(repository.observeCategoryShieldStates()) { base, shields ->
        base.copy(categoryShields = shields)
    }.combine(repository.observeUpstreamDns()) { base, dns ->
        base.copy(upstreamDns = dns)
    }.combine(gatewayQueries) { base, gwLogs ->
        base.copy(gatewayDnsQueries = gwLogs)
    }.combine(isRefreshingLog) { base, refreshing ->
        base.copy(isRefreshingGatewayLog = refreshing)
    }.combine(gatewayManager.state) { base, gw ->
        base.copy(
            gatewayDnsSupported = gw.capabilityMatrix.isSupported(GatewayCapability.DNS_FILTERING),
            gatewayQueryLogSupported = gw.capabilityMatrix.isSupported(GatewayCapability.DNS_QUERY_LOG)
        )
    }.combine(statusMessage) { base, msg ->
        base.copy(statusMessage = msg)
    }.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5_000),
        initialValue = DomainsUiState()
    )

    fun updateSearch(query: String) {
        searchQuery.value = query
    }

    fun selectCategory(category: DomainCategory?) {
        selectedCategory.value = category
    }

    fun addDomain(domain: String, category: DomainCategory, listName: String) {
        viewModelScope.launch {
            repository.addDomain(domain, category, listName).fold(
                onSuccess = { statusMessage.value = "Added ${it.domain} (${it.category.label})." },
                onFailure = { statusMessage.value = it.message ?: "Invalid domain." }
            )
        }
    }

    fun toggleDomain(id: String, enabled: Boolean) {
        viewModelScope.launch { repository.setDomainEnabled(id, enabled) }
    }

    fun deleteDomain(id: String) {
        viewModelScope.launch { repository.deleteDomain(id) }
    }

    fun toggleCategoryShield(category: DomainCategory, enabled: Boolean) {
        viewModelScope.launch {
            val (_, msg) = repository.setCategoryShield(category, enabled)
            statusMessage.value = msg
        }
    }

    fun selectFamilyDnsPreset(preset: FamilyDnsPreset) {
        viewModelScope.launch {
            val (_, msg) = repository.applyFamilyDnsPreset(preset)
            statusMessage.value = msg
        }
    }

    fun refreshGatewayDnsLog() {
        viewModelScope.launch {
            isRefreshingLog.value = true
            val rows = repository.fetchGatewayDnsQueries(100)
            gatewayQueries.value = rows
            isRefreshingLog.value = false
        }
    }

    fun importList(rawContent: String, category: DomainCategory, listName: String) {
        viewModelScope.launch {
            val count = repository.importDomains(rawContent, category, listName)
            statusMessage.value = if (count > 0) {
                "Imported $count valid domain(s) into '$listName'."
            } else {
                "No valid domains found in imported file."
            }
        }
    }

    suspend fun buildExportPayload(asHosts: Boolean): String = repository.exportDomains(asHosts)

    fun syncToGateway() {
        viewModelScope.launch {
            val (_, msg) = repository.syncToGateway()
            statusMessage.value = msg
        }
    }

    fun clearLogs() {
        viewModelScope.launch {
            repository.clearLogs()
            statusMessage.value = "Cleared DNS filtering activity logs."
        }
    }

    fun clearStatusMessage() {
        statusMessage.value = null
    }
}
