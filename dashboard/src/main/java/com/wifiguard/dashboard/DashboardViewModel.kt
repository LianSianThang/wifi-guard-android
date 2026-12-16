package com.wifiguard.dashboard

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.wifiguard.core.model.DeviceCounts
import com.wifiguard.core.model.DeviceTrustStatus
import com.wifiguard.core.model.DomainCategory
import com.wifiguard.core.model.DomainFilterScope
import com.wifiguard.core.model.GatewayCapability
import com.wifiguard.core.model.NetworkSummary
import com.wifiguard.core.model.SecurityEvent
import com.wifiguard.core.model.TrafficSample
import com.wifiguard.core.model.TrafficSummary
import com.wifiguard.core.model.TrafficTimeframe
import com.wifiguard.core.util.TimeProvider
import com.wifiguard.database.dao.DeviceDao
import com.wifiguard.database.dao.SecurityEventDao
import com.wifiguard.database.mapper.toDomain
import com.wifiguard.devicediscovery.LocalNetworkScanner
import com.wifiguard.devicediscovery.NetworkEnvironmentMonitor
import com.wifiguard.devicediscovery.ScanProgressState
import com.wifiguard.domainfilter.DomainFilterRepository
import com.wifiguard.firewall.FirewallEngine
import com.wifiguard.gateway.ActiveGatewayState
import com.wifiguard.gateway.GatewayConnectionManager
import com.wifiguard.trafficmonitor.TrafficRepository
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.flatMapLatest
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch

data class DashboardUiState(
    val networkSummary: NetworkSummary = NetworkSummary(),
    val deviceCounts: DeviceCounts = DeviceCounts(),
    val pausedDeviceCount: Int = 0,
    val adultShieldActive: Boolean = false,
    val gatewaySupportsWholeNetwork: Boolean = false,
    val trafficSummary: TrafficSummary = TrafficSummary(),
    val recentSamples: List<TrafficSample> = emptyList(),
    val recentEvents: List<SecurityEvent> = emptyList(),
    val gatewayState: ActiveGatewayState = ActiveGatewayState(),
    val scanState: ScanProgressState = ScanProgressState(),
    val domainFilterScope: DomainFilterScope = DomainFilterScope.INACTIVE,
    val oneTapFeedback: String? = null,
    val nowEpochMs: Long = 0L
)

@OptIn(ExperimentalCoroutinesApi::class)
class DashboardViewModel(
    private val networkMonitor: NetworkEnvironmentMonitor,
    private val scanner: LocalNetworkScanner,
    deviceDao: DeviceDao,
    securityEventDao: SecurityEventDao,
    trafficRepository: TrafficRepository,
    private val domainFilterRepository: DomainFilterRepository,
    private val firewallEngine: FirewallEngine,
    gatewayManager: GatewayConnectionManager,
    private val timeProvider: TimeProvider
) : ViewModel() {

    private val feedback = MutableStateFlow<String?>(null)

    private val deviceStatsFlow = networkMonitor.networkSummary
        .map { it.wifiNetworkKey }
        .distinctUntilChanged()
        .flatMapLatest { key ->
            if (key == null) flowOf(emptyList()) else deviceDao.observeByNetworkKey(key)
        }
        .map { entities ->
        val now = timeProvider.nowEpochMs()
        val devices = entities.map { it.toDomain() }
        val counts = DeviceCounts(
            total = devices.size,
            online = devices.count { it.connectionStatus.name == "ONLINE" },
            trusted = devices.count { it.trustStatus == DeviceTrustStatus.TRUSTED },
            pending = devices.count { it.trustStatus == DeviceTrustStatus.PENDING_APPROVAL },
            unknown = devices.count {
                it.trustStatus == DeviceTrustStatus.UNKNOWN ||
                    it.trustStatus == DeviceTrustStatus.PENDING_APPROVAL
            },
            blacklisted = devices.count { it.trustStatus == DeviceTrustStatus.BLACKLISTED }
        )
        val pausedCount = devices.count { it.isPausedAt(now) }
        counts to pausedCount
    }

    private val eventsFlow = securityEventDao.observeRecent(10).map { rows -> rows.map { it.toDomain() } }

    val uiState: StateFlow<DashboardUiState> = combine(
        networkMonitor.networkSummary,
        deviceStatsFlow,
        trafficRepository.observeSummary(TrafficTimeframe.HOUR_1),
        trafficRepository.observeSamples(TrafficTimeframe.HOUR_1),
        eventsFlow
    ) { net, (counts, pausedCount), trafficSummary, samples, events ->
        DashboardUiState(
            networkSummary = net,
            deviceCounts = counts,
            pausedDeviceCount = pausedCount,
            trafficSummary = trafficSummary,
            recentSamples = samples.takeLast(30),
            recentEvents = events,
            nowEpochMs = timeProvider.nowEpochMs()
        )
    }.combine(gatewayManager.state) { base, gw ->
        val wholeNetwork = gw.capabilityMatrix.isSupported(GatewayCapability.DNS_FILTERING) ||
            gw.capabilityMatrix.isSupported(GatewayCapability.BLACKLIST)
        base.copy(gatewayState = gw, gatewaySupportsWholeNetwork = wholeNetwork)
    }.combine(scanner.scanState) { base, scan ->
        base.copy(scanState = scan)
    }.combine(domainFilterRepository.observeActiveScope()) { base, scope ->
        base.copy(domainFilterScope = scope)
    }.combine(domainFilterRepository.observeCategoryShieldStates()) { base, shields ->
        base.copy(adultShieldActive = shields[DomainCategory.ADULT] == true)
    }.combine(feedback) { base, msg ->
        base.copy(oneTapFeedback = msg)
    }.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5_000),
        initialValue = DashboardUiState()
    )

    fun refreshNetworkAndScan() {
        networkMonitor.refreshNow()
        viewModelScope.launch {
            scanner.scanNow()
        }
    }

    fun toggleAdultShield(enabled: Boolean) {
        viewModelScope.launch {
            val (_, msg) = domainFilterRepository.setCategoryShield(DomainCategory.ADULT, enabled)
            feedback.value = msg
        }
    }

    fun resumeAllPaused() {
        viewModelScope.launch {
            val count = firewallEngine.resumeAllPausedDevices()
            feedback.value = if (count > 0) "Resumed $count paused device(s)." else "No devices were paused."
        }
    }
}
