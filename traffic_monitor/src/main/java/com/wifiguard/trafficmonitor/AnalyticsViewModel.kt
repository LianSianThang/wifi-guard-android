package com.wifiguard.trafficmonitor

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.wifiguard.core.model.NetworkDevice
import com.wifiguard.core.model.NetworkSummary
import com.wifiguard.core.model.ProtocolInsight
import com.wifiguard.core.model.SecurityEvent
import com.wifiguard.core.model.TrafficSample
import com.wifiguard.core.model.TrafficSummary
import com.wifiguard.core.model.TrafficTimeframe
import com.wifiguard.core.util.TimeProvider
import com.wifiguard.database.dao.DeviceDao
import com.wifiguard.database.dao.SecurityEventDao
import com.wifiguard.database.mapper.toDomain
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

data class AnalyticsUiState(
    val timeframe: TrafficTimeframe = TrafficTimeframe.HOUR_1,
    val samples: List<TrafficSample> = emptyList(),
    val summary: TrafficSummary = TrafficSummary(),
    val protocolInsights: List<ProtocolInsight> = emptyList(),
    val perDeviceTraffic: List<NetworkDevice> = emptyList(),
    val anomalyEvents: List<SecurityEvent> = emptyList(),
    val nowEpochMs: Long = 0L
)

@OptIn(ExperimentalCoroutinesApi::class)
class AnalyticsViewModel(
    private val trafficRepository: TrafficRepository,
    deviceDao: DeviceDao,
    securityEventDao: SecurityEventDao,
    networkSummaryFlow: StateFlow<NetworkSummary>,
    private val timeProvider: TimeProvider
) : ViewModel() {

    private val timeframe = MutableStateFlow(TrafficTimeframe.HOUR_1)

    private val perDeviceFlow = networkSummaryFlow
        .map { it.wifiNetworkKey }
        .distinctUntilChanged()
        .flatMapLatest { key ->
            if (key == null) {
                flowOf(emptyList())
            } else {
                deviceDao.observeByNetworkKey(key).map { list ->
                    list.map { it.toDomain() }.filter { it.rxBytes != null || it.txBytes != null }
                }
            }
        }

    private val anomaliesFlow = securityEventDao.observeRecent(50).map { list ->
        list.map { it.toDomain() }.filter { it.category.name == "TRAFFIC_ANOMALY" }
    }

    val uiState: StateFlow<AnalyticsUiState> = timeframe.flatMapLatest { tf ->
        combine(
            trafficRepository.observeSamples(tf),
            trafficRepository.observeSummary(tf),
            trafficRepository.observeProtocolInsights(),
            perDeviceFlow,
            anomaliesFlow
        ) { samples, summary, protocols, devices, anomalies ->
            AnalyticsUiState(
                timeframe = tf,
                samples = samples,
                summary = summary,
                protocolInsights = protocols,
                perDeviceTraffic = devices,
                anomalyEvents = anomalies,
                nowEpochMs = timeProvider.nowEpochMs()
            )
        }
    }.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5_000),
        initialValue = AnalyticsUiState()
    )

    fun selectTimeframe(tf: TrafficTimeframe) {
        timeframe.value = tf
    }
}
