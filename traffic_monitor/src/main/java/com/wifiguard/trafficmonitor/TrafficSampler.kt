package com.wifiguard.trafficmonitor

import android.net.TrafficStats
import com.wifiguard.core.model.GatewayCapability
import com.wifiguard.core.model.TrafficDataSource
import com.wifiguard.core.model.TrafficSample
import com.wifiguard.core.util.AppDispatchers
import com.wifiguard.core.util.TimeProvider
import com.wifiguard.database.dao.SecurityEventDao
import com.wifiguard.database.dao.TrafficSampleDao
import com.wifiguard.database.mapper.toEntity
import com.wifiguard.gateway.GatewayConnectionManager
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

/**
 * Periodically samples real Android TrafficStats (non-mobile bytes) or Gateway WAN counters
 * when supported by the connected gateway. Never fabricates throughput values.
 */
class TrafficSampler(
    private val trafficSampleDao: TrafficSampleDao,
    private val securityEventDao: SecurityEventDao,
    private val gatewayManager: GatewayConnectionManager,
    private val dispatchers: AppDispatchers,
    private val timeProvider: TimeProvider
) {
    private var samplingJob: Job? = null
    private var lastRxBytes: Long? = null
    private var lastTxBytes: Long? = null
    private var lastTimestampMs: Long? = null
    private var lastSource: TrafficDataSource? = null
    private val rollingHistory = ArrayDeque<TrafficSample>(24)
    private var lastSpikeAlertMs = 0L

    fun start(scope: CoroutineScope, intervalMs: Long = 3_000L) {
        if (samplingJob?.isActive == true) return
        samplingJob = scope.launch(dispatchers.io) {
            while (isActive) {
                runCatching { sampleOnce() }
                delay(intervalMs)
            }
        }
    }

    fun stop() {
        samplingJob?.cancel()
        samplingJob = null
    }

    suspend fun sampleOnce() {
        val now = timeProvider.nowEpochMs()
        val gwSupported = gatewayManager.state.value.capabilityMatrix
            .isSupported(GatewayCapability.TRAFFIC_STATISTICS)
        val gwSnapshot = if (gwSupported) gatewayManager.fetchTrafficStats() else null

        val currentRx: Long
        val currentTx: Long
        val source: TrafficDataSource

        if (gwSnapshot != null) {
            currentRx = gwSnapshot.totalInboundBytes.coerceAtLeast(0L)
            currentTx = gwSnapshot.totalOutboundBytes.coerceAtLeast(0L)
            source = TrafficDataSource.GATEWAY_AGGREGATE
        } else {
            val totalRx = TrafficStats.getTotalRxBytes()
            val totalTx = TrafficStats.getTotalTxBytes()
            if (totalRx == TrafficStats.UNSUPPORTED.toLong() || totalTx == TrafficStats.UNSUPPORTED.toLong()) {
                return
            }
            val mobileRx = TrafficStats.getMobileRxBytes().coerceAtLeast(0L)
            val mobileTx = TrafficStats.getMobileTxBytes().coerceAtLeast(0L)
            currentRx = (totalRx - mobileRx).coerceAtLeast(0L)
            currentTx = (totalTx - mobileTx).coerceAtLeast(0L)
            source = TrafficDataSource.LOCAL_ANDROID_STATS
        }

        val prevRx = lastRxBytes
        val prevTx = lastTxBytes
        val prevTs = lastTimestampMs
        val elapsedSec = if (prevTs != null && now > prevTs) (now - prevTs) / 1000.0 else 0.0

        val inBps = if (prevRx != null && lastSource == source && elapsedSec > 0.2 && currentRx >= prevRx) {
            ((currentRx - prevRx) / elapsedSec).toLong()
        } else {
            0L
        }
        val outBps = if (prevTx != null && lastSource == source && elapsedSec > 0.2 && currentTx >= prevTx) {
            ((currentTx - prevTx) / elapsedSec).toLong()
        } else {
            0L
        }

        lastRxBytes = currentRx
        lastTxBytes = currentTx
        lastTimestampMs = now
        lastSource = source

        val sample = TrafficSample(
            timestampEpochMs = now,
            inboundBytesPerSec = inBps,
            outboundBytesPerSec = outBps,
            totalInboundBytes = currentRx,
            totalOutboundBytes = currentTx,
            source = source
        )
        trafficSampleDao.insert(sample.toEntity())

        val spike = TrafficAnomalyDetector.detectThroughputSpike(rollingHistory.toList(), sample)
        if (spike != null && now - lastSpikeAlertMs > 60_000L) {
            lastSpikeAlertMs = now
            securityEventDao.insert(spike.toEntity())
        }
        if (rollingHistory.size >= 20) rollingHistory.removeFirst()
        rollingHistory.addLast(sample)
    }
}
