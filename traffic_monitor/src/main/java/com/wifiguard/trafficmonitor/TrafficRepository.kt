package com.wifiguard.trafficmonitor

import com.wifiguard.core.model.ProtocolInsight
import com.wifiguard.core.model.TrafficDataSource
import com.wifiguard.core.model.TrafficSample
import com.wifiguard.core.model.TrafficSummary
import com.wifiguard.core.model.TrafficTimeframe
import com.wifiguard.core.util.TimeProvider
import com.wifiguard.database.dao.DomainFilterLogDao
import com.wifiguard.database.dao.TrafficSampleDao
import com.wifiguard.database.mapper.toDomain
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.map

class TrafficRepository(
    private val trafficSampleDao: TrafficSampleDao,
    private val domainFilterLogDao: DomainFilterLogDao,
    private val timeProvider: TimeProvider
) {
    fun observeSamples(timeframe: TrafficTimeframe): Flow<List<TrafficSample>> {
        val sinceMs = timeProvider.nowEpochMs() - timeframe.durationMs
        return trafficSampleDao.observeSince(sinceMs).map { rows -> rows.map { it.toDomain() } }
    }

    fun observeLatestSample(): Flow<TrafficSample?> =
        trafficSampleDao.observeLatest().map { it?.toDomain() }

    fun observeSummary(timeframe: TrafficTimeframe): Flow<TrafficSummary> =
        observeSamples(timeframe).map { samples ->
            if (samples.isEmpty()) return@map TrafficSummary()
            val latest = samples.last()
            val first = samples.first()
            TrafficSummary(
                currentInboundBps = latest.inboundBytesPerSec,
                currentOutboundBps = latest.outboundBytesPerSec,
                windowInboundBytes = (latest.totalInboundBytes - first.totalInboundBytes).coerceAtLeast(0L),
                windowOutboundBytes = (latest.totalOutboundBytes - first.totalOutboundBytes).coerceAtLeast(0L),
                peakInboundBps = samples.maxOf { it.inboundBytesPerSec },
                peakOutboundBps = samples.maxOf { it.outboundBytesPerSec },
                source = latest.source
            )
        }

    fun observeProtocolInsights(): Flow<List<ProtocolInsight>> =
        combine(
            domainFilterLogDao.observeRecent(200),
            observeLatestSample()
        ) { logs, latest ->
            val dnsCount = logs.size
            val blockedDns = logs.count { it.action != "ALLOWED_FORWARDED" }
            buildList {
                add(
                    ProtocolInsight(
                        protocolName = "DNS (UDP/53)",
                        detail = if (dnsCount == 0) {
                            "Enable Local DNS Shield to observe per-query DNS activity."
                        } else {
                            "$dnsCount queries inspected locally ($blockedDns blocked)."
                        },
                        count = dnsCount
                    )
                )
                add(
                    ProtocolInsight(
                        protocolName = "TLS / HTTPS",
                        detail = "End-to-end encrypted payloads are never intercepted or decrypted.",
                        count = 0,
                        isEncryptedNoticeRequired = true
                    )
                )
                add(
                    ProtocolInsight(
                        protocolName = "Active Counter Source",
                        detail = (latest?.source ?: TrafficDataSource.LOCAL_ANDROID_STATS).label,
                        count = if (latest != null) 1 else 0
                    )
                )
            }
        }
}
