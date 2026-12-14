package com.wifiguard.trafficmonitor

import com.wifiguard.core.model.DomainFilterAction
import com.wifiguard.core.model.DomainFilterLog
import com.wifiguard.core.model.EventCategory
import com.wifiguard.core.model.EventSeverity
import com.wifiguard.core.model.SecurityEvent
import com.wifiguard.core.model.TrafficSample

/**
 * Evaluates real observed telemetry (throughput spikes and blocked-domain bursts)
 * without fabricating network events.
 */
object TrafficAnomalyDetector {

    private const val MIN_SPIKE_THRESHOLD_BPS = 256L * 1024L // 256 KB/s
    private const val SPIKE_MULTIPLIER = 3.5
    private const val BLOCKED_DNS_BURST_COUNT = 15

    fun detectThroughputSpike(
        recentSamples: List<TrafficSample>,
        latest: TrafficSample
    ): SecurityEvent? {
        if (recentSamples.size < 4) return null
        val avgOut = recentSamples.map { it.outboundBytesPerSec }.average()
        if (latest.outboundBytesPerSec >= MIN_SPIKE_THRESHOLD_BPS &&
            avgOut > 0 &&
            latest.outboundBytesPerSec > avgOut * SPIKE_MULTIPLIER
        ) {
            return SecurityEvent(
                timestampEpochMs = latest.timestampEpochMs,
                severity = EventSeverity.WARNING,
                category = EventCategory.TRAFFIC_ANOMALY,
                title = "Unusual outbound traffic spike",
                description = "Outbound rate reached ${latest.outboundBytesPerSec / 1024} KB/s (>3.5x rolling average of ${(avgOut / 1024).toLong()} KB/s) on ${latest.source.label}."
            )
        }
        return null
    }

    fun detectBlockedDnsBurst(
        recentLogs: List<DomainFilterLog>,
        windowMs: Long = 60_000L,
        nowMs: Long
    ): SecurityEvent? {
        val blockedInWindow = recentLogs.filter {
            it.timestampEpochMs >= nowMs - windowMs && it.action != DomainFilterAction.ALLOWED_FORWARDED
        }
        if (blockedInWindow.size >= BLOCKED_DNS_BURST_COUNT) {
            val topDomain = blockedInWindow.groupingBy { it.domain }.eachCount()
                .maxByOrNull { it.value }?.key ?: "multiple domains"
            return SecurityEvent(
                timestampEpochMs = nowMs,
                severity = EventSeverity.WARNING,
                category = EventCategory.TRAFFIC_ANOMALY,
                title = "High blocked DNS query rate (${blockedInWindow.size}/min)",
                description = "Repeated blocked lookup attempts detected (most frequent: $topDomain)."
            )
        }
        return null
    }
}
