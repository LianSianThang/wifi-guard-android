package com.wifiguard.trafficmonitor

import com.wifiguard.core.model.DomainFilterAction
import com.wifiguard.core.model.DomainFilterLog
import com.wifiguard.core.model.EnforcementScope
import com.wifiguard.core.model.TrafficDataSource
import com.wifiguard.core.model.TrafficSample
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class TrafficAnomalyDetectorTests {

    @Test
    fun `detects sharp outbound throughput spike above baseline`() {
        val baseline = (1..5).map { idx ->
            TrafficSample(
                timestampEpochMs = idx * 1000L,
                inboundBytesPerSec = 50_000L,
                outboundBytesPerSec = 20_000L,
                totalInboundBytes = 50_000L * idx,
                totalOutboundBytes = 20_000L * idx,
                source = TrafficDataSource.LOCAL_ANDROID_STATS
            )
        }
        val normal = TrafficSample(
            timestampEpochMs = 6000L,
            inboundBytesPerSec = 40_000L,
            outboundBytesPerSec = 30_000L,
            totalInboundBytes = 300_000L,
            totalOutboundBytes = 150_000L,
            source = TrafficDataSource.LOCAL_ANDROID_STATS
        )
        assertNull(TrafficAnomalyDetector.detectThroughputSpike(baseline, normal))

        val spike = TrafficSample(
            timestampEpochMs = 7000L,
            inboundBytesPerSec = 40_000L,
            outboundBytesPerSec = 900_000L,
            totalInboundBytes = 340_000L,
            totalOutboundBytes = 1_050_000L,
            source = TrafficDataSource.LOCAL_ANDROID_STATS
        )
        assertNotNull(TrafficAnomalyDetector.detectThroughputSpike(baseline, spike))
    }

    @Test
    fun `detects high blocked dns query burst in rolling window`() {
        val now = 100_000L
        val logs = (1..16).map { i ->
            DomainFilterLog(
                id = i.toLong(),
                domain = "telemetry.example.com",
                action = DomainFilterAction.BLOCKED_LOCAL_VPN,
                scope = EnforcementScope.LOCAL_DEVICE_VPN,
                queryType = "A",
                timestampEpochMs = now - i * 1000L
            )
        }
        assertNotNull(TrafficAnomalyDetector.detectBlockedDnsBurst(logs, windowMs = 60_000L, nowMs = now))
    }
}
