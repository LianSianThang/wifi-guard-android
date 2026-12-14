package com.wifiguard.core.model

enum class TrafficDataSource(val label: String) {
    LOCAL_ANDROID_STATS("This Android Device (TrafficStats)"),
    GATEWAY_AGGREGATE("Gateway WAN Counters"),
    GATEWAY_PER_DEVICE("Gateway Per-Device Counters")
}

enum class TrafficTimeframe(val label: String, val durationMs: Long) {
    HOUR_1("1H", 3_600_000L),
    HOURS_24("24H", 86_400_000L),
    DAYS_7("7D", 604_800_000L)
}

data class TrafficSample(
    val id: Long = 0L,
    val timestampEpochMs: Long,
    val inboundBytesPerSec: Long,
    val outboundBytesPerSec: Long,
    val totalInboundBytes: Long,
    val totalOutboundBytes: Long,
    val source: TrafficDataSource
)

data class TrafficSummary(
    val currentInboundBps: Long = 0L,
    val currentOutboundBps: Long = 0L,
    val windowInboundBytes: Long = 0L,
    val windowOutboundBytes: Long = 0L,
    val peakInboundBps: Long = 0L,
    val peakOutboundBps: Long = 0L,
    val source: TrafficDataSource = TrafficDataSource.LOCAL_ANDROID_STATS
)

data class ProtocolInsight(
    val protocolName: String,
    val detail: String,
    val count: Int,
    val isEncryptedNoticeRequired: Boolean = false
)

enum class EventSeverity {
    INFO,
    WARNING,
    CRITICAL
}

enum class EventCategory {
    DISCOVERY,
    FIREWALL,
    DOMAIN_FILTER,
    TRAFFIC_ANOMALY,
    GATEWAY
}

data class SecurityEvent(
    val id: Long = 0L,
    val timestampEpochMs: Long,
    val severity: EventSeverity,
    val category: EventCategory,
    val title: String,
    val description: String,
    val relatedDeviceId: String? = null
)
