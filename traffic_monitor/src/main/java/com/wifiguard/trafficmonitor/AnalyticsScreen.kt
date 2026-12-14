package com.wifiguard.trafficmonitor

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.ArrowDownward
import androidx.compose.material.icons.outlined.ArrowUpward
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.wifiguard.core.model.TrafficTimeframe
import com.wifiguard.core.util.Formatters
import com.wifiguard.presentation.components.CyberCard
import com.wifiguard.presentation.components.LiveTrafficChart
import com.wifiguard.presentation.components.MetricKpiCard
import com.wifiguard.presentation.components.SectionHeader
import com.wifiguard.presentation.components.SecurityEventRow
import com.wifiguard.presentation.components.SettingsActionIcon
import com.wifiguard.presentation.components.StatusPill
import com.wifiguard.presentation.theme.TouchFlowRadius
import com.wifiguard.presentation.theme.TouchFlowSpacing
import com.wifiguard.presentation.theme.WifiGuardColors

@Composable
fun AnalyticsScreen(
    viewModel: AnalyticsViewModel,
    onNavigateToSettings: () -> Unit = {},
    modifier: Modifier = Modifier
) {
    val state by viewModel.uiState.collectAsStateWithLifecycle()

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(
            horizontal = TouchFlowSpacing.Md,
            vertical = TouchFlowSpacing.Sm
        ),
        verticalArrangement = Arrangement.spacedBy(TouchFlowSpacing.Sm)
    ) {
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "Traffic & Analytics",
                        style = MaterialTheme.typography.headlineMedium,
                        color = WifiGuardColors.TextPrimary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Text(
                        text = "Source: ${state.summary.source.label}",
                        style = MaterialTheme.typography.bodySmall,
                        color = WifiGuardColors.TextSecondary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                Spacer(Modifier.width(TouchFlowSpacing.Sm))
                SettingsActionIcon(onClick = onNavigateToSettings)
            }
        }

        item {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                TrafficTimeframe.entries.forEach { tf ->
                    FilterChip(
                        selected = state.timeframe == tf,
                        onClick = { viewModel.selectTimeframe(tf) },
                        modifier = Modifier.defaultMinSize(minHeight = 36.dp),
                        shape = RoundedCornerShape(TouchFlowRadius.Full),
                        colors = FilterChipDefaults.filterChipColors(
                            selectedContainerColor = WifiGuardColors.PrimarySoftBg,
                            selectedLabelColor = WifiGuardColors.CyanPrimary
                        ),
                        label = { Text(tf.label, maxLines = 1, softWrap = false) }
                    )
                }
            }
        }

        item {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(TouchFlowSpacing.Sm)) {
                MetricKpiCard(
                    title = "Inbound (${state.timeframe.label})",
                    value = Formatters.formatBytes(state.summary.windowInboundBytes),
                    accent = WifiGuardColors.CyanPrimary,
                    icon = Icons.Outlined.ArrowDownward,
                    subtitle = "Peak ${Formatters.formatBytesPerSec(state.summary.peakInboundBps)}",
                    modifier = Modifier.weight(1f)
                )
                MetricKpiCard(
                    title = "Outbound (${state.timeframe.label})",
                    value = Formatters.formatBytes(state.summary.windowOutboundBytes),
                    accent = WifiGuardColors.CoralAccent,
                    icon = Icons.Outlined.ArrowUpward,
                    subtitle = "Peak ${Formatters.formatBytesPerSec(state.summary.peakOutboundBps)}",
                    modifier = Modifier.weight(1f)
                )
            }
        }

        item {
            LiveTrafficChart(samples = state.samples)
        }

        // Encryption & Privacy Notice
        item {
            CyberCard(
                containerColor = WifiGuardColors.PrimarySoftBg,
                borderColor = WifiGuardColors.CyanPrimary.copy(alpha = 0.25f)
            ) {
                Row(verticalAlignment = Alignment.Top) {
                    Icon(Icons.Outlined.Lock, contentDescription = null, tint = WifiGuardColors.CyanPrimary)
                    Spacer(Modifier.width(10.dp))
                    Column {
                        Text("Encryption & Privacy Boundary", style = MaterialTheme.typography.titleSmall, color = WifiGuardColors.TextPrimary)
                        Spacer(Modifier.height(2.dp))
                        Text(
                            text = "WiFi Guard respects TLS/HTTPS end-to-end encryption and never injects root certificates or performs unauthorized MITM content inspection.",
                            style = MaterialTheme.typography.bodySmall,
                            color = WifiGuardColors.TextSecondary
                        )
                    }
                }
            }
        }

        // Protocol Insights
        item {
            CyberCard(elevated = true) {
                SectionHeader(title = "Protocol & Telemetry Breakdown")
                Spacer(Modifier.height(8.dp))
                state.protocolInsights.forEachIndexed { idx, insight ->
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(vertical = 8.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(insight.protocolName, style = MaterialTheme.typography.titleSmall, color = WifiGuardColors.TextPrimary)
                            Text(insight.detail, style = MaterialTheme.typography.bodySmall, color = WifiGuardColors.TextSecondary)
                        }
                        if (insight.count > 0) {
                            Spacer(Modifier.width(8.dp))
                            StatusPill(
                                label = insight.count.toString(),
                                color = WifiGuardColors.CyanPrimary,
                                textColor = WifiGuardColors.PrimaryPressed
                            )
                        }
                    }
                    if (idx < state.protocolInsights.lastIndex) {
                        HorizontalDivider(color = WifiGuardColors.DividerLight)
                    }
                }
            }
        }

        // Per-device Traffic
        item {
            CyberCard(elevated = true) {
                SectionHeader(
                    title = "Per-Device Traffic",
                    subtitle = "Populated when an active gateway adapter exposes per-client counters"
                )
                Spacer(Modifier.height(8.dp))
                if (state.perDeviceTraffic.isEmpty()) {
                    Text(
                        text = "Per-device LAN counters are unavailable. Android apps cannot observe other Wi-Fi devices' traffic without a compatible gateway adapter.",
                        style = MaterialTheme.typography.bodySmall,
                        color = WifiGuardColors.TextSecondary
                    )
                } else {
                    state.perDeviceTraffic.forEach { dev ->
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(vertical = 6.dp),
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Text(dev.effectiveName, style = MaterialTheme.typography.bodyMedium, color = WifiGuardColors.TextPrimary)
                            Text(
                                "↓ ${Formatters.formatBytes(dev.rxBytes)} / ↑ ${Formatters.formatBytes(dev.txBytes)}",
                                style = MaterialTheme.typography.labelMedium,
                                fontFamily = FontFamily.Monospace,
                                color = WifiGuardColors.CyanPrimary
                            )
                        }
                    }
                }
            }
        }

        // Suspicious Patterns
        item {
            CyberCard(elevated = true) {
                SectionHeader(
                    title = "Detected Traffic Anomalies",
                    subtitle = "Threshold-based outbound spikes & blocked DNS query bursts"
                )
                Spacer(Modifier.height(8.dp))
                if (state.anomalyEvents.isEmpty()) {
                    Text(
                        text = "No suspicious throughput spikes or DNS burst patterns observed.",
                        style = MaterialTheme.typography.bodySmall,
                        color = WifiGuardColors.TextSecondary
                    )
                } else {
                    state.anomalyEvents.forEach { ev ->
                        SecurityEventRow(event = ev, nowMs = state.nowEpochMs)
                    }
                }
            }
        }
    }
}
