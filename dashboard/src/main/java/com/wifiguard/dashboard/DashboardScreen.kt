package com.wifiguard.dashboard

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.HelpOutline
import androidx.compose.material.icons.outlined.ArrowDownward
import androidx.compose.material.icons.outlined.ArrowUpward
import androidx.compose.material.icons.outlined.Block
import androidx.compose.material.icons.outlined.Devices
import androidx.compose.material.icons.outlined.Dns
import androidx.compose.material.icons.outlined.PauseCircle
import androidx.compose.material.icons.outlined.PlayCircle
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material.icons.outlined.Router
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material.icons.outlined.VerifiedUser
import androidx.compose.material.icons.outlined.Wifi
import androidx.compose.material.icons.outlined.WifiOff
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.wifiguard.core.model.DeviceTrustStatus
import com.wifiguard.core.model.DomainFilterScope
import com.wifiguard.core.model.NetworkConnectionState
import com.wifiguard.core.util.Formatters
import com.wifiguard.gateway.GatewayConnectionState
import com.wifiguard.gateway.GatewayProbeState
import com.wifiguard.presentation.components.CyberCard
import com.wifiguard.presentation.components.LiveTrafficChart
import com.wifiguard.presentation.components.MetricKpiCard
import com.wifiguard.presentation.components.RouterControlUnavailableCard
import com.wifiguard.presentation.components.SectionHeader
import com.wifiguard.presentation.components.SecurityEventRow
import com.wifiguard.presentation.components.SettingsActionIcon
import com.wifiguard.presentation.components.StatusPill
import com.wifiguard.presentation.components.TouchFlowFab
import com.wifiguard.presentation.components.TouchFlowPrimaryButton
import com.wifiguard.presentation.components.TouchFlowSecondaryButton
import com.wifiguard.presentation.components.WifiGuardLogo
import com.wifiguard.presentation.theme.TouchFlowSpacing
import com.wifiguard.presentation.theme.WifiGuardColors

@Composable
fun DashboardScreen(
    viewModel: DashboardViewModel,
    hasWifiPermission: Boolean,
    onRequestWifiPermission: () -> Unit,
    onNavigateToDevices: (DeviceTrustStatus?) -> Unit,
    onNavigateToDomains: () -> Unit,
    onNavigateToSettings: () -> Unit,
    modifier: Modifier = Modifier
) {
    val state by viewModel.uiState.collectAsStateWithLifecycle()
    val net = state.networkSummary
    val gw = state.gatewayState

    Scaffold(
        modifier = modifier.fillMaxSize(),
        containerColor = WifiGuardColors.BgVoid,
        floatingActionButton = {
            if (net.isWifiConnected) {
                TouchFlowFab(
                    onClick = { viewModel.refreshNetworkAndScan() },
                    icon = Icons.Outlined.Refresh,
                    contentDescription = "Scan LAN",
                    isLoading = state.scanState.isScanning
                )
            }
        }
    ) { innerPadding ->
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding),
            contentPadding = PaddingValues(
                start = TouchFlowSpacing.Md,
                end = TouchFlowSpacing.Md,
                top = TouchFlowSpacing.Sm,
                bottom = 88.dp
            ),
            verticalArrangement = Arrangement.spacedBy(TouchFlowSpacing.Md)
        ) {
            item {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.weight(1f)
                    ) {
                        WifiGuardLogo(size = 44.dp)
                        Spacer(Modifier.width(TouchFlowSpacing.Sm))
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "WiFi Guard",
                                style = MaterialTheme.typography.headlineMedium,
                                color = WifiGuardColors.TextPrimary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            Text(
                                text = "Universal Wi-Fi Firewall & Monitor",
                                style = MaterialTheme.typography.bodySmall,
                                color = WifiGuardColors.TextSecondary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }
                    Spacer(Modifier.width(TouchFlowSpacing.Xs))
                    SettingsActionIcon(onClick = onNavigateToSettings)
                }
            }

            // Hero Network Card
            item {
                val (connBg, connFg, connLabel) = when (net.connectionState) {
                    NetworkConnectionState.CONNECTED_WIFI ->
                        Triple(WifiGuardColors.EmeraldSafe, WifiGuardColors.EmeraldText, "ONLINE")
                    NetworkConnectionState.NO_WIFI_TRANSPORT ->
                        Triple(WifiGuardColors.AmberWarn, WifiGuardColors.AmberText, "NO WI-FI")
                    NetworkConnectionState.DISCONNECTED ->
                        Triple(WifiGuardColors.RoseAlert, WifiGuardColors.RoseAlert, "OFFLINE")
                }

                CyberCard(elevated = true) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.Top
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier.weight(1f)
                        ) {
                            Icon(
                                imageVector = if (net.isWifiConnected) Icons.Outlined.Wifi else Icons.Outlined.WifiOff,
                                contentDescription = null,
                                tint = connFg,
                                modifier = Modifier.size(24.dp)
                            )
                            Spacer(Modifier.width(10.dp))
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = net.ssid ?: if (net.isWifiConnected) "Connected Wi-Fi" else "Wi-Fi Disconnected",
                                    style = MaterialTheme.typography.titleLarge,
                                    color = WifiGuardColors.TextPrimary,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                                Text(
                                    text = net.ssidAvailabilityNote,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = WifiGuardColors.TextSecondary
                                )
                            }
                        }
                        Spacer(Modifier.width(8.dp))
                        StatusPill(label = connLabel, color = connBg, textColor = connFg)
                    }

                    Spacer(Modifier.height(TouchFlowSpacing.Sm))
                    HorizontalDivider(color = WifiGuardColors.DividerLight)
                    Spacer(Modifier.height(TouchFlowSpacing.Sm))

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        InfoCell("Gateway IP", net.gatewayIp ?: "—", Modifier.weight(1f))
                        InfoCell("Device IP", net.localIp ?: "—", Modifier.weight(1f))
                        InfoCell("Link", net.linkSpeedMbps?.let { "$it Mbps" } ?: "—", Modifier.weight(0.75f))
                    }

                    Spacer(Modifier.height(TouchFlowSpacing.Sm))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier.weight(1f)
                        ) {
                            Icon(
                                Icons.Outlined.Router,
                                contentDescription = null,
                                tint = WifiGuardColors.CyanPrimary,
                                modifier = Modifier.size(16.dp)
                            )
                            Spacer(Modifier.width(6.dp))
                            Text(
                                text = gw.activeProviderName,
                                style = MaterialTheme.typography.bodySmall,
                                color = WifiGuardColors.TextSecondary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                        Spacer(Modifier.width(8.dp))
                        val isGwConnected = gw.connectionState == GatewayConnectionState.CONNECTED
                        StatusPill(
                            label = when (gw.connectionState) {
                                GatewayConnectionState.CONNECTED -> "Linked"
                                GatewayConnectionState.CONNECTING -> "Linking"
                                GatewayConnectionState.ERROR -> "Error"
                                GatewayConnectionState.LOCAL_ONLY -> "Local Mode"
                            },
                            color = if (isGwConnected) WifiGuardColors.EmeraldSafe else WifiGuardColors.AmberWarn,
                            textColor = if (isGwConnected) WifiGuardColors.EmeraldText else WifiGuardColors.AmberText
                        )
                    }

                    if (!hasWifiPermission) {
                        Spacer(Modifier.height(TouchFlowSpacing.Sm))
                        TouchFlowPrimaryButton(
                            text = "Allow Wi-Fi SSID Permission",
                            onClick = onRequestWifiPermission,
                            modifier = Modifier.fillMaxWidth()
                        )
                    }
                }
            }

            // One-Tap Whole-Network Controls Card (shown ONLY when active gateway supports control)
            item {
                if (state.gatewaySupportsWholeNetwork) {
                    CyberCard(elevated = true) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = "One-Tap Whole-Wi-Fi Controls",
                                    style = MaterialTheme.typography.titleMedium,
                                    color = WifiGuardColors.TextPrimary
                                )
                                Text(
                                    text = "Enforced across your whole Wi-Fi via ${gw.activeProviderName}",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = WifiGuardColors.TextSecondary
                                )
                            }
                            Spacer(Modifier.width(8.dp))
                            StatusPill(
                                label = "Whole Wi-Fi",
                                color = WifiGuardColors.EmeraldSafe,
                                textColor = WifiGuardColors.EmeraldText
                            )
                        }

                        Spacer(Modifier.height(TouchFlowSpacing.Sm))
                        HorizontalDivider(color = WifiGuardColors.DividerLight)
                        Spacer(Modifier.height(TouchFlowSpacing.Sm))

                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = "Block Adult / Porn Sites",
                                    style = MaterialTheme.typography.titleSmall,
                                    color = WifiGuardColors.TextPrimary
                                )
                                Text(
                                    text = "Enables Family DNS (1.1.1.3) + Adult blocklist",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = WifiGuardColors.TextSecondary
                                )
                            }
                            Spacer(Modifier.width(8.dp))
                            Switch(
                                checked = state.adultShieldActive,
                                onCheckedChange = viewModel::toggleAdultShield
                            )
                        }

                        Spacer(Modifier.height(TouchFlowSpacing.Sm))
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            TouchFlowSecondaryButton(
                                text = "Pause Device",
                                icon = Icons.Outlined.PauseCircle,
                                onClick = { onNavigateToDevices(null) },
                                modifier = Modifier.weight(1f)
                            )
                            if (state.pausedDeviceCount > 0) {
                                TouchFlowPrimaryButton(
                                    text = "Resume (${state.pausedDeviceCount})",
                                    icon = Icons.Outlined.PlayCircle,
                                    onClick = { viewModel.resumeAllPaused() },
                                    modifier = Modifier.weight(1f),
                                    minHeight = 44.dp
                                )
                            } else {
                                TouchFlowSecondaryButton(
                                    text = "Gateway",
                                    icon = Icons.Outlined.Router,
                                    onClick = onNavigateToSettings,
                                    modifier = Modifier.weight(1f)
                                )
                            }
                        }

                        state.oneTapFeedback?.let { msg ->
                            Spacer(Modifier.height(TouchFlowSpacing.Xs))
                            Text(
                                text = msg,
                                style = MaterialTheme.typography.bodySmall,
                                color = WifiGuardColors.CyanPrimary
                            )
                        }
                    }
                } else {
                    RouterControlUnavailableCard(
                        gatewayIp = net.gatewayIp ?: gw.detectedGatewayIp,
                        isProbing = gw.probeState == GatewayProbeState.PROBING,
                        detectedProviders = gw.detectedCompatibleProviders.map { it.providerName },
                        featureSummary = "pausing devices, blacklisting, whitelisting, and whole-Wi-Fi site blocking",
                        onOpenGatewaySettings = onNavigateToSettings
                    )
                }
            }

            // Device KPI Tiles (full access-control counts only when gateway enforces them)
            item {
                Column(verticalArrangement = Arrangement.spacedBy(TouchFlowSpacing.Sm)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(TouchFlowSpacing.Sm)
                    ) {
                        MetricKpiCard(
                            title = "Total Devices",
                            value = state.deviceCounts.total.toString(),
                            accent = WifiGuardColors.CyanPrimary,
                            icon = Icons.Outlined.Devices,
                            subtitle = net.ssid?.let { "On $it" }
                                ?: if (net.isWifiConnected) "On current Wi-Fi" else "Not connected",
                            onClick = { onNavigateToDevices(null) },
                            modifier = Modifier.weight(1f)
                        )
                        if (state.gatewaySupportsWholeNetwork) {
                            MetricKpiCard(
                                title = "Trusted",
                                value = state.deviceCounts.trusted.toString(),
                                accent = WifiGuardColors.EmeraldText,
                                icon = Icons.Outlined.VerifiedUser,
                                subtitle = "Whitelisted",
                                onClick = { onNavigateToDevices(DeviceTrustStatus.TRUSTED) },
                                modifier = Modifier.weight(1f)
                            )
                        } else {
                            MetricKpiCard(
                                title = "Online Now",
                                value = state.deviceCounts.online.toString(),
                                accent = WifiGuardColors.EmeraldText,
                                icon = Icons.Outlined.Wifi,
                                subtitle = "Active on LAN",
                                onClick = { onNavigateToDevices(null) },
                                modifier = Modifier.weight(1f)
                            )
                        }
                    }
                    if (state.gatewaySupportsWholeNetwork) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(TouchFlowSpacing.Sm)
                        ) {
                            MetricKpiCard(
                                title = "Unknown",
                                value = state.deviceCounts.unknown.toString(),
                                accent = WifiGuardColors.AmberText,
                                icon = Icons.AutoMirrored.Outlined.HelpOutline,
                                subtitle = "${state.deviceCounts.pending} pending",
                                onClick = { onNavigateToDevices(DeviceTrustStatus.PENDING_APPROVAL) },
                                modifier = Modifier.weight(1f)
                            )
                            MetricKpiCard(
                                title = "Blacklisted",
                                value = state.deviceCounts.blacklisted.toString(),
                                accent = WifiGuardColors.RoseAlert,
                                icon = Icons.Outlined.Block,
                                subtitle = "Blocked list",
                                onClick = { onNavigateToDevices(DeviceTrustStatus.BLACKLISTED) },
                                modifier = Modifier.weight(1f)
                            )
                        }
                    }
                }
            }

            // Live Traffic Summary & Sparkline
            item {
                Column(verticalArrangement = Arrangement.spacedBy(TouchFlowSpacing.Sm)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(TouchFlowSpacing.Sm)
                    ) {
                        MetricKpiCard(
                            title = "Inbound",
                            value = Formatters.formatBytesPerSec(state.trafficSummary.currentInboundBps),
                            accent = WifiGuardColors.CyanPrimary,
                            icon = Icons.Outlined.ArrowDownward,
                            subtitle = Formatters.formatBytes(state.trafficSummary.windowInboundBytes),
                            modifier = Modifier.weight(1f)
                        )
                        MetricKpiCard(
                            title = "Outbound",
                            value = Formatters.formatBytesPerSec(state.trafficSummary.currentOutboundBps),
                            accent = WifiGuardColors.CoralAccent,
                            icon = Icons.Outlined.ArrowUpward,
                            subtitle = Formatters.formatBytes(state.trafficSummary.windowOutboundBytes),
                            modifier = Modifier.weight(1f)
                        )
                    }
                    LiveTrafficChart(samples = state.recentSamples)
                    Text(
                        text = "Source: ${state.trafficSummary.source.label}",
                        style = MaterialTheme.typography.labelMedium,
                        color = WifiGuardColors.TextMuted
                    )
                }
            }

            // Quick Protection Status
            item {
                CyberCard {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier.weight(1f)
                        ) {
                            Icon(
                                Icons.Outlined.Dns,
                                contentDescription = null,
                                tint = if (state.domainFilterScope == DomainFilterScope.INACTIVE) {
                                    WifiGuardColors.TextMuted
                                } else {
                                    WifiGuardColors.CyanPrimary
                                }
                            )
                            Spacer(Modifier.width(10.dp))
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = "DNS Shield: ${state.domainFilterScope.label}",
                                    style = MaterialTheme.typography.titleSmall,
                                    color = WifiGuardColors.TextPrimary
                                )
                                Text(
                                    text = state.domainFilterScope.summary,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = WifiGuardColors.TextSecondary
                                )
                            }
                        }
                        Spacer(Modifier.width(8.dp))
                        TouchFlowSecondaryButton(
                            text = "Open",
                            onClick = onNavigateToDomains,
                            minHeight = 40.dp
                        )
                    }
                    Spacer(Modifier.height(TouchFlowSpacing.Sm))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Icon(
                            Icons.Outlined.Shield,
                            contentDescription = null,
                            tint = WifiGuardColors.CyanPrimary,
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(Modifier.width(8.dp))
                        Text(
                            text = state.scanState.statusNote,
                            style = MaterialTheme.typography.bodySmall,
                            color = WifiGuardColors.TextSecondary,
                            modifier = Modifier.weight(1f)
                        )
                    }
                }
            }

            // Recent Security Events
            item {
                CyberCard(elevated = true) {
                    SectionHeader(
                        title = "Recent Security Events",
                        subtitle = "Discovery, firewall, gateway, and anomaly activity"
                    )
                    Spacer(Modifier.height(TouchFlowSpacing.Xs))
                    if (state.recentEvents.isEmpty()) {
                        Text(
                            text = "No security events recorded yet. Tap the Scan button to inspect your network.",
                            style = MaterialTheme.typography.bodySmall,
                            color = WifiGuardColors.TextMuted
                        )
                    } else {
                        state.recentEvents.forEachIndexed { idx, event ->
                            SecurityEventRow(event = event, nowMs = state.nowEpochMs)
                            if (idx < state.recentEvents.lastIndex) {
                                HorizontalDivider(color = WifiGuardColors.DividerLight)
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun InfoCell(label: String, value: String, modifier: Modifier = Modifier) {
    Column(modifier = modifier) {
        Text(text = label, style = MaterialTheme.typography.labelMedium, color = WifiGuardColors.TextMuted)
        Text(
            text = value,
            style = MaterialTheme.typography.bodyMedium,
            fontFamily = FontFamily.Monospace,
            color = WifiGuardColors.TextPrimary,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
    }
}
