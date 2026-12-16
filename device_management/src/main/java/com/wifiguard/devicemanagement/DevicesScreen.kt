package com.wifiguard.devicemanagement

import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Block
import androidx.compose.material.icons.outlined.Check
import androidx.compose.material.icons.outlined.Computer
import androidx.compose.material.icons.outlined.DeleteSweep
import androidx.compose.material.icons.outlined.DevicesOther
import androidx.compose.material.icons.outlined.PauseCircle
import androidx.compose.material.icons.outlined.PhoneAndroid
import androidx.compose.material.icons.outlined.PlayCircle
import androidx.compose.material.icons.outlined.Print
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material.icons.outlined.Router
import androidx.compose.material.icons.outlined.Sensors
import androidx.compose.material.icons.outlined.TabletAndroid
import androidx.compose.material.icons.outlined.Tv
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SwipeToDismissBox
import androidx.compose.material3.SwipeToDismissBoxValue
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberSwipeToDismissBoxState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.wifiguard.core.model.BlacklistReason
import com.wifiguard.core.model.ConnectionStatus
import com.wifiguard.core.model.DeviceTrustStatus
import com.wifiguard.core.model.DeviceType
import com.wifiguard.core.model.NetworkDevice
import com.wifiguard.core.model.WhitelistCategory
import com.wifiguard.core.util.Formatters
import com.wifiguard.firewall.FirewallPolicyEvaluator
import com.wifiguard.gateway.GatewayProbeState
import com.wifiguard.presentation.components.ConfirmationDialog
import com.wifiguard.presentation.components.CyberCard
import com.wifiguard.presentation.components.RouterControlUnavailableCard
import com.wifiguard.presentation.components.SettingsActionIcon
import com.wifiguard.presentation.components.StatusPill
import com.wifiguard.presentation.components.TouchFlowFab
import com.wifiguard.presentation.components.TouchFlowSearchField
import com.wifiguard.presentation.components.TouchFlowSecondaryButton
import com.wifiguard.presentation.components.UnsupportedFeatureBanner
import com.wifiguard.presentation.theme.TouchFlowRadius
import com.wifiguard.presentation.theme.TouchFlowSpacing
import com.wifiguard.presentation.theme.WifiGuardColors

@Composable
fun DevicesScreen(
    viewModel: DevicesViewModel,
    onDeviceClick: (String) -> Unit,
    onNavigateToSettings: () -> Unit = {},
    modifier: Modifier = Modifier
) {
    val state by viewModel.uiState.collectAsStateWithLifecycle()
    val haptics = LocalHapticFeedback.current
    var pendingBlockDevice by remember { mutableStateOf<NetworkDevice?>(null) }
    var pendingPauseDevice by remember { mutableStateOf<NetworkDevice?>(null) }
    var showClearConfirm by remember { mutableStateOf(false) }

    val gw = state.gatewayState
    val canControlDevices = FirewallPolicyEvaluator.hasWholeNetworkAccessControl(gw.capabilityMatrix)
    val visibleFilters = if (canControlDevices) {
        DeviceFilter.entries
    } else {
        listOf(DeviceFilter.ALL, DeviceFilter.ONLINE)
    }

    Scaffold(
        modifier = modifier.fillMaxSize(),
        containerColor = WifiGuardColors.BgVoid,
        floatingActionButton = {
            TouchFlowFab(
                onClick = { viewModel.scanNow() },
                icon = Icons.Outlined.Refresh,
                contentDescription = "Scan Network",
                isLoading = state.scanState.isScanning
            )
        }
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
        ) {
            Column(
                modifier = Modifier.padding(
                    horizontal = TouchFlowSpacing.Md,
                    vertical = TouchFlowSpacing.Sm
                )
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "Network Devices",
                            style = MaterialTheme.typography.headlineMedium,
                            color = WifiGuardColors.TextPrimary,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        val headerSubtitle = if (state.isWifiConnected) {
                            val wifiLabel = state.currentWifiName ?: "Current Wi-Fi"
                            "$wifiLabel • ${state.scanState.statusNote}"
                        } else {
                            "Connect to Wi-Fi to view devices"
                        }
                        Text(
                            text = headerSubtitle,
                            style = MaterialTheme.typography.bodySmall,
                            color = WifiGuardColors.TextSecondary,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    Spacer(Modifier.width(TouchFlowSpacing.Sm))
                    IconButton(
                        onClick = { showClearConfirm = true },
                        modifier = Modifier.defaultMinSize(44.dp, 44.dp)
                    ) {
                        Icon(
                            imageVector = Icons.Outlined.DeleteSweep,
                            contentDescription = "Clear Unverified",
                            tint = WifiGuardColors.TextSecondary
                        )
                    }
                    Spacer(Modifier.width(4.dp))
                    SettingsActionIcon(onClick = onNavigateToSettings)
                }

                Spacer(Modifier.height(TouchFlowSpacing.Sm))
                if (state.scanState.statusNote.contains("VPN", ignoreCase = true)) {
                    UnsupportedFeatureBanner(
                        title = "External VPN Active During Scan",
                        message = state.scanState.statusNote
                    )
                    Spacer(Modifier.height(TouchFlowSpacing.Sm))
                }
                TouchFlowSearchField(
                    value = state.searchQuery,
                    onValueChange = viewModel::updateSearch,
                    placeholder = "Search name, IP, MAC, vendor..."
                )

                Spacer(Modifier.height(TouchFlowSpacing.Xs))
                Row(
                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    visibleFilters.forEach { filter ->
                        val selected = state.selectedFilter == filter
                        FilterChip(
                            selected = selected,
                            onClick = { viewModel.selectFilter(filter) },
                            modifier = Modifier.defaultMinSize(minHeight = 36.dp),
                            shape = RoundedCornerShape(TouchFlowRadius.Full),
                            colors = FilterChipDefaults.filterChipColors(
                                selectedContainerColor = WifiGuardColors.PrimarySoftBg,
                                selectedLabelColor = WifiGuardColors.CyanPrimary
                            ),
                            label = {
                                Text(
                                    text = filter.label,
                                    style = MaterialTheme.typography.labelMedium,
                                    maxLines = 1,
                                    softWrap = false
                                )
                            }
                        )
                    }
                }
            }

            if (state.devices.isEmpty()) {
                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(TouchFlowSpacing.Lg),
                    verticalArrangement = Arrangement.Center,
                    horizontalAlignment = Alignment.CenterHorizontally
                ) {
                    Text(
                        text = "No matching devices found",
                        style = MaterialTheme.typography.titleMedium,
                        color = WifiGuardColors.TextPrimary
                    )
                    Spacer(Modifier.height(TouchFlowSpacing.Xs))
                    Text(
                        text = "Tap the Scan button while connected to Wi-Fi to discover active hosts on your subnet.",
                        style = MaterialTheme.typography.bodySmall,
                        color = WifiGuardColors.TextSecondary
                    )
                }
            } else {
                LazyColumn(
                    modifier = Modifier.fillMaxSize(),
                    contentPadding = PaddingValues(
                        start = TouchFlowSpacing.Md,
                        end = TouchFlowSpacing.Md,
                        top = TouchFlowSpacing.Xs,
                        bottom = 88.dp
                    ),
                    verticalArrangement = Arrangement.spacedBy(TouchFlowSpacing.Sm)
                ) {
                    if (!canControlDevices) {
                        item {
                            RouterControlUnavailableCard(
                                gatewayIp = gw.detectedGatewayIp ?: gw.capabilityMatrix.gatewayIp,
                                isProbing = gw.probeState == GatewayProbeState.PROBING,
                                detectedProviders = gw.detectedCompatibleProviders.map { it.providerName },
                                featureSummary = "pausing, blacklisting, or whitelisting devices",
                                onOpenGatewaySettings = onNavigateToSettings
                            )
                        }
                    }
                    items(state.devices, key = { it.id }) { device ->
                        SwipeableDeviceCard(
                            device = device,
                            canControlDevices = canControlDevices,
                            onClick = { onDeviceClick(device.id) },
                            onQuickApprove = {
                                haptics.performHapticFeedback(HapticFeedbackType.LongPress)
                                viewModel.approveToWhitelist(device.id, WhitelistCategory.TRUSTED)
                            },
                            onQuickBlock = { pendingBlockDevice = device },
                            onPauseToggle = {
                                haptics.performHapticFeedback(HapticFeedbackType.LongPress)
                                if (device.isPausedAt(System.currentTimeMillis())) {
                                    viewModel.resumeDevice(device.id)
                                } else {
                                    pendingPauseDevice = device
                                }
                            }
                        )
                    }
                }
            }
        }
    }

    pendingBlockDevice?.let { target ->
        ConfirmationDialog(
            title = "Blacklist ${target.effectiveName}?",
            message = "Mark this host as unauthorized locally and attempt gateway blocking if supported.",
            confirmLabel = "Block",
            onConfirm = {
                viewModel.blacklistDevice(target.id, BlacklistReason.UNAUTHORIZED)
                pendingBlockDevice = null
            },
            onDismiss = { pendingBlockDevice = null }
        )
    }

    pendingPauseDevice?.let { target ->
        PauseDurationDialog(
            deviceName = target.effectiveName,
            onSelectMinutes = { mins ->
                viewModel.pauseDevice(target.id, mins)
                pendingPauseDevice = null
            },
            onDismiss = { pendingPauseDevice = null }
        )
    }

    if (showClearConfirm) {
        ConfirmationDialog(
            title = "Clear Unverified Devices?",
            message = "Removes unknown, pending, and phantom scan entries while keeping Trusted, Blacklisted, Gateway, and your own device.",
            confirmLabel = "Clear",
            onConfirm = {
                viewModel.clearUnverifiedDevices()
                showClearConfirm = false
            },
            onDismiss = { showClearConfirm = false }
        )
    }
}

@Composable
fun PauseDurationDialog(
    deviceName: String,
    onSelectMinutes: (Int?) -> Unit,
    onDismiss: () -> Unit
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        shape = RoundedCornerShape(TouchFlowRadius.XLarge),
        containerColor = WifiGuardColors.BgCardElevated,
        title = {
            Text(
                text = "Pause Internet: $deviceName",
                style = MaterialTheme.typography.titleLarge,
                color = WifiGuardColors.TextPrimary
            )
        },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    text = "Choose how long to pause this device (auto-resumes when timer ends):",
                    style = MaterialTheme.typography.bodySmall,
                    color = WifiGuardColors.TextSecondary
                )
                val presets = listOf(
                    30 to "30 minutes (Quick break)",
                    60 to "1 hour (Study focus)",
                    120 to "2 hours (Exam mode)",
                    240 to "4 hours (Evening block)",
                    null to "Until I resume manually"
                )
                presets.forEach { (mins, label) ->
                    TouchFlowSecondaryButton(
                        text = label,
                        onClick = { onSelectMinutes(mins) },
                        modifier = Modifier.fillMaxWidth(),
                        minHeight = 44.dp
                    )
                }
            }
        },
        confirmButton = {},
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Cancel") }
        }
    )
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun SwipeableDeviceCard(
    device: NetworkDevice,
    canControlDevices: Boolean,
    onClick: () -> Unit,
    onQuickApprove: () -> Unit,
    onQuickBlock: () -> Unit,
    onPauseToggle: () -> Unit
) {
    val canSwipe = canControlDevices && !device.isLocalDevice && !device.isGateway
    if (!canSwipe) {
        DeviceListCard(
            device = device,
            canControlDevices = canControlDevices,
            onClick = onClick,
            onPauseToggle = null
        )
        return
    }

    val dismissState = rememberSwipeToDismissBoxState(
        confirmValueChange = { value ->
            when (value) {
                SwipeToDismissBoxValue.StartToEnd -> {
                    onQuickApprove()
                    false
                }
                SwipeToDismissBoxValue.EndToStart -> {
                    onQuickBlock()
                    false
                }
                SwipeToDismissBoxValue.Settled -> false
            }
        }
    )

    SwipeToDismissBox(
        state = dismissState,
        backgroundContent = {
            val isApprove = dismissState.dismissDirection == SwipeToDismissBoxValue.StartToEnd
            val bgColor = when (dismissState.dismissDirection) {
                SwipeToDismissBoxValue.StartToEnd -> WifiGuardColors.EmeraldSafe.copy(alpha = 0.2f)
                SwipeToDismissBoxValue.EndToStart -> WifiGuardColors.ErrorSoftBg
                SwipeToDismissBoxValue.Settled -> Color.Transparent
            }
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .clip(RoundedCornerShape(TouchFlowRadius.Large))
                    .background(bgColor)
                    .padding(horizontal = 20.dp),
                contentAlignment = if (isApprove) Alignment.CenterStart else Alignment.CenterEnd
            ) {
                if (dismissState.dismissDirection != SwipeToDismissBoxValue.Settled) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(
                            imageVector = if (isApprove) Icons.Outlined.Check else Icons.Outlined.Block,
                            contentDescription = null,
                            tint = if (isApprove) WifiGuardColors.EmeraldText else WifiGuardColors.RoseAlert
                        )
                        Spacer(Modifier.width(6.dp))
                        Text(
                            text = if (isApprove) "Trust" else "Block",
                            style = MaterialTheme.typography.labelLarge,
                            color = if (isApprove) WifiGuardColors.EmeraldText else WifiGuardColors.RoseAlert
                        )
                    }
                }
            }
        }
    ) {
        DeviceListCard(
            device = device,
            canControlDevices = canControlDevices,
            onClick = onClick,
            onPauseToggle = onPauseToggle
        )
    }
}

@Composable
private fun DeviceListCard(
    device: NetworkDevice,
    canControlDevices: Boolean,
    onClick: () -> Unit,
    onPauseToggle: (() -> Unit)?
) {
    val nowMs = System.currentTimeMillis()
    val isPaused = canControlDevices && device.isPausedAt(nowMs)
    val (trustBg, trustFg, trustLabel) = if (!canControlDevices) {
        when {
            device.isGateway -> Triple(WifiGuardColors.CyanPrimary, WifiGuardColors.PrimaryPressed, "GATEWAY")
            device.isLocalDevice -> Triple(WifiGuardColors.CyanPrimary, WifiGuardColors.PrimaryPressed, "THIS PHONE")
            device.connectionStatus == ConnectionStatus.ONLINE -> Triple(WifiGuardColors.EmeraldSafe, WifiGuardColors.EmeraldText, "ONLINE")
            else -> Triple(WifiGuardColors.TextMuted, WifiGuardColors.TextSecondary, "OFFLINE")
        }
    } else {
        when {
            isPaused -> Triple(WifiGuardColors.CoralAccent, WifiGuardColors.RosePressed, "PAUSED")
            device.trustStatus == DeviceTrustStatus.TRUSTED -> Triple(WifiGuardColors.EmeraldSafe, WifiGuardColors.EmeraldText, "TRUSTED")
            device.trustStatus == DeviceTrustStatus.PENDING_APPROVAL -> Triple(WifiGuardColors.AmberWarn, WifiGuardColors.AmberText, "PENDING")
            device.trustStatus == DeviceTrustStatus.UNKNOWN -> Triple(WifiGuardColors.TextMuted, WifiGuardColors.TextSecondary, "UNKNOWN")
            else -> Triple(WifiGuardColors.RoseAlert, WifiGuardColors.RoseAlert, "BLOCKED")
        }
    }
    val statusDotColor = when (device.connectionStatus) {
        ConnectionStatus.ONLINE -> WifiGuardColors.EmeraldSafe
        ConnectionStatus.STALE -> WifiGuardColors.AmberWarn
        ConnectionStatus.OFFLINE -> WifiGuardColors.TextMuted
    }

    // Avoid duplicating raw IP in both headline and subtitle when hostname is unavailable
    val titleText = if (device.customName.isNullOrBlank() && device.effectiveName == device.ipAddress) {
        "Unidentified Host"
    } else {
        device.effectiveName
    }
    val addressLine = buildString {
        append(device.ipAddress ?: "IP unavailable")
        if (device.macAddress != null) {
            append(" • ${device.macAddress}")
        } else {
            append(" • MAC restricted")
        }
    }

    CyberCard(onClick = onClick, elevated = true) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .defaultMinSize(minHeight = 48.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Box(contentAlignment = Alignment.BottomEnd) {
                Box(
                    modifier = Modifier
                        .size(42.dp)
                        .clip(RoundedCornerShape(TouchFlowRadius.Medium))
                        .background(WifiGuardColors.PrimarySoftBg),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(
                        imageVector = iconForDeviceType(device.deviceType),
                        contentDescription = device.deviceType.name,
                        tint = WifiGuardColors.CyanPrimary,
                        modifier = Modifier.size(22.dp)
                    )
                }
                Box(
                    modifier = Modifier
                        .size(11.dp)
                        .clip(CircleShape)
                        .background(Color.White)
                        .padding(1.5.dp)
                        .clip(CircleShape)
                        .background(statusDotColor)
                )
            }
            Spacer(Modifier.width(TouchFlowSpacing.Sm))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = titleText,
                    style = MaterialTheme.typography.titleSmall,
                    color = WifiGuardColors.TextPrimary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Spacer(Modifier.height(2.dp))
                Text(
                    text = addressLine,
                    style = MaterialTheme.typography.labelMedium,
                    fontFamily = FontFamily.Monospace,
                    color = WifiGuardColors.TextSecondary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                device.vendor?.let {
                    Text(
                        text = it,
                        style = MaterialTheme.typography.bodySmall,
                        color = WifiGuardColors.TextMuted,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
            Spacer(Modifier.width(8.dp))
            StatusPill(label = trustLabel, color = trustBg, textColor = trustFg)
            if (onPauseToggle != null) {
                Spacer(Modifier.width(4.dp))
                IconButton(
                    onClick = onPauseToggle,
                    modifier = Modifier.defaultMinSize(44.dp, 44.dp)
                ) {
                    Icon(
                        imageVector = if (isPaused) Icons.Outlined.PlayCircle else Icons.Outlined.PauseCircle,
                        contentDescription = if (isPaused) "Resume Internet" else "Pause Internet",
                        tint = if (isPaused) WifiGuardColors.EmeraldText else WifiGuardColors.CyanPrimary
                    )
                }
            }
        }
        if (device.rxBytes != null || device.txBytes != null) {
            Spacer(Modifier.height(8.dp))
            Text(
                text = "Gateway traffic: ↓ ${Formatters.formatBytes(device.rxBytes)}  ↑ ${Formatters.formatBytes(device.txBytes)}",
                style = MaterialTheme.typography.labelMedium,
                color = WifiGuardColors.CyanPrimary
            )
        }
    }
}

fun iconForDeviceType(type: DeviceType): ImageVector = when (type) {
    DeviceType.ROUTER -> Icons.Outlined.Router
    DeviceType.PHONE -> Icons.Outlined.PhoneAndroid
    DeviceType.TABLET -> Icons.Outlined.TabletAndroid
    DeviceType.COMPUTER -> Icons.Outlined.Computer
    DeviceType.SMART_TV -> Icons.Outlined.Tv
    DeviceType.PRINTER -> Icons.Outlined.Print
    DeviceType.IOT -> Icons.Outlined.Sensors
    DeviceType.UNKNOWN -> Icons.Outlined.DevicesOther
}
