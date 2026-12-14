package com.wifiguard.devicemanagement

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
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material.icons.outlined.Edit
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.wifiguard.core.model.BlacklistReason
import com.wifiguard.core.model.DeviceTrustStatus
import com.wifiguard.core.model.GatewayCapability
import com.wifiguard.core.model.NetworkDevice
import com.wifiguard.core.model.WhitelistCategory
import com.wifiguard.core.util.Formatters
import com.wifiguard.gateway.GatewayProbeState
import com.wifiguard.presentation.components.ConfirmationDialog
import com.wifiguard.presentation.components.CyberCard
import com.wifiguard.presentation.components.RouterControlUnavailableCard
import com.wifiguard.presentation.components.StatusPill
import com.wifiguard.presentation.components.TouchFlowDestructiveButton
import com.wifiguard.presentation.components.TouchFlowPrimaryButton
import com.wifiguard.presentation.components.TouchFlowSecondaryButton
import com.wifiguard.presentation.theme.TouchFlowRadius
import com.wifiguard.presentation.theme.TouchFlowSpacing
import com.wifiguard.presentation.theme.WifiGuardColors

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun DeviceDetailScreen(
    deviceId: String,
    viewModel: DevicesViewModel,
    onBack: () -> Unit,
    onNavigateToSettings: () -> Unit = {}
) {
    val uiState by viewModel.uiState.collectAsStateWithLifecycle()
    val device by viewModel.observeDevice(deviceId).collectAsStateWithLifecycle(initialValue = null)
    val snackbarHostState = remember { SnackbarHostState() }

    var showRenameDialog by remember { mutableStateOf(false) }
    var showWhitelistPicker by remember { mutableStateOf(false) }
    var showPauseDialog by remember { mutableStateOf(false) }
    var pendingConfirm by remember { mutableStateOf<ConfirmAction?>(null) }

    LaunchedEffect(uiState.lastFeedbackMessage) {
        val msg = uiState.lastFeedbackMessage
        if (msg != null) {
            snackbarHostState.showSnackbar(msg)
            viewModel.clearFeedback()
        }
    }

    Scaffold(
        containerColor = WifiGuardColors.BgVoid,
        snackbarHost = { SnackbarHost(snackbarHostState) },
        topBar = {
            TopAppBar(
                colors = TopAppBarDefaults.topAppBarColors(containerColor = WifiGuardColors.BgCardElevated),
                title = {
                    Text(
                        text = device?.effectiveName ?: "Device Details",
                        color = WifiGuardColors.TextPrimary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                },
                navigationIcon = {
                    IconButton(onClick = onBack, modifier = Modifier.defaultMinSize(44.dp, 44.dp)) {
                        Icon(Icons.AutoMirrored.Outlined.ArrowBack, contentDescription = "Back", tint = WifiGuardColors.TextPrimary)
                    }
                },
                actions = {
                    if (device != null) {
                        IconButton(onClick = { showRenameDialog = true }, modifier = Modifier.defaultMinSize(44.dp, 44.dp)) {
                            Icon(Icons.Outlined.Edit, contentDescription = "Rename", tint = WifiGuardColors.CyanPrimary)
                        }
                    }
                }
            )
        }
    ) { padding ->
        val d = device
        if (d == null) {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(padding)
                    .padding(24.dp),
                verticalArrangement = Arrangement.Center,
                horizontalAlignment = Alignment.CenterHorizontally
            ) {
                Text("Device record not found.", color = WifiGuardColors.TextSecondary)
            }
            return@Scaffold
        }

        val gw = uiState.gatewayState
        val matrix = gw.capabilityMatrix
        val canWhitelist = matrix.isSupported(GatewayCapability.WHITELIST) ||
            matrix.isSupported(GatewayCapability.MAC_FILTERING)
        val canBlockOrPause = matrix.isSupported(GatewayCapability.BLACKLIST) ||
            matrix.isSupported(GatewayCapability.MAC_FILTERING)
        val canDisconnect = matrix.isSupported(GatewayCapability.DEVICE_DISCONNECTION)
        val hasAnyControl = canWhitelist || canBlockOrPause || canDisconnect

        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding),
            contentPadding = PaddingValues(TouchFlowSpacing.Md),
            verticalArrangement = Arrangement.spacedBy(TouchFlowSpacing.Sm)
        ) {
            item {
                val (trustBg, trustFg) = when (d.trustStatus) {
                    DeviceTrustStatus.TRUSTED -> WifiGuardColors.EmeraldSafe to WifiGuardColors.EmeraldText
                    DeviceTrustStatus.PENDING_APPROVAL -> WifiGuardColors.AmberWarn to WifiGuardColors.AmberText
                    DeviceTrustStatus.UNKNOWN -> WifiGuardColors.TextMuted to WifiGuardColors.TextSecondary
                    DeviceTrustStatus.BLACKLISTED -> WifiGuardColors.RoseAlert to WifiGuardColors.RoseAlert
                }
                CyberCard(elevated = true) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(d.effectiveName, style = MaterialTheme.typography.titleLarge, color = WifiGuardColors.TextPrimary)
                            Text(d.deviceType.name, style = MaterialTheme.typography.bodySmall, color = WifiGuardColors.TextSecondary)
                        }
                        StatusPill(
                            label = d.trustStatus.name.replace('_', ' '),
                            color = trustBg,
                            textColor = trustFg
                        )
                    }
                    Spacer(Modifier.height(TouchFlowSpacing.Sm))
                    DetailRow("IP Address", d.ipAddress ?: "Unavailable")
                    DetailRow("MAC Address", d.macAddress ?: "Unavailable")
                    d.macAvailabilityNote?.let { DetailRow("MAC Notice", it) }
                    DetailRow("Randomized MAC", if (d.isMacRandomized) "Yes (Locally Administered)" else "No / Unknown")
                    DetailRow("Manufacturer", d.vendor ?: "Unidentified")
                    DetailRow("Hostname", d.hostname ?: "Unavailable")
                    DetailRow("Status", d.connectionStatus.name)
                    DetailRow("First Discovered", Formatters.formatTimestamp(d.firstSeenEpochMs))
                    DetailRow("Last Seen", Formatters.formatTimestamp(d.lastSeenEpochMs))
                    DetailRow("Discovery Sources", d.discoverySources.joinToString { it.name })
                    DetailRow(
                        "Traffic Usage",
                        if (d.rxBytes != null || d.txBytes != null) {
                            "↓ ${Formatters.formatBytes(d.rxBytes)} / ↑ ${Formatters.formatBytes(d.txBytes)}"
                        } else {
                            "Unavailable (Requires gateway per-device stats)"
                        }
                    )
                }
            }

            item {
                if (!hasAnyControl) {
                    RouterControlUnavailableCard(
                        gatewayIp = gw.detectedGatewayIp ?: matrix.gatewayIp,
                        isProbing = gw.probeState == GatewayProbeState.PROBING,
                        detectedProviders = gw.detectedCompatibleProviders.map { it.providerName },
                        featureSummary = "blocking, whitelisting, pausing, or disconnecting this device (${d.ipAddress ?: "unknown IP"})",
                        onOpenGatewaySettings = onNavigateToSettings
                    )
                } else {
                    CyberCard(elevated = true) {
                        Text("Gateway Access Controls", style = MaterialTheme.typography.titleMedium, color = WifiGuardColors.TextPrimary)
                        Spacer(Modifier.height(TouchFlowSpacing.Sm))

                        if (canWhitelist) {
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                Button(
                                    onClick = { showWhitelistPicker = true },
                                    modifier = Modifier
                                        .weight(1f)
                                        .defaultMinSize(minHeight = 48.dp),
                                    shape = RoundedCornerShape(TouchFlowRadius.Medium),
                                    colors = ButtonDefaults.buttonColors(
                                        containerColor = WifiGuardColors.EmeraldSafe,
                                        contentColor = Color(0xFF064E3B)
                                    )
                                ) {
                                    Text("Whitelist", maxLines = 1, softWrap = false)
                                }
                                if (d.trustStatus == DeviceTrustStatus.TRUSTED) {
                                    TouchFlowSecondaryButton(
                                        text = "Remove Trust",
                                        onClick = { pendingConfirm = ConfirmAction.RemoveWhitelist(d) },
                                        modifier = Modifier.weight(1f),
                                        minHeight = 48.dp
                                    )
                                }
                            }
                        }

                        if (!d.isLocalDevice && !d.isGateway) {
                            if (canBlockOrPause) {
                                val isPaused = d.isPausedAt(System.currentTimeMillis())
                                Spacer(Modifier.height(TouchFlowSpacing.Sm))
                                if (isPaused) {
                                    TouchFlowPrimaryButton(
                                        text = "Resume Internet Access",
                                        onClick = { viewModel.resumeDevice(d.id) },
                                        modifier = Modifier.fillMaxWidth()
                                    )
                                } else {
                                    TouchFlowSecondaryButton(
                                        text = "Pause Internet (Exam Timer)",
                                        onClick = { showPauseDialog = true },
                                        modifier = Modifier.fillMaxWidth(),
                                        minHeight = 48.dp
                                    )
                                }
                                Spacer(Modifier.height(TouchFlowSpacing.Sm))
                                if (d.trustStatus == DeviceTrustStatus.BLACKLISTED) {
                                    TouchFlowPrimaryButton(
                                        text = "Remove from Blacklist",
                                        onClick = { viewModel.removeFromBlacklist(d.id) },
                                        modifier = Modifier.fillMaxWidth()
                                    )
                                } else {
                                    TouchFlowDestructiveButton(
                                        text = "Blacklist & Enforce",
                                        onClick = { pendingConfirm = ConfirmAction.Blacklist(d) },
                                        modifier = Modifier.fillMaxWidth()
                                    )
                                }
                            }

                            if (canDisconnect) {
                                Spacer(Modifier.height(TouchFlowSpacing.Sm))
                                TouchFlowSecondaryButton(
                                    text = "Disconnect Device",
                                    onClick = { pendingConfirm = ConfirmAction.Disconnect(d) },
                                    modifier = Modifier.fillMaxWidth(),
                                    minHeight = 48.dp
                                )
                            }
                        }
                    }
                }
            }
        }
    }

    if (showRenameDialog && device != null) {
        var nameInput by remember(device) { mutableStateOf(device!!.customName ?: device!!.displayName) }
        AlertDialog(
            onDismissRequest = { showRenameDialog = false },
            shape = RoundedCornerShape(TouchFlowRadius.XLarge),
            containerColor = WifiGuardColors.BgCardElevated,
            title = { Text("Rename Device", color = WifiGuardColors.TextPrimary) },
            text = {
                OutlinedTextField(
                    value = nameInput,
                    onValueChange = { nameInput = it },
                    singleLine = true,
                    shape = RoundedCornerShape(TouchFlowRadius.Medium),
                    label = { Text("Custom device label") }
                )
            },
            confirmButton = {
                TouchFlowPrimaryButton(
                    text = "Save",
                    onClick = {
                        viewModel.renameDevice(device!!.id, nameInput)
                        showRenameDialog = false
                    },
                    minHeight = 44.dp
                )
            },
            dismissButton = {
                TextButton(onClick = { showRenameDialog = false }) { Text("Cancel") }
            }
        )
    }

    if (showWhitelistPicker && device != null) {
        AlertDialog(
            onDismissRequest = { showWhitelistPicker = false },
            shape = RoundedCornerShape(TouchFlowRadius.XLarge),
            containerColor = WifiGuardColors.BgCardElevated,
            title = { Text("Select Whitelist Group", color = WifiGuardColors.TextPrimary) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    WhitelistCategory.entries.forEach { cat ->
                        TouchFlowSecondaryButton(
                            text = cat.name.replace('_', ' '),
                            onClick = {
                                viewModel.approveToWhitelist(device!!.id, cat)
                                showWhitelistPicker = false
                            },
                            modifier = Modifier.fillMaxWidth(),
                            minHeight = 44.dp
                        )
                    }
                }
            },
            confirmButton = {},
            dismissButton = {
                TextButton(onClick = { showWhitelistPicker = false }) { Text("Cancel") }
            }
        )
    }

    when (val action = pendingConfirm) {
        is ConfirmAction.Blacklist -> ConfirmationDialog(
            title = "Blacklist ${action.device.effectiveName}?",
            message = "This marks the device as blocked locally and attempts gateway enforcement if supported.",
            confirmLabel = "Blacklist",
            onConfirm = {
                viewModel.blacklistDevice(action.device.id, BlacklistReason.MANUALLY_BLOCKED)
                pendingConfirm = null
            },
            onDismiss = { pendingConfirm = null }
        )
        is ConfirmAction.Disconnect -> ConfirmationDialog(
            title = "Disconnect ${action.device.effectiveName}?",
            message = "Sends a deauthentication/kick command through the active gateway.",
            confirmLabel = "Disconnect",
            onConfirm = {
                viewModel.disconnectDevice(action.device)
                pendingConfirm = null
            },
            onDismiss = { pendingConfirm = null }
        )
        is ConfirmAction.RemoveWhitelist -> ConfirmationDialog(
            title = "Remove Trusted Status?",
            message = "Remove ${action.device.effectiveName} from your trusted whitelist?",
            confirmLabel = "Remove",
            onConfirm = {
                viewModel.removeFromTrusted(action.device.id)
                pendingConfirm = null
            },
            onDismiss = { pendingConfirm = null }
        )
        null -> Unit
    }

    if (showPauseDialog && device != null) {
        PauseDurationDialog(
            deviceName = device!!.effectiveName,
            onSelectMinutes = { mins ->
                viewModel.pauseDevice(device!!.id, mins)
                showPauseDialog = false
            },
            onDismiss = { showPauseDialog = false }
        )
    }
}

private sealed interface ConfirmAction {
    data class Blacklist(val device: NetworkDevice) : ConfirmAction
    data class Disconnect(val device: NetworkDevice) : ConfirmAction
    data class RemoveWhitelist(val device: NetworkDevice) : ConfirmAction
}

@Composable
private fun DetailRow(label: String, value: String) {
    Column(modifier = Modifier.padding(vertical = 6.dp)) {
        Text(text = label, style = MaterialTheme.typography.labelMedium, color = WifiGuardColors.TextMuted)
        Text(
            text = value,
            style = MaterialTheme.typography.bodyMedium,
            fontFamily = FontFamily.Monospace,
            color = WifiGuardColors.TextPrimary
        )
        Spacer(Modifier.height(6.dp))
        HorizontalDivider(color = WifiGuardColors.DividerLight)
    }
}
