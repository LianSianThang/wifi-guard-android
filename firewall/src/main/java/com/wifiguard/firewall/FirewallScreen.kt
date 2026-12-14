package com.wifiguard.firewall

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
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.PrimaryTabRow
import androidx.compose.material3.Switch
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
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
import com.wifiguard.core.model.GatewayCapability
import com.wifiguard.core.model.NetworkDevice
import com.wifiguard.core.model.RuleEnforcementState
import com.wifiguard.core.model.WhitelistCategory
import com.wifiguard.gateway.GatewayProbeState
import com.wifiguard.presentation.components.CapabilityMatrixCard
import com.wifiguard.presentation.components.ConfirmationDialog
import com.wifiguard.presentation.components.CyberCard
import com.wifiguard.presentation.components.RouterControlUnavailableCard
import com.wifiguard.presentation.components.ScopeBadge
import com.wifiguard.presentation.components.SectionHeader
import com.wifiguard.presentation.components.SettingsActionIcon
import com.wifiguard.presentation.components.StatusPill
import com.wifiguard.presentation.components.TouchFlowSecondaryButton
import com.wifiguard.presentation.theme.TouchFlowRadius
import com.wifiguard.presentation.theme.TouchFlowSpacing
import com.wifiguard.presentation.theme.WifiGuardColors

@Composable
fun FirewallScreen(
    viewModel: FirewallViewModel,
    onNavigateToSettings: () -> Unit,
    modifier: Modifier = Modifier
) {
    val state by viewModel.uiState.collectAsStateWithLifecycle()
    var selectedTab by remember { mutableIntStateOf(0) }
    var pendingDefaultDenyConfirm by remember { mutableStateOf(false) }
    var pendingBlacklistDevice by remember { mutableStateOf<NetworkDevice?>(null) }

    val tabs = listOf("Access", "Capabilities", "Audit")
    val gw = state.gatewayState
    val matrix = gw.capabilityMatrix
    val canManageAccess = FirewallPolicyEvaluator.hasWholeNetworkAccessControl(matrix)
    val supportsWhitelist = matrix.isSupported(GatewayCapability.WHITELIST)

    Column(modifier = modifier.fillMaxSize()) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = TouchFlowSpacing.Md, vertical = TouchFlowSpacing.Sm),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = "Firewall & Access",
                    style = MaterialTheme.typography.headlineMedium,
                    color = WifiGuardColors.TextPrimary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Text(
                    text = "Local lists vs gateway-enforced rules",
                    style = MaterialTheme.typography.bodySmall,
                    color = WifiGuardColors.TextSecondary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
            Spacer(Modifier.width(TouchFlowSpacing.Sm))
            SettingsActionIcon(onClick = onNavigateToSettings)
        }

        PrimaryTabRow(
            selectedTabIndex = selectedTab,
            containerColor = WifiGuardColors.BgCardElevated,
            contentColor = WifiGuardColors.CyanPrimary
        ) {
            tabs.forEachIndexed { idx, label ->
                Tab(
                    selected = selectedTab == idx,
                    onClick = { selectedTab = idx },
                    text = { Text(label, maxLines = 1, softWrap = false) }
                )
            }
        }

        when (selectedTab) {
            0 -> {
                LazyColumn(
                    modifier = Modifier.fillMaxSize(),
                    contentPadding = PaddingValues(TouchFlowSpacing.Md),
                    verticalArrangement = Arrangement.spacedBy(TouchFlowSpacing.Sm)
                ) {
                    if (!canManageAccess) {
                        item {
                            RouterControlUnavailableCard(
                                gatewayIp = gw.detectedGatewayIp ?: matrix.gatewayIp,
                                isProbing = gw.probeState == GatewayProbeState.PROBING,
                                detectedProviders = gw.detectedCompatibleProviders.map { it.providerName },
                                featureSummary = "whitelisting, blacklisting, and default-deny policies",
                                onOpenGatewaySettings = onNavigateToSettings
                            )
                        }
                        item { CapabilityMatrixCard(matrix = matrix) }
                    } else {
                        state.statusBanner?.let { banner ->
                            item {
                                CyberCard(
                                    containerColor = WifiGuardColors.PrimarySoftBg,
                                    borderColor = WifiGuardColors.CyanPrimary.copy(alpha = 0.35f)
                                ) {
                                    Text(banner, style = MaterialTheme.typography.bodySmall, color = WifiGuardColors.TextPrimary)
                                }
                            }
                        }

                        if (supportsWhitelist) {
                            item {
                                CyberCard(elevated = true) {
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                        verticalAlignment = Alignment.CenterVertically
                                    ) {
                                        Column(modifier = Modifier.weight(1f)) {
                                            Text("Default-Deny Policy", style = MaterialTheme.typography.titleMedium, color = WifiGuardColors.TextPrimary)
                                            Text(
                                                text = "Gateway enforces whitelist-only access across your Wi-Fi.",
                                                style = MaterialTheme.typography.bodySmall,
                                                color = WifiGuardColors.TextSecondary
                                            )
                                        }
                                        Spacer(Modifier.width(TouchFlowSpacing.Sm))
                                        Switch(
                                            checked = state.defaultDenyEnabled,
                                            onCheckedChange = { wantEnable ->
                                                if (wantEnable) {
                                                    pendingDefaultDenyConfirm = true
                                                } else {
                                                    viewModel.toggleDefaultDeny(false)
                                                }
                                            }
                                        )
                                    }
                                }
                            }
                        }

                        item {
                            SectionHeader(
                                title = "Pending Approval (${state.pendingApproval.size})",
                                subtitle = "Newly discovered hosts awaiting classification"
                            )
                        }
                        if (state.pendingApproval.isEmpty()) {
                            item {
                                Text("No devices pending approval.", style = MaterialTheme.typography.bodySmall, color = WifiGuardColors.TextMuted)
                            }
                        } else {
                            items(state.pendingApproval, key = { "p_${it.id}" }) { dev ->
                                CyberCard(elevated = true) {
                                    Text(dev.effectiveName, style = MaterialTheme.typography.titleSmall, color = WifiGuardColors.TextPrimary)
                                    Text(
                                        "${dev.ipAddress ?: "No IP"} • ${dev.macAddress ?: "MAC restricted"}",
                                        style = MaterialTheme.typography.labelMedium,
                                        fontFamily = FontFamily.Monospace,
                                        color = WifiGuardColors.TextSecondary
                                    )
                                    Spacer(Modifier.height(TouchFlowSpacing.Sm))
                                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                        Button(
                                            onClick = { viewModel.approveDevice(dev.id, WhitelistCategory.TRUSTED) },
                                            colors = ButtonDefaults.buttonColors(
                                                containerColor = WifiGuardColors.EmeraldSafe,
                                                contentColor = Color(0xFF064E3B)
                                            ),
                                            shape = RoundedCornerShape(TouchFlowRadius.Medium),
                                            modifier = Modifier
                                                .weight(1f)
                                                .defaultMinSize(minHeight = 44.dp)
                                        ) {
                                            Text("Approve", maxLines = 1, softWrap = false)
                                        }
                                        TouchFlowSecondaryButton(
                                            text = "Block",
                                            onClick = { pendingBlacklistDevice = dev },
                                            modifier = Modifier.weight(1f)
                                        )
                                    }
                                }
                            }
                        }

                        item {
                            SectionHeader(
                                title = "Trusted Whitelist (${state.whitelisted.size})",
                                subtitle = "Family, trusted, and manually approved devices"
                            )
                        }
                        items(state.whitelisted, key = { "w_${it.id}" }) { dev ->
                            CyberCard(elevated = true) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(dev.effectiveName, style = MaterialTheme.typography.titleSmall, color = WifiGuardColors.TextPrimary)
                                        Text(
                                            "${dev.whitelistCategory?.name ?: "TRUSTED"} • ${dev.ipAddress ?: "IP unavailable"}",
                                            style = MaterialTheme.typography.bodySmall,
                                            color = WifiGuardColors.TextSecondary
                                        )
                                    }
                                    if (!dev.isLocalDevice && !dev.isGateway) {
                                        Spacer(Modifier.width(8.dp))
                                        TouchFlowSecondaryButton(
                                            text = "Remove",
                                            onClick = { viewModel.removeTrusted(dev.id) }
                                        )
                                    }
                                }
                            }
                        }

                        item {
                            SectionHeader(
                                title = "Blacklist (${state.blacklisted.size})",
                                subtitle = "Unwanted, unauthorized, and manually blocked devices"
                            )
                        }
                        if (state.blacklisted.isEmpty()) {
                            item {
                                Text("No devices in blacklist.", style = MaterialTheme.typography.bodySmall, color = WifiGuardColors.TextMuted)
                            }
                        } else {
                            items(state.blacklisted, key = { "b_${it.id}" }) { dev ->
                                CyberCard(
                                    elevated = true,
                                    borderColor = WifiGuardColors.RoseAlert.copy(alpha = 0.35f)
                                ) {
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                        verticalAlignment = Alignment.CenterVertically
                                    ) {
                                        Column(modifier = Modifier.weight(1f)) {
                                            Text(dev.effectiveName, style = MaterialTheme.typography.titleSmall, color = WifiGuardColors.TextPrimary)
                                            Text(
                                                "${dev.blacklistReason?.name ?: "BLOCKED"} • ${dev.macAddress ?: dev.ipAddress ?: "No address"}",
                                                style = MaterialTheme.typography.bodySmall,
                                                color = WifiGuardColors.TextSecondary
                                            )
                                        }
                                        Spacer(Modifier.width(8.dp))
                                        TouchFlowSecondaryButton(
                                            text = "Unblock",
                                            onClick = { viewModel.removeBlacklisted(dev.id) }
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            }

            1 -> {
                LazyColumn(
                    modifier = Modifier.fillMaxSize(),
                    contentPadding = PaddingValues(TouchFlowSpacing.Md),
                    verticalArrangement = Arrangement.spacedBy(TouchFlowSpacing.Sm)
                ) {
                    item { CapabilityMatrixCard(matrix = matrix) }
                }
            }

            2 -> {
                LazyColumn(
                    modifier = Modifier.fillMaxSize(),
                    contentPadding = PaddingValues(TouchFlowSpacing.Md),
                    verticalArrangement = Arrangement.spacedBy(TouchFlowSpacing.Sm)
                ) {
                    if (state.rules.isEmpty()) {
                        item {
                            CyberCard {
                                Text(
                                    "No firewall rules have been issued yet.",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = WifiGuardColors.TextSecondary
                                )
                            }
                        }
                    } else {
                        items(state.rules, key = { it.id }) { rule ->
                            val (bg, fg) = when (rule.state) {
                                RuleEnforcementState.APPLIED -> WifiGuardColors.EmeraldSafe to WifiGuardColors.EmeraldText
                                RuleEnforcementState.PENDING -> WifiGuardColors.CyanPrimary to WifiGuardColors.PrimaryPressed
                                RuleEnforcementState.FAILED -> WifiGuardColors.RoseAlert to WifiGuardColors.RoseAlert
                                RuleEnforcementState.LOCAL_ONLY -> WifiGuardColors.AmberWarn to WifiGuardColors.AmberText
                            }
                            CyberCard(elevated = true) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Text(
                                        "${rule.action.name} • ${rule.deviceName}",
                                        style = MaterialTheme.typography.titleSmall,
                                        color = WifiGuardColors.TextPrimary,
                                        modifier = Modifier.weight(1f)
                                    )
                                    Spacer(Modifier.width(8.dp))
                                    StatusPill(label = rule.state.name, color = bg, textColor = fg)
                                }
                                Spacer(Modifier.height(6.dp))
                                ScopeBadge(scope = rule.scope)
                                Spacer(Modifier.height(6.dp))
                                Text(rule.statusDetail, style = MaterialTheme.typography.bodySmall, color = WifiGuardColors.TextSecondary)
                            }
                        }
                    }
                }
            }
        }
    }

    if (pendingDefaultDenyConfirm) {
        ConfirmationDialog(
            title = "Enable Default-Deny Policy?",
            message = if (supportsWhitelist) {
                "Only whitelisted devices will be permitted by the gateway."
            } else {
                "Your active gateway does not support router-level whitelist enforcement. This saves your default-deny intent locally only."
            },
            confirmLabel = "Enable",
            onConfirm = {
                viewModel.toggleDefaultDeny(true)
                pendingDefaultDenyConfirm = false
            },
            onDismiss = { pendingDefaultDenyConfirm = false }
        )
    }

    pendingBlacklistDevice?.let { dev ->
        ConfirmationDialog(
            title = "Blacklist ${dev.effectiveName}?",
            message = "Mark this device as unauthorized and attempt gateway block if supported.",
            confirmLabel = "Block",
            onConfirm = {
                viewModel.blacklistDevice(dev.id, BlacklistReason.UNAUTHORIZED)
                pendingBlacklistDevice = null
            },
            onDismiss = { pendingBlacklistDevice = null }
        )
    }
}
