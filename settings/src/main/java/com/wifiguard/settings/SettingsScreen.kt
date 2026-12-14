package com.wifiguard.settings

import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material.icons.automirrored.outlined.OpenInNew
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.wifiguard.presentation.components.CapabilityMatrixCard
import com.wifiguard.presentation.components.ConfirmationDialog
import com.wifiguard.presentation.components.CyberCard
import com.wifiguard.presentation.components.SectionHeader
import com.wifiguard.presentation.components.StatusPill
import com.wifiguard.presentation.components.TouchFlowDestructiveButton
import com.wifiguard.presentation.components.TouchFlowPrimaryButton
import com.wifiguard.presentation.components.TouchFlowSecondaryButton
import com.wifiguard.presentation.components.WifiGuardLogo
import com.wifiguard.presentation.theme.TouchFlowRadius
import com.wifiguard.presentation.theme.TouchFlowSpacing
import com.wifiguard.presentation.theme.WifiGuardColors
import com.wifiguard.security.GatewayTransportValidator

@Composable
fun SettingsScreen(
    viewModel: SettingsViewModel,
    showBackButton: Boolean = false,
    onBack: () -> Unit = {},
    modifier: Modifier = Modifier
) {
    val state by viewModel.uiState.collectAsStateWithLifecycle()
    val context = LocalContext.current

    var selectedProviderId by remember(state.gatewayState.activeProviderId) {
        mutableStateOf(state.gatewayState.activeProviderId)
    }
    val selectedProvider = state.providers.firstOrNull { it.providerId == selectedProviderId }
        ?: state.providers.firstOrNull()

    var hostInput by remember(state.detectedGatewayIp, state.gatewayState.activeProfile) {
        mutableStateOf(state.gatewayState.activeProfile?.host ?: state.detectedGatewayIp.orEmpty())
    }
    var portInput by remember(selectedProviderId) {
        mutableStateOf(
            state.gatewayState.activeProfile?.takeIf { it.providerId == selectedProviderId }?.port?.toString()
                ?: selectedProvider?.defaultPort?.toString().orEmpty()
        )
    }
    var useTls by remember(selectedProviderId) {
        mutableStateOf(
            state.gatewayState.activeProfile?.takeIf { it.providerId == selectedProviderId }?.useTls
                ?: (selectedProvider?.defaultUseTls == true)
        )
    }
    var basePathInput by remember(selectedProviderId) {
        mutableStateOf(state.gatewayState.activeProfile?.basePath.orEmpty())
    }
    var usernameInput by remember(selectedProviderId) {
        mutableStateOf(state.gatewayState.activeProfile?.username.orEmpty())
    }
    var secretInput by remember { mutableStateOf("") }
    var dnsInput by remember(state.upstreamDns) { mutableStateOf(state.upstreamDns) }
    var showWipeDialog by remember { mutableStateOf(false) }

    LaunchedEffect(selectedProviderId) {
        val probe = state.probeResults.firstOrNull { it.providerId == selectedProviderId && it.reachable }
        if (probe != null) {
            portInput = probe.suggestedPort.toString()
            useTls = probe.suggestedUseTls
            basePathInput = probe.suggestedBasePath.orEmpty()
        }
    }

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(
            horizontal = TouchFlowSpacing.Md,
            vertical = TouchFlowSpacing.Sm
        ),
        verticalArrangement = Arrangement.spacedBy(TouchFlowSpacing.Sm)
    ) {
        item {
            Row(verticalAlignment = Alignment.CenterVertically) {
                if (showBackButton) {
                    IconButton(onClick = onBack, modifier = Modifier.defaultMinSize(44.dp, 44.dp)) {
                        Icon(
                            Icons.AutoMirrored.Outlined.ArrowBack,
                            contentDescription = "Back",
                            tint = WifiGuardColors.TextPrimary
                        )
                    }
                    Spacer(Modifier.width(4.dp))
                }
                WifiGuardLogo(size = 44.dp)
                Spacer(Modifier.width(TouchFlowSpacing.Sm))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "Settings & Gateway",
                        style = MaterialTheme.typography.headlineMedium,
                        color = WifiGuardColors.TextPrimary
                    )
                    Text(
                        text = "Universal gateway adapters & security",
                        style = MaterialTheme.typography.bodySmall,
                        color = WifiGuardColors.TextSecondary
                    )
                }
            }
        }

        state.feedbackMessage?.let { msg ->
            item {
                CyberCard(
                    containerColor = WifiGuardColors.PrimarySoftBg,
                    borderColor = WifiGuardColors.CyanPrimary.copy(alpha = 0.35f)
                ) {
                    Text(msg, style = MaterialTheme.typography.bodySmall, color = WifiGuardColors.TextPrimary)
                }
            }
        }

        // Gateway Auto-Probe Card
        item {
            CyberCard(elevated = true) {
                SectionHeader(
                    title = "Gateway Protocol Discovery",
                    subtitle = "Probe your router IP for standard management interfaces"
                )
                Spacer(Modifier.height(TouchFlowSpacing.Sm))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(
                        value = hostInput,
                        onValueChange = { hostInput = it },
                        label = { Text("Gateway IP / Host") },
                        singleLine = true,
                        shape = RoundedCornerShape(TouchFlowRadius.Medium),
                        modifier = Modifier
                            .weight(1f)
                            .defaultMinSize(minHeight = 48.dp)
                    )
                    TouchFlowPrimaryButton(
                        text = "Probe",
                        onClick = { viewModel.probeGateway(hostInput) },
                        enabled = !state.isProbing && hostInput.isNotBlank(),
                        isLoading = state.isProbing,
                        minHeight = 48.dp
                    )
                }

                if (state.probeResults.isNotEmpty()) {
                    Spacer(Modifier.height(TouchFlowSpacing.Sm))
                    state.probeResults.forEach { res ->
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .defaultMinSize(minHeight = 44.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(res.providerName, style = MaterialTheme.typography.bodyMedium, color = WifiGuardColors.TextPrimary)
                                Text(res.summary, style = MaterialTheme.typography.bodySmall, color = WifiGuardColors.TextSecondary)
                            }
                            Spacer(Modifier.width(8.dp))
                            StatusPill(
                                label = if (res.reachable) "Detected" else "Not Found",
                                color = if (res.reachable) WifiGuardColors.EmeraldSafe else WifiGuardColors.TextMuted,
                                textColor = if (res.reachable) WifiGuardColors.EmeraldText else WifiGuardColors.TextMuted
                            )
                        }
                    }
                }

                if (hostInput.isNotBlank()) {
                    Spacer(Modifier.height(TouchFlowSpacing.Sm))
                    TouchFlowSecondaryButton(
                        text = "Open Router Admin (${hostInput.trim()})",
                        icon = Icons.AutoMirrored.Outlined.OpenInNew,
                        onClick = {
                            val targetHost = hostInput.trim()
                            val uri = Uri.parse(if (targetHost.startsWith("http")) targetHost else "http://$targetHost")
                            runCatching {
                                context.startActivity(Intent(Intent.ACTION_VIEW, uri))
                            }
                        },
                        modifier = Modifier.fillMaxWidth(),
                        minHeight = 44.dp
                    )
                }
            }
        }

        // Zero-ISP Whole-Wi-Fi Setup Guide
        item {
            CyberCard(
                containerColor = WifiGuardColors.PrimarySoftBg,
                borderColor = WifiGuardColors.CyanPrimary.copy(alpha = 0.25f)
            ) {
                SectionHeader(title = "One-Tap Whole-Wi-Fi Setup (No ISP Needed)")
                Spacer(Modifier.height(6.dp))
                Text(
                    text = "1. Check the sticker under your router for the local admin login at ${hostInput.ifBlank { "192.168.1.1" }} (no need to call your ISP).\n" +
                        "2. For one-tap whole-network Adult Blocking, Exam Pause, and Live Site Logs, connect AdGuard Home (port 3000) or an OpenWrt router (/ubus) above.\n" +
                        "3. Even without a router API, setting your router's DHCP DNS to 1.1.1.3 (Cloudflare Family) or 94.140.14.15 (AdGuard Family) in Router Admin protects every Wi-Fi device automatically.",
                    style = MaterialTheme.typography.bodySmall,
                    color = WifiGuardColors.TextSecondary
                )
            }
        }

        // Universal Provider Adapter Configuration
        item {
            CyberCard(elevated = true) {
                SectionHeader(
                    title = "Gateway Adapter Configuration",
                    subtitle = "Encrypted with Android Keystore AES-256-GCM"
                )
                Spacer(Modifier.height(TouchFlowSpacing.Xs))
                Row(
                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    state.providers.forEach { provider ->
                        FilterChip(
                            selected = selectedProviderId == provider.providerId,
                            onClick = { selectedProviderId = provider.providerId },
                            modifier = Modifier.defaultMinSize(minHeight = 36.dp),
                            shape = RoundedCornerShape(TouchFlowRadius.Full),
                            colors = FilterChipDefaults.filterChipColors(
                                selectedContainerColor = WifiGuardColors.PrimarySoftBg,
                                selectedLabelColor = WifiGuardColors.CyanPrimary
                            ),
                            label = { Text(provider.protocolFamily, maxLines = 1, softWrap = false) }
                        )
                    }
                }

                selectedProvider?.let { provider ->
                    Spacer(Modifier.height(TouchFlowSpacing.Xs))
                    Text(provider.displayName, style = MaterialTheme.typography.titleSmall, color = WifiGuardColors.CyanPrimary)
                    Text(provider.description, style = MaterialTheme.typography.bodySmall, color = WifiGuardColors.TextSecondary)

                    if (provider.providerId != "local_only") {
                        Spacer(Modifier.height(TouchFlowSpacing.Sm))
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedTextField(
                                value = portInput,
                                onValueChange = { portInput = it.filter(Char::isDigit) },
                                label = { Text("Port") },
                                singleLine = true,
                                shape = RoundedCornerShape(TouchFlowRadius.Medium),
                                modifier = Modifier.weight(1f)
                            )
                            OutlinedTextField(
                                value = basePathInput,
                                onValueChange = { basePathInput = it },
                                label = { Text("Path (optional)") },
                                singleLine = true,
                                shape = RoundedCornerShape(TouchFlowRadius.Medium),
                                modifier = Modifier.weight(1.5f)
                            )
                        }
                        Spacer(Modifier.height(TouchFlowSpacing.Xs))
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text("Use HTTPS / TLS", style = MaterialTheme.typography.bodyMedium, color = WifiGuardColors.TextPrimary)
                            Switch(checked = useTls, onCheckedChange = { useTls = it })
                        }

                        val portNum = portInput.toIntOrNull() ?: provider.defaultPort
                        val assessment = GatewayTransportValidator.assess(hostInput, portNum, useTls)
                        assessment.warningMessage?.let { warning ->
                            Text(
                                text = warning,
                                style = MaterialTheme.typography.bodySmall,
                                color = WifiGuardColors.AmberText
                            )
                        }

                        if (provider.requiresCredentials) {
                            Spacer(Modifier.height(TouchFlowSpacing.Xs))
                            if (provider.providerId != "snmp_v2c" && provider.providerId != "linux_gateway_rest") {
                                OutlinedTextField(
                                    value = usernameInput,
                                    onValueChange = { usernameInput = it },
                                    label = { Text("Username") },
                                    singleLine = true,
                                    shape = RoundedCornerShape(TouchFlowRadius.Medium),
                                    modifier = Modifier.fillMaxWidth()
                                )
                                Spacer(Modifier.height(TouchFlowSpacing.Xs))
                            }
                            OutlinedTextField(
                                value = secretInput,
                                onValueChange = { secretInput = it },
                                label = {
                                    Text(
                                        when (provider.providerId) {
                                            "snmp_v2c" -> "SNMPv2c Community String"
                                            "linux_gateway_rest" -> "Bearer API Token"
                                            else -> "Password"
                                        }
                                    )
                                },
                                visualTransformation = PasswordVisualTransformation(),
                                singleLine = true,
                                shape = RoundedCornerShape(TouchFlowRadius.Medium),
                                modifier = Modifier.fillMaxWidth()
                            )
                        }

                        Spacer(Modifier.height(TouchFlowSpacing.Sm))
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            TouchFlowPrimaryButton(
                                text = "Connect",
                                onClick = {
                                    viewModel.connectGateway(
                                        providerId = provider.providerId,
                                        profileName = provider.displayName,
                                        host = hostInput,
                                        port = portInput.toIntOrNull() ?: provider.defaultPort,
                                        useTls = useTls,
                                        basePath = basePathInput,
                                        username = usernameInput,
                                        secret = secretInput
                                    )
                                    secretInput = ""
                                },
                                modifier = Modifier.weight(1f)
                            )
                            TouchFlowSecondaryButton(
                                text = "Local Mode",
                                onClick = { viewModel.switchToLocalOnly() },
                                modifier = Modifier.weight(1f),
                                minHeight = 48.dp
                            )
                        }
                    } else {
                        Spacer(Modifier.height(TouchFlowSpacing.Xs))
                        TouchFlowSecondaryButton(
                            text = "Use Local Android Mode",
                            onClick = { viewModel.switchToLocalOnly() },
                            modifier = Modifier.fillMaxWidth(),
                            minHeight = 48.dp
                        )
                    }
                }
            }
        }

        // Live Capability Matrix
        item {
            CapabilityMatrixCard(matrix = state.gatewayState.capabilityMatrix)
        }

        // App & Security Preferences
        item {
            CyberCard(elevated = true) {
                SectionHeader(title = "Discovery, DNS & Credential Vault")
                Spacer(Modifier.height(TouchFlowSpacing.Xs))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Auto-flag new devices as Pending", style = MaterialTheme.typography.bodyMedium, color = WifiGuardColors.TextPrimary)
                        Text("Unknown hosts require review before trust", style = MaterialTheme.typography.bodySmall, color = WifiGuardColors.TextSecondary)
                    }
                    Spacer(Modifier.width(8.dp))
                    Switch(
                        checked = state.autoClassifyPending,
                        onCheckedChange = viewModel::setAutoClassifyPending
                    )
                }

                Spacer(Modifier.height(TouchFlowSpacing.Sm))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(
                        value = dnsInput,
                        onValueChange = { dnsInput = it },
                        label = { Text("Local VPN Upstream DNS") },
                        singleLine = true,
                        shape = RoundedCornerShape(TouchFlowRadius.Medium),
                        modifier = Modifier.weight(1f)
                    )
                    TouchFlowPrimaryButton(
                        text = "Save",
                        onClick = { viewModel.updateUpstreamDns(dnsInput) },
                        minHeight = 48.dp
                    )
                }

                Spacer(Modifier.height(TouchFlowSpacing.Sm))
                TouchFlowDestructiveButton(
                    text = "Clear Saved Gateway Credentials",
                    onClick = { showWipeDialog = true },
                    modifier = Modifier.fillMaxWidth()
                )
            }
        }

        // Platform Limitations Documentation
        item {
            CyberCard {
                SectionHeader(title = "Android OS & Network Limitations")
                Spacer(Modifier.height(6.dp))
                Text(
                    text = "• Android 10+ restricts direct access to /proc/net/arp and hardware Wi-Fi MAC addresses. Without an authenticated gateway adapter, some devices appear by IP/mDNS/NetBIOS hostname without MACs.\n" +
                        "• Devices running an active VPN (such as a work or privacy VPN on a PC) may block unsolicited LAN probes or restrict local-subnet access depending on the VPN's LAN-bypass and firewall policy.\n" +
                        "• Android VpnService DNS Shield filters DNS queries originating on THIS Android device only. Network-wide blocking and device disconnection require a compatible gateway adapter.",
                    style = MaterialTheme.typography.bodySmall,
                    color = WifiGuardColors.TextSecondary
                )
            }
        }
    }

    if (showWipeDialog) {
        ConfirmationDialog(
            title = "Clear Saved Gateway Credentials?",
            message = "Removes all encrypted router passwords, API tokens, and SNMP community strings from Android Keystore and switches to Local Mode.",
            confirmLabel = "Clear Credentials",
            onConfirm = {
                viewModel.clearSavedCredentials()
                showWipeDialog = false
            },
            onDismiss = { showWipeDialog = false }
        )
    }
}
