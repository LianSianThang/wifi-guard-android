package com.wifiguard.domainfilter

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
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Add
import androidx.compose.material.icons.outlined.DeleteOutline
import androidx.compose.material.icons.outlined.FileDownload
import androidx.compose.material.icons.outlined.FileUpload
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material.icons.outlined.Sync
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.PrimaryTabRow
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.wifiguard.core.model.DomainCategory
import com.wifiguard.core.model.DomainFilterAction
import com.wifiguard.core.model.DomainFilterScope
import com.wifiguard.core.model.FamilyDnsPreset
import com.wifiguard.core.util.Formatters
import com.wifiguard.presentation.components.CyberCard
import com.wifiguard.presentation.components.SettingsActionIcon
import com.wifiguard.presentation.components.StatusPill
import com.wifiguard.presentation.components.TouchFlowFab
import com.wifiguard.presentation.components.TouchFlowPrimaryButton
import com.wifiguard.presentation.components.TouchFlowSearchField
import com.wifiguard.presentation.components.TouchFlowSecondaryButton
import com.wifiguard.presentation.theme.TouchFlowRadius
import com.wifiguard.presentation.theme.TouchFlowSpacing
import com.wifiguard.presentation.theme.WifiGuardColors

@Composable
fun DomainsScreen(
    viewModel: DomainsViewModel,
    onToggleLocalVpn: (Boolean) -> Unit,
    onImportDomainsRequest: () -> Unit,
    onExportDomainsRequest: (asHosts: Boolean) -> Unit,
    onNavigateToSettings: () -> Unit = {},
    modifier: Modifier = Modifier
) {
    val state by viewModel.uiState.collectAsStateWithLifecycle()
    var selectedTab by remember { mutableIntStateOf(0) }
    var showAddDialog by remember { mutableStateOf(false) }

    Scaffold(
        modifier = modifier.fillMaxSize(),
        containerColor = WifiGuardColors.BgVoid,
        floatingActionButton = {
            TouchFlowFab(
                onClick = { showAddDialog = true },
                icon = Icons.Outlined.Add,
                contentDescription = "Add Blocked Domain"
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
                            text = "Domain Filtering",
                            style = MaterialTheme.typography.headlineMedium,
                            color = WifiGuardColors.TextPrimary,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        Text(
                            text = "Local Android VPN DNS & Gateway DNS",
                            style = MaterialTheme.typography.bodySmall,
                            color = WifiGuardColors.TextSecondary,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    Spacer(Modifier.width(TouchFlowSpacing.Sm))
                    SettingsActionIcon(onClick = onNavigateToSettings)
                }

                Spacer(Modifier.height(TouchFlowSpacing.Sm))

                val (scopeBg, scopeFg) = when (state.activeScope) {
                    DomainFilterScope.HYBRID_LOCAL_AND_GATEWAY,
                    DomainFilterScope.GATEWAY_NETWORK_WIDE -> WifiGuardColors.EmeraldSafe to WifiGuardColors.EmeraldText
                    DomainFilterScope.LOCAL_DEVICE_ONLY -> WifiGuardColors.CyanPrimary to WifiGuardColors.PrimaryPressed
                    DomainFilterScope.INACTIVE -> WifiGuardColors.AmberWarn to WifiGuardColors.AmberText
                }

                CyberCard(elevated = true) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            StatusPill(
                                label = "Scope: ${state.activeScope.label}",
                                color = scopeBg,
                                textColor = scopeFg
                            )
                            Spacer(Modifier.height(6.dp))
                            Text(
                                text = state.activeScope.summary,
                                style = MaterialTheme.typography.bodySmall,
                                color = WifiGuardColors.TextSecondary
                            )
                        }
                        Spacer(Modifier.width(TouchFlowSpacing.Sm))
                        Column(horizontalAlignment = Alignment.CenterHorizontally) {
                            Text(
                                text = "Local VPN",
                                style = MaterialTheme.typography.labelMedium,
                                color = WifiGuardColors.TextMuted
                            )
                            Switch(
                                checked = state.vpnState == LocalVpnState.ACTIVE || state.vpnState == LocalVpnState.STARTING,
                                onCheckedChange = onToggleLocalVpn
                            )
                        }
                    }

                    Spacer(Modifier.height(TouchFlowSpacing.Sm))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        TouchFlowSecondaryButton(
                            text = "Import",
                            icon = Icons.Outlined.FileUpload,
                            onClick = onImportDomainsRequest,
                            modifier = Modifier.weight(1f)
                        )
                        TouchFlowSecondaryButton(
                            text = "Export",
                            icon = Icons.Outlined.FileDownload,
                            onClick = { onExportDomainsRequest(true) },
                            modifier = Modifier.weight(1f)
                        )
                        TouchFlowSecondaryButton(
                            text = "Sync",
                            icon = Icons.Outlined.Sync,
                            enabled = state.gatewayDnsSupported,
                            onClick = { viewModel.syncToGateway() },
                            modifier = Modifier.weight(1f)
                        )
                    }

                    state.statusMessage?.let { msg ->
                        Spacer(Modifier.height(TouchFlowSpacing.Xs))
                        Text(msg, style = MaterialTheme.typography.bodySmall, color = WifiGuardColors.CyanPrimary)
                    }
                }
            }

            PrimaryTabRow(
                selectedTabIndex = selectedTab,
                containerColor = WifiGuardColors.BgCardElevated,
                contentColor = WifiGuardColors.CyanPrimary
            ) {
                Tab(
                    selected = selectedTab == 0,
                    onClick = { selectedTab = 0 },
                    text = { Text("Blocklist (${state.domains.size})", maxLines = 1) }
                )
                Tab(
                    selected = selectedTab == 1,
                    onClick = { selectedTab = 1 },
                    text = { Text("Activity Logs (${state.logs.size})", maxLines = 1) }
                )
            }

            if (selectedTab == 0) {
                Column(
                    modifier = Modifier.padding(
                        horizontal = TouchFlowSpacing.Md,
                        vertical = TouchFlowSpacing.Sm
                    )
                ) {
                    Text(
                        text = "One-Tap Content Shields",
                        style = MaterialTheme.typography.labelLarge,
                        color = WifiGuardColors.TextPrimary
                    )
                    Spacer(Modifier.height(4.dp))
                    Row(
                        modifier = Modifier.horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        CategoryBlockPresets.shieldCategories().forEach { cat ->
                            val active = state.categoryShields[cat] == true
                            FilterChip(
                                selected = active,
                                onClick = { viewModel.toggleCategoryShield(cat, !active) },
                                modifier = Modifier.defaultMinSize(minHeight = 36.dp),
                                shape = RoundedCornerShape(TouchFlowRadius.Full),
                                colors = FilterChipDefaults.filterChipColors(
                                    selectedContainerColor = if (cat == DomainCategory.ADULT) WifiGuardColors.ErrorSoftBg else WifiGuardColors.PrimarySoftBg,
                                    selectedLabelColor = if (cat == DomainCategory.ADULT) WifiGuardColors.RoseAlert else WifiGuardColors.CyanPrimary
                                ),
                                label = {
                                    Text(
                                        text = if (cat == DomainCategory.ADULT) "Adult / Porn" else cat.label,
                                        maxLines = 1,
                                        softWrap = false
                                    )
                                }
                            )
                        }
                    }

                    Spacer(Modifier.height(TouchFlowSpacing.Xs))
                    Text(
                        text = "Family-Safe DNS (Active: ${state.upstreamDns})",
                        style = MaterialTheme.typography.labelMedium,
                        color = WifiGuardColors.TextSecondary
                    )
                    Spacer(Modifier.height(4.dp))
                    Row(
                        modifier = Modifier.horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        FamilyDnsPreset.entries.forEach { preset ->
                            FilterChip(
                                selected = state.upstreamDns == preset.dnsIp,
                                onClick = { viewModel.selectFamilyDnsPreset(preset) },
                                modifier = Modifier.defaultMinSize(minHeight = 36.dp),
                                shape = RoundedCornerShape(TouchFlowRadius.Full),
                                colors = FilterChipDefaults.filterChipColors(
                                    selectedContainerColor = WifiGuardColors.PrimarySoftBg,
                                    selectedLabelColor = WifiGuardColors.CyanPrimary
                                ),
                                label = {
                                    Text(
                                        text = "${preset.label} (${preset.dnsIp})",
                                        maxLines = 1,
                                        softWrap = false
                                    )
                                }
                            )
                        }
                    }

                    Spacer(Modifier.height(TouchFlowSpacing.Xs))
                    TouchFlowSearchField(
                        value = state.searchQuery,
                        onValueChange = viewModel::updateSearch,
                        placeholder = "Search domains or lists..."
                    )
                    Spacer(Modifier.height(TouchFlowSpacing.Xs))
                    Row(
                        modifier = Modifier.horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        FilterChip(
                            selected = state.selectedCategory == null,
                            onClick = { viewModel.selectCategory(null) },
                            modifier = Modifier.defaultMinSize(minHeight = 36.dp),
                            shape = RoundedCornerShape(TouchFlowRadius.Full),
                            colors = FilterChipDefaults.filterChipColors(
                                selectedContainerColor = WifiGuardColors.PrimarySoftBg,
                                selectedLabelColor = WifiGuardColors.CyanPrimary
                            ),
                            label = { Text("All", maxLines = 1, softWrap = false) }
                        )
                        DomainCategory.entries.forEach { cat ->
                            FilterChip(
                                selected = state.selectedCategory == cat,
                                onClick = { viewModel.selectCategory(cat) },
                                modifier = Modifier.defaultMinSize(minHeight = 36.dp),
                                shape = RoundedCornerShape(TouchFlowRadius.Full),
                                colors = FilterChipDefaults.filterChipColors(
                                    selectedContainerColor = WifiGuardColors.PrimarySoftBg,
                                    selectedLabelColor = WifiGuardColors.CyanPrimary
                                ),
                                label = { Text(cat.label, maxLines = 1, softWrap = false) }
                            )
                        }
                    }
                }

                LazyColumn(
                    modifier = Modifier.fillMaxSize(),
                    contentPadding = PaddingValues(
                        start = TouchFlowSpacing.Md,
                        end = TouchFlowSpacing.Md,
                        top = TouchFlowSpacing.Xs,
                        bottom = 88.dp
                    ),
                    verticalArrangement = Arrangement.spacedBy(TouchFlowSpacing.Xs)
                ) {
                    if (state.domains.isEmpty()) {
                        item {
                            CyberCard {
                                Text(
                                    "No domains configured yet. Tap + to add a domain, or Import a hosts / txt / json list.",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = WifiGuardColors.TextSecondary
                                )
                            }
                        }
                    } else {
                        items(state.domains, key = { it.id }) { dom ->
                            CyberCard(elevated = true) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(
                                            text = dom.domain,
                                            style = MaterialTheme.typography.titleSmall,
                                            fontFamily = FontFamily.Monospace,
                                            color = WifiGuardColors.TextPrimary,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                        Text(
                                            text = "${dom.category.label} • ${dom.listName}",
                                            style = MaterialTheme.typography.bodySmall,
                                            color = WifiGuardColors.TextSecondary
                                        )
                                    }
                                    Switch(
                                        checked = dom.isEnabled,
                                        onCheckedChange = { viewModel.toggleDomain(dom.id, it) }
                                    )
                                    IconButton(
                                        onClick = { viewModel.deleteDomain(dom.id) },
                                        modifier = Modifier.defaultMinSize(44.dp, 44.dp)
                                    ) {
                                        Icon(
                                            Icons.Outlined.DeleteOutline,
                                            contentDescription = "Delete",
                                            tint = WifiGuardColors.RoseAlert
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            } else {
                LazyColumn(
                    modifier = Modifier.fillMaxSize(),
                    contentPadding = PaddingValues(
                        start = TouchFlowSpacing.Md,
                        end = TouchFlowSpacing.Md,
                        top = TouchFlowSpacing.Sm,
                        bottom = 88.dp
                    ),
                    verticalArrangement = Arrangement.spacedBy(TouchFlowSpacing.Xs)
                ) {
                    item {
                        CyberCard(
                            containerColor = WifiGuardColors.PrimarySoftBg,
                            borderColor = WifiGuardColors.CyanPrimary.copy(alpha = 0.25f)
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = "Whole-Network Gateway DNS Feed",
                                        style = MaterialTheme.typography.titleSmall,
                                        color = WifiGuardColors.TextPrimary
                                    )
                                    Text(
                                        text = if (state.gatewayQueryLogSupported) {
                                            "Shows live Client -> Domain -> Resolved IP across your Wi-Fi"
                                        } else {
                                            "Connect AdGuard Home, Pi-hole, or Linux Gateway in Settings for whole-network live DNS logs."
                                        },
                                        style = MaterialTheme.typography.bodySmall,
                                        color = WifiGuardColors.TextSecondary
                                    )
                                }
                                if (state.gatewayQueryLogSupported) {
                                    Spacer(Modifier.width(8.dp))
                                    TouchFlowSecondaryButton(
                                        text = if (state.isRefreshingGatewayLog) "..." else "Refresh",
                                        icon = Icons.Outlined.Refresh,
                                        onClick = { viewModel.refreshGatewayDnsLog() },
                                        minHeight = 40.dp
                                    )
                                }
                            }
                        }
                    }

                    if (state.gatewayDnsQueries.isNotEmpty()) {
                        items(state.gatewayDnsQueries, key = { "gw_${it.id}" }) { gwLog ->
                            val isBlocked = gwLog.action != DomainFilterAction.ALLOWED_FORWARDED
                            CyberCard(elevated = true) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(
                                            text = gwLog.domain,
                                            style = MaterialTheme.typography.bodyMedium,
                                            fontFamily = FontFamily.Monospace,
                                            color = WifiGuardColors.TextPrimary,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                        Text(
                                            text = buildString {
                                                append(gwLog.clientName ?: gwLog.clientIp)
                                                gwLog.resolvedIp?.let { append(" -> $it") }
                                                append(" • ${gwLog.queryType} • ${Formatters.formatTimestamp(gwLog.timestampEpochMs)}")
                                            },
                                            style = MaterialTheme.typography.bodySmall,
                                            color = WifiGuardColors.TextSecondary
                                        )
                                    }
                                    Spacer(Modifier.width(8.dp))
                                    StatusPill(
                                        label = if (isBlocked) "BLOCKED" else "DELIVERED",
                                        color = if (isBlocked) WifiGuardColors.RoseAlert else WifiGuardColors.EmeraldSafe,
                                        textColor = if (isBlocked) WifiGuardColors.RoseAlert else WifiGuardColors.EmeraldText
                                    )
                                }
                            }
                        }
                    }

                    if (state.logs.isNotEmpty()) {
                        item {
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                                TouchFlowSecondaryButton(
                                    text = "Clear Local Logs",
                                    onClick = { viewModel.clearLogs() },
                                    minHeight = 40.dp
                                )
                            }
                        }
                    }
                    if (state.logs.isEmpty() && state.gatewayDnsQueries.isEmpty()) {
                        item {
                            CyberCard {
                                Text(
                                    "No DNS filtering logs recorded yet. Enable Local VPN for this device, or link AdGuard Home / Pi-hole for network-wide logs.",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = WifiGuardColors.TextSecondary
                                )
                            }
                        }
                    } else {
                        items(state.logs, key = { it.id }) { log ->
                            val isBlocked = log.action != DomainFilterAction.ALLOWED_FORWARDED
                            CyberCard(elevated = true) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(
                                            text = log.domain,
                                            style = MaterialTheme.typography.bodyMedium,
                                            fontFamily = FontFamily.Monospace,
                                            color = WifiGuardColors.TextPrimary,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                        Text(
                                            text = "${log.queryType} • ${log.scope.label} • ${Formatters.formatTimestamp(log.timestampEpochMs)}",
                                            style = MaterialTheme.typography.bodySmall,
                                            color = WifiGuardColors.TextSecondary
                                        )
                                    }
                                    Spacer(Modifier.width(8.dp))
                                    StatusPill(
                                        label = if (isBlocked) "BLOCKED" else "ALLOWED",
                                        color = if (isBlocked) WifiGuardColors.RoseAlert else WifiGuardColors.EmeraldSafe,
                                        textColor = if (isBlocked) WifiGuardColors.RoseAlert else WifiGuardColors.EmeraldText
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if (showAddDialog) {
        var domainInput by remember { mutableStateOf("") }
        var listInput by remember { mutableStateOf("Custom") }
        var selectedCat by remember { mutableStateOf(DomainCategory.CUSTOM) }
        AlertDialog(
            onDismissRequest = { showAddDialog = false },
            shape = RoundedCornerShape(TouchFlowRadius.XLarge),
            containerColor = WifiGuardColors.BgCardElevated,
            title = { Text("Block Domain", color = WifiGuardColors.TextPrimary) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = domainInput,
                        onValueChange = { domainInput = it },
                        label = { Text("Domain (e.g., ads.example.com)") },
                        singleLine = true,
                        shape = RoundedCornerShape(TouchFlowRadius.Medium)
                    )
                    OutlinedTextField(
                        value = listInput,
                        onValueChange = { listInput = it },
                        label = { Text("List name") },
                        singleLine = true,
                        shape = RoundedCornerShape(TouchFlowRadius.Medium)
                    )
                    Row(
                        modifier = Modifier.horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        DomainCategory.entries.forEach { cat ->
                            FilterChip(
                                selected = selectedCat == cat,
                                onClick = { selectedCat = cat },
                                label = { Text(cat.label, maxLines = 1, softWrap = false) }
                            )
                        }
                    }
                }
            },
            confirmButton = {
                TouchFlowPrimaryButton(
                    text = "Add Rule",
                    onClick = {
                        viewModel.addDomain(domainInput, selectedCat, listInput)
                        showAddDialog = false
                    },
                    minHeight = 44.dp
                )
            },
            dismissButton = {
                TextButton(onClick = { showAddDialog = false }) { Text("Cancel") }
            }
        )
    }
}
