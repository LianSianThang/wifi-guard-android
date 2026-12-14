package com.wifiguard.app

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color as AndroidColor
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Analytics
import androidx.compose.material.icons.outlined.Dashboard
import androidx.compose.material.icons.outlined.Devices
import androidx.compose.material.icons.outlined.Dns
import androidx.compose.material.icons.outlined.Security
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.NavigationRailItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.navigation.NavType
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import androidx.navigation.navArgument
import com.wifiguard.core.model.DomainCategory
import com.wifiguard.dashboard.DashboardScreen
import com.wifiguard.dashboard.DashboardViewModel
import com.wifiguard.devicemanagement.DeviceDetailScreen
import com.wifiguard.devicemanagement.DevicesScreen
import com.wifiguard.devicemanagement.DevicesViewModel
import com.wifiguard.domainfilter.DomainsScreen
import com.wifiguard.domainfilter.DomainsViewModel
import com.wifiguard.domainfilter.LocalDnsVpnService
import com.wifiguard.firewall.FirewallScreen
import com.wifiguard.firewall.FirewallViewModel
import com.wifiguard.presentation.theme.WifiGuardColors
import com.wifiguard.presentation.theme.WifiGuardTheme
import com.wifiguard.settings.SettingsScreen
import com.wifiguard.settings.SettingsViewModel
import com.wifiguard.trafficmonitor.AnalyticsScreen
import com.wifiguard.trafficmonitor.AnalyticsViewModel
import kotlinx.coroutines.launch

enum class TopDestination(val route: String, val label: String, val icon: ImageVector) {
    DASHBOARD("dashboard", "Home", Icons.Outlined.Dashboard),
    DEVICES("devices", "Devices", Icons.Outlined.Devices),
    FIREWALL("firewall", "Firewall", Icons.Outlined.Security),
    DOMAINS("domains", "Domains", Icons.Outlined.Dns),
    ANALYTICS("analytics", "Stats", Icons.Outlined.Analytics),
    SETTINGS("settings", "Settings", Icons.Outlined.Settings)
}

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.light(AndroidColor.TRANSPARENT, AndroidColor.TRANSPARENT),
            navigationBarStyle = SystemBarStyle.light(AndroidColor.TRANSPARENT, AndroidColor.TRANSPARENT)
        )
        val container = (application as WifiGuardApplication).container

        setContent {
            WifiGuardTheme {
                WifiGuardRoot(container = container)
            }
        }
    }
}

@Composable
private fun WifiGuardRoot(container: AppContainer) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val navController = rememberNavController()

    val dashboardVm: DashboardViewModel = remember { container.createDashboardViewModel() }
    val devicesVm: DevicesViewModel = remember { container.createDevicesViewModel() }
    val firewallVm: FirewallViewModel = remember { container.createFirewallViewModel() }
    val domainsVm: DomainsViewModel = remember { container.createDomainsViewModel() }
    val analyticsVm: AnalyticsViewModel = remember { container.createAnalyticsViewModel() }
    val settingsVm: SettingsViewModel = remember { container.createSettingsViewModel() }

    var hasWifiPermission by remember {
        mutableStateOf(checkWifiMetadataPermission(context))
    }

    val permissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestMultiplePermissions()
    ) {
        hasWifiPermission = checkWifiMetadataPermission(context)
        container.networkMonitor.refreshNow()
    }

    val vpnPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            startLocalVpnService(context)
        }
    }

    val importLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            val content = runCatching {
                context.contentResolver.openInputStream(uri)?.bufferedReader()?.use { it.readText() }
            }.getOrNull()
            if (!content.isNullOrBlank()) {
                domainsVm.importList(content, DomainCategory.CUSTOM, "Imported List")
            }
        }
    }

    var exportAsHosts by remember { mutableStateOf(true) }
    val exportLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("text/plain")
    ) { uri ->
        if (uri != null) {
            scope.launch {
                val payload = domainsVm.buildExportPayload(exportAsHosts)
                try {
                    context.contentResolver.openOutputStream(uri)?.bufferedWriter()?.use {
                        it.write(payload)
                    }
                } catch (_: Throwable) {
                }
            }
        }
    }

    val backStackEntry by navController.currentBackStackEntryAsState()
    val currentRoute = backStackEntry?.destination?.route

    val compactTabs = remember {
        listOf(
            TopDestination.DASHBOARD,
            TopDestination.DEVICES,
            TopDestination.FIREWALL,
            TopDestination.DOMAINS,
            TopDestination.ANALYTICS
        )
    }

    val navigateTopLevel: (TopDestination) -> Unit = { dest ->
        navController.navigate(dest.route) {
            popUpTo(TopDestination.DASHBOARD.route) { saveState = true }
            launchSingleTop = true
            restoreState = true
        }
    }

    BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
        val useRail = maxWidth >= 720.dp
        val showBottomBar = !useRail && compactTabs.any { it.route == currentRoute }

        Scaffold(
            containerColor = WifiGuardColors.BgVoid,
            bottomBar = {
                if (showBottomBar) {
                    NavigationBar(
                        containerColor = WifiGuardColors.BgCardElevated,
                        tonalElevation = 2.dp
                    ) {
                        compactTabs.forEach { dest ->
                            NavigationBarItem(
                                selected = currentRoute == dest.route,
                                onClick = { navigateTopLevel(dest) },
                                icon = { Icon(dest.icon, contentDescription = dest.label) },
                                label = {
                                    Text(
                                        text = dest.label,
                                        style = MaterialTheme.typography.labelMedium,
                                        maxLines = 1,
                                        softWrap = false,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                },
                                colors = NavigationBarItemDefaults.colors(
                                    selectedIconColor = WifiGuardColors.CyanPrimary,
                                    selectedTextColor = WifiGuardColors.CyanPrimary,
                                    indicatorColor = WifiGuardColors.PrimarySoftBg,
                                    unselectedIconColor = WifiGuardColors.TextMuted,
                                    unselectedTextColor = WifiGuardColors.TextMuted
                                )
                            )
                        }
                    }
                }
            }
        ) { innerPadding ->
            Row(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding)
            ) {
                if (useRail && TopDestination.entries.any { it.route == currentRoute }) {
                    NavigationRail(containerColor = WifiGuardColors.BgSurface) {
                        TopDestination.entries.forEach { dest ->
                            NavigationRailItem(
                                selected = currentRoute == dest.route,
                                onClick = { navigateTopLevel(dest) },
                                icon = { Icon(dest.icon, contentDescription = dest.label) },
                                label = { Text(dest.label, maxLines = 1, softWrap = false) },
                                colors = NavigationRailItemDefaults.colors(
                                    selectedIconColor = WifiGuardColors.CyanPrimary,
                                    selectedTextColor = WifiGuardColors.CyanPrimary,
                                    indicatorColor = WifiGuardColors.PrimarySoftBg,
                                    unselectedIconColor = WifiGuardColors.TextMuted,
                                    unselectedTextColor = WifiGuardColors.TextMuted
                                )
                            )
                        }
                    }
                }

                Box(modifier = Modifier.weight(1f)) {
                    NavHost(
                        navController = navController,
                        startDestination = TopDestination.DASHBOARD.route,
                        enterTransition = { fadeIn(animationSpec = tween(260)) },
                        exitTransition = { fadeOut(animationSpec = tween(220)) }
                    ) {
                        composable(TopDestination.DASHBOARD.route) {
                            DashboardScreen(
                                viewModel = dashboardVm,
                                hasWifiPermission = hasWifiPermission,
                                onRequestWifiPermission = {
                                    permissionLauncher.launch(requiredRuntimePermissions())
                                },
                                onNavigateToDevices = { filterStatus ->
                                    devicesVm.applyTrustFilter(filterStatus)
                                    navigateTopLevel(TopDestination.DEVICES)
                                },
                                onNavigateToDomains = { navigateTopLevel(TopDestination.DOMAINS) },
                                onNavigateToSettings = { navigateTopLevel(TopDestination.SETTINGS) }
                            )
                        }
                        composable(TopDestination.DEVICES.route) {
                            DevicesScreen(
                                viewModel = devicesVm,
                                onDeviceClick = { id ->
                                    navController.navigate("device_detail/$id")
                                },
                                onNavigateToSettings = { navigateTopLevel(TopDestination.SETTINGS) }
                            )
                        }
                        composable(
                            route = "device_detail/{deviceId}",
                            arguments = listOf(navArgument("deviceId") { type = NavType.StringType })
                        ) { entry ->
                            val deviceId = entry.arguments?.getString("deviceId").orEmpty()
                            DeviceDetailScreen(
                                deviceId = deviceId,
                                viewModel = devicesVm,
                                onBack = { navController.popBackStack() },
                                onNavigateToSettings = { navigateTopLevel(TopDestination.SETTINGS) }
                            )
                        }
                        composable(TopDestination.FIREWALL.route) {
                            FirewallScreen(
                                viewModel = firewallVm,
                                onNavigateToSettings = { navigateTopLevel(TopDestination.SETTINGS) }
                            )
                        }
                        composable(TopDestination.DOMAINS.route) {
                            DomainsScreen(
                                viewModel = domainsVm,
                                onToggleLocalVpn = { enable ->
                                    if (enable) {
                                        val prepareIntent = VpnService.prepare(context)
                                        if (prepareIntent != null) {
                                            vpnPermissionLauncher.launch(prepareIntent)
                                        } else {
                                            startLocalVpnService(context)
                                        }
                                    } else {
                                        val stopIntent = Intent(context, LocalDnsVpnService::class.java).apply {
                                            action = LocalDnsVpnService.ACTION_STOP
                                        }
                                        context.startService(stopIntent)
                                    }
                                },
                                onImportDomainsRequest = {
                                    importLauncher.launch(arrayOf("text/plain", "application/json", "*/*"))
                                },
                                onExportDomainsRequest = { asHosts ->
                                    exportAsHosts = asHosts
                                    exportLauncher.launch(
                                        if (asHosts) "wifiguard_hosts.txt" else "wifiguard_domains.json"
                                    )
                                },
                                onNavigateToSettings = { navigateTopLevel(TopDestination.SETTINGS) }
                            )
                        }
                        composable(TopDestination.ANALYTICS.route) {
                            AnalyticsScreen(
                                viewModel = analyticsVm,
                                onNavigateToSettings = { navigateTopLevel(TopDestination.SETTINGS) }
                            )
                        }
                        composable(TopDestination.SETTINGS.route) {
                            SettingsScreen(
                                viewModel = settingsVm,
                                showBackButton = !useRail,
                                onBack = { navController.popBackStack() }
                            )
                        }
                    }
                }
            }
        }
    }
}

private fun startLocalVpnService(context: android.content.Context) {
    val intent = Intent(context, LocalDnsVpnService::class.java).apply {
        action = LocalDnsVpnService.ACTION_START
    }
    ContextCompat.startForegroundService(context, intent)
}

private fun checkWifiMetadataPermission(context: android.content.Context): Boolean {
    val fine = ContextCompat.checkSelfPermission(
        context,
        Manifest.permission.ACCESS_FINE_LOCATION
    ) == PackageManager.PERMISSION_GRANTED
    val nearby = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        ContextCompat.checkSelfPermission(
            context,
            Manifest.permission.NEARBY_WIFI_DEVICES
        ) == PackageManager.PERMISSION_GRANTED
    } else {
        true
    }
    return fine || nearby
}

private fun requiredRuntimePermissions(): Array<String> = buildList {
    add(Manifest.permission.ACCESS_FINE_LOCATION)
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        add(Manifest.permission.NEARBY_WIFI_DEVICES)
        add(Manifest.permission.POST_NOTIFICATIONS)
    }
}.toTypedArray()
