package com.wifiguard.app

import android.content.Context
import com.wifiguard.blacklist.BlacklistRepository
import com.wifiguard.core.util.AppDispatchers
import com.wifiguard.core.util.DefaultAppDispatchers
import com.wifiguard.core.util.SystemTimeProvider
import com.wifiguard.core.util.TimeProvider
import com.wifiguard.dashboard.DashboardViewModel
import com.wifiguard.database.WifiGuardDatabase
import com.wifiguard.devicediscovery.LocalNetworkScanner
import com.wifiguard.devicediscovery.NetworkEnvironmentMonitor
import com.wifiguard.devicemanagement.DeviceRepository
import com.wifiguard.devicemanagement.DevicesViewModel
import com.wifiguard.domainfilter.DomainFilterRepository
import com.wifiguard.domainfilter.DomainsViewModel
import com.wifiguard.firewall.FirewallEngine
import com.wifiguard.firewall.FirewallViewModel
import com.wifiguard.gateway.GatewayConnectionManager
import com.wifiguard.gateway.GatewayProvider
import com.wifiguard.providers.AdGuardHomeGatewayProvider
import com.wifiguard.providers.LinuxGatewayRestProvider
import com.wifiguard.providers.LocalOnlyGatewayProvider
import com.wifiguard.providers.OpenWrtUbusGatewayProvider
import com.wifiguard.providers.PiHoleGatewayProvider
import com.wifiguard.providers.SnmpGatewayProvider
import com.wifiguard.providers.Tr064GatewayProvider
import com.wifiguard.providers.UpnpIgdGatewayProvider
import com.wifiguard.security.AndroidKeystoreSecretVault
import com.wifiguard.security.SecretVault
import com.wifiguard.settings.SettingsViewModel
import com.wifiguard.trafficmonitor.AnalyticsViewModel
import com.wifiguard.trafficmonitor.TrafficRepository
import com.wifiguard.trafficmonitor.TrafficSampler
import com.wifiguard.whitelist.WhitelistRepository
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import okhttp3.OkHttpClient
import java.util.concurrent.TimeUnit

class AppContainer(context: Context) {

    private val appContext = context.applicationContext
    val appScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    val dispatchers: AppDispatchers = DefaultAppDispatchers()
    val timeProvider: TimeProvider = SystemTimeProvider()
    val secretVault: SecretVault = AndroidKeystoreSecretVault(appContext)
    val database: WifiGuardDatabase = WifiGuardDatabase.build(appContext)

    val httpClient: OkHttpClient = OkHttpClient.Builder()
        .connectTimeout(6, TimeUnit.SECONDS)
        .readTimeout(8, TimeUnit.SECONDS)
        .writeTimeout(8, TimeUnit.SECONDS)
        .build()

    val providers: List<GatewayProvider> = listOf(
        LocalOnlyGatewayProvider(timeProvider),
        OpenWrtUbusGatewayProvider(httpClient, timeProvider),
        AdGuardHomeGatewayProvider(httpClient, timeProvider),
        PiHoleGatewayProvider(httpClient, timeProvider),
        UpnpIgdGatewayProvider(httpClient, timeProvider),
        Tr064GatewayProvider(httpClient, timeProvider),
        SnmpGatewayProvider(timeProvider),
        LinuxGatewayRestProvider(httpClient, timeProvider)
    )

    val gatewayManager = GatewayConnectionManager(
        providers = providers,
        secretVault = secretVault,
        gatewayProfileDao = database.gatewayProfileDao(),
        securityEventDao = database.securityEventDao(),
        dispatchers = dispatchers,
        timeProvider = timeProvider
    )

    val networkMonitor = NetworkEnvironmentMonitor(
        context = appContext,
        timeProvider = timeProvider
    )

    val networkScanner = LocalNetworkScanner(
        context = appContext,
        networkMonitor = networkMonitor,
        deviceDao = database.deviceDao(),
        securityEventDao = database.securityEventDao(),
        settingDao = database.settingDao(),
        gatewayManager = gatewayManager,
        dispatchers = dispatchers,
        timeProvider = timeProvider
    )

    val whitelistRepository = WhitelistRepository(database.deviceDao())
    val blacklistRepository = BlacklistRepository(database.deviceDao())

    val firewallEngine = FirewallEngine(
        deviceDao = database.deviceDao(),
        firewallRuleDao = database.firewallRuleDao(),
        securityEventDao = database.securityEventDao(),
        settingDao = database.settingDao(),
        whitelistRepository = whitelistRepository,
        blacklistRepository = blacklistRepository,
        gatewayManager = gatewayManager,
        dispatchers = dispatchers,
        timeProvider = timeProvider
    )

    val deviceRepository = DeviceRepository(
        deviceDao = database.deviceDao(),
        scanner = networkScanner,
        firewallEngine = firewallEngine,
        gatewayManager = gatewayManager,
        networkSummaryFlow = networkMonitor.networkSummary
    )

    val domainFilterRepository = DomainFilterRepository(
        blockedDomainDao = database.blockedDomainDao(),
        logDao = database.domainFilterLogDao(),
        settingDao = database.settingDao(),
        gatewayManager = gatewayManager,
        dispatchers = dispatchers,
        timeProvider = timeProvider
    )

    val trafficSampler = TrafficSampler(
        trafficSampleDao = database.trafficSampleDao(),
        securityEventDao = database.securityEventDao(),
        gatewayManager = gatewayManager,
        dispatchers = dispatchers,
        timeProvider = timeProvider
    )

    val trafficRepository = TrafficRepository(
        trafficSampleDao = database.trafficSampleDao(),
        domainFilterLogDao = database.domainFilterLogDao(),
        timeProvider = timeProvider
    )

    fun startBackgroundMonitors() {
        networkMonitor.start()
        trafficSampler.start(appScope)
        appScope.launch {
            gatewayManager.restoreActiveProfile()
        }
        appScope.launch {
            while (isActive) {
                runCatching { firewallEngine.checkAndResumeExpiredPauses() }
                delay(30_000L)
            }
        }
        appScope.launch {
            networkMonitor.networkSummary.collect { summary ->
                val gwIp = summary.gatewayIp
                if (summary.isWifiConnected && !summary.isExternalVpnActive && !gwIp.isNullOrBlank()) {
                    gatewayManager.autoProbeGatewayIfNeeded(gwIp)
                }
            }
        }
        appScope.launch {
            networkMonitor.networkSummary
                .map { it.wifiNetworkKey }
                .distinctUntilChanged()
                .collect { networkKey ->
                    if (networkKey != null) {
                        runCatching { networkScanner.scanNow() }
                    }
                }
        }
    }

    fun createDashboardViewModel(): DashboardViewModel = DashboardViewModel(
        networkMonitor = networkMonitor,
        scanner = networkScanner,
        deviceDao = database.deviceDao(),
        securityEventDao = database.securityEventDao(),
        trafficRepository = trafficRepository,
        domainFilterRepository = domainFilterRepository,
        firewallEngine = firewallEngine,
        gatewayManager = gatewayManager,
        timeProvider = timeProvider
    )

    fun createDevicesViewModel(): DevicesViewModel = DevicesViewModel(deviceRepository)

    fun createFirewallViewModel(): FirewallViewModel = FirewallViewModel(
        firewallEngine = firewallEngine,
        whitelistRepository = whitelistRepository,
        blacklistRepository = blacklistRepository,
        gatewayManager = gatewayManager,
        networkSummaryFlow = networkMonitor.networkSummary
    )

    fun createDomainsViewModel(): DomainsViewModel = DomainsViewModel(
        repository = domainFilterRepository,
        gatewayManager = gatewayManager
    )

    fun createAnalyticsViewModel(): AnalyticsViewModel = AnalyticsViewModel(
        trafficRepository = trafficRepository,
        deviceDao = database.deviceDao(),
        securityEventDao = database.securityEventDao(),
        networkSummaryFlow = networkMonitor.networkSummary,
        timeProvider = timeProvider
    )

    fun createSettingsViewModel(): SettingsViewModel = SettingsViewModel(
        gatewayManager = gatewayManager,
        networkSummaryFlow = networkMonitor.networkSummary,
        settingDao = database.settingDao()
    )
}
