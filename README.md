<p align="center">
  <img src="docs/wifiguard_logo.png" alt="WiFi Guard Logo" width="120" />
</p>

# WiFi Guard

Universal Android Wi-Fi Firewall, Network Monitor, Domain Filter, and Gateway Management Application built with Kotlin, Jetpack Compose, Material 3 (`touchflow-DESIGN.md`), Room, Coroutines/Flow, OkHttp/Retrofit, Android Network APIs, and `VpnService`.

> Download installable builds directly from [GitHub Releases](https://github.com/LianSianThang/wifi-guard-android/releases).

## Core Principles

- **Manufacturer & ISP Independent**: No hardcoded router brands, router models, ISP endpoints, or default credentials.
- **Automatic Capability Detection (8-Capability Matrix)**: Automatically probes reachable gateway protocols on Wi-Fi connect (`GatewayConnectionManager.autoProbeGatewayIfNeeded`) and evaluates every connected gateway across 8 capabilities:
  1. `Device discovery` (`DEVICE_DISCOVERY`)
  2. `Device disconnection` (`DEVICE_DISCONNECTION`)
  3. `MAC filtering` (`MAC_FILTERING`)
  4. `Whitelist` (`WHITELIST`)
  5. `Blacklist` (`BLACKLIST`)
  6. `DNS filtering` (`DNS_FILTERING`)
  7. `Live DNS query log` (`DNS_QUERY_LOG`)
  8. `Traffic statistics` (`TRAFFIC_STATISTICS`)
- **Zero-False-Positive Capability-Gated UI**: Whole-Wi-Fi enforcement buttons (Whitelist, Blacklist, Timed Pause / Exam Timer, Disconnect, Default-Deny policy, and Whole-Wi-Fi Adult Shield) are shown **only** when the active gateway adapter actually reports support (`FirewallPolicyEvaluator.hasWholeNetworkAccessControl`). When a stock ISP router exposes no supported control API, WiFi Guard hides unsupported action buttons and renders `RouterControlUnavailableCard` with a one-tap **Open Router Admin** link to `http://<gatewayIp>`.
- **Clear Scope Transparency**: Explicitly distinguishes between:
  - `Local Record Only` (tracked locally in Room on Android)
  - `Local Device (Android VPN)` (DNS-only `VpnService` protecting this Android device)
  - `Network-Wide (Gateway Enforced)` (rules pushed to a compatible gateway adapter)
- **Zero Fabricated Telemetry & Ethical Operation**: Never invents devices, MACs, SSIDs, or traffic numbers. Encrypted TLS/HTTPS payloads are never decrypted or MITM-inspected, and no ARP spoofing or unauthorized interception is used.

## Key Features

- **TouchFlow Material 3 Design (`touchflow-DESIGN.md`)**:
  - Light-first high-contrast palette (`#FFFFFF` background, `#F9FAFB` surface, `#3B82F6` primary blue, `#F97171` coral, `#34D399` mint, `#FBBF24` amber, `#EF4444` error) with adaptive dark-surface support where needed.
  - Responsive navigation: 5-tab compact bottom navigation (`Home`, `Devices`, `Firewall`, `Domains`, `Stats`) + top-right Settings action on phones, switching to a 6-item `NavigationRail` on screens `>= 720dp`.
  - `56dp` thumb-zone FABs, `>= 44dp` touch targets, haptic feedback on destructive confirmations, generated app logo (`docs/wifiguard_logo.png`), multi-density adaptive launcher icons, and vector notification icon (`ic_stat_wifiguard_shield.xml`).
- **Multi-Method LAN Discovery & External-VPN Protection**:
  - `NetworkEnvironmentMonitor` tracks the physical Wi-Fi `Network` (`TRANSPORT_WIFI` without `TRANSPORT_VPN`) independently from active external VPN TUN interfaces.
  - `LocalNetworkScanner` & `HostProbeUtils` bind LAN sockets (`wifiNetwork.bindSocket(...)`), detect immediate TCP RST (`ECONNREFUSED`), probe common LAN ports (`80, 443, 135, 139, 445, 5357, 22, 53, 8080`), fall back to `/system/bin/ping`, and resolve hostnames via NetBIOS (`UDP/137`), direct gateway reverse-DNS PTR (`gatewayIp:53`), mDNS PTR (`224.0.0.251:5353`), `NsdManager`, and SSDP `<friendlyName>` XML lookup.
  - **Per-Wi-Fi Device Scoping**: Discovered devices, counts, trust/block lists, and automatic stale-host pruning are isolated per Wi-Fi network (`NetworkSummary.wifiNetworkKey`), preventing counts from accumulating across previously visited Wi-Fi networks, alongside a VPN `/24` sweep guard (`isLikelyVpnSweepFalsePositive`) and one-tap **Clear Unverified Devices** (`clearUnverifiedDevices`).
- **Universal Gateway Integration (8 Provider Adapters)**:
  - Extensible `GatewayProvider` interface in `:gateway_integration` backed by 8 adapters in `:provider_adapters`:
    | Adapter | Protocol / Integration | Typical Capabilities |
    |---|---|---|
    | `LocalOnlyGatewayProvider` | Built-in local fallback | Local monitoring & inventory only (zero network-wide enforcement) |
    | `OpenWrtUbusGatewayProvider` | OpenWrt `ubus` JSON-RPC + UCI | Discovery, MAC/ACL filtering, disconnect, Family DNS, WAN stats |
    | `AdGuardHomeGatewayProvider` | AdGuard Home `/control` HTTP API | Live DNS query log, parental/adult toggle, client pause/block, custom rules |
    | `PiHoleGatewayProvider` | Pi-hole HTTP API | Network-wide DNS filtering & query stats |
    | `UpnpIgdGatewayProvider` | UPnP IGD SOAP | WAN connection status & byte counters |
    | `Tr064GatewayProvider` | TR-064 SOAP | LAN host enumeration & gateway metadata |
    | `SnmpGatewayProvider` | SNMPv2c (`SnmpCodec`) | ARP/host table & interface traffic counters |
    | `LinuxGatewayRestProvider` | Documented Linux gateway REST contract | Configurable REST host/firewall/stats integration |
- **Access Control & Timed Exam Pause**:
  - Persistent Whitelist (`FAMILY`, `TRUSTED`, `MANUALLY_APPROVED`), Blacklist (`UNWANTED`, `UNAUTHORIZED`, `MANUALLY_BLOCKED`), pending-approval triage, optional gateway Default-Deny policy, and audited rule states (`PENDING`, `APPLIED`, `FAILED`, `LOCAL_ONLY`).
  - Timed Pause / Exam Timer backed by Room schema v3 (`DeviceEntity.pausedUntilEpochMs` and `wifiNetworkKey`) with a background auto-resume loop every 30 seconds when connected to a compatible gateway.
- **Domain Filtering, Category Shields & Live DNS Feed**:
  - `LocalDnsVpnService` routes **only** virtual DNS (`10.215.0.1/32` -> `10.215.0.2/32`) via `VpnService` and `DnsPacketCodec` so non-DNS traffic bypasses the tunnel untouched.
  - One-tap starter shields in `CategoryBlockPresets` (`Adult`, `Social`, `Gaming`, `Ads`, `Trackers`, `Malware`), Family-Safe upstream DNS presets (`Cloudflare 1.1.1.1`, `Cloudflare Family 1.1.1.3`, `AdGuard Family 94.140.14.15`, `CleanBrowsing Adult 185.228.168.10`, `Quad9 9.9.9.9`), and Hosts/Text/JSON import & export (`DomainListSerializer`).
  - Whole-network live DNS query log view when connected to a gateway supporting `DNS_QUERY_LOG`.
- **Traffic Analytics & Local-First Security**:
  - Live `TrafficStats` + gateway WAN counters, Compose Canvas throughput charts, heuristic `TrafficAnomalyDetector`, `AndroidKeystoreSecretVault` (AES-256-GCM), `RedactingLogger` (no password logging), and `GatewayTransportValidator`.

## Modular Architecture (16 Modules)

| Module | Responsibility |
|---|---|
| `:app` | Application entry point, `AppContainer` DI wiring, permission & `VpnService` consent launchers, TouchFlow responsive navigation |
| `:core` | Pure domain models (`GatewayModels`, `DomainModels`, `FirewallModels`, `NetworkModels`, `TrafficModels`), `DeviceIdentityKey`, `MacAddressUtils`, validators |
| `:security` | `AndroidKeystoreSecretVault` (AES-256-GCM), `RedactingLogger`, `GatewayTransportValidator`, destructive action definitions |
| `:database` | Room `2.8.5` database (`WifiGuardDatabase`, schema v3), 8 entities/DAOs, entity-domain mappers |
| `:gateway_integration` | Manufacturer-independent `GatewayProvider` interface, `GatewaySession`, and `GatewayConnectionManager` |
| `:provider_adapters` | 8 gateway adapters (`LocalOnly`, `OpenWrtUbus`, `AdGuardHome`, `PiHole`, `UpnpIgd`, `Tr064`, `Snmp`, `LinuxGatewayRest`) |
| `:device_discovery` | `NetworkEnvironmentMonitor` and `LocalNetworkScanner` / `HostProbeUtils` (Wi-Fi-bound probes, TCP RST, ping, NetBIOS, DNS PTR, mDNS, SSDP, VPN guard) |
| `:whitelist` | Persistent whitelist (`FAMILY`, `TRUSTED`, `MANUALLY_APPROVED`) and pending-approval flows |
| `:blacklist` | Persistent blacklist (`UNWANTED`, `UNAUTHORIZED`, `MANUALLY_BLOCKED`) flows |
| `:firewall` | `FirewallEngine`, `FirewallPolicyEvaluator`, capability-gated rule enforcement & Firewall UI |
| `:device_management` | `DeviceRepository`, searchable/filterable `DevicesScreen`, `DeviceDetailScreen`, timed Pause/Exam controls |
| `:domain_filter` | `DnsPacketCodec`, `LocalDnsVpnService`, `DomainFilterMatcher`, `CategoryBlockPresets`, `DomainListSerializer`, Domains UI |
| `:traffic_monitor` | `TrafficSampler`, `TrafficAnomalyDetector`, `AnalyticsScreen` with Compose Canvas charts |
| `:presentation` | TouchFlow Material 3 theme (`WifiGuardTheme`), responsive cards, `RouterControlUnavailableCard`, shared components |
| `:dashboard` | Real-time network summary, KPI cards, live throughput chart, and recent security events |
| `:settings` | Gateway auto-probe, adapter configuration, 8-capability matrix preview, DNS & discovery settings, OS limitation docs |

## Tech Stack & SDK Targets

- **Application ID**: `com.wifiguard.app` (`versionCode = 2`, `versionName = "1.0.1"`)
- **Android SDK**: `minSdk = 26` (Android 8.0+), `targetSdk = 36`, `compileSdk = 37`
- **Build & Tooling**: AGP `9.5.3`, Kotlin `2.5.0`, KSP `2.3.15`, Gradle `9.6.0`
- **Libraries**: Jetpack Compose BOM `2026.09.00`, Material 3, Navigation Compose `2.10.2`, Lifecycle `2.11.1`, Room `2.8.5`, Coroutines `1.11.0`, Kotlinx Serialization `1.11.0`, OkHttp `5.5.1`, Retrofit `3.0.0`

## Android & Network Limitations

1. **MAC & ARP Visibility (Android 10+)**: SELinux prevents unprivileged Android apps from reading `/proc/net/arp` or the device's own hardware Wi-Fi MAC. WiFi Guard reports MAC availability honestly and enriches MACs when connected to a compatible gateway adapter (`OpenWrt ubus`, `TR-064`, `SNMPv2c`, or `Linux Gateway REST`).
2. **Randomized MACs**: Modern mobile OSes use IEEE locally-administered MACs (`(firstOctet & 0x02) != 0`). `DeviceIdentityKey` combines MAC, hostname/mDNS, and subnet rather than assuming MAC or IP stability.
3. **SSID Permission**: Android requires `ACCESS_FINE_LOCATION` (or `NEARBY_WIFI_DEVICES` on Android 13+) to expose the Wi-Fi SSID; otherwise WiFi Guard prompts cleanly rather than guessing.
4. **External VPN Coexistence**: When another VPN is active on the Android device, WiFi Guard isolates its LAN probes to the underlying physical Wi-Fi `Network` and filters VPN TUN sweep false positives. Android does not allow two active `VpnService` tunnels simultaneously, so enabling `LocalDnsVpnService` replaces any third-party VPN tunnel.
5. **Domain Filtering & Stock ISP Routers**: `LocalDnsVpnService` protects **this Android device only**. Network-wide device blocking, timed pause, disconnection, and whole-Wi-Fi DNS filtering require a compatible router/gateway adapter (such as OpenWrt, AdGuard Home, or Pi-hole). Stock ISP routers without an exposed API are handled honestly via `RouterControlUnavailableCard` and a shortcut to the router admin web UI (`http://<gatewayIp>`).

## Build, Test & Local Release

### Windows (PowerShell)

```powershell
$env:JAVA_HOME = 'C:\Program Files\Android\Android Studio\jbr'
$env:ANDROID_HOME = "$env:LOCALAPPDATA\Android\Sdk"

# Run all 31 unit tests across 8 suites
.\gradlew.bat testDebugUnitTest --no-daemon

# Build debug or release APK locally
.\gradlew.bat :app:assembleDebug --no-daemon
.\gradlew.bat :app:assembleRelease --no-daemon
```

### macOS / Linux

```bash
./gradlew testDebugUnitTest --no-daemon
./gradlew :app:assembleDebug --no-daemon
./gradlew :app:assembleRelease --no-daemon
```

To sign `:app:assembleRelease` with your own release keystore locally, create a gitignored `keystore.properties` file in the repository root:

```properties
storeFile=path/to/release.keystore
storePassword=...
keyAlias=...
keyPassword=...
```

If `keystore.properties` is absent, release builds fall back to the local debug signing configuration for sideload verification.
