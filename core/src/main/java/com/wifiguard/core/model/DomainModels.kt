package com.wifiguard.core.model

import kotlinx.serialization.Serializable

@Serializable
enum class DomainCategory(val label: String) {
    MALWARE("Malware"),
    PHISHING("Phishing"),
    TRACKERS("Trackers"),
    ADS("Advertising"),
    SOCIAL("Social Media"),
    ADULT("Adult Content"),
    GAMING("Gaming"),
    CUSTOM("Custom")
}

@Serializable
enum class DomainFilterAction {
    BLOCKED_LOCAL_VPN,
    BLOCKED_GATEWAY_DNS,
    ALLOWED_FORWARDED
}

enum class DomainFilterScope(val label: String, val summary: String) {
    INACTIVE(
        label = "Inactive",
        summary = "No local VPN or gateway DNS filtering is currently enforcing domain blocks."
    ),
    LOCAL_DEVICE_ONLY(
        label = "Local Device Only (Android VPN)",
        summary = "Filters DNS queries originating from this Android device only. Other Wi-Fi devices are not filtered."
    ),
    GATEWAY_NETWORK_WIDE(
        label = "Network-Wide (Gateway DNS)",
        summary = "Domain rules synced to a compatible gateway DNS filter."
    ),
    HYBRID_LOCAL_AND_GATEWAY(
        label = "Local Device + Gateway DNS",
        summary = "Both local Android VPN DNS filtering and gateway-level DNS blocking are active."
    )
}

@Serializable
data class BlockedDomain(
    val id: String,
    val domain: String,
    val category: DomainCategory,
    val listName: String,
    val isEnabled: Boolean = true,
    val createdAtEpochMs: Long
)

data class DomainFilterLog(
    val id: Long = 0L,
    val domain: String,
    val action: DomainFilterAction,
    val scope: EnforcementScope,
    val queryType: String,
    val timestampEpochMs: Long
)

enum class FamilyDnsPreset(
    val label: String,
    val dnsIp: String,
    val description: String,
    val blocksAdultContent: Boolean
) {
    CLOUDFLARE_STANDARD("Cloudflare", "1.1.1.1", "Fast standard DNS", false),
    CLOUDFLARE_FAMILY("Cloudflare Family", "1.1.1.3", "Blocks malware & adult sites", true),
    ADGUARD_FAMILY("AdGuard Family", "94.140.14.15", "Blocks ads, trackers & adult sites", true),
    CLEANBROWSING_ADULT("CleanBrowsing Adult", "185.228.168.10", "Blocks adult & explicit sites", true),
    QUAD9("Quad9 Security", "9.9.9.9", "Blocks phishing & malware", false)
}

data class GatewayDnsQueryEntry(
    val id: String,
    val clientIp: String,
    val clientName: String?,
    val domain: String,
    val resolvedIp: String?,
    val action: DomainFilterAction,
    val queryType: String,
    val timestampEpochMs: Long,
    val providerName: String
)
