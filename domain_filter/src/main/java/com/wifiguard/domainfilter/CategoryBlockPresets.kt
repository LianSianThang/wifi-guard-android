package com.wifiguard.domainfilter

import com.wifiguard.core.model.DomainCategory

/**
 * Curated starter domain sets for one-tap content category shields.
 * For network-wide Adult/Porn filtering, also pairs with Family-Safe DNS presets
 * (1.1.1.3 / 94.140.14.15 / 185.228.168.10) or AdGuard Home Parental Control.
 */
object CategoryBlockPresets {

    private val PRESET_DOMAINS: Map<DomainCategory, List<String>> = mapOf(
        DomainCategory.ADULT to listOf(
            "pornhub.com",
            "xvideos.com",
            "xnxx.com",
            "xhamster.com",
            "redtube.com",
            "youporn.com",
            "onlyfans.com",
            "chaturbate.com",
            "spankbang.com",
            "brazzers.com"
        ),
        DomainCategory.SOCIAL to listOf(
            "tiktok.com",
            "instagram.com",
            "facebook.com",
            "snapchat.com",
            "reddit.com",
            "x.com",
            "twitter.com"
        ),
        DomainCategory.GAMING to listOf(
            "roblox.com",
            "steampowered.com",
            "epicgames.com",
            "twitch.tv",
            "riotgames.com",
            "ea.com"
        ),
        DomainCategory.ADS to listOf(
            "doubleclick.net",
            "googlesyndication.com",
            "googleadservices.com",
            "adservice.google.com",
            "ads.yahoo.com",
            "adnxs.com"
        ),
        DomainCategory.TRACKERS to listOf(
            "google-analytics.com",
            "mixpanel.com",
            "segment.io",
            "hotjar.com",
            "amplitude.com",
            "appsflyer.com"
        ),
        DomainCategory.MALWARE to listOf(
            "eicar.org",
            "malware-traffic-analysis.net"
        )
    )

    fun domainsFor(category: DomainCategory): List<String> = PRESET_DOMAINS[category].orEmpty()

    fun shieldCategories(): List<DomainCategory> = listOf(
        DomainCategory.ADULT,
        DomainCategory.SOCIAL,
        DomainCategory.GAMING,
        DomainCategory.ADS,
        DomainCategory.TRACKERS,
        DomainCategory.MALWARE
    )
}
