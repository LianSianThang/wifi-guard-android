package com.wifiguard.domainfilter

import com.wifiguard.core.model.BlockedDomain
import com.wifiguard.core.validation.InputValidators

/**
 * Pure Kotlin domain matching engine used by both the Local Android VPN DNS shield
 * and UI list search/filtering.
 */
object DomainFilterMatcher {

    /**
     * Matches exact domain or any subdomain of an enabled rule.
     * Example: rule "ads.example.com" blocks "ads.example.com" and "pixel.ads.example.com",
     * while not falsely blocking "notads.example.com".
     */
    fun isBlocked(queryDomain: String, rules: List<BlockedDomain>): Boolean {
        val normalizedQuery = InputValidators.normalizeDomain(queryDomain) ?: return false
        return rules.any { rule ->
            if (!rule.isEnabled) return@any false
            val target = InputValidators.normalizeDomain(rule.domain) ?: return@any false
            normalizedQuery == target || normalizedQuery.endsWith(".$target")
        }
    }

    fun isBlockedInSet(queryDomain: String, enabledDomains: Set<String>): Boolean {
        val normalizedQuery = InputValidators.normalizeDomain(queryDomain) ?: return false
        if (enabledDomains.contains(normalizedQuery)) return true
        var idx = normalizedQuery.indexOf('.')
        while (idx != -1) {
            val parent = normalizedQuery.substring(idx + 1)
            if (enabledDomains.contains(parent)) return true
            idx = normalizedQuery.indexOf('.', idx + 1)
        }
        return false
    }
}
