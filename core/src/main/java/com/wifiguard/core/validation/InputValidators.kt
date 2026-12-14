package com.wifiguard.core.validation

import java.net.URI

object InputValidators {

    private val DOMAIN_LABEL_REGEX = Regex("^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
    private val IPV4_REGEX = Regex(
        "^((25[0-5]|2[0-4]\\d|1\\d{2}|[1-9]?\\d)\\.){3}(25[0-5]|2[0-4]\\d|1\\d{2}|[1-9]?\\d)$"
    )

    /**
     * Normalizes and validates a domain name for DNS / gateway filtering.
     * Strips leading "*.", schemes if pasted cleanly as hostname, trailing dots, and whitespace.
     * Returns null when invalid.
     */
    fun normalizeDomain(raw: String?): String? {
        val cleaned = raw?.trim()?.lowercase()
            ?.removePrefix("http://")
            ?.removePrefix("https://")
            ?.substringBefore("/")
            ?.substringBefore("?")
            ?.substringBefore(":")
            ?.removePrefix("*.")
            ?.trimEnd('.')
            ?: return null

        if (cleaned.isEmpty() || cleaned.length > 253 || !cleaned.contains('.')) {
            return null
        }
        if (isValidIpv4(cleaned)) return null

        val labels = cleaned.split('.')
        if (labels.any { !DOMAIN_LABEL_REGEX.matches(it) }) {
            return null
        }
        val tld = labels.last()
        if (tld.length < 2 || tld.all { it.isDigit() }) {
            return null
        }
        return cleaned
    }

    fun isValidIpv4(ip: String?): Boolean {
        val trimmed = ip?.trim() ?: return false
        return IPV4_REGEX.matches(trimmed)
    }

    fun isPrivateOrLinkLocalIpv4(ip: String?): Boolean {
        if (!isValidIpv4(ip)) return false
        val octets = ip!!.trim().split('.').map { it.toInt() }
        val a = octets[0]
        val b = octets[1]
        return a == 10 ||
            (a == 172 && b in 16..31) ||
            (a == 192 && b == 168) ||
            (a == 169 && b == 254) ||
            (a == 100 && b in 64..127) ||
            a == 127
    }

    fun isValidHttpUrl(raw: String?): Boolean {
        val trimmed = raw?.trim() ?: return false
        return try {
            val uri = URI(trimmed)
            val scheme = uri.scheme?.lowercase()
            (scheme == "http" || scheme == "https") && !uri.host.isNullOrBlank()
        } catch (_: Exception) {
            false
        }
    }
}
