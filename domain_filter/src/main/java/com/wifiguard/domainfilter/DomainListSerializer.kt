package com.wifiguard.domainfilter

import com.wifiguard.core.model.BlockedDomain
import com.wifiguard.core.model.DomainCategory
import com.wifiguard.core.validation.InputValidators
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.util.UUID

@Serializable
data class DomainExportBundle(
    val version: Int = 1,
    val listName: String = "WiFi Guard Domain Blocklist",
    val domains: List<BlockedDomain>
)

/**
 * Supports real import and export across Plain Text, Hosts File (0.0.0.0 domain), and JSON formats.
 */
object DomainListSerializer {

    private val json = Json {
        prettyPrint = true
        ignoreUnknownKeys = true
    }

    fun exportAsJson(domains: List<BlockedDomain>): String =
        json.encodeToString(DomainExportBundle.serializer(), DomainExportBundle(domains = domains))

    fun exportAsHosts(domains: List<BlockedDomain>): String = buildString {
        appendLine("# WiFi Guard Domain Blocklist (${domains.size} entries)")
        domains.forEach { entry ->
            if (entry.isEnabled) {
                appendLine("0.0.0.0 ${entry.domain}")
            } else {
                appendLine("# disabled: 0.0.0.0 ${entry.domain}")
            }
        }
    }

    fun importFromText(
        content: String,
        defaultCategory: DomainCategory = DomainCategory.CUSTOM,
        defaultListName: String = "Imported",
        nowEpochMs: Long
    ): List<BlockedDomain> {
        val trimmed = content.trim()
        if (trimmed.startsWith("{")) {
            runCatching {
                val bundle = json.decodeFromString(DomainExportBundle.serializer(), trimmed)
                return bundle.domains.mapNotNull { item ->
                    val norm = InputValidators.normalizeDomain(item.domain) ?: return@mapNotNull null
                    item.copy(
                        id = item.id.ifBlank { "dom_${norm.hashCode()}" },
                        domain = norm
                    )
                }.distinctBy { it.domain }
            }
        }

        val parsed = mutableListOf<BlockedDomain>()
        trimmed.lineSequence().forEach { rawLine ->
            val line = rawLine.substringBefore('#').trim()
            if (line.isEmpty()) return@forEach
            val tokens = line.split(Regex("\\s+"))
            val candidate = when {
                tokens.size >= 2 && (tokens[0] == "0.0.0.0" || tokens[0] == "127.0.0.1" || tokens[0] == "::") ->
                    tokens[1]
                else -> tokens[0]
            }
            val norm = InputValidators.normalizeDomain(candidate) ?: return@forEach
            parsed += BlockedDomain(
                id = "dom_${UUID.nameUUIDFromBytes(norm.toByteArray())}",
                domain = norm,
                category = defaultCategory,
                listName = defaultListName,
                isEnabled = true,
                createdAtEpochMs = nowEpochMs
            )
        }
        return parsed.distinctBy { it.domain }
    }
}
