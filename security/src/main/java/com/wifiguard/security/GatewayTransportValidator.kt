package com.wifiguard.security

import com.wifiguard.core.validation.InputValidators

data class TransportSecurityAssessment(
    val isValid: Boolean,
    val isLocalNetworkHost: Boolean,
    val usesTls: Boolean,
    val warningMessage: String?
)

/**
 * Assesses gateway communication transport security without falsely hiding cleartext HTTP risks.
 */
object GatewayTransportValidator {

    fun assess(host: String, port: Int, useTls: Boolean): TransportSecurityAssessment {
        val trimmedHost = host.trim()
        if (trimmedHost.isEmpty() || port !in 1..65535) {
            return TransportSecurityAssessment(
                isValid = false,
                isLocalNetworkHost = false,
                usesTls = useTls,
                warningMessage = "Enter a valid gateway host/IP and port (1-65535)."
            )
        }

        val isLocal = InputValidators.isPrivateOrLinkLocalIpv4(trimmedHost) ||
            trimmedHost.equals("localhost", ignoreCase = true) ||
            trimmedHost.endsWith(".local", ignoreCase = true) ||
            trimmedHost.endsWith(".lan", ignoreCase = true)

        val warning = when {
            !useTls && !isLocal ->
                "Cleartext HTTP to a non-LAN host is unsafe. Enable HTTPS/TLS before transmitting credentials."
            !useTls ->
                "Gateway connection uses HTTP without TLS on the local LAN. Enable HTTPS if your gateway supports it."
            else -> null
        }

        return TransportSecurityAssessment(
            isValid = true,
            isLocalNetworkHost = isLocal,
            usesTls = useTls,
            warningMessage = warning
        )
    }
}

sealed class DestructiveAction(
    val title: String,
    val message: String,
    val confirmLabel: String
) {
    data class BlacklistDevice(val deviceId: String, val deviceName: String) : DestructiveAction(
        title = "Blacklist Device",
        message = "Add '$deviceName' to the blacklist? If your connected gateway supports MAC/blacklist enforcement, WiFi Guard will attempt to block it; otherwise the block is recorded locally.",
        confirmLabel = "Blacklist"
    )

    data class DisconnectDevice(val deviceId: String, val deviceName: String) : DestructiveAction(
        title = "Disconnect Device",
        message = "Send a disconnect request for '$deviceName' via the active gateway? Active sessions on that device may drop immediately.",
        confirmLabel = "Disconnect"
    )

    data class RemoveFromWhitelist(val deviceId: String, val deviceName: String) : DestructiveAction(
        title = "Remove Trusted Device",
        message = "Remove '$deviceName' from your whitelist? If default-deny is enforced by your gateway, this device may lose access.",
        confirmLabel = "Remove"
    )

    data class EnableDefaultDeny(val gatewaySupported: Boolean) : DestructiveAction(
        title = "Enable Default-Deny Policy",
        message = if (gatewaySupported) {
            "Only whitelisted devices will be permitted by the gateway. Unknown devices may be blocked until manually approved."
        } else {
            "Your current gateway does not support router-level whitelist enforcement. Enabling this saves your policy locally and flags non-whitelisted devices for approval."
        },
        confirmLabel = "Enable Policy"
    )

    data object WipeGatewayCredentials : DestructiveAction(
        title = "Clear Saved Gateway Credentials",
        message = "Remove all encrypted router/gateway passwords, API tokens, and SNMP community strings from Android Keystore?",
        confirmLabel = "Clear Credentials"
    )
}
