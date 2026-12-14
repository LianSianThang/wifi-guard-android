package com.wifiguard.security

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SecurityModuleTests {

    @Test
    fun `redacting logger strips passwords tokens and communities`() {
        val raw = """{"username":"admin","password":"SuperSecret123!","ubus_rpc_session":"abcdef012345"}"""
        val sanitized = RedactingLogger.sanitize(raw)
        assertFalse(sanitized.contains("SuperSecret123!"))
        assertFalse(sanitized.contains("abcdef012345"))
        assertTrue(sanitized.contains("[REDACTED]"))

        val header = "Authorization: Bearer my-secret-token-xyz community=private123"
        val sanitizedHeader = RedactingLogger.sanitize(header)
        assertFalse(sanitizedHeader.contains("my-secret-token-xyz"))
        assertFalse(sanitizedHeader.contains("private123"))
    }

    @Test
    fun `transport validator warns on cleartext http and rejects invalid port`() {
        val invalid = GatewayTransportValidator.assess("192.168.1.1", 0, false)
        assertFalse(invalid.isValid)

        val localCleartext = GatewayTransportValidator.assess("192.168.1.1", 80, false)
        assertTrue(localCleartext.isValid)
        assertTrue(localCleartext.isLocalNetworkHost)
        assertTrue(localCleartext.warningMessage?.contains("HTTP") == true)

        val remoteTls = GatewayTransportValidator.assess("192.168.1.1", 443, true)
        assertTrue(remoteTls.isValid)
        assertEqualsNull(remoteTls.warningMessage)
    }

    private fun assertEqualsNull(v: Any?) {
        assertTrue(v == null)
    }
}
