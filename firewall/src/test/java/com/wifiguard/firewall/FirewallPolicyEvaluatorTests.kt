package com.wifiguard.firewall

import com.wifiguard.core.model.CapabilityEntry
import com.wifiguard.core.model.CapabilityStatus
import com.wifiguard.core.model.EnforcementScope
import com.wifiguard.core.model.FirewallAction
import com.wifiguard.core.model.GatewayCapability
import com.wifiguard.core.model.GatewayCapabilityMatrix
import com.wifiguard.core.model.OperationStatus
import com.wifiguard.core.model.RuleEnforcementState
import com.wifiguard.gateway.GatewayOperationOutcome
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class FirewallPolicyEvaluatorTests {

    @Test
    fun `evaluator accurately maps gateway vs local outcomes`() {
        val gwRule = FirewallPolicyEvaluator.buildRule(
            ruleId = "r1",
            deviceId = "d1",
            deviceName = "Unknown TV",
            targetMac = "AA:BB:CC:DD:EE:FF",
            targetIp = "192.168.1.88",
            action = FirewallAction.BLOCK,
            outcome = GatewayOperationOutcome(OperationStatus.SUCCEEDED, "Applied", appliedAtGateway = true),
            nowMs = 100L
        )
        assertEquals(EnforcementScope.GATEWAY_ENFORCED, gwRule.scope)
        assertEquals(RuleEnforcementState.APPLIED, gwRule.state)

        val localRule = FirewallPolicyEvaluator.buildRule(
            ruleId = "r2",
            deviceId = "d2",
            deviceName = "Laptop",
            targetMac = null,
            targetIp = "192.168.1.90",
            action = FirewallAction.BLOCK,
            outcome = GatewayOperationOutcome(OperationStatus.UNSUPPORTED, "Local only", appliedAtGateway = false),
            nowMs = 200L
        )
        assertEquals(EnforcementScope.LOCAL_RECORD_ONLY, localRule.scope)
        assertEquals(RuleEnforcementState.LOCAL_ONLY, localRule.state)

        val failedRule = FirewallPolicyEvaluator.buildRule(
            ruleId = "r3",
            deviceId = "d3",
            deviceName = "Phone",
            targetMac = "11:22:33:44:55:66",
            targetIp = "192.168.1.91",
            action = FirewallAction.BLOCK,
            outcome = GatewayOperationOutcome(OperationStatus.FAILED, "HTTP 403", appliedAtGateway = false),
            nowMs = 300L
        )
        assertEquals(RuleEnforcementState.FAILED, failedRule.state)
    }

    @Test
    fun `canEnforceAction checks matching gateway capabilities`() {
        val matrix = GatewayCapabilityMatrix(
            providerId = "test",
            providerName = "Test",
            gatewayIp = "192.168.1.1",
            entries = listOf(
                CapabilityEntry(GatewayCapability.BLACKLIST, CapabilityStatus.SUPPORTED, "ok"),
                CapabilityEntry(GatewayCapability.DEVICE_DISCONNECTION, CapabilityStatus.UNSUPPORTED, "no")
            ),
            detectedAtEpochMs = 1L
        )
        assertTrue(FirewallPolicyEvaluator.canEnforceAction(matrix, FirewallAction.BLOCK))
        assertFalse(FirewallPolicyEvaluator.canEnforceAction(matrix, FirewallAction.DISCONNECT))
    }

    @Test
    fun `hasWholeNetworkAccessControl returns false when unsupported and true when supported`() {
        val unsupported = GatewayCapabilityMatrix.unsupportedAll(
            providerId = "local_only",
            providerName = "Local",
            gatewayIp = "192.168.1.1",
            reason = "No gateway",
            detectedAtEpochMs = 1L
        )
        assertFalse(FirewallPolicyEvaluator.hasWholeNetworkAccessControl(unsupported))

        val supported = GatewayCapabilityMatrix(
            providerId = "adguard_home",
            providerName = "AdGuard",
            gatewayIp = "192.168.1.1",
            entries = listOf(CapabilityEntry(GatewayCapability.BLACKLIST, CapabilityStatus.SUPPORTED, "ok")),
            detectedAtEpochMs = 1L
        )
        assertTrue(FirewallPolicyEvaluator.hasWholeNetworkAccessControl(supported))
    }
}
