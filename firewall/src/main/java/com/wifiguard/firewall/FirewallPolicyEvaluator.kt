package com.wifiguard.firewall

import com.wifiguard.core.model.EnforcementScope
import com.wifiguard.core.model.FirewallAction
import com.wifiguard.core.model.FirewallRule
import com.wifiguard.core.model.GatewayCapability
import com.wifiguard.core.model.GatewayCapabilityMatrix
import com.wifiguard.core.model.OperationStatus
import com.wifiguard.core.model.RuleEnforcementState
import com.wifiguard.gateway.GatewayOperationOutcome

/**
 * Pure policy evaluator mapping gateway capabilities & outcomes into transparent
 * FirewallRule enforcement states without ever disguising local-only rules as router-enforced.
 */
object FirewallPolicyEvaluator {

    fun hasWholeNetworkAccessControl(matrix: GatewayCapabilityMatrix): Boolean =
        matrix.isSupported(GatewayCapability.BLACKLIST) ||
            matrix.isSupported(GatewayCapability.WHITELIST) ||
            matrix.isSupported(GatewayCapability.MAC_FILTERING)

    fun canEnforceAction(matrix: GatewayCapabilityMatrix, action: FirewallAction): Boolean =
        when (action) {
            FirewallAction.ALLOW -> matrix.isSupported(GatewayCapability.WHITELIST) ||
                matrix.isSupported(GatewayCapability.MAC_FILTERING)
            FirewallAction.BLOCK -> matrix.isSupported(GatewayCapability.BLACKLIST) ||
                matrix.isSupported(GatewayCapability.MAC_FILTERING)
            FirewallAction.DISCONNECT -> matrix.isSupported(GatewayCapability.DEVICE_DISCONNECTION)
            FirewallAction.DEFAULT_DENY_POLICY -> matrix.isSupported(GatewayCapability.WHITELIST)
        }

    fun resolveOutcomeState(
        outcome: GatewayOperationOutcome
    ): Pair<EnforcementScope, RuleEnforcementState> = when {
        outcome.appliedAtGateway && outcome.status == OperationStatus.SUCCEEDED ->
            EnforcementScope.GATEWAY_ENFORCED to RuleEnforcementState.APPLIED
        outcome.status == OperationStatus.FAILED ->
            EnforcementScope.LOCAL_RECORD_ONLY to RuleEnforcementState.FAILED
        else ->
            EnforcementScope.LOCAL_RECORD_ONLY to RuleEnforcementState.LOCAL_ONLY
    }

    fun buildRule(
        ruleId: String,
        deviceId: String,
        deviceName: String,
        targetMac: String?,
        targetIp: String?,
        action: FirewallAction,
        outcome: GatewayOperationOutcome,
        nowMs: Long
    ): FirewallRule {
        val (scope, state) = resolveOutcomeState(outcome)
        return FirewallRule(
            id = ruleId,
            deviceId = deviceId,
            deviceName = deviceName,
            targetMac = targetMac,
            targetIp = targetIp,
            action = action,
            scope = scope,
            state = state,
            statusDetail = outcome.message,
            createdAtEpochMs = nowMs,
            updatedAtEpochMs = nowMs
        )
    }
}
