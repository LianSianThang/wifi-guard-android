package com.wifiguard.core.model

enum class FirewallAction {
    ALLOW,
    BLOCK,
    DISCONNECT,
    DEFAULT_DENY_POLICY
}

enum class RuleEnforcementState {
    PENDING,
    APPLIED,
    FAILED,
    LOCAL_ONLY
}

data class FirewallRule(
    val id: String,
    val deviceId: String,
    val deviceName: String,
    val targetMac: String?,
    val targetIp: String?,
    val action: FirewallAction,
    val scope: EnforcementScope,
    val state: RuleEnforcementState,
    val statusDetail: String,
    val createdAtEpochMs: Long,
    val updatedAtEpochMs: Long
)

data class FirewallOperationResult(
    val status: OperationStatus,
    val scope: EnforcementScope,
    val message: String,
    val rule: FirewallRule? = null
)
