package com.wifiguard.security

import android.util.Log

/**
 * Redacts sensitive fields before emitting operational logs.
 * Ensures passwords, bearer tokens, cookies, and SNMP community strings never reach logcat.
 */
object RedactingLogger {

    private val JSON_SECRET_REGEX = Regex(
        """(?i)"(password|passwd|pass|secret|token|authorization|cookie|community|api_?key|session_id|ubus_rpc_session)"\s*:\s*"[^"]*""""
    )
    private val KV_SECRET_REGEX = Regex(
        """(?i)(password|passwd|secret|token|authorization|cookie|community|api_?key)=([^\s;,&]+)"""
    )
    private val BEARER_REGEX = Regex("""(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]+""")
    private val BASIC_REGEX = Regex("""(?i)(Basic\s+)[A-Za-z0-9+/=]+""")

    fun sanitize(message: String): String {
        var result = message
        result = JSON_SECRET_REGEX.replace(result) { match ->
            val key = match.groupValues[1]
            "\"$key\":\"[REDACTED]\""
        }
        result = KV_SECRET_REGEX.replace(result) { match ->
            val key = match.groupValues[1]
            "$key=[REDACTED]"
        }
        result = BEARER_REGEX.replace(result) { match ->
            "${match.groupValues[1]}[REDACTED]"
        }
        result = BASIC_REGEX.replace(result) { match ->
            "${match.groupValues[1]}[REDACTED]"
        }
        return result
    }

    fun d(tag: String, message: String) {
        try { Log.d(tag, sanitize(message)) } catch (_: Throwable) {}
    }

    fun w(tag: String, message: String) {
        try { Log.w(tag, sanitize(message)) } catch (_: Throwable) {}
    }

    fun e(tag: String, message: String, throwable: Throwable? = null) {
        val safeMsg = sanitize(message)
        val safeErr = throwable?.message?.let { sanitize(it) }
        try {
            if (safeErr != null) Log.e(tag, "$safeMsg ($safeErr)") else Log.e(tag, safeMsg)
        } catch (_: Throwable) {}
    }
}
