package com.wifiguard.core.util

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import java.text.DecimalFormat
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

interface AppDispatchers {
    val io: CoroutineDispatcher
    val default: CoroutineDispatcher
    val main: CoroutineDispatcher
}

class DefaultAppDispatchers : AppDispatchers {
    override val io: CoroutineDispatcher get() = Dispatchers.IO
    override val default: CoroutineDispatcher get() = Dispatchers.Default
    override val main: CoroutineDispatcher get() = Dispatchers.Main
}

interface TimeProvider {
    fun nowEpochMs(): Long
}

class SystemTimeProvider : TimeProvider {
    override fun nowEpochMs(): Long = System.currentTimeMillis()
}

object Formatters {
    private val decimal = DecimalFormat("#,##0.#")

    fun formatBytes(bytes: Long?): String {
        if (bytes == null || bytes < 0L) return "Unavailable"
        if (bytes < 1024L) return "$bytes B"
        val kb = bytes / 1024.0
        if (kb < 1024.0) return "${decimal.format(kb)} KB"
        val mb = kb / 1024.0
        if (mb < 1024.0) return "${decimal.format(mb)} MB"
        val gb = mb / 1024.0
        return "${decimal.format(gb)} GB"
    }

    fun formatBytesPerSec(bps: Long): String {
        val safe = bps.coerceAtLeast(0L)
        if (safe < 1024L) return "$safe B/s"
        val kbps = safe / 1024.0
        if (kbps < 1024.0) return "${decimal.format(kbps)} KB/s"
        val mbps = kbps / 1024.0
        return "${decimal.format(mbps)} MB/s"
    }

    fun formatTimestamp(epochMs: Long): String {
        if (epochMs <= 0L) return "Never"
        val sdf = SimpleDateFormat("MMM d, HH:mm:ss", Locale.getDefault())
        return sdf.format(Date(epochMs))
    }

    fun formatRelativeTime(epochMs: Long, nowMs: Long): String {
        if (epochMs <= 0L) return "Never"
        val diff = (nowMs - epochMs).coerceAtLeast(0L)
        return when {
            diff < 5_000L -> "Just now"
            diff < 60_000L -> "${diff / 1000}s ago"
            diff < 3_600_000L -> "${diff / 60_000}m ago"
            diff < 86_400_000L -> "${diff / 3_600_000}h ago"
            else -> "${diff / 86_400_000}d ago"
        }
    }
}
