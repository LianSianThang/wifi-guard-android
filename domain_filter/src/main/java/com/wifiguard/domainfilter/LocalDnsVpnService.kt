package com.wifiguard.domainfilter

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import com.wifiguard.core.model.DomainFilterAction
import com.wifiguard.core.model.EnforcementScope
import com.wifiguard.database.SettingKeys
import com.wifiguard.database.WifiGuardDatabase
import com.wifiguard.database.entity.DomainFilterLogEntity
import com.wifiguard.database.entity.SettingEntity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress

enum class LocalVpnState {
    STOPPED,
    STARTING,
    ACTIVE,
    ERROR
}

/**
 * Local-device Android VpnService that intercepts ONLY DNS (UDP port 53) packets
 * via a virtual DNS endpoint (10.215.0.2/32) so non-DNS traffic stays untouched
 * and HTTPS/TLS payloads are never intercepted or decrypted.
 *
 * Scope: Protects THIS Android device only (never claims network-wide enforcement).
 */
class LocalDnsVpnService : VpnService() {

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var tunInterface: ParcelFileDescriptor? = null
    private var packetLoopJob: Job? = null

    @Volatile
    private var blockedSet: Set<String> = emptySet()

    @Volatile
    private var upstreamDns: String = DEFAULT_UPSTREAM_DNS

    override fun onCreate() {
        super.onCreate()
        ensureNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopVpnInternal()
            stopSelf()
            return START_NOT_STICKY
        }
        startVpnInternal()
        return START_STICKY
    }

    override fun onRevoke() {
        stopVpnInternal()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopVpnInternal()
        serviceScope.cancel()
        super.onDestroy()
    }

    private fun startVpnInternal() {
        if (_vpnState.value == LocalVpnState.ACTIVE && tunInterface != null) return
        _vpnState.value = LocalVpnState.STARTING

        startForeground(NOTIFICATION_ID, buildNotification())

        val db = WifiGuardDatabase.build(applicationContext)
        serviceScope.launch {
            db.blockedDomainDao().observeAll().collect { rows ->
                blockedSet = rows.filter { it.isEnabled }.map { it.domain.lowercase() }.toSet()
            }
        }
        serviceScope.launch {
            db.settingDao().observeValue(SettingKeys.UPSTREAM_DNS).collect { dns ->
                upstreamDns = dns?.takeIf { it.isNotBlank() } ?: DEFAULT_UPSTREAM_DNS
            }
        }

        val pfd = runCatching {
            Builder()
                .setSession("WiFi Guard Local DNS Shield")
                .setMtu(1500)
                .addAddress("10.215.0.1", 32)
                .addDnsServer("10.215.0.2")
                .addRoute("10.215.0.2", 32)
                .addDisallowedApplication(packageName)
                .establish()
        }.getOrNull()

        if (pfd == null) {
            _vpnState.value = LocalVpnState.ERROR
            stopSelf()
            return
        }

        tunInterface = pfd
        _vpnState.value = LocalVpnState.ACTIVE
        serviceScope.launch {
            db.settingDao().put(SettingEntity(SettingKeys.LOCAL_VPN_ENABLED, "true"))
        }

        packetLoopJob = serviceScope.launch {
            runDnsTunnelLoop(pfd, db)
        }
    }

    private suspend fun runDnsTunnelLoop(pfd: ParcelFileDescriptor, db: WifiGuardDatabase) {
        val input = FileInputStream(pfd.fileDescriptor)
        val output = FileOutputStream(pfd.fileDescriptor)
        val buffer = ByteArray(32767)

        try {
            while (tunInterface != null) {
                val len = input.read(buffer)
                if (len <= 0) continue

                val parsed = DnsPacketCodec.parseIpv4UdpDnsQuery(buffer, len) ?: continue
                val domain = parsed.qName.lowercase()
                val blocked = DomainFilterMatcher.isBlockedInSet(domain, blockedSet)
                val now = System.currentTimeMillis()

                if (blocked) {
                    val responsePacket = DnsPacketCodec.buildBlockedDnsResponsePacket(parsed)
                    synchronized(output) {
                        output.write(responsePacket)
                    }
                    db.domainFilterLogDao().insert(
                        DomainFilterLogEntity(
                            domain = domain,
                            action = DomainFilterAction.BLOCKED_LOCAL_VPN.name,
                            scope = EnforcementScope.LOCAL_DEVICE_VPN.name,
                            queryType = parsed.qTypeLabel(),
                            timestampEpochMs = now
                        )
                    )
                } else {
                    val upstreamPayload = forwardDnsQuery(parsed.dnsPayload, upstreamDns)
                    if (upstreamPayload != null) {
                        val respPacket = DnsPacketCodec.wrapIpv4UdpResponse(
                            srcIp = parsed.destinationIp,
                            dstIp = parsed.sourceIp,
                            srcPort = parsed.destinationPort,
                            dstPort = parsed.sourcePort,
                            udpPayload = upstreamPayload
                        )
                        synchronized(output) {
                            output.write(respPacket)
                        }
                        db.domainFilterLogDao().insert(
                            DomainFilterLogEntity(
                                domain = domain,
                                action = DomainFilterAction.ALLOWED_FORWARDED.name,
                                scope = EnforcementScope.LOCAL_DEVICE_VPN.name,
                                queryType = parsed.qTypeLabel(),
                                timestampEpochMs = now
                            )
                        )
                    }
                }
            }
        } catch (_: Exception) {
            // Expected when TUN ParcelFileDescriptor is closed on stop
        }
    }

    private fun forwardDnsQuery(dnsPayload: ByteArray, dnsServerIp: String): ByteArray? =
        runCatching {
            DatagramSocket().use { socket ->
                protect(socket)
                socket.soTimeout = 2500
                val dest = InetAddress.getByName(dnsServerIp)
                socket.send(DatagramPacket(dnsPayload, dnsPayload.size, dest, 53))
                val respBuf = ByteArray(4096)
                val respPacket = DatagramPacket(respBuf, respBuf.size)
                socket.receive(respPacket)
                respPacket.data.copyOf(respPacket.length)
            }
        }.getOrNull()

    private fun stopVpnInternal() {
        packetLoopJob?.cancel()
        packetLoopJob = null
        runCatching { tunInterface?.close() }
        tunInterface = null
        _vpnState.value = LocalVpnState.STOPPED
        val db = WifiGuardDatabase.build(applicationContext)
        serviceScope.launch {
            runCatching { db.settingDao().put(SettingEntity(SettingKeys.LOCAL_VPN_ENABLED, "false")) }
        }
        runCatching { stopForeground(STOP_FOREGROUND_REMOVE) }
    }

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val mgr = getSystemService(NotificationManager::class.java)
            val channel = NotificationChannel(
                CHANNEL_ID,
                "Local DNS Shield",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "Active local Android VpnService DNS domain filter"
            }
            mgr?.createNotificationChannel(channel)
        }
    }

    private fun buildNotification(): Notification {
        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        return builder
            .setContentTitle("WiFi Guard DNS Shield Active")
            .setContentText("Filtering DNS queries on this Android device only.")
            .setSmallIcon(R.drawable.ic_stat_wifiguard_shield)
            .setOngoing(true)
            .build()
    }

    companion object {
        const val ACTION_START = "com.wifiguard.vpn.START"
        const val ACTION_STOP = "com.wifiguard.vpn.STOP"
        private const val CHANNEL_ID = "wifiguard_dns_shield"
        private const val NOTIFICATION_ID = 4102
        private const val DEFAULT_UPSTREAM_DNS = "1.1.1.1"

        private val _vpnState = MutableStateFlow(LocalVpnState.STOPPED)
        val vpnState: StateFlow<LocalVpnState> = _vpnState.asStateFlow()
    }
}
