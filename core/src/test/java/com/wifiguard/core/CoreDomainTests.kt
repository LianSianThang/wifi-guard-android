package com.wifiguard.core

import com.wifiguard.core.identity.DeviceIdentityKey
import com.wifiguard.core.identity.MacAddressUtils
import com.wifiguard.core.model.GatewayCapability
import com.wifiguard.core.model.GatewayCapabilityMatrix
import com.wifiguard.core.model.NetworkConnectionState
import com.wifiguard.core.model.NetworkDevice
import com.wifiguard.core.model.NetworkSummary
import com.wifiguard.core.validation.InputValidators
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class CoreDomainTests {

    @Test
    fun `mac normalization handles colons dashes and raw hex`() {
        assertEquals("B8:27:EB:12:34:56", MacAddressUtils.normalize("b8-27-eb-12-34-56"))
        assertEquals("B8:27:EB:12:34:56", MacAddressUtils.normalize("b827eb123456"))
        assertNull(MacAddressUtils.normalize("00:00:00:00:00:00"))
        assertNull(MacAddressUtils.normalize("FF:FF:FF:FF:FF:FF"))
        assertNull(MacAddressUtils.normalize("not-a-mac"))
    }

    @Test
    fun `randomized mac detection checks IEEE locally administered bit`() {
        assertTrue(MacAddressUtils.isLocallyAdministeredOrRandomized("02:11:22:33:44:55"))
        assertTrue(MacAddressUtils.isLocallyAdministeredOrRandomized("DA:A1:19:00:11:22"))
        assertFalse(MacAddressUtils.isLocallyAdministeredOrRandomized("B8:27:EB:01:02:03"))
        assertNull(MacAddressUtils.lookupVendor("02:11:22:33:44:55"))
        assertEquals("Raspberry Pi Foundation", MacAddressUtils.lookupVendor("B8:27:EB:01:02:03"))
    }

    @Test
    fun `device identity key prefers stable hardware mac over changing ip`() {
        val k1 = DeviceIdentityKey.build(
            macAddress = "B8:27:EB:01:02:03",
            ipAddress = "192.168.1.50",
            hostname = "pi-hole",
            subnetSignature = "192.168.1.1/24"
        )
        val k2 = DeviceIdentityKey.build(
            macAddress = "b8:27:eb:01:02:03",
            ipAddress = "192.168.1.99",
            hostname = null,
            subnetSignature = "192.168.1.1/24"
        )
        assertEquals(k1, k2)
    }

    @Test
    fun `device identity key falls back gracefully when mac is missing or randomized`() {
        val k1 = DeviceIdentityKey.build(
            macAddress = "02:AA:BB:CC:DD:EE",
            ipAddress = "192.168.1.44",
            hostname = "pixel-phone",
            subnetSignature = "192.168.1.1/24"
        )
        val k2 = DeviceIdentityKey.build(
            macAddress = "06:11:22:33:44:55",
            ipAddress = "192.168.1.45",
            hostname = "pixel-phone",
            subnetSignature = "192.168.1.1/24"
        )
        assertEquals(k1, k2)

        val ipOnly = DeviceIdentityKey.build(
            macAddress = null,
            ipAddress = "192.168.1.77",
            hostname = null,
            subnetSignature = "192.168.1.1/24"
        )
        assertNotNull(ipOnly)
        assertNotEquals(k1, ipOnly)
    }

    @Test
    fun `domain and ip validators reject malformed inputs`() {
        assertEquals("ads.example.com", InputValidators.normalizeDomain("https://*.ads.example.com/path?x=1"))
        assertNull(InputValidators.normalizeDomain("192.168.1.1"))
        assertNull(InputValidators.normalizeDomain("localhost"))
        assertNull(InputValidators.normalizeDomain("invalid domain!"))
        assertTrue(InputValidators.isPrivateOrLinkLocalIpv4("192.168.1.1"))
        assertTrue(InputValidators.isPrivateOrLinkLocalIpv4("10.0.0.1"))
        assertFalse(InputValidators.isPrivateOrLinkLocalIpv4("8.8.8.8"))
    }

    @Test
    fun `unsupported gateway capability matrix marks all 7 capabilities unsupported`() {
        val matrix = GatewayCapabilityMatrix.unsupportedAll(
            providerId = "local_only",
            providerName = "Local",
            gatewayIp = "192.168.1.1",
            reason = "Not connected",
            detectedAtEpochMs = 100L
        )
        assertEquals(GatewayCapability.entries.size, matrix.entries.size)
        GatewayCapability.entries.forEach { cap ->
            assertFalse(matrix.isSupported(cap))
        }
    }

    @Test
    fun `device pause helper checks active timer bounds`() {
        val active = NetworkDevice("d1", "Tablet", firstSeenEpochMs = 100L, lastSeenEpochMs = 100L, pausedUntilEpochMs = 5000L)
        assertTrue(active.isPausedAt(4999L))
        assertFalse(active.isPausedAt(5000L))
    }

    @Test
    fun `wifiNetworkKey separates different ssids sharing same subnet and unifies dual band bssids`() {
        val home24 = DeviceIdentityKey.wifiNetworkKey("HomeWiFi", "AA:BB:CC:11:22:33", "192.168.1.1", 24)
        val home5g = DeviceIdentityKey.wifiNetworkKey("HomeWiFi", "AA:BB:CC:11:22:34", "192.168.1.1", 24)
        val cafe = DeviceIdentityKey.wifiNetworkKey("CafeWiFi", "DD:EE:FF:00:11:22", "192.168.1.1", 24)

        assertNotNull(home24)
        assertEquals(home24, home5g)
        assertNotEquals(home24, cafe)

        val hiddenBssid = DeviceIdentityKey.wifiNetworkKey("<unknown ssid>", "DD:EE:FF:00:11:22", "192.168.1.1", 24)
        val subnetOnly = DeviceIdentityKey.wifiNetworkKey(null, null, "192.168.1.1", 24)
        val none = DeviceIdentityKey.wifiNetworkKey(null, null, null, null)

        assertEquals("bssid:DD:EE:FF:00:11:22|192.168.1.1/24", hiddenBssid)
        assertEquals("subnet:192.168.1.1/24", subnetOnly)
        assertNull(none)
    }

    @Test
    fun `device identity key separates identical devices across different wifi networks`() {
        val wifiA = "ssid:homewifi|192.168.1.1/24"
        val wifiB = "ssid:officewifi|192.168.1.1/24"

        val idOnA1 = DeviceIdentityKey.build(
            macAddress = "B8:27:EB:01:02:03",
            ipAddress = "192.168.1.50",
            hostname = "my-laptop",
            subnetSignature = wifiA
        )
        val idOnA2 = DeviceIdentityKey.build(
            macAddress = "B8:27:EB:01:02:03",
            ipAddress = "192.168.1.77",
            hostname = null,
            subnetSignature = wifiA
        )
        val idOnB = DeviceIdentityKey.build(
            macAddress = "B8:27:EB:01:02:03",
            ipAddress = "192.168.1.50",
            hostname = "my-laptop",
            subnetSignature = wifiB
        )

        assertEquals(idOnA1, idOnA2)
        assertNotEquals(idOnA1, idOnB)
    }

    @Test
    fun `network summary wifiNetworkKey is null when disconnected or off wifi`() {
        val disconnected = NetworkSummary(
            connectionState = NetworkConnectionState.DISCONNECTED,
            ssid = "HomeWiFi",
            gatewayIp = "192.168.1.1",
            subnetPrefixLength = 24
        )
        val cellular = NetworkSummary(
            connectionState = NetworkConnectionState.NO_WIFI_TRANSPORT,
            ssid = "HomeWiFi",
            gatewayIp = "192.168.1.1",
            subnetPrefixLength = 24
        )
        val connected = NetworkSummary(
            connectionState = NetworkConnectionState.CONNECTED_WIFI,
            ssid = "HomeWiFi",
            gatewayIp = "192.168.1.1",
            subnetPrefixLength = 24
        )

        assertNull(disconnected.wifiNetworkKey)
        assertNull(cellular.wifiNetworkKey)
        assertEquals("ssid:homewifi|192.168.1.1/24", connected.wifiNetworkKey)
    }
}
