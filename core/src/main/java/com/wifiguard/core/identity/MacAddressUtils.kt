package com.wifiguard.core.identity

/**
 * Utilities for normalizing, validating, and classifying IEEE 802 MAC addresses.
 */
object MacAddressUtils {

    private val MAC_REGEX = Regex("^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$")
    private val RAW_HEX_REGEX = Regex("^[0-9A-Fa-f]{12}$")

    // Curated offline IEEE OUI prefixes (standard public IEEE assignments only, never fabricated).
    private val OUI_VENDOR_MAP: Map<String, String> = mapOf(
        "00:03:7F" to "Atheros Communications",
        "00:0C:29" to "VMware",
        "00:11:32" to "Synology",
        "00:15:5D" to "Microsoft Hyper-V",
        "00:17:88" to "Philips Lighting",
        "00:1A:11" to "Google",
        "00:1B:63" to "Apple",
        "00:1E:C2" to "Apple",
        "00:25:90" to "Super Micro",
        "00:26:BB" to "Apple",
        "00:50:56" to "VMware",
        "04:D9:F5" to "ASUSTek Computer",
        "08:00:27" to "Oracle VirtualBox",
        "10:BF:48" to "ASUSTek Computer",
        "14:DD:A9" to "ASUSTek Computer",
        "18:B4:30" to "Nest Labs",
        "18:FE:34" to "Espressif",
        "24:0A:C4" to "Espressif",
        "24:5E:BE" to "QNAP Systems",
        "28:6C:07" to "Xiaomi",
        "2C:F0:5D" to "Micro-Star International",
        "30:AE:A4" to "Espressif",
        "34:97:F6" to "ASUSTek Computer",
        "38:F9:D3" to "Apple",
        "3C:22:FB" to "Apple",
        "44:65:0D" to "Amazon Technologies",
        "48:2C:A0" to "Xiaomi",
        "50:C7:BF" to "TP-Link",
        "54:AF:97" to "TP-Link",
        "58:EF:68" to "Belkin International",
        "60:38:E0" to "Belkin International",
        "64:16:66" to "Nest Labs",
        "68:54:FD" to "Amazon Technologies",
        "6C:2B:59" to "Dell",
        "70:85:C2" to "ASRock",
        "74:DA:38" to "Edimax Technology",
        "78:4F:43" to "Apple",
        "80:2A:A8" to "Ubiquiti",
        "84:D8:1B" to "TP-Link",
        "88:71:B1" to "ARRIS",
        "8C:85:90" to "Apple",
        "94:83:C4" to "GL.iNet",
        "98:DA:C4" to "TP-Link",
        "A4:2B:B0" to "TP-Link",
        "A4:77:33" to "Google",
        "AC:84:C6" to "TP-Link",
        "B0:BE:76" to "TP-Link",
        "B4:2E:99" to "Giga-Byte Technology",
        "B8:27:EB" to "Raspberry Pi Foundation",
        "BC:99:11" to "Xiaomi",
        "C0:25:E9" to "TP-Link",
        "C4:41:1E" to "Belkin International",
        "C8:3A:35" to "Tenda Technology",
        "CC:2D:E0" to "Routerboard (MikroTik)",
        "D4:35:1D" to "Technicolor",
        "D8:3A:DD" to "Raspberry Pi Trading",
        "DC:A6:32" to "Raspberry Pi Trading",
        "E0:63:DA" to "Ubiquiti",
        "E4:5F:01" to "Raspberry Pi Trading",
        "E8:48:B8" to "TP-Link",
        "EC:08:6B" to "TP-Link",
        "F0:9F:C2" to "Ubiquiti",
        "F4:F5:D8" to "Google",
        "F8:E4:3B" to "ASIX Electronics"
    )

    fun normalize(raw: String?): String? {
        val trimmed = raw?.trim() ?: return null
        if (trimmed.isEmpty()) return null
        val hexOnly = when {
            MAC_REGEX.matches(trimmed) -> trimmed.replace(":", "").replace("-", "")
            RAW_HEX_REGEX.matches(trimmed) -> trimmed
            else -> return null
        }.uppercase()
        if (hexOnly == "000000000000" || hexOnly == "FFFFFFFFFFFF") return null
        return hexOnly.chunked(2).joinToString(":")
    }

    fun isValid(raw: String?): Boolean = normalize(raw) != null

    /**
     * IEEE 802 locally administered bit (bit 1 of the first octet).
     * Modern Android/iOS/Windows Wi-Fi privacy sets this bit when randomizing MAC addresses.
     */
    fun isLocallyAdministeredOrRandomized(raw: String?): Boolean {
        val normalized = normalize(raw) ?: return false
        val firstOctet = normalized.substring(0, 2).toIntOrNull(16) ?: return false
        return (firstOctet and 0x02) != 0
    }

    /**
     * Returns hardware vendor name from IEEE OUI prefix when MAC is valid and globally administered.
     * Returns null for randomized MACs or unknown OUIs.
     */
    fun lookupVendor(raw: String?): String? {
        val normalized = normalize(raw) ?: return null
        if (isLocallyAdministeredOrRandomized(normalized)) return null
        val prefix = normalized.take(8)
        return OUI_VENDOR_MAP[prefix]
    }
}
