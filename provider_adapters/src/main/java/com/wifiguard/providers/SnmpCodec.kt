package com.wifiguard.providers

import java.io.ByteArrayOutputStream

/**
 * Pure Kotlin ASN.1 BER SNMPv2c GET-REQUEST / GETNEXT-REQUEST encoder and response decoder.
 * Used for standards-based MIB-II queries (sysDescr, ifTable counters, ipNetToMedia ARP cache).
 */
object SnmpCodec {

    private const val TAG_INTEGER = 0x02
    private const val TAG_OCTET_STRING = 0x04
    private const val TAG_NULL = 0x05
    private const val TAG_OID = 0x06
    private const val TAG_SEQUENCE = 0x30
    private const val TAG_COUNTER32 = 0x41
    private const val TAG_GAUGE32 = 0x42
    private const val TAG_TIMETICKS = 0x43
    private const val TAG_COUNTER64 = 0x46
    private const val TAG_GET_REQUEST = 0xA0
    private const val TAG_GET_NEXT = 0xA1
    private const val TAG_GET_RESPONSE = 0xA2

    data class SnmpVarBind(
        val oid: String,
        val tag: Int,
        val stringValue: String?,
        val longValue: Long?,
        val rawBytes: ByteArray
    )

    fun encodeGetRequest(
        community: String,
        requestId: Int,
        oid: String,
        getNext: Boolean = false
    ): ByteArray {
        val oidBytes = encodeOid(oid)
        val varBind = tlv(TAG_SEQUENCE, oidBytes + tlv(TAG_NULL, ByteArray(0)))
        val varBindList = tlv(TAG_SEQUENCE, varBind)
        val pduBody = encodeInteger(requestId) +
            encodeInteger(0) + // error-status
            encodeInteger(0) + // error-index
            varBindList
        val pdu = tlv(if (getNext) TAG_GET_NEXT else TAG_GET_REQUEST, pduBody)
        val msgBody = encodeInteger(1) + // SNMPv2c = 1
            tlv(TAG_OCTET_STRING, community.toByteArray(Charsets.UTF_8)) +
            pdu
        return tlv(TAG_SEQUENCE, msgBody)
    }

    fun decodeResponse(packet: ByteArray): List<SnmpVarBind> {
        val root = readTlv(packet, 0) ?: return emptyList()
        if (root.tag != TAG_SEQUENCE) return emptyList()
        val children = readChildren(root.value)
        if (children.size < 3) return emptyList()
        val pdu = children[2]
        if (pdu.tag != TAG_GET_RESPONSE) return emptyList()
        val pduFields = readChildren(pdu.value)
        if (pduFields.size < 4) return emptyList()
        val varBindList = pduFields[3]
        return readChildren(varBindList.value).mapNotNull { vb ->
            val pair = readChildren(vb.value)
            if (pair.size < 2) return@mapNotNull null
            val oid = decodeOid(pair[0].value)
            val valNode = pair[1]
            val longVal = when (valNode.tag) {
                TAG_INTEGER, TAG_COUNTER32, TAG_GAUGE32, TAG_TIMETICKS, TAG_COUNTER64 -> decodeUnsignedOrSignedLong(valNode.value)
                else -> null
            }
            val strVal = when (valNode.tag) {
                TAG_OCTET_STRING -> String(valNode.value, Charsets.UTF_8)
                else -> null
            }
            SnmpVarBind(oid, valNode.tag, strVal, longVal, valNode.value)
        }
    }

    private data class BerNode(val tag: Int, val value: ByteArray, val nextOffset: Int)

    private fun readTlv(data: ByteArray, offset: Int): BerNode? {
        if (offset >= data.size) return null
        val tag = data[offset].toInt() and 0xFF
        if (offset + 1 >= data.size) return null
        val lenByte = data[offset + 1].toInt() and 0xFF
        var cursor = offset + 2
        val length: Int
        if ((lenByte and 0x80) == 0) {
            length = lenByte
        } else {
            val numBytes = lenByte and 0x7F
            if (numBytes == 0 || cursor + numBytes > data.size) return null
            var acc = 0
            for (i in 0 until numBytes) {
                acc = (acc shl 8) or (data[cursor++].toInt() and 0xFF)
            }
            length = acc
        }
        if (cursor + length > data.size || length < 0) return null
        val slice = data.copyOfRange(cursor, cursor + length)
        return BerNode(tag, slice, cursor + length)
    }

    private fun readChildren(data: ByteArray): List<BerNode> {
        val list = mutableListOf<BerNode>()
        var offset = 0
        while (offset < data.size) {
            val node = readTlv(data, offset) ?: break
            list += node
            offset = node.nextOffset
        }
        return list
    }

    private fun encodeInteger(value: Int): ByteArray {
        val out = ByteArrayOutputStream()
        var v = value
        val bytes = mutableListOf<Byte>()
        do {
            bytes.add(0, (v and 0xFF).toByte())
            v = v shr 8
        } while (v != 0 && v != -1)
        if (value >= 0 && (bytes[0].toInt() and 0x80) != 0) {
            bytes.add(0, 0)
        }
        out.write(bytes.toByteArray())
        return tlv(TAG_INTEGER, out.toByteArray())
    }

    private fun encodeOid(oid: String): ByteArray {
        val parts = oid.trim('.').split('.').map { it.toInt() }
        val out = ByteArrayOutputStream()
        out.write(parts[0] * 40 + parts[1])
        for (i in 2 until parts.size) {
            var v = parts[i]
            val sub = mutableListOf<Int>()
            sub.add(v and 0x7F)
            v = v ushr 7
            while (v > 0) {
                sub.add(0, (v and 0x7F) or 0x80)
                v = v ushr 7
            }
            sub.forEach { out.write(it) }
        }
        return tlv(TAG_OID, out.toByteArray())
    }

    private fun decodeOid(bytes: ByteArray): String {
        if (bytes.isEmpty()) return ""
        val sb = StringBuilder()
        val first = bytes[0].toInt() and 0xFF
        sb.append(first / 40).append('.').append(first % 40)
        var acc = 0
        for (i in 1 until bytes.size) {
            val b = bytes[i].toInt() and 0xFF
            acc = (acc shl 7) or (b and 0x7F)
            if ((b and 0x80) == 0) {
                sb.append('.').append(acc)
                acc = 0
            }
        }
        return sb.toString()
    }

    private fun decodeUnsignedOrSignedLong(bytes: ByteArray): Long {
        var acc = 0L
        for (b in bytes) {
            acc = (acc shl 8) or (b.toLong() and 0xFFL)
        }
        return acc
    }

    private fun tlv(tag: Int, value: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(tag)
        val len = value.size
        if (len < 128) {
            out.write(len)
        } else {
            val lenBytes = mutableListOf<Byte>()
            var temp = len
            while (temp > 0) {
                lenBytes.add(0, (temp and 0xFF).toByte())
                temp = temp ushr 8
            }
            out.write(0x80 or lenBytes.size)
            out.write(lenBytes.toByteArray())
        }
        out.write(value)
        return out.toByteArray()
    }
}
