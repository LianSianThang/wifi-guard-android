package com.wifiguard.providers

import android.util.Xml
import org.xmlpull.v1.XmlPullParser
import java.io.StringReader

data class Tr064InspectionResult(
    val friendlyName: String?,
    val services: List<UpnpServiceEndpoint>,
    val hasHostsService: Boolean,
    val hasWanTrafficService: Boolean,
    val hasWlanConfigService: Boolean
)

/**
 * Pure parser for DSL Forum TR-064 (tr64desc.xml) device & service manifests.
 */
object Tr064XmlParser {

    fun parseDescription(xml: String, baseUrl: String): Tr064InspectionResult {
        var friendlyName: String? = null
        val services = mutableListOf<UpnpServiceEndpoint>()
        var inService = false
        var serviceType: String? = null
        var controlUrl: String? = null
        var currentTag: String? = null

        val parser = Xml.newPullParser()
        parser.setFeature(XmlPullParser.FEATURE_PROCESS_NAMESPACES, false)
        parser.setInput(StringReader(xml))

        var eventType = parser.eventType
        while (eventType != XmlPullParser.END_DOCUMENT) {
            when (eventType) {
                XmlPullParser.START_TAG -> {
                    currentTag = parser.name
                    if (currentTag == "service") {
                        inService = true
                        serviceType = null
                        controlUrl = null
                    }
                }
                XmlPullParser.TEXT -> {
                    val text = parser.text?.trim().orEmpty()
                    if (text.isNotEmpty()) {
                        when (currentTag) {
                            "friendlyName" -> if (friendlyName == null) friendlyName = text
                            "serviceType" -> if (inService) serviceType = text
                            "controlURL" -> if (inService) controlUrl = text
                        }
                    }
                }
                XmlPullParser.END_TAG -> {
                    if (parser.name == "service" && inService) {
                        val st = serviceType
                        val cu = controlUrl
                        if (!st.isNullOrBlank() && !cu.isNullOrBlank()) {
                            services += UpnpServiceEndpoint(
                                serviceType = st,
                                controlUrl = UpnpIgdXmlParser.resolveUrl(baseUrl, cu)
                            )
                        }
                        inService = false
                    }
                    currentTag = null
                }
            }
            eventType = parser.next()
        }

        return Tr064InspectionResult(
            friendlyName = friendlyName,
            services = services,
            hasHostsService = services.any { it.serviceType.contains(":Hosts:", ignoreCase = true) },
            hasWanTrafficService = services.any { it.serviceType.contains(":WANCommonInterfaceConfig:", ignoreCase = true) },
            hasWlanConfigService = services.any { it.serviceType.contains(":WLANConfiguration:", ignoreCase = true) }
        )
    }

    fun extractHostCount(soapXml: String): Int? =
        UpnpIgdXmlParser.extractSoapTagValue(soapXml, "NewHostNumberOfEntries")?.toIntOrNull()

    fun extractHostEntry(soapXml: String): Tr064HostEntry? {
        val ip = UpnpIgdXmlParser.extractSoapTagValue(soapXml, "NewIPAddress")
        val mac = UpnpIgdXmlParser.extractSoapTagValue(soapXml, "NewMACAddress")
        val name = UpnpIgdXmlParser.extractSoapTagValue(soapXml, "NewHostName")
        val active = UpnpIgdXmlParser.extractSoapTagValue(soapXml, "NewActive") == "1"
        if (ip.isNullOrBlank() && mac.isNullOrBlank()) return null
        return Tr064HostEntry(ip = ip, mac = mac, hostName = name, active = active)
    }
}

data class Tr064HostEntry(
    val ip: String?,
    val mac: String?,
    val hostName: String?,
    val active: Boolean
)
