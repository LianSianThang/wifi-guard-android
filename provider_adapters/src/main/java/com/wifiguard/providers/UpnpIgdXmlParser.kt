package com.wifiguard.providers

import android.util.Xml
import org.xmlpull.v1.XmlPullParser
import java.io.StringReader
import java.net.URI

data class UpnpServiceEndpoint(
    val serviceType: String,
    val controlUrl: String
)

data class UpnpDeviceDescription(
    val friendlyName: String?,
    val modelDescription: String?,
    val services: List<UpnpServiceEndpoint>
)

/**
 * Pure XML parser for standard UPnP IGD (Internet Gateway Device) description & SOAP responses.
 */
object UpnpIgdXmlParser {

    fun parseDeviceDescription(xml: String, baseLocationUrl: String): UpnpDeviceDescription {
        var friendlyName: String? = null
        var modelDescription: String? = null
        val services = mutableListOf<UpnpServiceEndpoint>()

        var inService = false
        var currentServiceType: String? = null
        var currentControlUrl: String? = null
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
                        currentServiceType = null
                        currentControlUrl = null
                    }
                }
                XmlPullParser.TEXT -> {
                    val text = parser.text?.trim().orEmpty()
                    if (text.isNotEmpty()) {
                        when (currentTag) {
                            "friendlyName" -> if (friendlyName == null) friendlyName = text
                            "modelDescription" -> if (modelDescription == null) modelDescription = text
                            "serviceType" -> if (inService) currentServiceType = text
                            "controlURL" -> if (inService) currentControlUrl = text
                        }
                    }
                }
                XmlPullParser.END_TAG -> {
                    if (parser.name == "service" && inService) {
                        val st = currentServiceType
                        val cu = currentControlUrl
                        if (!st.isNullOrBlank() && !cu.isNullOrBlank()) {
                            services += UpnpServiceEndpoint(
                                serviceType = st,
                                controlUrl = resolveUrl(baseLocationUrl, cu)
                            )
                        }
                        inService = false
                    }
                    currentTag = null
                }
            }
            eventType = parser.next()
        }
        return UpnpDeviceDescription(
            friendlyName = friendlyName,
            modelDescription = modelDescription,
            services = services
        )
    }

    fun extractSoapTagValue(soapXml: String, tagName: String): String? {
        val regex = Regex("<(?:[a-zA-Z0-9_-]+:)?$tagName>([^<]*)</(?:[a-zA-Z0-9_-]+:)?$tagName>")
        return regex.find(soapXml)?.groupValues?.getOrNull(1)?.trim()
    }

    fun resolveUrl(baseUrl: String, relativeOrAbsolute: String): String {
        return try {
            URI(baseUrl).resolve(relativeOrAbsolute).toString()
        } catch (_: Exception) {
            relativeOrAbsolute
        }
    }
}
