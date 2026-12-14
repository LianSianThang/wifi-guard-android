package com.wifiguard.providers

import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.RequestBody
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.ResponseBody
import retrofit2.Response
import retrofit2.Retrofit
import retrofit2.http.Body
import retrofit2.http.POST
import retrofit2.http.Url

interface OpenWrtUbusApi {
    @POST
    suspend fun call(@Url url: String, @Body body: RequestBody): Response<ResponseBody>
}

object OpenWrtUbusCodec {
    private val JSON_MEDIA = "application/json; charset=utf-8".toMediaType()

    fun createApi(client: OkHttpClient, baseUrl: String): OpenWrtUbusApi =
        Retrofit.Builder()
            .baseUrl(baseUrl)
            .client(client)
            .build()
            .create(OpenWrtUbusApi::class.java)

    fun buildRpcBody(
        id: Int,
        method: String,
        sessionToken: String,
        objectName: String,
        procedure: String,
        params: JsonObject = buildJsonObject {}
    ): RequestBody {
        val payload = buildJsonObject {
            put("jsonrpc", "2.0")
            put("id", id)
            put("method", method)
            put("params", buildJsonArray {
                add(JsonPrimitive(sessionToken))
                add(JsonPrimitive(objectName))
                add(JsonPrimitive(procedure))
                add(params)
            })
        }
        return payload.toString().toRequestBody(JSON_MEDIA)
    }

    fun buildListBody(id: Int, sessionToken: String): RequestBody {
        val payload = buildJsonObject {
            put("jsonrpc", "2.0")
            put("id", id)
            put("method", "list")
            put("params", buildJsonArray {
                add(JsonPrimitive(sessionToken))
            })
        }
        return payload.toString().toRequestBody(JSON_MEDIA)
    }

    fun extractUbusResult(responseJson: JsonElement): Pair<Int, JsonElement?> {
        val obj = responseJson as? JsonObject ?: return -1 to null
        val resultArr = obj["result"] as? JsonArray ?: return -1 to null
        val code = (resultArr.getOrNull(0) as? JsonPrimitive)?.content?.toIntOrNull() ?: -1
        return code to resultArr.getOrNull(1)
    }
}
