package com.linkshield.ai.data.remote

import com.google.gson.annotations.SerializedName
import okhttp3.OkHttpClient
import retrofit2.Retrofit
import retrofit2.converter.gson.GsonConverterFactory
import retrofit2.http.Body
import retrofit2.http.POST
import java.util.concurrent.TimeUnit

data class ScanRequestDto(
    val url: String,
    @SerializedName("message_text") val messageText: String? = null,
    val language: String = "en"
)

data class ScanResponseDto(
    val verdict: String,
    @SerializedName("risk_score") val riskScore: Double,
    val reasons: List<String>,
    @SerializedName("recommended_action") val recommendedAction: String
)

data class ReportRequestDto(
    val url: String,
    @SerializedName("verdict_seen") val verdictSeen: String,
    @SerializedName("user_label") val userLabel: String = "scam"
)

data class ReportResponseDto(
    val accepted: Boolean,
    val message: String
)

interface LinkShieldApi {
    @POST("scan")
    suspend fun scanLink(@Body request: ScanRequestDto): ScanResponseDto

    @POST("report")
    suspend fun reportScam(@Body request: ReportRequestDto): ReportResponseDto

    companion object {
        fun create(baseUrl: String): LinkShieldApi {
            val safeBase = if (baseUrl.endsWith("/")) baseUrl else "$baseUrl/"
            val client = OkHttpClient.Builder()
                .connectTimeout(2500, TimeUnit.MILLISECONDS)
                .readTimeout(2800, TimeUnit.MILLISECONDS)
                .writeTimeout(2500, TimeUnit.MILLISECONDS)
                .build()

            return Retrofit.Builder()
                .baseUrl(safeBase)
                .client(client)
                .addConverterFactory(GsonConverterFactory.create())
                .build()
                .create(LinkShieldApi::class.java)
        }
    }
}
