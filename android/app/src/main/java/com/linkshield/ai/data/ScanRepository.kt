package com.linkshield.ai.data

import android.content.Context
import com.linkshield.ai.data.local.LinkShieldDatabase
import com.linkshield.ai.data.local.ScanHistoryEntity
import com.linkshield.ai.data.local.SettingsStore
import com.linkshield.ai.data.local.UserSettings
import com.linkshield.ai.data.remote.LinkShieldApi
import com.linkshield.ai.data.remote.ReportRequestDto
import com.linkshield.ai.data.remote.ScanRequestDto
import com.linkshield.ai.data.remote.ScanResponseDto
import com.linkshield.ai.domain.UrlExtractor
import kotlinx.coroutines.flow.first

class ScanRepository(private val context: Context) {
    private val dao = LinkShieldDatabase.getInstance(context).scanHistoryDao()
    val settingsStore = SettingsStore(context)

    fun observeHistory() = dao.observeHistory()

    suspend fun clearHistory() {
        dao.clearAll()
    }

    suspend fun scanAndSave(
        rawUrl: String,
        messageText: String?,
        sourceApp: String
    ): ScanResponseDto {
        val settings: UserSettings = settingsStore.settingsFlow.first()
        val api = LinkShieldApi.create(settings.backendUrl)
        val contextToSend = if (settings.sendMessageContextConsent) messageText else null

        val response = try {
            api.scanLink(
                ScanRequestDto(
                    url = rawUrl,
                    messageText = contextToSend,
                    language = settings.language
                )
            )
        } catch (_: Exception) {
            ScanResponseDto(
                verdict = "could_not_check",
                riskScore = 0.0,
                reasons = listOf(
                    if (settings.language == "hi") {
                        "लिंकशील्ड सर्वर से संपर्क नहीं हो सका।"
                    } else {
                        "Could not reach the LinkShield safety check service."
                    }
                ),
                recommendedAction = if (settings.language == "hi") {
                    "जब तक जांच न हो जाए, इस लिंक को न खोलें।"
                } else {
                    "We could not check this link right now. Do not tap it unless you trust the sender."
                }
            )
        }

        val sanitized = UrlExtractor.sanitizeForDisplay(rawUrl)
        dao.insert(
            ScanHistoryEntity(
                sanitizedUrl = sanitized,
                verdict = response.verdict,
                riskScore = response.riskScore,
                primaryReason = response.reasons.firstOrNull() ?: "",
                recommendedAction = response.recommendedAction,
                sourceApp = sourceApp
            )
        )
        return response
    }

    suspend fun reportScam(sanitizedUrl: String, verdictSeen: String): Boolean {
        return try {
            val settings = settingsStore.settingsFlow.first()
            val api = LinkShieldApi.create(settings.backendUrl)
            val res = api.reportScam(
                ReportRequestDto(url = sanitizedUrl, verdictSeen = verdictSeen, userLabel = "scam")
            )
            res.accepted
        } catch (_: Exception) {
            false
        }
    }
}
