package com.linkshield.ai.service

import android.app.Notification
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
import androidx.core.app.NotificationCompat
import com.linkshield.ai.LinkShieldApp
import com.linkshield.ai.data.ScanRepository
import com.linkshield.ai.domain.UrlExtractor
import com.linkshield.ai.ui.warning.WarningActivity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import java.util.concurrent.ConcurrentHashMap

/**
 * Reads incoming SMS and WhatsApp notifications (only with explicit user approval
 * in Android Notification Access settings), extracts links, and shows an instant
 * warning without ever opening the link.
 */
class MessageNotificationListener : NotificationListenerService() {
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val recentlyScanned = ConcurrentHashMap<String, Long>()

    private val watchedPackages = mapOf(
        "com.whatsapp" to "WhatsApp",
        "com.whatsapp.w4b" to "WhatsApp Business",
        "com.google.android.apps.messaging" to "SMS Messages",
        "com.android.mms" to "SMS",
        "com.samsung.android.messaging" to "Samsung Messages"
    )

    override fun onNotificationPosted(sbn: StatusBarNotification?) {
        val notification = sbn ?: return
        val sourceLabel = watchedPackages[notification.packageName] ?: return

        val extras = notification.notification?.extras ?: return
        val title = extras.getCharSequence(Notification.EXTRA_TITLE)?.toString().orEmpty()
        val body = extras.getCharSequence(Notification.EXTRA_TEXT)?.toString().orEmpty()
        val bigText = extras.getCharSequence(Notification.EXTRA_BIG_TEXT)?.toString().orEmpty()
        val combinedText = listOf(title, bigText.ifBlank { body }).filter { it.isNotBlank() }.joinToString(" ")

        val urls = UrlExtractor.extractUrls(combinedText)
        if (urls.isEmpty()) return

        val targetUrl = urls.first()
        val dedupeKey = "${notification.packageName}:$targetUrl"
        val now = System.currentTimeMillis()
        val prev = recentlyScanned[dedupeKey]
        if (prev != null && now - prev < 15_000L) return
        recentlyScanned[dedupeKey] = now

        serviceScope.launch {
            val repo = ScanRepository(applicationContext)
            val settings = repo.settingsStore.settingsFlow.first()
            if (!settings.autoScanEnabled) return@launch

            val result = repo.scanAndSave(
                rawUrl = targetUrl,
                messageText = combinedText,
                sourceApp = sourceLabel
            )

            val sanitizedUrl = UrlExtractor.sanitizeForDisplay(targetUrl)
            showHeadsUpWarning(
                sanitizedUrl = sanitizedUrl,
                verdict = result.verdict,
                reasons = result.reasons,
                recommendedAction = result.recommendedAction,
                language = settings.language
            )

            if (result.verdict == "scam") {
                FamilyAlertHelper.sendScamAlertIfEnabled(
                    context = applicationContext,
                    enabled = settings.familyAlertEnabled,
                    trustedPhone = settings.trustedContactPhone,
                    sourceApp = sourceLabel
                )
            }

            if (result.verdict == "scam" || result.verdict == "suspicious") {
                val popupIntent = WarningActivity.createIntent(
                    context = applicationContext,
                    sanitizedUrl = sanitizedUrl,
                    verdict = result.verdict,
                    reasons = result.reasons,
                    recommendedAction = result.recommendedAction,
                    language = settings.language
                ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                startActivity(popupIntent)
            }
        }
    }

    private fun showHeadsUpWarning(
        sanitizedUrl: String,
        verdict: String,
        reasons: List<String>,
        recommendedAction: String,
        language: String
    ) {
        val intent = WarningActivity.createIntent(
            context = applicationContext,
            sanitizedUrl = sanitizedUrl,
            verdict = verdict,
            reasons = reasons,
            recommendedAction = recommendedAction,
            language = language
        )
        val pendingIntent = PendingIntent.getActivity(
            applicationContext,
            sanitizedUrl.hashCode(),
            intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val title = when (verdict) {
            "scam" -> "SCAM WARNING — Do Not Tap"
            "suspicious" -> "SUSPICIOUS LINK — Be Careful"
            "no_known_threat" -> "LinkShield: No Known Threat"
            else -> "LinkShield: Could Not Check"
        }
        val shortBody = reasons.firstOrNull() ?: recommendedAction

        val notif = NotificationCompat.Builder(applicationContext, LinkShieldApp.ALERT_CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle(title)
            .setContentText(shortBody)
            .setStyle(NotificationCompat.BigTextStyle().bigText("$shortBody\n$recommendedAction"))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setAutoCancel(true)
            .setContentIntent(pendingIntent)
            .build()

        val manager = getSystemService(NotificationManager::class.java)
        manager?.notify(sanitizedUrl.hashCode(), notif)
    }

    override fun onDestroy() {
        super.onDestroy()
        serviceScope.cancel()
    }
}
