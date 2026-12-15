package com.linkshield.ai.service

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.telephony.SmsManager
import androidx.core.content.ContextCompat

/**
 * Optional Family Alert helper: sends a short non-sensitive warning SMS to a
 * user-configured trusted contact when a dangerous scam link is blocked.
 */
object FamilyAlertHelper {
    fun sendScamAlertIfEnabled(
        context: Context,
        enabled: Boolean,
        trustedPhone: String,
        sourceApp: String
    ) {
        if (!enabled || trustedPhone.isBlank()) return
        val hasSmsPermission = ContextCompat.checkSelfPermission(
            context,
            Manifest.permission.SEND_SMS
        ) == PackageManager.PERMISSION_GRANTED
        if (!hasSmsPermission) return

        try {
            val smsManager = context.getSystemService(SmsManager::class.java)
            val text = "LinkShield Alert: A likely scam link just arrived via $sourceApp. " +
                "Please check in with your family member before they click anything."
            smsManager?.sendTextMessage(trustedPhone, null, text, null, null)
        } catch (_: Exception) {
            // Fail silently; never interrupt the user's primary scam warning
        }
    }
}
