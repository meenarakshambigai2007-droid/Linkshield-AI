package com.linkshield.ai

import android.app.Application
import android.app.NotificationChannel
import android.app.NotificationManager
import android.os.Build

class LinkShieldApp : Application() {
    override fun onCreate() {
        super.onCreate()
        createAlertChannel()
    }

    private fun createAlertChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                ALERT_CHANNEL_ID,
                "LinkShield Scam Warnings",
                NotificationManager.IMPORTANCE_HIGH
            ).apply {
                description = "Shows immediate warnings when a message contains a risky link."
                enableVibration(true)
            }
            val manager = getSystemService(NotificationManager::class.java)
            manager?.createNotificationChannel(channel)
        }
    }

    companion object {
        const val ALERT_CHANNEL_ID = "linkshield_scam_alerts"
    }
}
