package com.linkshield.ai.data.local

import android.content.Context
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map

private val Context.dataStore by preferencesDataStore(name = "linkshield_settings")

data class UserSettings(
    val onboardingComplete: Boolean = false,
    val autoScanEnabled: Boolean = true,
    val sendMessageContextConsent: Boolean = true,
    val language: String = "en",
    val backendUrl: String = "http://10.0.2.2:8000/",
    val familyAlertEnabled: Boolean = false,
    val trustedContactPhone: String = ""
)

class SettingsStore(private val context: Context) {
    private object Keys {
        val ONBOARDING_COMPLETE = booleanPreferencesKey("onboarding_complete")
        val AUTO_SCAN_ENABLED = booleanPreferencesKey("auto_scan_enabled")
        val MESSAGE_CONTEXT_CONSENT = booleanPreferencesKey("message_context_consent")
        val LANGUAGE = stringPreferencesKey("language")
        val BACKEND_URL = stringPreferencesKey("backend_url")
        val FAMILY_ALERT_ENABLED = booleanPreferencesKey("family_alert_enabled")
        val TRUSTED_CONTACT = stringPreferencesKey("trusted_contact_phone")
    }

    val settingsFlow: Flow<UserSettings> = context.dataStore.data.map { prefs ->
        UserSettings(
            onboardingComplete = prefs[Keys.ONBOARDING_COMPLETE] ?: false,
            autoScanEnabled = prefs[Keys.AUTO_SCAN_ENABLED] ?: true,
            sendMessageContextConsent = prefs[Keys.MESSAGE_CONTEXT_CONSENT] ?: true,
            language = prefs[Keys.LANGUAGE] ?: "en",
            backendUrl = prefs[Keys.BACKEND_URL] ?: "http://10.0.2.2:8000/",
            familyAlertEnabled = prefs[Keys.FAMILY_ALERT_ENABLED] ?: false,
            trustedContactPhone = prefs[Keys.TRUSTED_CONTACT] ?: ""
        )
    }

    suspend fun setOnboardingComplete(done: Boolean) {
        context.dataStore.edit { it[Keys.ONBOARDING_COMPLETE] = done }
    }

    suspend fun setAutoScanEnabled(enabled: Boolean) {
        context.dataStore.edit { it[Keys.AUTO_SCAN_ENABLED] = enabled }
    }

    suspend fun setMessageContextConsent(enabled: Boolean) {
        context.dataStore.edit { it[Keys.MESSAGE_CONTEXT_CONSENT] = enabled }
    }

    suspend fun setLanguage(lang: String) {
        context.dataStore.edit { it[Keys.LANGUAGE] = if (lang == "hi") "hi" else "en" }
    }

    suspend fun setBackendUrl(url: String) {
        val cleaned = url.trim().let { if (it.endsWith("/")) it else "$it/" }
        context.dataStore.edit { it[Keys.BACKEND_URL] = cleaned }
    }

    suspend fun setFamilyAlert(enabled: Boolean, phone: String) {
        context.dataStore.edit {
            it[Keys.FAMILY_ALERT_ENABLED] = enabled
            it[Keys.TRUSTED_CONTACT] = phone.trim()
        }
    }
}
