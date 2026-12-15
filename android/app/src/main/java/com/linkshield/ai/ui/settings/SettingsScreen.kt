package com.linkshield.ai.ui.settings

import android.content.Intent
import android.provider.Settings
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.linkshield.ai.data.local.UserSettings

@Composable
fun SettingsScreen(
    settings: UserSettings,
    onToggleAutoScan: (Boolean) -> Unit,
    onToggleContextConsent: (Boolean) -> Unit,
    onSelectLanguage: (String) -> Unit,
    onSaveBackendUrl: (String) -> Unit,
    onSaveFamilyAlert: (Boolean, String) -> Unit
) {
    val context = LocalContext.current
    var urlInput by remember(settings.backendUrl) { mutableStateOf(settings.backendUrl) }
    var familyEnabled by remember(settings.familyAlertEnabled) { mutableStateOf(settings.familyAlertEnabled) }
    var familyPhone by remember(settings.trustedContactPhone) { mutableStateOf(settings.trustedContactPhone) }
    var savedBanner by remember { mutableStateOf(false) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(18.dp)
    ) {
        Text("Settings", style = MaterialTheme.typography.headlineMedium)

        SettingSwitchRow(
            title = "Auto-Scan Messages",
            subtitle = "Check links in incoming SMS and WhatsApp alerts automatically.",
            checked = settings.autoScanEnabled,
            onCheckedChange = onToggleAutoScan
        )

        SettingSwitchRow(
            title = "Privacy: Analyze Message Wording",
            subtitle = "Allow AI to read scam cues (never stored). Turn off to check links only.",
            checked = settings.sendMessageContextConsent,
            onCheckedChange = onToggleContextConsent
        )

        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Warning Language", style = MaterialTheme.typography.titleLarge)
            Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                OutlinedButton(
                    onClick = { onSelectLanguage("en") },
                    modifier = Modifier.weight(1f).height(56.dp)
                ) {
                    Text(if (settings.language == "en") "✓ English" else "English", fontSize = 20.sp)
                }
                OutlinedButton(
                    onClick = { onSelectLanguage("hi") },
                    modifier = Modifier.weight(1f).height(56.dp)
                ) {
                    Text(if (settings.language == "hi") "✓ हिन्दी" else "हिन्दी", fontSize = 20.sp)
                }
            }
        }

        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Family Alert (Optional)", style = MaterialTheme.typography.titleLarge)
            SettingSwitchRow(
                title = "Notify Trusted Family Member",
                subtitle = "Send a short alert SMS when a high-risk scam arrives.",
                checked = familyEnabled,
                onCheckedChange = { familyEnabled = it }
            )
            OutlinedTextField(
                value = familyPhone,
                onValueChange = { familyPhone = it },
                label = { Text("Trusted Contact Phone", fontSize = 18.sp) },
                textStyle = TextStyle(fontSize = 20.sp),
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
        }

        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Backend Server URL", style = MaterialTheme.typography.titleLarge)
            OutlinedTextField(
                value = urlInput,
                onValueChange = { urlInput = it },
                label = { Text("FastAPI URL (emulator: http://10.0.2.2:8000/)", fontSize = 18.sp) },
                textStyle = TextStyle(fontSize = 20.sp),
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
        }

        Button(
            onClick = {
                onSaveBackendUrl(urlInput)
                onSaveFamilyAlert(familyEnabled, familyPhone)
                savedBanner = true
            },
            modifier = Modifier.fillMaxWidth().height(58.dp)
        ) {
            Text(if (savedBanner) "Saved!" else "Save Settings", fontSize = 20.sp)
        }

        OutlinedButton(
            onClick = { context.startActivity(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS)) },
            modifier = Modifier.fillMaxWidth().height(56.dp)
        ) {
            Text("Manage Notification Access", fontSize = 20.sp)
        }
    }
}

@Composable
private fun SettingSwitchRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(modifier = Modifier.weight(1f).padding(end = 12.dp)) {
            Text(title, style = MaterialTheme.typography.titleLarge)
            Text(subtitle, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onBackground.copy(alpha = 0.75f))
        }
        Switch(checked = checked, onCheckedChange = onCheckedChange)
    }
}
