package com.linkshield.ai

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.History
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.linkshield.ai.data.ScanRepository
import com.linkshield.ai.domain.UrlExtractor
import com.linkshield.ai.ui.history.HistoryScreen
import com.linkshield.ai.ui.onboarding.OnboardingScreen
import com.linkshield.ai.ui.onboarding.isNotificationAccessEnabled
import com.linkshield.ai.ui.settings.SettingsScreen
import com.linkshield.ai.ui.theme.LinkShieldTheme
import com.linkshield.ai.ui.theme.VerdictColors
import com.linkshield.ai.ui.warning.WarningActivity
import kotlinx.coroutines.launch

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val repo = ScanRepository(applicationContext)

        setContent {
            LinkShieldTheme {
                val settings by repo.settingsStore.settingsFlow.collectAsState(initial = null)
                val history by repo.observeHistory().collectAsState(initial = emptyList())
                val scope = rememberCoroutineScope()
                var currentTab by remember { mutableIntStateOf(0) }

                val currentSettings = settings ?: return@LinkShieldTheme

                if (!currentSettings.onboardingComplete) {
                    OnboardingScreen(
                        onFinish = {
                            scope.launch { repo.settingsStore.setOnboardingComplete(true) }
                        }
                    )
                } else {
                    Scaffold(
                        bottomBar = {
                            NavigationBar {
                                NavigationBarItem(
                                    selected = currentTab == 0,
                                    onClick = { currentTab = 0 },
                                    icon = { Icon(Icons.Default.Shield, contentDescription = "Protect") },
                                    label = { Text("Protect", fontSize = 18.sp) }
                                )
                                NavigationBarItem(
                                    selected = currentTab == 1,
                                    onClick = { currentTab = 1 },
                                    icon = { Icon(Icons.Default.History, contentDescription = "History") },
                                    label = { Text("History", fontSize = 18.sp) }
                                )
                                NavigationBarItem(
                                    selected = currentTab == 2,
                                    onClick = { currentTab = 2 },
                                    icon = { Icon(Icons.Default.Settings, contentDescription = "Settings") },
                                    label = { Text("Settings", fontSize = 18.sp) }
                                )
                            }
                        }
                    ) { padding ->
                        Column(modifier = Modifier.padding(padding).fillMaxSize()) {
                            when (currentTab) {
                                0 -> HomeProtectionScreen(
                                    autoScanEnabled = currentSettings.autoScanEnabled,
                                    language = currentSettings.language,
                                    onManualScan = { inputText ->
                                        scope.launch {
                                            val urls = UrlExtractor.extractUrls(inputText)
                                            val target = urls.firstOrNull() ?: inputText.trim()
                                            if (target.isBlank()) return@launch
                                            val res = repo.scanAndSave(target, inputText, "Manual Check")
                                            startActivity(
                                                WarningActivity.createIntent(
                                                    context = this@MainActivity,
                                                    sanitizedUrl = UrlExtractor.sanitizeForDisplay(target),
                                                    verdict = res.verdict,
                                                    reasons = res.reasons,
                                                    recommendedAction = res.recommendedAction,
                                                    language = currentSettings.language
                                                )
                                            )
                                        }
                                    }
                                )

                                1 -> HistoryScreen(
                                    items = history,
                                    onClearHistory = { scope.launch { repo.clearHistory() } }
                                )

                                else -> SettingsScreen(
                                    settings = currentSettings,
                                    onToggleAutoScan = { scope.launch { repo.settingsStore.setAutoScanEnabled(it) } },
                                    onToggleContextConsent = { scope.launch { repo.settingsStore.setMessageContextConsent(it) } },
                                    onSelectLanguage = { scope.launch { repo.settingsStore.setLanguage(it) } },
                                    onSaveBackendUrl = { scope.launch { repo.settingsStore.setBackendUrl(it) } },
                                    onSaveFamilyAlert = { enabled, phone ->
                                        scope.launch { repo.settingsStore.setFamilyAlert(enabled, phone) }
                                    }
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun HomeProtectionScreen(
    autoScanEnabled: Boolean,
    language: String,
    onManualScan: (String) -> Unit
) {
    val context = LocalContext.current
    val listenerOn = isNotificationAccessEnabled(context)
    val isProtected = autoScanEnabled && listenerOn
    var manualInput by remember { mutableStateOf("") }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(20.dp)
    ) {
        Text(
            text = "LinkShield AI",
            style = MaterialTheme.typography.headlineLarge
        )

        Row(
            modifier = Modifier
                .fillMaxWidth()
                .background(
                    if (isProtected) VerdictColors.SafeContainer else VerdictColors.SuspiciousContainer,
                    RoundedCornerShape(16.dp)
                )
                .padding(18.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            Icon(
                Icons.Default.Shield,
                contentDescription = null,
                tint = if (isProtected) VerdictColors.SafeGreen else VerdictColors.SuspiciousAmber,
                modifier = Modifier.size(48.dp)
            )
            Column {
                Text(
                    text = if (isProtected) {
                        if (language == "hi") "सुरक्षा चालू है" else "Protection is ON"
                    } else {
                        if (language == "hi") "अनुमति की आवश्यकता है" else "Needs Setup"
                    },
                    style = MaterialTheme.typography.headlineMedium,
                    color = if (isProtected) VerdictColors.SafeGreen else VerdictColors.SuspiciousAmber
                )
                Text(
                    text = if (isProtected) {
                        "SMS & WhatsApp links are checked automatically."
                    } else {
                        "Enable Notification Access in Settings for automatic alerts."
                    },
                    style = MaterialTheme.typography.bodyLarge
                )
            }
        }

        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text(
                text = if (language == "hi") "संदेश या लिंक जांचें:" else "Check a message or link safely:",
                style = MaterialTheme.typography.titleLarge
            )
            OutlinedTextField(
                value = manualInput,
                onValueChange = { manualInput = it },
                placeholder = { Text("Paste message or link here (never opened)", fontSize = 18.sp) },
                textStyle = TextStyle(fontSize = 20.sp),
                minLines = 3,
                modifier = Modifier.fillMaxWidth()
            )
            Button(
                onClick = { onManualScan(manualInput) },
                modifier = Modifier
                    .fillMaxWidth()
                    .height(60.dp)
            ) {
                Text(
                    text = if (language == "hi") "लिंक जांचें" else "Check Safely Now",
                    fontSize = 22.sp,
                    color = Color.White
                )
            }
        }
    }
}
