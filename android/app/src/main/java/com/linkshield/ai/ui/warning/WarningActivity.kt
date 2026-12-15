package com.linkshield.ai.ui.warning

import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.speech.tts.TextToSpeech
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Dangerous
import androidx.compose.material.icons.filled.HelpOutline
import androidx.compose.material.icons.filled.VolumeUp
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.linkshield.ai.data.ScanRepository
import com.linkshield.ai.ui.theme.LinkShieldTheme
import com.linkshield.ai.ui.theme.VerdictColors
import kotlinx.coroutines.launch
import java.util.Locale

class WarningActivity : ComponentActivity(), TextToSpeech.OnInitListener {
    private var tts: TextToSpeech? = null
    private var ttsReady = false
    private var activeLanguage = "en"

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val sanitizedUrl = intent.getStringExtra(EXTRA_URL).orEmpty()
        val verdict = intent.getStringExtra(EXTRA_VERDICT) ?: "could_not_check"
        val reasons = intent.getStringArrayListExtra(EXTRA_REASONS)?.toList().orEmpty()
        val action = intent.getStringExtra(EXTRA_ACTION).orEmpty()
        activeLanguage = intent.getStringExtra(EXTRA_LANGUAGE) ?: "en"

        tts = TextToSpeech(this, this)

        setContent {
            LinkShieldTheme {
                WarningCardScreen(
                    sanitizedUrl = sanitizedUrl,
                    verdict = verdict,
                    reasons = reasons,
                    recommendedAction = action,
                    language = activeLanguage,
                    onSpeak = { speakOut(verdict, reasons, action) },
                    onReportScam = {
                        ScanRepository(applicationContext).reportScam(sanitizedUrl, verdict)
                    },
                    onClose = { finish() }
                )
            }
        }
    }

    override fun onInit(status: Int) {
        if (status == TextToSpeech.SUCCESS) {
            val locale = if (activeLanguage == "hi") Locale("hi", "IN") else Locale.US
            tts?.language = locale
            ttsReady = true
        }
    }

    private fun speakOut(verdict: String, reasons: List<String>, action: String) {
        if (!ttsReady) return
        val heading = when (verdict) {
            "scam" -> if (activeLanguage == "hi") "सावधान! यह धोखाधड़ी वाला लिंक है।" else "Scam warning."
            "suspicious" -> if (activeLanguage == "hi") "संदिग्ध लिंक।" else "Suspicious link."
            "no_known_threat" -> if (activeLanguage == "hi") "कोई ज्ञात खतरा नहीं मिला।" else "No known threat found."
            else -> if (activeLanguage == "hi") "जांच पूरी नहीं हो सकी।" else "Could not check this link."
        }
        val speech = listOf(heading, reasons.joinToString(" "), action).filter { it.isNotBlank() }.joinToString(" ")
        tts?.speak(speech, TextToSpeech.QUEUE_FLUSH, null, "linkshield_warning")
    }

    override fun onDestroy() {
        tts?.stop()
        tts?.shutdown()
        super.onDestroy()
    }

    companion object {
        private const val EXTRA_URL = "extra_url"
        private const val EXTRA_VERDICT = "extra_verdict"
        private const val EXTRA_REASONS = "extra_reasons"
        private const val EXTRA_ACTION = "extra_action"
        private const val EXTRA_LANGUAGE = "extra_language"

        fun createIntent(
            context: Context,
            sanitizedUrl: String,
            verdict: String,
            reasons: List<String>,
            recommendedAction: String,
            language: String
        ): Intent {
            return Intent(context, WarningActivity::class.java).apply {
                putExtra(EXTRA_URL, sanitizedUrl)
                putExtra(EXTRA_VERDICT, verdict)
                putStringArrayListExtra(EXTRA_REASONS, ArrayList(reasons))
                putExtra(EXTRA_ACTION, recommendedAction)
                putExtra(EXTRA_LANGUAGE, language)
            }
        }
    }
}

@Composable
fun WarningCardScreen(
    sanitizedUrl: String,
    verdict: String,
    reasons: List<String>,
    recommendedAction: String,
    language: String,
    onSpeak: () -> Unit,
    onReportScam: suspend () -> Boolean,
    onClose: () -> Unit
) {
    val scope = rememberCoroutineScope()
    var reported by remember { mutableStateOf(false) }

    val (accentColor, bgColor, label, icon) = when (verdict) {
        "scam" -> Quad(
            VerdictColors.ScamRed,
            VerdictColors.ScamContainer,
            if (language == "hi") "धोखाधड़ी चेतावनी (SCAM)" else "SCAM WARNING",
            Icons.Default.Dangerous
        )
        "suspicious" -> Quad(
            VerdictColors.SuspiciousAmber,
            VerdictColors.SuspiciousContainer,
            if (language == "hi") "संदिग्ध लिंक" else "SUSPICIOUS LINK",
            Icons.Default.Warning
        )
        "no_known_threat" -> Quad(
            VerdictColors.SafeGreen,
            VerdictColors.SafeContainer,
            if (language == "hi") "कोई ज्ञात खतरा नहीं" else "NO KNOWN THREAT",
            Icons.Default.CheckCircle
        )
        else -> Quad(
            VerdictColors.UnknownGrey,
            VerdictColors.UnknownContainer,
            if (language == "hi") "जांच नहीं हो सकी" else "COULD NOT CHECK",
            Icons.Default.HelpOutline
        )
    }

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(Color(0x99000000))
            .padding(16.dp),
        contentAlignment = Alignment.Center
    ) {
        Surface(
            shape = RoundedCornerShape(20.dp),
            color = Color.White,
            modifier = Modifier
                .fillMaxWidth()
                .border(4.dp, accentColor, RoundedCornerShape(20.dp))
        ) {
            Column(
                modifier = Modifier
                    .verticalScroll(rememberScrollState())
                    .padding(20.dp),
                verticalArrangement = Arrangement.spacedBy(16.dp)
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(bgColor, RoundedCornerShape(12.dp))
                        .padding(14.dp)
                ) {
                    Icon(icon, contentDescription = label, tint = accentColor, modifier = Modifier.size(44.dp))
                    Text(
                        text = label,
                        style = MaterialTheme.typography.headlineMedium,
                        color = accentColor
                    )
                }

                // Strictly non-clickable plain text URL display
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(Color(0xFFF3F4F6), RoundedCornerShape(10.dp))
                        .padding(12.dp)
                ) {
                    Text(
                        text = if (language == "hi") "लिंक (खोला नहीं गया):" else "Checked link (not opened):",
                        fontSize = 18.sp,
                        fontWeight = FontWeight.Bold,
                        color = Color(0xFF333333)
                    )
                    Spacer(modifier = Modifier.height(4.dp))
                    Text(
                        text = sanitizedUrl,
                        fontSize = 20.sp,
                        color = Color(0xFF111111)
                    )
                }

                if (reasons.isNotEmpty()) {
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(
                            text = if (language == "hi") "क्यों?" else "Why:",
                            style = MaterialTheme.typography.titleLarge,
                            color = Color(0xFF111111)
                        )
                        reasons.forEach { reason ->
                            Text(
                                text = "• $reason",
                                style = MaterialTheme.typography.bodyLarge,
                                color = Color(0xFF1F2937)
                            )
                        }
                    }
                }

                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(bgColor, RoundedCornerShape(12.dp))
                        .padding(14.dp)
                ) {
                    Text(
                        text = recommendedAction,
                        style = MaterialTheme.typography.titleLarge,
                        color = accentColor
                    )
                }

                OutlinedButton(
                    onClick = onSpeak,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(58.dp)
                ) {
                    Icon(Icons.Default.VolumeUp, contentDescription = null, modifier = Modifier.size(28.dp))
                    Spacer(modifier = Modifier.size(8.dp))
                    Text(
                        text = if (language == "hi") "आवाज़ में सुनें" else "Read Aloud",
                        fontSize = 20.sp,
                        fontWeight = FontWeight.Bold
                    )
                }

                if (verdict != "scam") {
                    OutlinedButton(
                        onClick = {
                            if (!reported) {
                                scope.launch {
                                    reported = onReportScam()
                                }
                            }
                        },
                        enabled = !reported,
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(56.dp)
                    ) {
                        Text(
                            text = if (reported) "Reported — Thank you" else "Report as Scam",
                            fontSize = 20.sp
                        )
                    }
                }

                Button(
                    onClick = onClose,
                    colors = ButtonDefaults.buttonColors(containerColor = accentColor),
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(60.dp)
                ) {
                    Text(
                        text = if (language == "hi") "ठीक है, बंद करें" else "Close Warning",
                        fontSize = 22.sp,
                        fontWeight = FontWeight.Bold,
                        color = Color.White
                    )
                }
            }
        }
    }
}

private data class Quad<A, B, C, D>(val first: A, val second: B, val third: C, val fourth: D)
