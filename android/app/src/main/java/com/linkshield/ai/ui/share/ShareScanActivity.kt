package com.linkshield.ai.ui.share

import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.lifecycle.lifecycleScope
import com.linkshield.ai.data.ScanRepository
import com.linkshield.ai.domain.UrlExtractor
import com.linkshield.ai.ui.theme.LinkShieldTheme
import com.linkshield.ai.ui.warning.WarningActivity
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch

/**
 * Share target (ACTION_SEND text/plain) allowing users to share any message or link
 * directly to LinkShield without opening it in a browser.
 */
class ShareScanActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val sharedText = if (intent?.action == Intent.ACTION_SEND && intent.type == "text/plain") {
            intent.getStringExtra(Intent.EXTRA_TEXT).orEmpty()
        } else {
            ""
        }

        setContent {
            LinkShieldTheme {
                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(24.dp),
                    verticalArrangement = Arrangement.Center,
                    horizontalAlignment = Alignment.CenterHorizontally
                ) {
                    CircularProgressIndicator()
                    Text(
                        text = "Checking link safely without opening it...",
                        style = MaterialTheme.typography.headlineMedium,
                        modifier = Modifier.padding(top = 20.dp)
                    )
                }
            }
        }

        val urls = UrlExtractor.extractUrls(sharedText)
        if (urls.isEmpty()) {
            val fallback = WarningActivity.createIntent(
                context = this,
                sanitizedUrl = "(No link found in shared text)",
                verdict = "could_not_check",
                reasons = listOf("We could not find a website link in what you shared."),
                recommendedAction = "Share the full message containing the website link to check it.",
                language = "en"
            )
            startActivity(fallback)
            finish()
            return
        }

        val targetUrl = urls.first()
        lifecycleScope.launch {
            val repo = ScanRepository(applicationContext)
            val settings = repo.settingsStore.settingsFlow.first()
            val result = repo.scanAndSave(
                rawUrl = targetUrl,
                messageText = sharedText,
                sourceApp = "Shared Link"
            )
            val warningIntent = WarningActivity.createIntent(
                context = this@ShareScanActivity,
                sanitizedUrl = UrlExtractor.sanitizeForDisplay(targetUrl),
                verdict = result.verdict,
                reasons = result.reasons,
                recommendedAction = result.recommendedAction,
                language = settings.language
            )
            startActivity(warningIntent)
            finish()
        }
    }
}
