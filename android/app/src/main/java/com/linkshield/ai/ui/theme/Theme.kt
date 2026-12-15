package com.linkshield.ai.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp

object VerdictColors {
    val ScamRed = Color(0xFFB71C1C)
    val ScamContainer = Color(0xFFFFEBEE)
    val SuspiciousAmber = Color(0xFFE65100)
    val SuspiciousContainer = Color(0xFFFFF3E0)
    val SafeGreen = Color(0xFF1B5E20)
    val SafeContainer = Color(0xFFE8F5E9)
    val UnknownGrey = Color(0xFF424242)
    val UnknownContainer = Color(0xFFEEEEEE)
}

private val ElderTypography = Typography(
    headlineLarge = TextStyle(
        fontSize = 28.sp,
        lineHeight = 34.sp,
        fontWeight = FontWeight.Bold
    ),
    headlineMedium = TextStyle(
        fontSize = 24.sp,
        lineHeight = 30.sp,
        fontWeight = FontWeight.Bold
    ),
    titleLarge = TextStyle(
        fontSize = 22.sp,
        lineHeight = 28.sp,
        fontWeight = FontWeight.SemiBold
    ),
    bodyLarge = TextStyle(
        fontSize = 20.sp,
        lineHeight = 28.sp,
        fontWeight = FontWeight.Normal
    ),
    bodyMedium = TextStyle(
        fontSize = 20.sp,
        lineHeight = 26.sp,
        fontWeight = FontWeight.Normal
    ),
    labelLarge = TextStyle(
        fontSize = 20.sp,
        lineHeight = 24.sp,
        fontWeight = FontWeight.Bold
    )
)

private val HighContrastScheme = lightColorScheme(
    primary = Color(0xFF0D47A1),
    onPrimary = Color.White,
    background = Color(0xFFFAFAFA),
    onBackground = Color(0xFF111111),
    surface = Color.White,
    onSurface = Color(0xFF111111)
)

@Composable
fun LinkShieldTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = HighContrastScheme,
        typography = ElderTypography,
        content = content
    )
}
