package com.wifiguard.presentation.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/**
 * TouchFlow Design System tokens (clean white foundation, Blue / Coral / Mint accents,
 * 6dp spacing scale, >= 12sp typography, >= 44dp touch targets).
 */
object TouchFlowSpacing {
    val Xs = 6.dp
    val Sm = 12.dp
    val Md = 18.dp
    val Lg = 24.dp
    val Xl = 30.dp
    val Section = 36.dp
}

object TouchFlowRadius {
    val Small = 8.dp
    val Medium = 12.dp
    val Large = 16.dp
    val XLarge = 24.dp
    val Full = 9999.dp
}

object WifiGuardColors {
    // TouchFlow Core Palette
    val BgVoid = Color(0xFFFFFFFF) // Page Background
    val BgSurface = Color(0xFFF9FAFB) // Cards & Sheet Surfaces
    val BgCard = Color(0xFFF9FAFB)
    val BgCardElevated = Color(0xFFFFFFFF)
    val BgSecondaryButton = Color(0xFFF3F4F6)
    val BgSecondaryButtonPressed = Color(0xFFE5E7EB)
    val BorderSubtle = Color(0xFFE5E7EB)
    val BorderStrong = Color(0xFFD1D5DB)
    val DividerLight = Color(0xFFF3F4F6)

    // Accents & Semantics
    val CyanPrimary = Color(0xFF3B82F6) // TouchFlow Primary Blue
    val PrimaryPressed = Color(0xFF2563EB)
    val PrimarySoftBg = Color(0xFFEFF6FF)
    val IndigoAccent = Color(0xFF3B82F6)

    val CoralAccent = Color(0xFFF97171) // TouchFlow Secondary Coral
    val EmeraldSafe = Color(0xFF34D399) // TouchFlow Mint / Success
    val EmeraldText = Color(0xFF047857) // Accessible Mint-Dark for light surfaces
    val AmberWarn = Color(0xFFFBBF24) // TouchFlow Warning
    val AmberText = Color(0xFFB45309) // Accessible Amber-Dark for light surfaces
    val RoseAlert = Color(0xFFEF4444) // TouchFlow Error / Destructive
    val RosePressed = Color(0xFFDC2626)
    val ErrorSoftBg = Color(0xFFFEF2F2)

    // Typography
    val TextPrimary = Color(0xFF111827)
    val TextSecondary = Color(0xFF4B5563)
    val TextMuted = Color(0xFF6B7280)
    val TooltipBg = Color(0xFF111827)
}

private val TouchFlowColorScheme = lightColorScheme(
    primary = WifiGuardColors.CyanPrimary,
    onPrimary = Color.White,
    primaryContainer = WifiGuardColors.PrimarySoftBg,
    onPrimaryContainer = WifiGuardColors.PrimaryPressed,
    secondary = WifiGuardColors.CoralAccent,
    onSecondary = Color.White,
    secondaryContainer = Color(0xFFFFF1F2),
    onSecondaryContainer = Color(0xFF9F1239),
    tertiary = WifiGuardColors.EmeraldSafe,
    onTertiary = Color(0xFF064E3B),
    tertiaryContainer = Color(0xFFECFDF5),
    onTertiaryContainer = WifiGuardColors.EmeraldText,
    background = WifiGuardColors.BgVoid,
    onBackground = WifiGuardColors.TextPrimary,
    surface = WifiGuardColors.BgVoid,
    onSurface = WifiGuardColors.TextPrimary,
    surfaceVariant = WifiGuardColors.BgSurface,
    onSurfaceVariant = WifiGuardColors.TextSecondary,
    outline = WifiGuardColors.BorderSubtle,
    outlineVariant = WifiGuardColors.DividerLight,
    error = WifiGuardColors.RoseAlert,
    onError = Color.White,
    errorContainer = WifiGuardColors.ErrorSoftBg,
    onErrorContainer = WifiGuardColors.RosePressed
)

// Minimum 12sp enforced across all text styles per TouchFlow Do's & Don'ts
private val TouchFlowTypography = Typography(
    displaySmall = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Bold,
        fontSize = 32.sp,
        lineHeight = 40.sp
    ),
    headlineMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Bold,
        fontSize = 24.sp,
        lineHeight = 32.sp
    ),
    titleLarge = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 20.sp,
        lineHeight = 28.sp
    ),
    titleMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 17.sp,
        lineHeight = 24.sp
    ),
    titleSmall = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 15.sp,
        lineHeight = 22.sp
    ),
    bodyLarge = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Normal,
        fontSize = 17.sp,
        lineHeight = 26.sp
    ),
    bodyMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Normal,
        fontSize = 15.sp,
        lineHeight = 22.sp
    ),
    bodySmall = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Normal,
        fontSize = 13.sp,
        lineHeight = 20.sp
    ),
    labelLarge = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 14.sp,
        lineHeight = 20.sp
    ),
    labelMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Medium,
        fontSize = 12.sp,
        lineHeight = 18.sp
    ),
    labelSmall = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 12.sp,
        lineHeight = 16.sp
    )
)

@Composable
fun WifiGuardTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = TouchFlowColorScheme,
        typography = TouchFlowTypography,
        content = content
    )
}
