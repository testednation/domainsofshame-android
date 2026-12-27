package com.domainsofshame.android.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

object DosColors {
    val Background = Color(0xFF0B0E14)
    val Surface = Color(0xFF131924)
    val SurfaceElevated = Color(0xFF1B2332)
    val Border = Color(0xFF263145)

    val Crimson = Color(0xFFEF4444)
    val CrimsonDim = Color(0xFF3A151A)
    val Emerald = Color(0xFF10B981)
    val EmeraldDim = Color(0xFF0E2F26)
    val Amber = Color(0xFFF59E0B)
    val AmberDim = Color(0xFF36270F)
    val Sky = Color(0xFF38BDF8)
    val SkyDim = Color(0xFF0F293A)

    val TextPrimary = Color(0xFFF1F5F9)
    val TextSecondary = Color(0xFF94A3B8)
    val TextMuted = Color(0xFF64748B)
}

private val DosDarkColorScheme = darkColorScheme(
    primary = DosColors.Crimson,
    onPrimary = Color.White,
    primaryContainer = DosColors.CrimsonDim,
    onPrimaryContainer = Color(0xFFFCA5A5),
    secondary = DosColors.Sky,
    onSecondary = Color(0xFF082F49),
    secondaryContainer = DosColors.SkyDim,
    onSecondaryContainer = Color(0xFFBAE6FD),
    tertiary = DosColors.Emerald,
    onTertiary = Color(0xFF022C22),
    background = DosColors.Background,
    onBackground = DosColors.TextPrimary,
    surface = DosColors.Surface,
    onSurface = DosColors.TextPrimary,
    surfaceVariant = DosColors.SurfaceElevated,
    onSurfaceVariant = DosColors.TextSecondary,
    outline = DosColors.Border,
    error = DosColors.Crimson
)

@Composable
fun DosTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = DosDarkColorScheme,
        content = content
    )
}
