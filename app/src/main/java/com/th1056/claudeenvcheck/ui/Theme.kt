package com.th1056.claudeenvcheck.ui

import android.os.Build
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import com.th1056.claudeenvcheck.core.RiskLevel

@Immutable
data class RiskColorPair(val fg: Color, val bg: Color, val border: Color)

@Immutable
data class SemanticColors(
    val high: RiskColorPair,
    val warn: RiskColorPair,
    val pass: RiskColorPair,
    val info: RiskColorPair
) {
    fun forLevel(level: RiskLevel): RiskColorPair = when (level) {
        RiskLevel.HIGH -> high
        RiskLevel.WARN -> warn
        RiskLevel.PASS -> pass
        RiskLevel.INFO -> info
    }
}

private val LightSemanticColors = SemanticColors(
    high = RiskColorPair(Color(0xFFC62828), Color(0xFFFFEBEE), Color(0xFFFFCDD2)),
    warn = RiskColorPair(Color(0xFFB45309), Color(0xFFFEF3C7), Color(0xFFFDE68A)),
    pass = RiskColorPair(Color(0xFF047857), Color(0xFFD1FAE5), Color(0xFFA7F3D0)),
    info = RiskColorPair(Color(0xFF475569), Color(0xFFEEF2F6), Color(0xFFE2E8F0))
)

private val DarkSemanticColors = SemanticColors(
    high = RiskColorPair(Color(0xFFFF8A80), Color(0xFF3B181B), Color(0xFF5C2328)),
    warn = RiskColorPair(Color(0xFFFFCC66), Color(0xFF382910), Color(0xFF573F17)),
    pass = RiskColorPair(Color(0xFF6EE7B7), Color(0xFF0F3226), Color(0xFF194E3C)),
    info = RiskColorPair(Color(0xFFA8B5C8), Color(0xFF1E2633), Color(0xFF2D394C))
)

val LocalSemanticColors = staticCompositionLocalOf { LightSemanticColors }

private val CuratedLightScheme = lightColorScheme(
    primary = Color(0xFF1A56DB),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFDBEAFE),
    onPrimaryContainer = Color(0xFF0F2F7A),
    secondary = Color(0xFF475569),
    onSecondary = Color(0xFFFFFFFF),
    secondaryContainer = Color(0xFFE2E8F0),
    onSecondaryContainer = Color(0xFF1E293B),
    tertiary = Color(0xFF0F766E),
    onTertiary = Color(0xFFFFFFFF),
    tertiaryContainer = Color(0xFFCCFBF1),
    onTertiaryContainer = Color(0xFF115E59),
    background = Color(0xFFF5F7FB),
    onBackground = Color(0xFF0F172A),
    surface = Color(0xFFF5F7FB),
    onSurface = Color(0xFF0F172A),
    surfaceVariant = Color(0xFFE8EEF7),
    onSurfaceVariant = Color(0xFF475569),
    surfaceContainerLowest = Color(0xFFFFFFFF),
    surfaceContainerLow = Color(0xFFF0F4FA),
    surfaceContainer = Color(0xFFFFFFFF),
    surfaceContainerHigh = Color(0xFFE8EEF7),
    surfaceContainerHighest = Color(0xFFDCE5F2),
    outline = Color(0xFF94A3B8),
    outlineVariant = Color(0xFFDCE3EE)
)

private val CuratedDarkScheme = darkColorScheme(
    primary = Color(0xFF7CB2FF),
    onPrimary = Color(0xFF082454),
    primaryContainer = Color(0xFF17366B),
    onPrimaryContainer = Color(0xFFD6E7FF),
    secondary = Color(0xFF94A3B8),
    onSecondary = Color(0xFF1E293B),
    secondaryContainer = Color(0xFF222C3B),
    onSecondaryContainer = Color(0xFFD5DFEE),
    tertiary = Color(0xFF5EEAD4),
    onTertiary = Color(0xFF042F2E),
    tertiaryContainer = Color(0xFF134E4A),
    onTertiaryContainer = Color(0xFFCCFBF1),
    background = Color(0xFF0D1117),
    onBackground = Color(0xFFEDF2F7),
    surface = Color(0xFF0D1117),
    onSurface = Color(0xFFEDF2F7),
    surfaceVariant = Color(0xFF1F2937),
    onSurfaceVariant = Color(0xFF9AA6B8),
    surfaceContainerLowest = Color(0xFF090D12),
    surfaceContainerLow = Color(0xFF141A23),
    surfaceContainer = Color(0xFF18202B),
    surfaceContainerHigh = Color(0xFF202A38),
    surfaceContainerHighest = Color(0xFF293547),
    outline = Color(0xFF64748B),
    outlineVariant = Color(0xFF283344)
)

@Composable
fun ClaudeEnvCheckTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    dynamicColor: Boolean = false,
    content: @Composable () -> Unit
) {
    val context = LocalContext.current
    val colorScheme = when {
        dynamicColor && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S -> {
            if (darkTheme) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)
        }
        darkTheme -> CuratedDarkScheme
        else -> CuratedLightScheme
    }

    val semantic = if (darkTheme) DarkSemanticColors else LightSemanticColors

    CompositionLocalProvider(LocalSemanticColors provides semantic) {
        MaterialTheme(
            colorScheme = colorScheme,
            content = content
        )
    }
}
