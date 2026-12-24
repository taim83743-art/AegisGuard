package com.example.ui.theme

import android.os.Build
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.ExperimentalMaterial3ExpressiveApi
import androidx.compose.material3.MaterialExpressiveTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.MotionScheme
import androidx.compose.material3.Shapes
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
import androidx.compose.ui.unit.dp

@Immutable
data class SecurityColors(
    val safe: Color,
    val safeContainer: Color,
    val scanning: Color,
    val scanningContainer: Color,
    val warning: Color,
    val warningContainer: Color,
    val threat: Color,
    val threatContainer: Color,
    val info: Color,
    val infoContainer: Color,
    val surfaceElevated: Color,
    val borderSubtle: Color,
    val isDark: Boolean
)

val LocalSecurityColors = staticCompositionLocalOf {
    SecurityColors(
        safe = EmeraldPrimary,
        safeContainer = EmeraldContainerDark,
        scanning = CyanAccent,
        scanningContainer = CyanContainerDark,
        warning = AmberWarning,
        warningContainer = AmberContainerDark,
        threat = CrimsonThreat,
        threatContainer = CrimsonContainerDark,
        info = VioletInfo,
        infoContainer = VioletContainerDark,
        surfaceElevated = ObsidianSurfaceHigh,
        borderSubtle = ObsidianOutlineVariant,
        isDark = true
    )
}

private val DarkColorScheme = darkColorScheme(
    primary = EmeraldPrimary,
    onPrimary = Color(0xFF022C22),
    primaryContainer = EmeraldContainerDark,
    onPrimaryContainer = EmeraldSoft,
    secondary = CyanAccent,
    onSecondary = Color(0xFF042638),
    secondaryContainer = CyanContainerDark,
    onSecondaryContainer = CyanAccent,
    tertiary = AmberWarning,
    onTertiary = Color(0xFF2B1800),
    tertiaryContainer = AmberContainerDark,
    onTertiaryContainer = AmberWarning,
    error = CrimsonThreat,
    onError = Color.White,
    errorContainer = CrimsonContainerDark,
    onErrorContainer = Color(0xFFFCA5A5),
    background = ObsidianBg,
    onBackground = ObsidianOnSurface,
    surface = ObsidianSurface,
    onSurface = ObsidianOnSurface,
    surfaceVariant = ObsidianSurfaceHigh,
    onSurfaceVariant = ObsidianOnSurfaceMuted,
    surfaceContainerLowest = ObsidianBg,
    surfaceContainerLow = ObsidianSurface,
    surfaceContainer = ObsidianSurfaceHigh,
    surfaceContainerHigh = ObsidianSurfaceHighest,
    surfaceContainerHighest = Color(0xFF25385A),
    outline = ObsidianOutline,
    outlineVariant = ObsidianOutlineVariant
)

private val LightColorScheme = lightColorScheme(
    primary = EmeraldDeep,
    onPrimary = Color.White,
    primaryContainer = EmeraldContainerLight,
    onPrimaryContainer = Color(0xFF064E3B),
    secondary = CyanDeep,
    onSecondary = Color.White,
    secondaryContainer = CyanContainerLight,
    onSecondaryContainer = Color(0xFF0C4A6E),
    tertiary = Color(0xFFD97706),
    onTertiary = Color.White,
    tertiaryContainer = AmberContainerLight,
    onTertiaryContainer = Color(0xFF78350F),
    error = CrimsonDeep,
    onError = Color.White,
    errorContainer = CrimsonContainerLight,
    onErrorContainer = Color(0xFF7F1D1D),
    background = CrispBg,
    onBackground = CrispOnSurface,
    surface = CrispSurface,
    onSurface = CrispOnSurface,
    surfaceVariant = CrispSurfaceHigh,
    onSurfaceVariant = CrispOnSurfaceMuted,
    surfaceContainerLowest = CrispSurface,
    surfaceContainerLow = CrispBg,
    surfaceContainer = CrispSurface,
    surfaceContainerHigh = CrispSurfaceHigh,
    surfaceContainerHighest = CrispSurfaceHighest,
    outline = CrispOutline,
    outlineVariant = CrispOutlineVariant
)

private val ExpressiveShapes = Shapes(
    extraSmall = RoundedCornerShape(8.dp),
    small = RoundedCornerShape(14.dp),
    medium = RoundedCornerShape(20.dp),
    large = RoundedCornerShape(28.dp),
    extraLarge = RoundedCornerShape(36.dp)
)

@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
fun AegisGuardTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    dynamicColor: Boolean = true,
    content: @Composable () -> Unit
) {
    val context = LocalContext.current
    val colorScheme = when {
        dynamicColor && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S -> {
            if (darkTheme) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)
        }
        darkTheme -> DarkColorScheme
        else -> LightColorScheme
    }

    val securityColors = if (darkTheme) {
        SecurityColors(
            safe = if (dynamicColor && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) colorScheme.primary else EmeraldPrimary,
            safeContainer = if (dynamicColor && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) colorScheme.primaryContainer else EmeraldContainerDark,
            scanning = colorScheme.secondary,
            scanningContainer = colorScheme.secondaryContainer,
            warning = AmberWarning,
            warningContainer = AmberContainerDark,
            threat = colorScheme.error,
            threatContainer = colorScheme.errorContainer,
            info = colorScheme.tertiary,
            infoContainer = colorScheme.tertiaryContainer,
            surfaceElevated = colorScheme.surfaceContainerHigh,
            borderSubtle = colorScheme.outlineVariant,
            isDark = true
        )
    } else {
        SecurityColors(
            safe = if (dynamicColor && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) colorScheme.primary else EmeraldDeep,
            safeContainer = if (dynamicColor && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) colorScheme.primaryContainer else EmeraldContainerLight,
            scanning = colorScheme.secondary,
            scanningContainer = colorScheme.secondaryContainer,
            warning = Color(0xFFD97706),
            warningContainer = AmberContainerLight,
            threat = colorScheme.error,
            threatContainer = colorScheme.errorContainer,
            info = colorScheme.tertiary,
            infoContainer = colorScheme.tertiaryContainer,
            surfaceElevated = colorScheme.surfaceContainerHigh,
            borderSubtle = colorScheme.outlineVariant,
            isDark = false
        )
    }

    CompositionLocalProvider(LocalSecurityColors provides securityColors) {
        MaterialExpressiveTheme(
            colorScheme = colorScheme,
            motionScheme = MotionScheme.expressive(),
            typography = AppTypography,
            shapes = ExpressiveShapes,
            content = content
        )
    }
}
