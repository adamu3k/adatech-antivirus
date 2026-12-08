package online.adamun8n.adatech.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

val Brand = Color(0xFF2563EB)
val BrandDark = Color(0xFF1E40AF)
val Good = Color(0xFF16A34A)
val Warn = Color(0xFFEA8C00)
val Danger = Color(0xFFDC2626)

private val LightColors = lightColorScheme(
    primary = Brand,
    secondary = BrandDark,
)

private val DarkColors = darkColorScheme(
    primary = Brand,
    secondary = Color(0xFF93C5FD),
)

@Composable
fun AdatechTheme(dark: Boolean = isSystemInDarkTheme(), content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = if (dark) DarkColors else LightColors,
        content = content,
    )
}
