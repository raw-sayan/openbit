package io.openbit.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp

object OpenBitColors {
  val Bg = Color(0xFF121212)
  val Surface = Color(0xFF181818)
  val Elevated = Color(0xFF1F1F1F)
  val Border = Color(0xFF2B2B2B)
  val Green = Color(0xFF1ED760)
  val Amber = Color(0xFFFFA42B)
  val BtcOrange = Color(0xFFF7931A)
  val Alert = Color(0xFFF3727F)
  val Cyan = Color(0xFF539DF5)
  val TextPrimary = Color(0xFFF5F5F5)
  val TextMuted = Color(0xFFA5A5A5)
}

private val OpenBitColorScheme = darkColorScheme(
  primary = OpenBitColors.Green,
  onPrimary = Color(0xFF06160C),
  secondary = OpenBitColors.Amber,
  onSecondary = Color(0xFF1E1200),
  tertiary = OpenBitColors.Cyan,
  error = OpenBitColors.Alert,
  background = OpenBitColors.Bg,
  onBackground = OpenBitColors.TextPrimary,
  surface = OpenBitColors.Surface,
  onSurface = OpenBitColors.TextPrimary,
  surfaceVariant = OpenBitColors.Elevated,
  onSurfaceVariant = OpenBitColors.TextMuted,
  outline = OpenBitColors.Border,
)

private val OpenBitTypography = Typography(
  titleLarge = TextStyle(fontWeight = FontWeight.Bold, fontSize = 20.sp, color = OpenBitColors.TextPrimary),
  titleMedium = TextStyle(fontWeight = FontWeight.SemiBold, fontSize = 16.sp, color = OpenBitColors.TextPrimary),
  bodyLarge = TextStyle(fontSize = 15.sp, lineHeight = 21.sp, color = OpenBitColors.TextPrimary),
  bodyMedium = TextStyle(fontSize = 13.5.sp, lineHeight = 19.sp, color = OpenBitColors.TextPrimary),
  bodySmall = TextStyle(fontFamily = FontFamily.Monospace, fontSize = 12.sp, color = OpenBitColors.TextMuted),
  labelSmall = TextStyle(fontFamily = FontFamily.Monospace, fontSize = 11.sp, color = OpenBitColors.TextMuted),
)

@Composable
fun OpenBitTheme(content: @Composable () -> Unit) {
  MaterialTheme(
    colorScheme = OpenBitColorScheme,
    typography = OpenBitTypography,
    content = content,
  )
}
