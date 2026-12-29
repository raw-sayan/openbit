package io.openbit.ui

import android.graphics.Bitmap
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.google.zxing.BarcodeFormat
import com.google.zxing.qrcode.QRCodeWriter
import io.openbit.GatePromptState
import io.openbit.net.TorMode
import io.openbit.net.TorState
import io.openbit.ui.theme.OpenBitColors

/**
 * Geometric vault-ring emblem for OpenBit (outer security arc + inner Bitcoin-orange node).
 */
@Composable
fun OpenBitLogoMark(
  modifier: Modifier = Modifier,
  size: Dp = 44.dp,
  primaryColor: Color = OpenBitColors.Green,
  accentColor: Color = OpenBitColors.BtcOrange,
  onTripleTap: (() -> Unit)? = null,
) {
  var tapCount by remember { mutableIntStateOf(0) }
  var lastTapMs by remember { mutableLongStateOf(0L) }

  val clickMod = if (onTripleTap != null) {
    modifier.clickable {
      val now = System.currentTimeMillis()
      if (now - lastTapMs > 900L) {
        tapCount = 1
      } else {
        tapCount += 1
      }
      lastTapMs = now
      if (tapCount >= 3) {
        tapCount = 0
        onTripleTap()
      }
    }
  } else {
    modifier
  }

  Box(
    modifier = clickMod
      .size(size)
      .clip(RoundedCornerShape(size * 0.28f))
      .background(OpenBitColors.Elevated)
      .border(1.dp, OpenBitColors.Border, RoundedCornerShape(size * 0.28f)),
    contentAlignment = Alignment.Center,
  ) {
    Canvas(modifier = Modifier.size(size * 0.68f)) {
      val stroke = this.size.minDimension * 0.14f
      val pad = stroke / 2f
      val arcSize = Size(this.size.width - stroke, this.size.height - stroke)

      // Outer broken cipher ring
      drawArc(
        color = primaryColor,
        startAngle = 35f,
        sweepAngle = 290f,
        useCenter = false,
        topLeft = Offset(pad, pad),
        size = arcSize,
        style = Stroke(width = stroke, cap = StrokeCap.Round),
      )

      // Inner lock notch
      drawLine(
        color = primaryColor,
        start = Offset(center.x + arcSize.width * 0.22f, center.y),
        end = Offset(center.x + arcSize.width * 0.48f, center.y),
        strokeWidth = stroke * 0.9f,
        cap = StrokeCap.Round,
      )

      // Core node
      drawCircle(
        color = accentColor,
        radius = this.size.minDimension * 0.17f,
        center = center,
      )
    }
  }
}

@Composable
fun TorStatusPill(
  torMode: TorMode,
  torState: TorState,
  compact: Boolean = false,
  onClick: (() -> Unit)? = null,
) {
  val pillText = when (torMode) {
    TorMode.DIRECT -> "DIRECT"
    TorMode.EXTERNAL_PROXY -> "PROXY"
    TorMode.BUILTIN -> when (torState) {
      is TorState.Ready -> "TOR"
      is TorState.Starting -> if (torState.percent > 0) "TOR ${torState.percent}%" else "TOR…"
      is TorState.Error -> "TOR !"
      is TorState.Stopped -> "TOR"
    }
  }
  val pillColor = when (torMode) {
    TorMode.DIRECT -> OpenBitColors.Amber
    TorMode.EXTERNAL_PROXY -> OpenBitColors.Green
    TorMode.BUILTIN -> if (torState is TorState.Error) OpenBitColors.Alert else OpenBitColors.Green
  }
  if (compact) {
    Row(
      verticalAlignment = Alignment.CenterVertically,
      modifier = (if (onClick != null) Modifier.clickable(onClick = onClick) else Modifier)
        .padding(vertical = 2.dp),
    ) {
      Box(
        modifier = Modifier
          .size(6.dp)
          .clip(CircleShape)
          .background(pillColor),
      )
      Spacer(modifier = Modifier.width(4.dp))
      Text(
        text = pillText,
        color = pillColor,
        fontFamily = FontFamily.Monospace,
        fontWeight = FontWeight.Bold,
        fontSize = 10.5.sp,
        maxLines = 1,
        softWrap = false,
      )
    }
    return
  }
  Surface(
    color = pillColor.copy(alpha = 0.14f),
    shape = CircleShape,
    modifier = (if (onClick != null) Modifier.clickable(onClick = onClick) else Modifier)
      .border(1.dp, pillColor.copy(alpha = 0.35f), CircleShape),
  ) {
    Row(
      verticalAlignment = Alignment.CenterVertically,
      modifier = Modifier.padding(horizontal = 9.dp, vertical = 4.dp),
    ) {
      Box(
        modifier = Modifier
          .size(6.dp)
          .clip(CircleShape)
          .background(pillColor),
      )
      Spacer(modifier = Modifier.width(5.dp))
      Text(
        text = pillText,
        color = pillColor,
        fontFamily = FontFamily.Monospace,
        fontWeight = FontWeight.Bold,
        fontSize = 10.sp,
        maxLines = 1,
        softWrap = false,
      )
    }
  }
}

fun generateQrImageBitmap(content: String, px: Int = 512): ImageBitmap? {
  return try {
    val matrix = QRCodeWriter().encode(content, BarcodeFormat.QR_CODE, px, px)
    val w = matrix.width
    val h = matrix.height
    val pixels = IntArray(w * h)
    var idx = 0
    for (y in 0 until h) {
      for (x in 0 until w) {
        pixels[idx++] = if (matrix[x, y]) android.graphics.Color.BLACK else android.graphics.Color.WHITE
      }
    }
    val bmp = Bitmap.createBitmap(w, h, Bitmap.Config.RGB_565)
    bmp.setPixels(pixels, 0, w, 0, 0, w, h)
    bmp.asImageBitmap()
  } catch (_: Exception) {
    null
  }
}

@Composable
fun ConnectivityStatusStrip(
  banner: String?,
  isWarning: Boolean,
  onRetry: (() -> Unit)? = null,
) {
  if (banner.isNullOrBlank()) return
  val accent = if (isWarning) OpenBitColors.Amber else OpenBitColors.Cyan
  Surface(
    color = accent.copy(alpha = 0.14f),
    modifier = Modifier.fillMaxWidth(),
  ) {
    Row(
      modifier = Modifier
        .fillMaxWidth()
        .padding(horizontal = 12.dp, vertical = 6.dp),
      verticalAlignment = Alignment.CenterVertically,
      horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
      Box(
        modifier = Modifier
          .size(7.dp)
          .clip(CircleShape)
          .background(accent),
      )
      Text(
        text = banner,
        color = accent,
        fontFamily = FontFamily.Monospace,
        fontSize = 11.sp,
        lineHeight = 14.sp,
        modifier = Modifier.weight(1f),
      )
      if (onRetry != null) {
        Text(
          text = "Retry",
          color = OpenBitColors.TextPrimary,
          fontFamily = FontFamily.Monospace,
          fontWeight = FontWeight.Bold,
          fontSize = 11.sp,
          modifier = Modifier
            .clip(RoundedCornerShape(6.dp))
            .background(OpenBitColors.Elevated)
            .clickable(onClick = onRetry)
            .padding(horizontal = 8.dp, vertical = 3.dp),
        )
      }
    }
  }
}

@Composable
fun GatePasscodeDialog(
  gate: GatePromptState,
  onSubmit: (passcode: String, confirmPasscode: String, decoyPasscode: String) -> Unit,
  onDismiss: () -> Unit,
) {
  var passInput by remember(gate.phrase, gate.isNewChannel) { mutableStateOf("") }
  var confirmInput by remember(gate.phrase, gate.isNewChannel) { mutableStateOf("") }
  var showDecoyOption by remember(gate.phrase, gate.isNewChannel) { mutableStateOf(false) }
  var decoyInput by remember(gate.phrase, gate.isNewChannel) { mutableStateOf("") }

  AlertDialog(
    onDismissRequest = { if (!gate.submitting) onDismiss() },
    containerColor = OpenBitColors.Surface,
    title = {
      Text(
        text = if (gate.isNewChannel) "New Room #${gate.label}" else "Unlock #${gate.label}",
        color = OpenBitColors.TextPrimary,
        fontWeight = FontWeight.Bold,
      )
    },
    text = {
      Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Text(
          text = if (gate.isNewChannel) {
            "Set a passcode (8+ characters) and share it privately with people joining this room."
          } else {
            "Enter the 8+ character passcode for room #${gate.label}."
          },
          color = OpenBitColors.TextMuted,
          fontSize = 13.sp,
        )
        if (!gate.isNewChannel && gate.lockedSeconds > 0 && gate.error == null) {
          Text(
            text = "Too many wrong tries — wait ${gate.lockedSeconds}s",
            color = OpenBitColors.Alert,
            fontSize = 12.sp,
          )
        }
        OutlinedTextField(
          value = passInput,
          onValueChange = { passInput = it },
          label = {
            Text(if (gate.isNewChannel) "Set passcode (8+ chars)" else "Room passcode")
          },
          visualTransformation = PasswordVisualTransformation(),
          singleLine = true,
          enabled = !gate.submitting,
          modifier = Modifier.fillMaxWidth(),
        )
        if (gate.isNewChannel) {
          OutlinedTextField(
            value = confirmInput,
            onValueChange = { confirmInput = it },
            label = { Text("Confirm passcode") },
            visualTransformation = PasswordVisualTransformation(),
            singleLine = true,
            enabled = !gate.submitting,
            modifier = Modifier.fillMaxWidth(),
          )
          TextButton(
            enabled = !gate.submitting,
            onClick = { showDecoyOption = !showDecoyOption },
          ) {
            Text(
              if (showDecoyOption) "Hide backup decoy passcode" else "+ Optional decoy passcode (opens fake room)",
              color = OpenBitColors.TextMuted,
              fontSize = 12.sp,
            )
          }
          if (showDecoyOption) {
            OutlinedTextField(
              value = decoyInput,
              onValueChange = { decoyInput = it },
              label = { Text("Decoy passcode (8+ chars, optional)") },
              visualTransformation = PasswordVisualTransformation(),
              singleLine = true,
              enabled = !gate.submitting,
              modifier = Modifier.fillMaxWidth(),
            )
          }
        }
        if (gate.error != null) {
          Text(gate.error, color = OpenBitColors.Alert, fontSize = 12.sp)
        }
      }
    },
    confirmButton = {
      Button(
        enabled = !gate.submitting && passInput.length >= 8,
        colors = ButtonDefaults.buttonColors(containerColor = OpenBitColors.Green, contentColor = OpenBitColors.Bg),
        onClick = { onSubmit(passInput, confirmInput, if (showDecoyOption) decoyInput else "") },
      ) {
        if (gate.submitting) {
          CircularProgressIndicator(
            color = OpenBitColors.Bg,
            strokeWidth = 2.dp,
            modifier = Modifier.size(16.dp),
          )
        } else {
          Text(if (gate.isNewChannel) "Create & Enter" else "Unlock")
        }
      }
    },
    dismissButton = {
      TextButton(enabled = !gate.submitting, onClick = onDismiss) {
        Text("Cancel", color = OpenBitColors.TextMuted)
      }
    },
  )
}
