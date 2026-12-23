package io.openbit.ui

import android.graphics.Bitmap
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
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
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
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

private val PIXEL_LOGO_ROWS = listOf(
  "  11111  ",
  " 1100011 ",
  "110111011",
  "110121011",
  "110111011",
  " 1100011 ",
  "  11111  ",
)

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

  Canvas(modifier = clickMod.size(size)) {
    val rows = PIXEL_LOGO_ROWS.size
    val cols = PIXEL_LOGO_ROWS[0].length
    val cellW = this.size.width / cols.toFloat()
    val cellH = this.size.height / rows.toFloat()
    for (r in 0 until rows) {
      val rowStr = PIXEL_LOGO_ROWS[r]
      for (c in 0 until cols) {
        when (rowStr[c]) {
          '1' -> drawRect(
            color = primaryColor,
            topLeft = Offset(c * cellW, r * cellH),
            size = Size(cellW + 0.5f, cellH + 0.5f),
          )
          '2' -> drawRect(
            color = accentColor,
            topLeft = Offset(c * cellW, r * cellH),
            size = Size(cellW + 0.5f, cellH + 0.5f),
          )
        }
      }
    }
  }
}

@Composable
fun TorStatusPill(
  torMode: TorMode,
  torState: TorState,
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
  Surface(
    color = OpenBitColors.Elevated,
    shape = RoundedCornerShape(8.dp),
    modifier = if (onClick != null) Modifier.clickable(onClick = onClick) else Modifier,
  ) {
    Text(
      text = pillText,
      color = pillColor,
      fontFamily = FontFamily.Monospace,
      fontWeight = FontWeight.Bold,
      fontSize = 10.5.sp,
      modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
    )
  }
}

fun generateQrImageBitmap(content: String, px: Int = 512): ImageBitmap? {
  return try {
    val matrix = QRCodeWriter().encode(content, BarcodeFormat.QR_CODE, px, px)
    val bmp = Bitmap.createBitmap(matrix.width, matrix.height, Bitmap.Config.RGB_565)
    for (x in 0 until matrix.width) {
      for (y in 0 until matrix.height) {
        bmp.setPixel(
          x,
          y,
          if (matrix[x, y]) android.graphics.Color.BLACK else android.graphics.Color.WHITE,
        )
      }
    }
    bmp.asImageBitmap()
  } catch (_: Exception) {
    null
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
        text = if (gate.isNewChannel) "New Room #${gate.label}" else "Room #${gate.label} Passcode",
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
          fontSize = 12.5.sp,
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
