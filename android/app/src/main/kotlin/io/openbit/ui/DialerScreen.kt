package io.openbit.ui

import android.media.AudioManager
import android.media.ToneGenerator
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.Backspace
import androidx.compose.material.icons.filled.Call
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.openbit.MainUiState
import io.openbit.net.TorMode
import io.openbit.net.TorState
import io.openbit.ui.theme.OpenBitColors

private data class DialKey(val digit: String, val letters: String)

private val DIAL_KEYS = listOf(
  listOf(DialKey("1", ""), DialKey("2", "ABC"), DialKey("3", "DEF")),
  listOf(DialKey("4", "GHI"), DialKey("5", "JKL"), DialKey("6", "MNO")),
  listOf(DialKey("7", "PQRS"), DialKey("8", "TUV"), DialKey("9", "WXYZ")),
  listOf(DialKey("*", ""), DialKey("0", "+"), DialKey("#", "")),
)

private fun toneForDigit(d: String): Int? = when (d) {
  "0" -> ToneGenerator.TONE_DTMF_0
  "1" -> ToneGenerator.TONE_DTMF_1
  "2" -> ToneGenerator.TONE_DTMF_2
  "3" -> ToneGenerator.TONE_DTMF_3
  "4" -> ToneGenerator.TONE_DTMF_4
  "5" -> ToneGenerator.TONE_DTMF_5
  "6" -> ToneGenerator.TONE_DTMF_6
  "7" -> ToneGenerator.TONE_DTMF_7
  "8" -> ToneGenerator.TONE_DTMF_8
  "9" -> ToneGenerator.TONE_DTMF_9
  "*" -> ToneGenerator.TONE_DTMF_S
  "#" -> ToneGenerator.TONE_DTMF_P
  else -> null
}

@OptIn(ExperimentalFoundationApi::class)
@Composable
fun DialerScreen(
  state: MainUiState,
  onDigit: (String) -> Unit,
  onBackspace: () -> Unit,
  onClear: () -> Unit,
  onCall: (pin: String, nick: String) -> Unit,
  onUnlockPhrase: (phrase: String, pin: String, nick: String) -> Unit,
  onSubmitGatePasscode: (passcode: String, confirmPasscode: String, decoyPasscode: String) -> Unit,
  onDismissGatePrompt: () -> Unit,
  onSaveTransport: (relayUrl: String, torMode: TorMode, proxyUrl: String) -> Unit,
  onToggleAllowLegacyV2: (Boolean) -> Unit = {},
) {
  var showOptionsDialog by remember { mutableStateOf(false) }
  var pin by remember { mutableStateOf("") }
  var nick by remember { mutableStateOf("") }
  var customPhrase by remember { mutableStateOf("") }

  val toneGen = remember {
    try {
      ToneGenerator(AudioManager.STREAM_DTMF, 45)
    } catch (_: Exception) {
      null
    }
  }
  DisposableEffect(Unit) {
    onDispose {
      try {
        toneGen?.release()
      } catch (_: Exception) {
      }
    }
  }

  Column(
    modifier = Modifier
      .fillMaxSize()
      .background(OpenBitColors.Bg)
      .safeDrawingPadding()
      .padding(horizontal = 24.dp, vertical = 12.dp),
    horizontalAlignment = Alignment.CenterHorizontally,
  ) {
    // Discreet top bar matching native dark Dialer
    Row(
      modifier = Modifier.fillMaxWidth(),
      verticalAlignment = Alignment.CenterVertically,
    ) {
      Text(
        text = "Keypad",
        color = OpenBitColors.TextMuted,
        fontSize = 13.sp,
        fontWeight = FontWeight.Medium,
      )
      Spacer(modifier = Modifier.weight(1f))
      IconButton(onClick = { showOptionsDialog = true }) {
        Icon(
          imageVector = Icons.Filled.MoreVert,
          contentDescription = "Options",
          tint = OpenBitColors.TextMuted,
        )
      }
    }

    Spacer(modifier = Modifier.weight(1f))

    // Number readout
    Text(
      text = state.dialDigits.ifEmpty { "" },
      color = OpenBitColors.TextPrimary,
      fontSize = 36.sp,
      fontFamily = FontFamily.Monospace,
      fontWeight = FontWeight.Bold,
      letterSpacing = 6.sp,
      maxLines = 1,
      textAlign = TextAlign.Center,
      modifier = Modifier
        .fillMaxWidth()
        .height(52.dp),
    )

    val statusText = state.dialStatus
    if (statusText != null) {
      Surface(
        color = OpenBitColors.Elevated,
        shape = RoundedCornerShape(14.dp),
        modifier = Modifier.padding(top = 6.dp, bottom = 8.dp),
      ) {
        Text(
          text = statusText,
          color = if (state.connecting) OpenBitColors.Green else OpenBitColors.Alert,
          fontSize = 12.5.sp,
          textAlign = TextAlign.Center,
          modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp),
        )
      }
    } else {
      Spacer(modifier = Modifier.height(36.dp))
    }

    // 3x4 keypad
    Column(
      verticalArrangement = Arrangement.spacedBy(14.dp),
      horizontalAlignment = Alignment.CenterHorizontally,
    ) {
      for (row in DIAL_KEYS) {
        Row(
          horizontalArrangement = Arrangement.spacedBy(22.dp),
          verticalAlignment = Alignment.CenterVertically,
        ) {
          for (key in row) {
            Box(
              modifier = Modifier
                .size(76.dp)
                .clip(CircleShape)
                .background(OpenBitColors.Elevated)
                .combinedClickable(
                  enabled = !state.connecting,
                  onClick = {
                    toneForDigit(key.digit)?.let { t ->
                      try {
                        toneGen?.startTone(t, 85)
                      } catch (_: Exception) {
                      }
                    }
                    onDigit(key.digit)
                  },
                  onLongClick = {
                    if (key.digit == "*") {
                      showOptionsDialog = true
                    }
                  },
                ),
              contentAlignment = Alignment.Center,
            ) {
              Column(horizontalAlignment = Alignment.CenterHorizontally) {
                Text(
                  text = key.digit,
                  color = OpenBitColors.TextPrimary,
                  fontSize = 27.sp,
                  fontWeight = FontWeight.Medium,
                )
                if (key.letters.isNotEmpty()) {
                  Text(
                    text = key.letters,
                    color = OpenBitColors.TextMuted,
                    fontSize = 9.5.sp,
                    letterSpacing = 1.5.sp,
                  )
                }
              }
            }
          }
        }
      }
    }

    Spacer(modifier = Modifier.height(22.dp))

    // Call + Backspace row
    Row(
      modifier = Modifier.width(272.dp),
      horizontalArrangement = Arrangement.SpaceBetween,
      verticalAlignment = Alignment.CenterVertically,
    ) {
      Spacer(modifier = Modifier.size(56.dp))

      Box(
        modifier = Modifier
          .size(72.dp)
          .clip(CircleShape)
          .background(OpenBitColors.Green)
          .combinedClickable(
            enabled = !state.connecting,
            onClick = { onCall(pin, nick) },
            onLongClick = { showOptionsDialog = true },
          ),
        contentAlignment = Alignment.Center,
      ) {
        if (state.connecting) {
          CircularProgressIndicator(
            color = OpenBitColors.Bg,
            strokeWidth = 2.5.dp,
            modifier = Modifier.size(26.dp),
          )
        } else {
          Icon(
            imageVector = Icons.Filled.Call,
            contentDescription = "Dial",
            tint = OpenBitColors.Bg,
            modifier = Modifier.size(30.dp),
          )
        }
      }

      Box(
        modifier = Modifier
          .size(56.dp)
          .clip(CircleShape)
          .combinedClickable(
            enabled = state.dialDigits.isNotEmpty() && !state.connecting,
            onClick = onBackspace,
            onLongClick = onClear,
          ),
        contentAlignment = Alignment.Center,
      ) {
        Icon(
          imageVector = Icons.AutoMirrored.Filled.Backspace,
          contentDescription = "Delete",
          tint = if (state.dialDigits.isNotEmpty()) OpenBitColors.TextPrimary else OpenBitColors.TextMuted.copy(alpha = 0.35f),
          modifier = Modifier.size(24.dp),
        )
      }
    }

    Spacer(modifier = Modifier.height(18.dp))
  }

  if (showOptionsDialog) {
    var relayDraft by remember { mutableStateOf(state.transportSettings.relayUrl) }
    var torEnabledDraft by remember { mutableStateOf(state.transportSettings.torEnabled) }
    var externalProxyDraft by remember { mutableStateOf(state.transportSettings.torMode == TorMode.EXTERNAL_PROXY) }
    var proxyDraft by remember { mutableStateOf(state.transportSettings.proxyUrl) }

    val torSubtitle = when {
      !torEnabledDraft -> "Off (Direct mode — IP visible)"
      externalProxyDraft -> "External SOCKS5h proxy (e.g. Orbot)"
      else -> when (val ts = state.torState) {
        is TorState.Ready -> "Built-in Tor active · Kill switch ON"
        is TorState.Starting -> "Starting built-in Tor (${if (ts.percent > 0) "${ts.percent}%" else "…"}) · Kill switch ON"
        is TorState.Error -> "Tor error: ${ts.message}"
        is TorState.Stopped -> "Built-in Tor standby"
      }
    }

    AlertDialog(
      onDismissRequest = { showOptionsDialog = false },
      containerColor = OpenBitColors.Surface,
      title = {
        Text("Room & Privacy Settings", color = OpenBitColors.TextPrimary, fontWeight = FontWeight.Bold)
      },
      text = {
        Column(
          modifier = Modifier.verticalScroll(rememberScrollState()),
          verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
          OutlinedTextField(
            value = customPhrase,
            onValueChange = { customPhrase = it },
            label = { Text("Custom room name (optional)") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
          )
          OutlinedTextField(
            value = pin,
            onValueChange = { pin = it },
            label = { Text("Room passcode (optional)") },
            visualTransformation = PasswordVisualTransformation(),
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
          )
          OutlinedTextField(
            value = nick,
            onValueChange = { nick = it },
            label = { Text("Display name (optional)") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
          )
          OutlinedTextField(
            value = relayDraft,
            onValueChange = { relayDraft = it },
            label = { Text("Server / Relay URL (https:// or .onion)") },
            placeholder = { Text("https://relay.example or http://xxxx.onion:8787") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
          )
          Text(
            text = if (torEnabledDraft) {
              "Tor active: IP hidden from relay & Mempool. Non-Tor traffic is blocked (kill switch)."
            } else {
              "Direct mode: your IP address and timing metadata are visible to the relay/Mempool servers."
            },
            color = if (torEnabledDraft) OpenBitColors.TextMuted else OpenBitColors.Amber,
            fontSize = 11.sp,
          )
          Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
          ) {
            Column(modifier = Modifier.weight(1f)) {
              Text("Tor privacy (built-in)", color = OpenBitColors.TextPrimary, fontSize = 14.sp)
              Text(torSubtitle, color = OpenBitColors.TextMuted, fontSize = 11.5.sp)
            }
            Switch(
              checked = torEnabledDraft,
              onCheckedChange = { torEnabledDraft = it },
              colors = SwitchDefaults.colors(checkedThumbColor = OpenBitColors.Bg, checkedTrackColor = OpenBitColors.Green),
            )
          }
          if (torEnabledDraft) {
            Row(
              modifier = Modifier.fillMaxWidth(),
              verticalAlignment = Alignment.CenterVertically,
            ) {
              Column(modifier = Modifier.weight(1f)) {
                Text("Use external proxy instead", color = OpenBitColors.TextPrimary, fontSize = 13.sp)
                Text("Optional override (e.g. Orbot 127.0.0.1:9050)", color = OpenBitColors.TextMuted, fontSize = 11.sp)
              }
              Switch(
                checked = externalProxyDraft,
                onCheckedChange = { externalProxyDraft = it },
                colors = SwitchDefaults.colors(checkedThumbColor = OpenBitColors.Bg, checkedTrackColor = OpenBitColors.Green),
              )
            }
            if (externalProxyDraft) {
              OutlinedTextField(
                value = proxyDraft,
                onValueChange = { proxyDraft = it },
                label = { Text("Tor proxy address") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
              )
            }
          }
          Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
          ) {
            Column(modifier = Modifier.weight(1f)) {
              Text("Allow legacy V2 envelopes", color = OpenBitColors.TextPrimary, fontSize = 14.sp)
              Text("Off by default; applies only to legacy v2/v3 rooms", color = OpenBitColors.TextMuted, fontSize = 11.5.sp)
            }
            Switch(
              checked = state.transportSettings.allowLegacyV2,
              onCheckedChange = onToggleAllowLegacyV2,
              colors = SwitchDefaults.colors(checkedThumbColor = OpenBitColors.Bg, checkedTrackColor = OpenBitColors.Amber),
            )
          }
        }
      },
      confirmButton = {
        Button(
          colors = ButtonDefaults.buttonColors(containerColor = OpenBitColors.Green, contentColor = OpenBitColors.Bg),
          onClick = {
            val nextMode = when {
              !torEnabledDraft -> TorMode.DIRECT
              externalProxyDraft -> TorMode.EXTERNAL_PROXY
              else -> TorMode.BUILTIN
            }
            onSaveTransport(relayDraft, nextMode, proxyDraft)
            showOptionsDialog = false
            if (customPhrase.trim().length >= 4) {
              onUnlockPhrase(customPhrase, pin, nick)
            }
          },
        ) {
          Text(if (customPhrase.trim().length >= 4) "Save & Enter" else "Save")
        }
      },
      dismissButton = {
        TextButton(onClick = { showOptionsDialog = false }) {
          Text("Close", color = OpenBitColors.TextMuted)
        }
      },
    )
  }

  val gate = state.gatePrompt
  if (gate != null) {
    var passInput by remember(gate.phrase, gate.isNewChannel) { mutableStateOf("") }
    var confirmInput by remember(gate.phrase, gate.isNewChannel) { mutableStateOf("") }
    var showDecoyOption by remember(gate.phrase, gate.isNewChannel) { mutableStateOf(false) }
    var decoyInput by remember(gate.phrase, gate.isNewChannel) { mutableStateOf("") }

    AlertDialog(
      onDismissRequest = { if (!gate.submitting) onDismissGatePrompt() },
      containerColor = OpenBitColors.Surface,
      title = {
        Text(
          text = if (gate.isNewChannel) "New Room #${gate.label}" else "Room #${gate.label} Locked",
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
              "Enter the passcode for room #${gate.label}."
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
          onClick = { onSubmitGatePasscode(passInput, confirmInput, if (showDecoyOption) decoyInput else "") },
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
        TextButton(enabled = !gate.submitting, onClick = onDismissGatePrompt) {
          Text("Cancel", color = OpenBitColors.TextMuted)
        }
      },
    )
  }
}
