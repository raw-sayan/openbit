package io.openbit.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Hub
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.openbit.ChatStyle
import io.openbit.MainUiState
import io.openbit.net.TorMode
import io.openbit.net.TransportBackend
import io.openbit.ui.theme.OpenBitColors

@Composable
fun LauncherScreen(
  state: MainUiState,
  onNewPrivateRoom: (nick: String, pin: String) -> Unit,
  onJoinRoom: (roomInput: String, pin: String, nick: String) -> Unit,
  onSaveTransport: (
    relayUrl: String,
    torMode: TorMode,
    proxyUrl: String,
    backend: TransportBackend,
    nostrRelays: List<String>,
  ) -> Unit,
  onSetTorMode: (TorMode) -> Unit,
  onSetChatStyle: (ChatStyle) -> Unit,
  onSetDefaultTtl: (Int?) -> Unit,
  onSetAutoRekeyEvery: (Int) -> Unit,
  onToggleAllowLegacyV2: (Boolean) -> Unit,
  onToggleShowInvalid: (Boolean) -> Unit,
  onToggleAllowUnverifiedPay: (Boolean) -> Unit,
  onPanicLock: () -> Unit,
  onNukeAll: () -> Unit,
) {
  var roomInput by remember { mutableStateOf("") }
  var pinInput by remember { mutableStateOf("") }
  var nickInput by remember { mutableStateOf("") }
  var showAdvancedFields by remember { mutableStateOf(false) }
  var showRoomsSheet by remember { mutableStateOf(false) }
  var showAboutSettings by remember { mutableStateOf(false) }
  var aboutInitialTab by remember { mutableStateOf(1) }

  Column(
    modifier = Modifier
      .fillMaxSize()
      .background(OpenBitColors.Bg)
      .safeDrawingPadding()
      .padding(horizontal = 20.dp, vertical = 14.dp),
  ) {
    // Top Header
    Row(
      modifier = Modifier.fillMaxWidth(),
      verticalAlignment = Alignment.CenterVertically,
    ) {
      Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier
          .weight(1f)
          .clickable {
            aboutInitialTab = 0
            showAboutSettings = true
          },
      ) {
        OpenBitLogoMark(size = 30.dp)
        Spacer(modifier = Modifier.width(10.dp))
        Text(
          text = "openbit",
          color = OpenBitColors.TextPrimary,
          fontFamily = FontFamily.Monospace,
          fontWeight = FontWeight.Bold,
          fontSize = 19.sp,
        )
      }

      TorStatusPill(
        torMode = state.transportSettings.torMode,
        torState = state.torState,
        onClick = { showRoomsSheet = true },
      )
      Spacer(modifier = Modifier.width(4.dp))
      IconButton(onClick = { showRoomsSheet = true }) {
        Icon(Icons.Filled.Hub, contentDescription = "Rooms & Mesh", tint = OpenBitColors.Cyan)
      }
      IconButton(
        onClick = {
          aboutInitialTab = 1
          showAboutSettings = true
        },
      ) {
        Icon(Icons.Filled.Settings, contentDescription = "Info & Settings", tint = OpenBitColors.TextMuted)
      }
    }

    Column(
      modifier = Modifier
        .weight(1f)
        .verticalScroll(rememberScrollState()),
      verticalArrangement = Arrangement.Center,
      horizontalAlignment = Alignment.CenterHorizontally,
    ) {
      OpenBitLogoMark(size = 56.dp)
      Spacer(modifier = Modifier.height(10.dp))
      Text(
        text = "Private E2EE Sidegroup",
        color = OpenBitColors.TextPrimary,
        fontWeight = FontWeight.Bold,
        fontSize = 20.sp,
      )
      Text(
        text = "Zero-server Nostr mesh · Tor · Native Bitcoin",
        color = OpenBitColors.TextMuted,
        fontSize = 12.5.sp,
        textAlign = TextAlign.Center,
      )

      Spacer(modifier = Modifier.height(22.dp))

      // Primary 1-tap New Private Room card
      Surface(
        color = OpenBitColors.Surface,
        shape = RoundedCornerShape(16.dp),
        modifier = Modifier
          .fillMaxWidth()
          .border(1.dp, OpenBitColors.Border, RoundedCornerShape(16.dp)),
      ) {
        Column(
          modifier = Modifier.padding(16.dp),
          verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
          Button(
            enabled = !state.connecting,
            onClick = { onNewPrivateRoom(nickInput, pinInput) },
            colors = ButtonDefaults.buttonColors(
              containerColor = OpenBitColors.Green,
              contentColor = OpenBitColors.Bg,
            ),
            shape = RoundedCornerShape(12.dp),
            modifier = Modifier
              .fillMaxWidth()
              .height(50.dp),
          ) {
            if (state.connecting) {
              CircularProgressIndicator(
                color = OpenBitColors.Bg,
                strokeWidth = 2.5.dp,
                modifier = Modifier.size(20.dp),
              )
              Spacer(modifier = Modifier.width(8.dp))
              Text("Connecting…", fontWeight = FontWeight.Bold)
            } else {
              Icon(Icons.Filled.Add, contentDescription = null, modifier = Modifier.size(20.dp))
              Spacer(modifier = Modifier.width(6.dp))
              Text("New Private Room", fontWeight = FontWeight.Bold, fontSize = 15.sp)
            }
          }

          Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
          ) {
            HorizontalDivider(modifier = Modifier.weight(1f), color = OpenBitColors.Border)
            Text(
              text = "  OR JOIN ROOM  ",
              color = OpenBitColors.TextMuted,
              fontFamily = FontFamily.Monospace,
              fontSize = 10.5.sp,
            )
            HorizontalDivider(modifier = Modifier.weight(1f), color = OpenBitColors.Border)
          }

          OutlinedTextField(
            value = roomInput,
            onValueChange = { roomInput = it },
            label = { Text("Paste room secret, phrase, or code") },
            singleLine = true,
            enabled = !state.connecting,
            modifier = Modifier.fillMaxWidth(),
          )

          TextButton(
            onClick = { showAdvancedFields = !showAdvancedFields },
            modifier = Modifier.align(Alignment.Start),
          ) {
            Text(
              text = if (showAdvancedFields) "Hide alias & passcode" else "+ Optional display name & passcode",
              color = OpenBitColors.TextMuted,
              fontSize = 12.sp,
            )
          }

          if (showAdvancedFields) {
            OutlinedTextField(
              value = nickInput,
              onValueChange = { nickInput = it },
              label = { Text("Display name (optional, random if blank)") },
              singleLine = true,
              enabled = !state.connecting,
              modifier = Modifier.fillMaxWidth(),
            )
            OutlinedTextField(
              value = pinInput,
              onValueChange = { pinInput = it },
              label = { Text("Room passcode (optional for 256-bit invites)") },
              visualTransformation = PasswordVisualTransformation(),
              singleLine = true,
              enabled = !state.connecting,
              modifier = Modifier.fillMaxWidth(),
            )
          }

          OutlinedButton(
            enabled = !state.connecting && roomInput.trim().length >= 4,
            onClick = { onJoinRoom(roomInput, pinInput, nickInput) },
            shape = RoundedCornerShape(12.dp),
            modifier = Modifier
              .fillMaxWidth()
              .height(46.dp),
          ) {
            Text("Join Room", color = OpenBitColors.Green, fontWeight = FontWeight.SemiBold)
          }
        }
      }

      val statusText = state.dialStatus
      if (statusText != null) {
        Spacer(modifier = Modifier.height(12.dp))
        Surface(
          color = OpenBitColors.Elevated,
          shape = RoundedCornerShape(12.dp),
          modifier = Modifier.fillMaxWidth(),
        ) {
          Text(
            text = statusText,
            color = if (state.connecting) OpenBitColors.Green else OpenBitColors.Alert,
            fontFamily = FontFamily.Monospace,
            fontSize = 12.sp,
            textAlign = TextAlign.Center,
            modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
          )
        }
      }
    }

    // Bottom Transport Summary Pill
    Surface(
      color = OpenBitColors.Surface,
      shape = RoundedCornerShape(12.dp),
      modifier = Modifier
        .fillMaxWidth()
        .border(1.dp, OpenBitColors.Border, RoundedCornerShape(12.dp))
        .clickable { showRoomsSheet = true },
    ) {
      val backendTxt = when (state.transportSettings.effectiveBackend) {
        TransportBackend.RELAY -> "Custom Relay (${state.transportSettings.relayUrl})"
        TransportBackend.SUPABASE -> "Legacy Supabase"
        TransportBackend.NOSTR_MESH -> "Nostr Mesh (${state.transportSettings.nostrRelays.size} relays)"
      }
      val torTxt = if (state.transportSettings.torEnabled) "Tor active" else "Direct (no Tor)"
      Text(
        text = "$backendTxt · $torTxt",
        color = OpenBitColors.TextMuted,
        fontFamily = FontFamily.Monospace,
        fontSize = 11.5.sp,
        textAlign = TextAlign.Center,
        modifier = Modifier.padding(vertical = 10.dp, horizontal = 12.dp),
      )
    }
  }

  if (showRoomsSheet) {
    RoomsSheet(
      state = state,
      onDismiss = { showRoomsSheet = false },
      onNewPrivateRoom = { onNewPrivateRoom(nickInput, pinInput) },
      onJoinRoom = { input, pass, nick -> onJoinRoom(input, pass, nick.ifEmpty { nickInput }) },
      onSetTorMode = onSetTorMode,
    )
  }

  if (showAboutSettings) {
    AboutSettingsSheet(
      state = state,
      initialTab = aboutInitialTab,
      onDismiss = { showAboutSettings = false },
      onSaveTransport = onSaveTransport,
      onSetChatStyle = onSetChatStyle,
      onSetDefaultTtl = onSetDefaultTtl,
      onSetAutoRekeyEvery = onSetAutoRekeyEvery,
      onToggleAllowLegacyV2 = onToggleAllowLegacyV2,
      onToggleShowInvalid = onToggleShowInvalid,
      onToggleAllowUnverifiedPay = onToggleAllowUnverifiedPay,
      onPanicLock = onPanicLock,
      onNukeAll = onNukeAll,
    )
  }
}
