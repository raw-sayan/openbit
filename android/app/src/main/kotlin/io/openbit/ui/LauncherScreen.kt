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
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.Tune
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.openbit.ChatStyle
import io.openbit.MainUiState
import io.openbit.net.TorBridgeMode
import io.openbit.net.TorMode
import io.openbit.net.TorState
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
  onToggleBleMesh: (Boolean) -> Unit = {},
  onOpenAppSettings: () -> Unit = {},
  onOpenLocationSettings: () -> Unit = {},
  onSaveBridgeAndBitcoin: (
    torBridgeMode: TorBridgeMode,
    torBridgeLines: List<String>,
    torPtPath: String,
    esploraMirrors: List<String>,
    electrumUrl: String,
    btcRpcUrl: String,
  ) -> Unit = { _, _, _, _, _, _ -> },
  onToggleOnionRendezvous: (Boolean) -> Unit = {},
  onSetChatStyle: (ChatStyle) -> Unit,
  onSetDefaultTtl: (Int?) -> Unit,
  onSetAutoRekeyEvery: (Int) -> Unit,
  onToggleAllowLegacyV2: (Boolean) -> Unit,
  onToggleShowInvalid: (Boolean) -> Unit,
  onToggleAllowUnverifiedPay: (Boolean) -> Unit,
  onRetryPending: () -> Unit = {},
  onPanicLock: () -> Unit,
  onNukeAll: () -> Unit,
) {
  var roomInput by remember { mutableStateOf("") }
  var pinInput by remember { mutableStateOf("") }
  var nickInput by remember { mutableStateOf("") }
  var showAdvancedFields by remember { mutableStateOf(false) }
  var showRoomsSheet by remember { mutableStateOf(false) }
  var showAboutSettings by remember { mutableStateOf(false) }
  var aboutInitialTab by remember { mutableIntStateOf(0) }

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
            aboutInitialTab = 1
            showAboutSettings = true
          },
      ) {
        OpenBitLogoMark(size = 34.dp)
        Spacer(modifier = Modifier.width(10.dp))
        Column(modifier = Modifier.weight(1f)) {
          Text(
            text = "OpenBit",
            color = OpenBitColors.TextPrimary,
            fontWeight = FontWeight.Bold,
            fontSize = 18.sp,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
          )
          Text(
            text = "Encrypted rooms & BTC",
            color = OpenBitColors.TextMuted,
            fontSize = 11.sp,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
          )
        }
      }

      Spacer(modifier = Modifier.width(6.dp))
      TorStatusPill(
        torMode = state.transportSettings.torMode,
        torState = state.torState,
        onClick = { showRoomsSheet = true },
      )
      Spacer(modifier = Modifier.width(4.dp))
      IconButton(onClick = { showRoomsSheet = true }, modifier = Modifier.size(38.dp)) {
        Icon(Icons.Filled.Hub, contentDescription = "Rooms & Network", tint = OpenBitColors.Cyan, modifier = Modifier.size(20.dp))
      }
      IconButton(
        onClick = {
          aboutInitialTab = 0
          showAboutSettings = true
        },
        modifier = Modifier.size(38.dp),
      ) {
        Icon(Icons.Filled.Tune, contentDescription = "Preferences", tint = OpenBitColors.TextMuted, modifier = Modifier.size(20.dp))
      }
    }

    if (!state.connectivityBanner.isNullOrBlank()) {
      Spacer(modifier = Modifier.height(6.dp))
      Surface(
        shape = RoundedCornerShape(10.dp),
        color = OpenBitColors.Surface,
        modifier = Modifier
          .fillMaxWidth()
          .border(1.dp, OpenBitColors.Border, RoundedCornerShape(10.dp)),
      ) {
        val showRetry = state.networkSnapshot.isOfflineOrUnvalidated ||
          state.relaysUnreachable ||
          state.torState is TorState.Error
        ConnectivityStatusStrip(
          banner = state.connectivityBanner,
          isWarning = showRetry,
          onRetry = if (showRetry) onRetryPending else null,
        )
      }
    }

    if (state.outboxPendingCount > 0) {
      Spacer(modifier = Modifier.height(6.dp))
      Surface(
        color = OpenBitColors.Elevated,
        shape = RoundedCornerShape(10.dp),
        modifier = Modifier.fillMaxWidth(),
      ) {
        Text(
          text = "${state.outboxPendingCount} encrypted item(s) waiting in local outbox — enter room to sync",
          color = OpenBitColors.Amber,
          fontFamily = FontFamily.Monospace,
          fontSize = 11.sp,
          modifier = Modifier.padding(horizontal = 12.dp, vertical = 7.dp),
        )
      }
    }

    Column(
      modifier = Modifier
        .weight(1f)
        .verticalScroll(rememberScrollState()),
      verticalArrangement = Arrangement.spacedBy(14.dp, Alignment.CenterVertically),
    ) {
      // Card 1: Instant Private Room
      Surface(
        color = OpenBitColors.Surface,
        shape = RoundedCornerShape(18.dp),
        modifier = Modifier
          .fillMaxWidth()
          .border(1.dp, OpenBitColors.Green.copy(alpha = 0.28f), RoundedCornerShape(18.dp)),
      ) {
        Column(
          modifier = Modifier.padding(18.dp),
          verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
          Text(
            text = "Start a Private Room",
            color = OpenBitColors.TextPrimary,
            fontWeight = FontWeight.Bold,
            fontSize = 17.sp,
          )
          Text(
            text = "Creates an unguessable 256-bit room key over Tor and decentralized Nostr relays.",
            color = OpenBitColors.TextMuted,
            fontSize = 12.5.sp,
            lineHeight = 17.5.sp,
          )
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
              .height(48.dp),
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
        }
      }

      // Card 2: Join Existing Room
      Surface(
        color = OpenBitColors.Surface,
        shape = RoundedCornerShape(18.dp),
        modifier = Modifier
          .fillMaxWidth()
          .border(1.dp, OpenBitColors.Border, RoundedCornerShape(18.dp)),
      ) {
        Column(
          modifier = Modifier.padding(18.dp),
          verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
          Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Icon(Icons.Filled.Key, contentDescription = null, tint = OpenBitColors.BtcOrange, modifier = Modifier.size(18.dp))
            Text(
              text = "Join Existing Room",
              color = OpenBitColors.TextPrimary,
              fontWeight = FontWeight.SemiBold,
              fontSize = 15.5.sp,
            )
          }

          OutlinedTextField(
            value = roomInput,
            onValueChange = { roomInput = it },
            label = { Text("Invite secret, room phrase, or code") },
            singleLine = true,
            enabled = !state.connecting,
            modifier = Modifier.fillMaxWidth(),
          )

          TextButton(
            onClick = { showAdvancedFields = !showAdvancedFields },
            modifier = Modifier.align(Alignment.Start),
          ) {
            Text(
              text = if (showAdvancedFields) "Hide display name & passcode" else "+ Set display name or passcode",
              color = OpenBitColors.TextMuted,
              fontSize = 12.sp,
            )
          }

          if (showAdvancedFields) {
            OutlinedTextField(
              value = nickInput,
              onValueChange = { nickInput = it },
              label = { Text("Display name (optional)") },
              singleLine = true,
              enabled = !state.connecting,
              modifier = Modifier.fillMaxWidth(),
            )
            OutlinedTextField(
              value = pinInput,
              onValueChange = { pinInput = it },
              label = { Text("Room passcode (optional)") },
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
        Surface(
          color = OpenBitColors.Elevated,
          shape = RoundedCornerShape(12.dp),
          modifier = Modifier.fillMaxWidth(),
        ) {
          Text(
            text = statusText,
            color = if (state.connecting) OpenBitColors.Green else OpenBitColors.Alert,
            fontSize = 12.5.sp,
            textAlign = TextAlign.Center,
            modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
          )
        }
      }
    }

    // Bottom Network Summary Pill
    Surface(
      color = OpenBitColors.Surface,
      shape = RoundedCornerShape(12.dp),
      modifier = Modifier
        .fillMaxWidth()
        .border(1.dp, OpenBitColors.Border, RoundedCornerShape(12.dp))
        .clickable { showRoomsSheet = true },
    ) {
      val backendTxt = when (state.transportSettings.effectiveBackend) {
        TransportBackend.RELAY -> "Relay: ${state.transportSettings.relayUrl}"
        TransportBackend.SUPABASE -> "Legacy Supabase"
        TransportBackend.NOSTR_MESH -> "Nostr Mesh · ${state.transportSettings.nostrRelays.size} relays"
      }
      val torTxt = if (state.transportSettings.torEnabled) "Tor active" else "Direct mode"
      Text(
        text = "$backendTxt · $torTxt",
        color = OpenBitColors.TextMuted,
        fontFamily = FontFamily.Monospace,
        fontSize = 11.sp,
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
      onToggleBleMesh = onToggleBleMesh,
      onOpenAppSettings = onOpenAppSettings,
      onOpenLocationSettings = onOpenLocationSettings,
      onToggleOnionRendezvous = onToggleOnionRendezvous,
    )
  }

  if (showAboutSettings) {
    AboutSettingsSheet(
      state = state,
      initialTab = aboutInitialTab,
      onDismiss = { showAboutSettings = false },
      onSaveTransport = onSaveTransport,
      onToggleBleMesh = onToggleBleMesh,
      onOpenAppSettings = onOpenAppSettings,
      onOpenLocationSettings = onOpenLocationSettings,
      onSaveBridgeAndBitcoin = onSaveBridgeAndBitcoin,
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
