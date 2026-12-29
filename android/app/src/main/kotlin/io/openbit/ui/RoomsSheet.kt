package io.openbit.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Bluetooth
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Hub
import androidx.compose.material.icons.filled.QrCode2
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.graphics.ImageBitmap
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import io.openbit.MainUiState
import io.openbit.net.BleMeshStatus
import io.openbit.net.OnionRendezvousState
import io.openbit.net.TorMode
import io.openbit.net.TorState
import io.openbit.net.TransportBackend
import io.openbit.ui.theme.OpenBitColors

@Composable
fun RoomsSheet(
  state: MainUiState,
  onDismiss: () -> Unit,
  onNewPrivateRoom: () -> Unit,
  onJoinRoom: (roomInput: String, passcode: String, nick: String) -> Unit,
  onSetTorMode: (TorMode) -> Unit,
  onToggleBleMesh: (Boolean) -> Unit = {},
  onOpenAppSettings: () -> Unit = {},
  onOpenLocationSettings: () -> Unit = {},
  onToggleOnionRendezvous: (Boolean) -> Unit = {},
) {
  val context = LocalContext.current
  var joinInput by remember { mutableStateOf("") }
  var showInviteQr by remember { mutableStateOf(false) }
  var copiedBanner by remember { mutableStateOf(false) }
  var copiedOnionBanner by remember { mutableStateOf(false) }

  Dialog(
    onDismissRequest = onDismiss,
    properties = DialogProperties(usePlatformDefaultWidth = false),
  ) {
    Column(
      modifier = Modifier
        .fillMaxSize()
        .background(OpenBitColors.Bg)
        .safeDrawingPadding()
        .padding(horizontal = 18.dp, vertical = 14.dp),
    ) {
      Row(
        modifier = Modifier
          .fillMaxWidth()
          .padding(bottom = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
      ) {
        Text(
          text = "Rooms & Network",
          color = OpenBitColors.TextPrimary,
          fontWeight = FontWeight.Bold,
          fontSize = 20.sp,
          modifier = Modifier.weight(1f),
        )
        IconButton(onClick = onDismiss) {
          Icon(
            imageVector = Icons.Filled.Close,
            contentDescription = "Close",
            tint = OpenBitColors.TextMuted,
          )
        }
      }

      Column(
        modifier = Modifier
          .weight(1f)
          .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(14.dp),
      ) {
        if (state.unlocked) {
          Surface(
            color = OpenBitColors.Surface,
            shape = RoundedCornerShape(16.dp),
            modifier = Modifier
              .fillMaxWidth()
              .border(1.dp, OpenBitColors.Green.copy(alpha = 0.4f), RoundedCornerShape(16.dp)),
          ) {
            Column(
              modifier = Modifier.padding(16.dp),
              verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
              Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                  text = "Active Room",
                  color = OpenBitColors.Green,
                  fontWeight = FontWeight.SemiBold,
                  fontSize = 12.sp,
                  modifier = Modifier.weight(1f),
                )
                Text(
                  text = "fp ${state.fingerprint.take(8)}…",
                  color = OpenBitColors.TextMuted,
                  fontFamily = FontFamily.Monospace,
                  fontSize = 11.sp,
                )
              }
              Text(
                text = "#${state.roomLabel}",
                color = OpenBitColors.TextPrimary,
                fontWeight = FontWeight.Bold,
                fontSize = 17.sp,
              )
              Text(
                text = "${state.folded.peers.size} peer(s) · ${state.modeLabel} · epoch e${state.epoch}",
                color = OpenBitColors.TextMuted,
                fontSize = 12.5.sp,
              )

              val secret = state.shareRoomSecret
              if (!secret.isNullOrEmpty()) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                  OutlinedButton(
                    onClick = {
                      val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                      cm?.setPrimaryClip(ClipData.newPlainText("OpenBit Room Secret", secret))
                      copiedBanner = true
                    },
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                  ) {
                    Icon(Icons.Filled.ContentCopy, contentDescription = null, modifier = Modifier.size(15.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text(if (copiedBanner) "Copied!" else "Copy Invite", fontSize = 12.sp)
                  }
                  OutlinedButton(
                    onClick = { showInviteQr = !showInviteQr },
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                  ) {
                    Icon(Icons.Filled.QrCode2, contentDescription = null, modifier = Modifier.size(15.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text(if (showInviteQr) "Hide QR" else "Show QR", fontSize = 12.sp)
                  }
                }
                if (showInviteQr) {
                  val qrBitmap by produceState<ImageBitmap?>(initialValue = null, key1 = secret) {
                    value = withContext(Dispatchers.Default) { generateQrImageBitmap(secret, 420) }
                  }
                  if (qrBitmap != null) {
                    Image(
                      bitmap = qrBitmap!!,
                      contentDescription = "Room Invite QR",
                      modifier = Modifier
                        .size(190.dp)
                        .clip(RoundedCornerShape(10.dp))
                        .align(Alignment.CenterHorizontally),
                    )
                  }
                  Text(
                    text = secret,
                    color = OpenBitColors.TextMuted,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 10.5.sp,
                  )
                }
              }
            }
          }
        }

        // Switch or Start Room
        Surface(
          color = OpenBitColors.Surface,
          shape = RoundedCornerShape(16.dp),
          modifier = Modifier
            .fillMaxWidth()
            .border(1.dp, OpenBitColors.Border, RoundedCornerShape(16.dp)),
        ) {
          Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
          ) {
            Text(
              text = "Switch or Start Room",
              color = OpenBitColors.TextPrimary,
              fontWeight = FontWeight.SemiBold,
              fontSize = 15.sp,
            )
            Button(
              onClick = {
                onDismiss()
                onNewPrivateRoom()
              },
              colors = ButtonDefaults.buttonColors(
                containerColor = OpenBitColors.Green,
                contentColor = OpenBitColors.Bg,
              ),
              shape = RoundedCornerShape(10.dp),
              modifier = Modifier.fillMaxWidth(),
            ) {
              Icon(Icons.Filled.Add, contentDescription = null, modifier = Modifier.size(18.dp))
              Spacer(modifier = Modifier.width(6.dp))
              Text("New 256-Bit Room", fontWeight = FontWeight.Bold)
            }
            OutlinedTextField(
              value = joinInput,
              onValueChange = { joinInput = it },
              label = { Text("Paste room secret, phrase, or code") },
              singleLine = true,
              modifier = Modifier.fillMaxWidth(),
            )
            OutlinedButton(
              enabled = joinInput.trim().length >= 4 && !state.connecting,
              onClick = {
                val target = joinInput.trim()
                onDismiss()
                onJoinRoom(target, "", "")
              },
              modifier = Modifier.fillMaxWidth(),
            ) {
              Text("Join / Switch", color = OpenBitColors.Green, fontWeight = FontWeight.SemiBold)
            }
          }
        }

        // Relay Mesh Health + Tor Kill Switch
        Surface(
          color = OpenBitColors.Surface,
          shape = RoundedCornerShape(16.dp),
          modifier = Modifier
            .fillMaxWidth()
            .border(1.dp, OpenBitColors.Border, RoundedCornerShape(16.dp)),
        ) {
          Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
          ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
              Icon(Icons.Filled.Hub, contentDescription = null, tint = OpenBitColors.Cyan, modifier = Modifier.size(20.dp))
              Spacer(modifier = Modifier.width(12.dp))
              Column(modifier = Modifier.weight(1f)) {
                Text(
                  text = when (state.transportSettings.effectiveBackend) {
                    TransportBackend.RELAY -> "Custom Blind Relay"
                    TransportBackend.SUPABASE -> "Legacy Server (Supabase)"
                    TransportBackend.NOSTR_MESH -> "Multi-Relay Nostr Mesh"
                  },
                  color = OpenBitColors.TextPrimary,
                  fontWeight = FontWeight.SemiBold,
                  fontSize = 14.sp,
                )
                Text(
                  text = when (state.transportSettings.effectiveBackend) {
                    TransportBackend.RELAY -> state.transportSettings.relayUrl
                    TransportBackend.SUPABASE -> "Optional legacy backend"
                    TransportBackend.NOSTR_MESH -> if (state.unlocked && state.nostrTotalRelays > 0) {
                      "${state.nostrHealthyRelays}/${state.nostrTotalRelays} relays healthy (quorum ≥ 2)"
                    } else {
                      "${state.transportSettings.nostrRelays.size} clearnet & .onion relays ready"
                    }
                  },
                  color = OpenBitColors.TextMuted,
                  fontSize = 12.sp,
                )
              }
            }

            Row(verticalAlignment = Alignment.CenterVertically) {
              Icon(
                imageVector = Icons.Filled.Shield,
                contentDescription = null,
                tint = if (state.transportSettings.torEnabled) OpenBitColors.Green else OpenBitColors.Amber,
                modifier = Modifier.size(20.dp),
              )
              Spacer(modifier = Modifier.width(12.dp))
              Column(modifier = Modifier.weight(1f)) {
                Text(
                  text = "Tor Kill Switch",
                  color = OpenBitColors.TextPrimary,
                  fontWeight = FontWeight.SemiBold,
                  fontSize = 14.sp,
                )
                val torDesc = when (state.transportSettings.torMode) {
                  TorMode.DIRECT -> "Off — Direct connection (IP visible)"
                  TorMode.EXTERNAL_PROXY -> "External SOCKS5h (${state.transportSettings.proxyUrl})"
                  TorMode.BUILTIN -> when (val ts = state.torState) {
                    is TorState.Ready -> "Built-in Tor active · non-Tor traffic blocked"
                    is TorState.Starting -> "Starting built-in Tor (${ts.percent}%)…"
                    is TorState.Error -> "Tor error: ${ts.message}"
                    is TorState.Stopped -> "Built-in Tor standby"
                  }
                }
                Text(text = torDesc, color = OpenBitColors.TextMuted, fontSize = 12.sp)
              }
              Switch(
                checked = state.transportSettings.torEnabled,
                onCheckedChange = { checked ->
                  onSetTorMode(if (checked) TorMode.BUILTIN else TorMode.DIRECT)
                },
                colors = SwitchDefaults.colors(
                  checkedThumbColor = OpenBitColors.Bg,
                  checkedTrackColor = OpenBitColors.Green,
                ),
              )
            }

            // Opt-in Offline Bluetooth Mesh (zero extra permissions unless toggled on)
            Row(verticalAlignment = Alignment.CenterVertically) {
              Icon(
                imageVector = Icons.Filled.Bluetooth,
                contentDescription = null,
                tint = if (state.transportSettings.bleMeshEnabled) OpenBitColors.Cyan else OpenBitColors.TextMuted,
                modifier = Modifier.size(20.dp),
              )
              Spacer(modifier = Modifier.width(12.dp))
              Column(modifier = Modifier.weight(1f)) {
                Text(
                  text = "Offline Bluetooth Mesh",
                  color = OpenBitColors.TextPrimary,
                  fontWeight = FontWeight.SemiBold,
                  fontSize = 14.sp,
                )
                val bleDesc = when (val bs = state.bleStatus) {
                  is BleMeshStatus.Active -> "Active · ${bs.peerCount} peer(s) · ${bs.relayedCount} relayed (max 5 hops)"
                  is BleMeshStatus.PermissionRequired ->
                    "Needs '${io.openbit.net.BleMeshTransport.requiredPermissionLabel()}' permission"
                  is BleMeshStatus.Unavailable -> bs.reason
                  BleMeshStatus.Disabled -> if (state.transportSettings.bleMeshEnabled) {
                    "Standby (Bluetooth ON · starts inside room)"
                  } else {
                    "Off · asks permission & Bluetooth only when turned on"
                  }
                }
                Text(text = bleDesc, color = OpenBitColors.TextMuted, fontSize = 12.sp)
              }
              Switch(
                checked = state.transportSettings.bleMeshEnabled,
                onCheckedChange = { checked -> onToggleBleMesh(checked) },
                colors = SwitchDefaults.colors(
                  checkedThumbColor = OpenBitColors.Bg,
                  checkedTrackColor = OpenBitColors.Cyan,
                ),
              )
            }

            BleMeshFeedbackBanner(
              state = state,
              onOpenAppSettings = onOpenAppSettings,
              onOpenLocationSettings = onOpenLocationSettings,
            )

            // Optional Tor v3 .onion Peer Rendezvous
            Row(verticalAlignment = Alignment.CenterVertically) {
              Icon(
                imageVector = Icons.Filled.VisibilityOff,
                contentDescription = null,
                tint = if (state.onionRendezvousState is OnionRendezvousState.Active) OpenBitColors.Green else OpenBitColors.TextMuted,
                modifier = Modifier.size(20.dp),
              )
              Spacer(modifier = Modifier.width(12.dp))
              Column(modifier = Modifier.weight(1f)) {
                Text(
                  text = "Tor v3 .onion Rendezvous",
                  color = OpenBitColors.TextPrimary,
                  fontWeight = FontWeight.SemiBold,
                  fontSize = 14.sp,
                )
                val onionDesc = when (val os = state.onionRendezvousState) {
                  is OnionRendezvousState.Active -> os.onionUrl
                  OnionRendezvousState.Starting -> "Publishing ephemeral v3 .onion…"
                  is OnionRendezvousState.Error -> os.message
                  OnionRendezvousState.Idle -> "Direct .onion-to-.onion host (no Nostr relays)"
                }
                Text(
                  text = onionDesc,
                  color = OpenBitColors.TextMuted,
                  fontFamily = if (state.onionRendezvousState is OnionRendezvousState.Active) FontFamily.Monospace else FontFamily.Default,
                  fontSize = 11.5.sp,
                )
              }
              Switch(
                checked = state.onionRendezvousState is OnionRendezvousState.Active ||
                  state.onionRendezvousState is OnionRendezvousState.Starting,
                onCheckedChange = { checked -> onToggleOnionRendezvous(checked) },
                colors = SwitchDefaults.colors(
                  checkedThumbColor = OpenBitColors.Bg,
                  checkedTrackColor = OpenBitColors.Green,
                ),
              )
            }
            val activeOnion = state.onionRendezvousState as? OnionRendezvousState.Active
            if (activeOnion != null) {
              OutlinedButton(
                onClick = {
                  val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                  cm?.setPrimaryClip(ClipData.newPlainText("OpenBit Onion Rendezvous", activeOnion.onionUrl))
                  copiedOnionBanner = true
                },
                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
              ) {
                Icon(Icons.Filled.ContentCopy, contentDescription = null, modifier = Modifier.size(15.dp))
                Spacer(modifier = Modifier.width(6.dp))
                Text(if (copiedOnionBanner) "Copied .onion URL!" else "Copy .onion Peer URL", fontSize = 12.sp)
              }
            }
          }
        }
      }
    }
  }
}

@Composable
internal fun BleMeshFeedbackBanner(
  state: MainUiState,
  onOpenAppSettings: () -> Unit,
  onOpenLocationSettings: () -> Unit,
) {
  val fb = state.bleFeedback
  if (fb == null && !state.bleNeedsAppSettings && !state.bleNeedsLocationSettings) return
  val isErr = fb?.isError == true || state.bleNeedsAppSettings || state.bleNeedsLocationSettings
  val accent = if (isErr) OpenBitColors.Amber else OpenBitColors.Green
  Surface(
    color = OpenBitColors.Surface,
    shape = RoundedCornerShape(10.dp),
    modifier = Modifier
      .fillMaxWidth()
      .border(1.dp, accent.copy(alpha = 0.45f), RoundedCornerShape(10.dp)),
  ) {
    Column(
      modifier = Modifier.padding(10.dp),
      verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
      if (fb != null) {
        Text(
          text = fb.text,
          color = accent,
          fontSize = 12.sp,
          lineHeight = 16.sp,
        )
      }
      if (state.bleNeedsAppSettings) {
        OutlinedButton(
          onClick = onOpenAppSettings,
          contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
        ) {
          Text("Open App Settings", fontSize = 12.sp)
        }
      }
      if (state.bleNeedsLocationSettings) {
        OutlinedButton(
          onClick = onOpenLocationSettings,
          contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
        ) {
          Text("Turn On Location Services", fontSize = 12.sp)
        }
      }
    }
  }
}
