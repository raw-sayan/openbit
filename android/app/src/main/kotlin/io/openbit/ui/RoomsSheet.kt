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
import androidx.compose.material.icons.filled.Bluetooth
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Hub
import androidx.compose.material.icons.filled.Public
import androidx.compose.material.icons.filled.QrCode2
import androidx.compose.material.icons.filled.Shield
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
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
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
) {
  val context = LocalContext.current
  var joinInput by remember { mutableStateOf("") }
  var showInviteQr by remember { mutableStateOf(false) }
  var copiedBanner by remember { mutableStateOf(false) }

  Dialog(
    onDismissRequest = onDismiss,
    properties = DialogProperties(usePlatformDefaultWidth = false),
  ) {
    Column(
      modifier = Modifier
        .fillMaxSize()
        .background(OpenBitColors.Bg)
        .safeDrawingPadding()
        .padding(horizontal = 16.dp, vertical = 12.dp),
    ) {
      Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
      ) {
        Text(
          text = "Rooms & Mesh",
          color = OpenBitColors.TextPrimary,
          fontFamily = FontFamily.Monospace,
          fontWeight = FontWeight.Bold,
          fontSize = 18.sp,
          modifier = Modifier.weight(1f),
        )
        IconButton(onClick = onDismiss) {
          Icon(
            imageVector = Icons.Filled.Close,
            contentDescription = "Close",
            tint = OpenBitColors.Green,
          )
        }
      }

      Column(
        modifier = Modifier
          .weight(1f)
          .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(14.dp),
      ) {
        // Active Room Card (when inside a room)
        if (state.unlocked) {
          Surface(
            color = OpenBitColors.Surface,
            shape = RoundedCornerShape(14.dp),
            modifier = Modifier
              .fillMaxWidth()
              .border(1.dp, OpenBitColors.Green.copy(alpha = 0.45f), RoundedCornerShape(14.dp)),
          ) {
            Column(
              modifier = Modifier.padding(14.dp),
              verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
              Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                  text = "ACTIVE ROOM",
                  color = OpenBitColors.Green,
                  fontFamily = FontFamily.Monospace,
                  fontWeight = FontWeight.Bold,
                  fontSize = 11.sp,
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
                fontFamily = FontFamily.Monospace,
                fontWeight = FontWeight.Bold,
                fontSize = 16.sp,
              )
              Text(
                text = "${state.folded.peers.size} peer(s) · ${state.modeLabel} · epoch e${state.epoch}",
                color = OpenBitColors.TextMuted,
                fontSize = 12.sp,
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
                    Text(if (showInviteQr) "Hide QR" else "Invite QR", fontSize = 12.sp)
                  }
                }
                if (showInviteQr) {
                  val qrBitmap = remember(secret) { generateQrImageBitmap(secret, 420) }
                  if (qrBitmap != null) {
                    Image(
                      bitmap = qrBitmap,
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

        // Decentralized Nostr Mesh Section
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
          Icon(Icons.Filled.Public, contentDescription = null, tint = OpenBitColors.Green, modifier = Modifier.size(18.dp))
          Text(
            text = "Decentralized Mesh",
            color = OpenBitColors.Green,
            fontFamily = FontFamily.Monospace,
            fontWeight = FontWeight.Bold,
            fontSize = 14.sp,
          )
        }
        Text(
          text = if (state.transportSettings.effectiveBackend == TransportBackend.RELAY) {
            "Custom blind relay mode (${state.transportSettings.relayUrl})"
          } else {
            "Zero-server Nostr relays · ephemeral outer keys · blinded daily tags"
          },
          color = OpenBitColors.TextMuted,
          fontSize = 12.sp,
        )

        Surface(
          color = OpenBitColors.Surface,
          shape = RoundedCornerShape(14.dp),
          modifier = Modifier
            .fillMaxWidth()
            .border(1.dp, OpenBitColors.Border, RoundedCornerShape(14.dp)),
        ) {
          Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
          ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
              Icon(Icons.Filled.Hub, contentDescription = null, tint = OpenBitColors.Cyan, modifier = Modifier.size(18.dp))
              Spacer(modifier = Modifier.width(8.dp))
              Column(modifier = Modifier.weight(1f)) {
                Text(
                  text = if (state.transportSettings.effectiveBackend == TransportBackend.RELAY) {
                    "Custom Blind Relay"
                  } else {
                    "Nostr Relay Mesh"
                  },
                  color = OpenBitColors.TextPrimary,
                  fontWeight = FontWeight.SemiBold,
                  fontSize = 14.sp,
                )
                Text(
                  text = if (state.unlocked && state.nostrTotalRelays > 0) {
                    "${state.nostrHealthyRelays}/${state.nostrTotalRelays} relays healthy · quorum ≥ 2"
                  } else {
                    "${state.transportSettings.nostrRelays.size} configured relays (clearnet + .onion)"
                  },
                  color = OpenBitColors.TextMuted,
                  fontFamily = FontFamily.Monospace,
                  fontSize = 11.5.sp,
                )
              }
            }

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
              Text("New Private Room (256-bit)", fontWeight = FontWeight.Bold)
            }
          }
        }

        // Join or Switch Room
        Text(
          text = "JOIN OR SWITCH ROOM",
          color = OpenBitColors.TextMuted,
          fontFamily = FontFamily.Monospace,
          fontSize = 11.5.sp,
        )
        Surface(
          color = OpenBitColors.Surface,
          shape = RoundedCornerShape(14.dp),
          modifier = Modifier
            .fillMaxWidth()
            .border(1.dp, OpenBitColors.Border, RoundedCornerShape(14.dp)),
        ) {
          Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
          ) {
            OutlinedTextField(
              value = joinInput,
              onValueChange = { joinInput = it },
              label = { Text("Room secret, phrase, or 4-digit code") },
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
              Text("Join / Switch Room", color = OpenBitColors.Green)
            }
          }
        }

        // Offline BLE Mesh Preview (Phase 3)
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
          Icon(Icons.Filled.Bluetooth, contentDescription = null, tint = OpenBitColors.Cyan, modifier = Modifier.size(18.dp))
          Text(
            text = "Offline Bluetooth Mesh",
            color = OpenBitColors.Cyan,
            fontFamily = FontFamily.Monospace,
            fontWeight = FontWeight.Bold,
            fontSize = 14.sp,
          )
        }
        Surface(
          color = OpenBitColors.Surface,
          shape = RoundedCornerShape(14.dp),
          modifier = Modifier
            .fillMaxWidth()
            .border(1.dp, OpenBitColors.Border, RoundedCornerShape(14.dp)),
        ) {
          Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(
              text = "BLE Multi-Hop Gossip · Phase 3",
              color = OpenBitColors.TextPrimary,
              fontWeight = FontWeight.SemiBold,
              fontSize = 13.5.sp,
            )
            Text(
              text = "Opt-in offline peer relay (~10–50m) arrives in Phase 3 so zero Bluetooth permissions are required today.",
              color = OpenBitColors.TextMuted,
              fontSize = 12.sp,
            )
          }
        }

        // Network / Tor Routing Toggle
        Text(
          text = "NETWORK",
          color = OpenBitColors.TextMuted,
          fontFamily = FontFamily.Monospace,
          fontSize = 11.5.sp,
        )
        Surface(
          color = OpenBitColors.Surface,
          shape = RoundedCornerShape(14.dp),
          modifier = Modifier
            .fillMaxWidth()
            .border(1.dp, OpenBitColors.Border, RoundedCornerShape(14.dp)),
        ) {
          Row(
            modifier = Modifier.padding(14.dp),
            verticalAlignment = Alignment.CenterVertically,
          ) {
            Icon(
              imageVector = Icons.Filled.Shield,
              contentDescription = null,
              tint = if (state.transportSettings.torEnabled) OpenBitColors.Green else OpenBitColors.Amber,
              modifier = Modifier.size(20.dp),
            )
            Spacer(modifier = Modifier.width(12.dp))
            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
              Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(
                  text = "Tor Routing",
                  color = OpenBitColors.TextPrimary,
                  fontWeight = FontWeight.SemiBold,
                  fontSize = 14.sp,
                )
                Surface(color = OpenBitColors.Green.copy(alpha = 0.16f), shape = RoundedCornerShape(4.dp)) {
                  Text(
                    text = "RECOMMENDED",
                    color = OpenBitColors.Green,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.Bold,
                    fontSize = 9.5.sp,
                    modifier = Modifier.padding(horizontal = 5.dp, vertical = 2.dp),
                  )
                }
              }
              val torDesc = when (state.transportSettings.torMode) {
                TorMode.DIRECT -> "Off — Direct IP visible to relays & Mempool"
                TorMode.EXTERNAL_PROXY -> "External SOCKS5h (${state.transportSettings.proxyUrl})"
                TorMode.BUILTIN -> when (val ts = state.torState) {
                  is TorState.Ready -> "Built-in Tor active · IP hidden across relays"
                  is TorState.Starting -> "Bootstrapping Tor (${ts.percent}%)…"
                  is TorState.Error -> "Tor error: ${ts.message}"
                  is TorState.Stopped -> "Built-in Tor standby"
                }
              }
              Text(text = torDesc, color = OpenBitColors.TextMuted, fontSize = 11.5.sp)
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
        }

        Spacer(modifier = Modifier.height(10.dp))
      }
    }
  }
}
