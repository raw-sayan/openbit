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
import androidx.compose.material.icons.filled.AlternateEmail
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.CurrencyBitcoin
import androidx.compose.material.icons.filled.DeleteForever
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Public
import androidx.compose.material.icons.filled.QrCode2
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Terminal
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Tab
import androidx.compose.material3.TabRow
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import io.openbit.ChatStyle
import io.openbit.MainUiState
import io.openbit.net.NostrMeshProtocol
import io.openbit.net.Socks5HttpClient
import io.openbit.net.TorMode
import io.openbit.net.TorState
import io.openbit.net.TransportBackend
import io.openbit.net.TransportClient
import io.openbit.ui.theme.OpenBitColors

@Composable
fun AboutSettingsSheet(
  state: MainUiState,
  initialTab: Int = 1,
  onDismiss: () -> Unit,
  onSaveTransport: (
    relayUrl: String,
    torMode: TorMode,
    proxyUrl: String,
    backend: TransportBackend,
    nostrRelays: List<String>,
  ) -> Unit,
  onSetChatStyle: (ChatStyle) -> Unit,
  onSetDefaultTtl: (Int?) -> Unit,
  onSetAutoRekeyEvery: (Int) -> Unit,
  onToggleAllowLegacyV2: (Boolean) -> Unit,
  onToggleShowInvalid: (Boolean) -> Unit,
  onToggleAllowUnverifiedPay: (Boolean) -> Unit,
  onPanicLock: () -> Unit,
  onNukeAll: () -> Unit,
) {
  var selectedTab by remember(initialTab) { mutableIntStateOf(initialTab.coerceIn(0, 1)) }
  var showNukeConfirm by remember { mutableStateOf(false) }
  var networkStatusMsg by remember { mutableStateOf<Pair<String, Boolean>?>(null) }

  var backendDraft by remember(state.transportSettings) {
    mutableStateOf(state.transportSettings.effectiveBackend)
  }
  var relayDraft by remember(state.transportSettings) {
    mutableStateOf(state.transportSettings.relayUrl)
  }
  var nostrRelaysDraft by remember(state.transportSettings) {
    mutableStateOf(state.transportSettings.nostrRelays.joinToString("\n"))
  }
  var torEnabledDraft by remember(state.transportSettings) {
    mutableStateOf(state.transportSettings.torEnabled)
  }
  var externalProxyDraft by remember(state.transportSettings) {
    mutableStateOf(state.transportSettings.torMode == TorMode.EXTERNAL_PROXY)
  }
  var proxyDraft by remember(state.transportSettings) {
    mutableStateOf(state.transportSettings.proxyUrl)
  }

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
        horizontalArrangement = Arrangement.End,
      ) {
        IconButton(onClick = onDismiss) {
          Icon(Icons.Filled.Close, contentDescription = "Close", tint = OpenBitColors.Green)
        }
      }

      Column(
        modifier = Modifier.fillMaxWidth(),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(4.dp),
      ) {
        OpenBitLogoMark(
          size = 48.dp,
          onTripleTap = {
            onDismiss()
            onPanicLock()
          },
        )
        Text(
          text = "openbit",
          color = OpenBitColors.Green,
          fontFamily = FontFamily.Monospace,
          fontWeight = FontWeight.Bold,
          fontSize = 24.sp,
        )
        Text(
          text = "Zero-server E2EE chat & Bitcoin ledger",
          color = OpenBitColors.TextMuted,
          fontSize = 12.5.sp,
        )
        Text(
          text = "v2.0.0 · Triple-tap logo to lock",
          color = OpenBitColors.TextMuted.copy(alpha = 0.7f),
          fontFamily = FontFamily.Monospace,
          fontSize = 11.sp,
        )
      }

      Spacer(modifier = Modifier.height(10.dp))

      TabRow(
        selectedTabIndex = selectedTab,
        containerColor = OpenBitColors.Bg,
        contentColor = OpenBitColors.Green,
      ) {
        Tab(
          selected = selectedTab == 0,
          onClick = { selectedTab = 0 },
          text = { Text("INFO", fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold) },
        )
        Tab(
          selected = selectedTab == 1,
          onClick = { selectedTab = 1 },
          text = { Text("SETTINGS", fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold) },
        )
      }

      Spacer(modifier = Modifier.height(12.dp))

      if (selectedTab == 0) {
        Column(
          modifier = Modifier
            .weight(1f)
            .verticalScroll(rememberScrollState()),
          verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
          InfoFeatureRow(
            icon = Icons.Filled.Lock,
            tint = OpenBitColors.Green,
            title = "End-to-End Encryption",
            body = "Every block is Argon2id v4 key-derived, AES-256-GCM bucket-padded, and ECDSA P-256 signed.",
          )
          InfoFeatureRow(
            icon = Icons.Filled.Public,
            tint = OpenBitColors.Cyan,
            title = "Multi-Relay Nostr Mesh + Tor",
            body = "Zero central server. Uses ephemeral outer secp256k1 keys, ±300s timestamp jitter, and blinded daily tags over Tor.",
          )
          InfoFeatureRow(
            icon = Icons.Filled.CurrencyBitcoin,
            tint = OpenBitColors.BtcOrange,
            title = "Bitcoin-Only Native Ledger",
            body = "Mainnet bc1q/bc1p addresses, BOLT-11 Lightning invoices, local NWC Keystore vault, and Mempool verification.",
          )
          InfoFeatureRow(
            icon = Icons.Filled.VisibilityOff,
            tint = OpenBitColors.Green,
            title = "No Tracking",
            body = "Zero accounts, zero analytics, zero central database.",
          )

          Text(
            text = "How To Use",
            color = OpenBitColors.Green,
            fontFamily = FontFamily.Monospace,
            fontWeight = FontWeight.Bold,
            fontSize = 13.5.sp,
            modifier = Modifier.padding(top = 6.dp),
          )
          HowToRow(Icons.Filled.QrCode2, "Create a private room in 1 tap and share the QR or 64-hex secret")
          HowToRow(Icons.Filled.AlternateEmail, "Tap your @alias in chat to rotate your ephemeral handle")
          HowToRow(Icons.Filled.CurrencyBitcoin, "Tap ₿ to send/split BTC, publish /wallet, or pair NWC")
          HowToRow(Icons.Filled.Terminal, "Type / for commands (/drop, /poll, /verifytx, /rekey, /lock)")
          HowToRow(Icons.Filled.Lock, "Tap Lock or triple-tap the OpenBit logo to wipe session memory")

          Text(
            text = "Open Source · Privacy First · Bitcoin Only",
            color = OpenBitColors.TextMuted,
            fontFamily = FontFamily.Monospace,
            fontSize = 11.sp,
            textAlign = TextAlign.Center,
            modifier = Modifier
              .fillMaxWidth()
              .padding(vertical = 12.dp),
          )
        }
      } else {
        Column(
          modifier = Modifier
            .weight(1f)
            .verticalScroll(rememberScrollState()),
          verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
          Text(
            text = "CHAT APPEARANCE",
            color = OpenBitColors.TextMuted,
            fontFamily = FontFamily.Monospace,
            fontSize = 11.5.sp,
          )
          Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp),
          ) {
            SelectorChip(
              label = "Bubbles",
              selected = state.transportSettings.chatStyle == ChatStyle.BUBBLES,
              onClick = { onSetChatStyle(ChatStyle.BUBBLES) },
              modifier = Modifier.weight(1f),
            )
            SelectorChip(
              label = "Terminal",
              selected = state.transportSettings.chatStyle == ChatStyle.TERMINAL,
              onClick = { onSetChatStyle(ChatStyle.TERMINAL) },
              modifier = Modifier.weight(1f),
            )
          }

          Text(
            text = "NETWORK & TRANSPORT",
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
              verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
              val torSubtitle = when {
                !torEnabledDraft -> "Off (Direct mode — IP visible)"
                externalProxyDraft -> "External SOCKS5h proxy (e.g. Orbot)"
                else -> when (val ts = state.torState) {
                  is TorState.Ready -> "Built-in Tor active · Kill switch ON"
                  is TorState.Starting -> "Starting built-in Tor (${ts.percent}%)… · Kill switch ON"
                  is TorState.Error -> "Tor error: ${ts.message}"
                  is TorState.Stopped -> "Built-in Tor standby"
                }
              }
              SettingSwitchRow(
                title = "Tor Network",
                subtitle = torSubtitle,
                checked = torEnabledDraft,
                onCheckedChange = { torEnabledDraft = it },
              )
              if (torEnabledDraft) {
                SettingSwitchRow(
                  title = "External SOCKS5h Proxy",
                  subtitle = "Optional override (e.g. Orbot 127.0.0.1:9050)",
                  checked = externalProxyDraft,
                  onCheckedChange = { externalProxyDraft = it },
                )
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

              Text(
                text = "Sync Backend",
                color = OpenBitColors.TextPrimary,
                fontWeight = FontWeight.SemiBold,
                fontSize = 13.5.sp,
              )
              Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
              ) {
                SelectorChip(
                  label = "Nostr Mesh",
                  selected = backendDraft == TransportBackend.NOSTR_MESH && relayDraft.isBlank(),
                  onClick = {
                    backendDraft = TransportBackend.NOSTR_MESH
                    relayDraft = ""
                  },
                  modifier = Modifier.weight(1f),
                )
                SelectorChip(
                  label = "Custom Relay",
                  selected = backendDraft == TransportBackend.RELAY || relayDraft.isNotBlank(),
                  onClick = { backendDraft = TransportBackend.RELAY },
                  modifier = Modifier.weight(1f),
                )
              }

              if (backendDraft == TransportBackend.RELAY || relayDraft.isNotBlank()) {
                OutlinedTextField(
                  value = relayDraft,
                  onValueChange = { relayDraft = it },
                  label = { Text("Server / Relay URL (https:// or .onion)") },
                  placeholder = { Text("https://relay.example or http://xxxx.onion:8787") },
                  singleLine = true,
                  modifier = Modifier.fillMaxWidth(),
                )
              } else {
                OutlinedTextField(
                  value = nostrRelaysDraft,
                  onValueChange = { nostrRelaysDraft = it },
                  label = { Text("Nostr Relay Pool (1 URL per line)") },
                  minLines = 3,
                  maxLines = 5,
                  modifier = Modifier.fillMaxWidth(),
                )
                Row(
                  modifier = Modifier.fillMaxWidth(),
                  horizontalArrangement = Arrangement.End,
                ) {
                  TextButton(
                    onClick = { nostrRelaysDraft = NostrMeshProtocol.DEFAULT_NOSTR_RELAYS.joinToString("\n") },
                  ) {
                    Text("Reset Defaults", color = OpenBitColors.TextMuted, fontSize = 11.5.sp)
                  }
                }
              }

              if (networkStatusMsg != null) {
                val (msg, isErr) = networkStatusMsg!!
                Text(
                  text = msg,
                  color = if (isErr) OpenBitColors.Alert else OpenBitColors.Green,
                  fontFamily = FontFamily.Monospace,
                  fontSize = 11.5.sp,
                )
              }

              Button(
                colors = ButtonDefaults.buttonColors(
                  containerColor = OpenBitColors.Green,
                  contentColor = OpenBitColors.Bg,
                ),
                onClick = {
                  val nextMode = when {
                    !torEnabledDraft -> TorMode.DIRECT
                    externalProxyDraft -> TorMode.EXTERNAL_PROXY
                    else -> TorMode.BUILTIN
                  }
                  val parsedRelays = nostrRelaysDraft
                    .split(Regex("[\\r\\n,;]+"))
                    .map { it.trim() }
                    .filter { it.isNotEmpty() }
                  val cleanRelay = relayDraft.trim()
                  val nextBackend = if (cleanRelay.isNotEmpty()) {
                    TransportBackend.RELAY
                  } else {
                    TransportBackend.NOSTR_MESH
                  }
                  val hasProxy = nextMode != TorMode.DIRECT
                  try {
                    if (nextMode == TorMode.EXTERNAL_PROXY) {
                      Socks5HttpClient.parseProxyUrl(proxyDraft)
                    }
                    if (nextBackend == TransportBackend.NOSTR_MESH) {
                      NostrMeshProtocol.normalizeRelayPool(
                        parsedRelays.ifEmpty { NostrMeshProtocol.DEFAULT_NOSTR_RELAYS },
                        hasProxy,
                      )
                    }
                    TransportClient.validateRelayUrl(cleanRelay, hasProxy)
                    networkStatusMsg = "✓ Network settings saved" to false
                    onSaveTransport(cleanRelay, nextMode, proxyDraft, nextBackend, parsedRelays)
                  } catch (e: Exception) {
                    networkStatusMsg = (e.message ?: "Invalid network settings") to true
                  }
                },
                modifier = Modifier.fillMaxWidth(),
              ) {
                Text("Save Network Settings", fontWeight = FontWeight.Bold)
              }
            }
          }

          Text(
            text = "PRIVACY & SECURITY",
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
              Text("Default Burn Timer (/ttl)", color = OpenBitColors.TextPrimary, fontSize = 13.5.sp)
              Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                listOf(null to "Off", 60 to "60s", 300 to "5m", 3600 to "1h").forEach { (sec, lbl) ->
                  SelectorChip(
                    label = lbl,
                    selected = state.defaultTtlSeconds == sec,
                    onClick = { onSetDefaultTtl(sec) },
                    modifier = Modifier.weight(1f),
                  )
                }
              }

              Text("Auto-Rekey Interval", color = OpenBitColors.TextPrimary, fontSize = 13.5.sp)
              Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                listOf(20 to "20 msgs", 50 to "50 msgs", 0 to "Off").forEach { (cnt, lbl) ->
                  SelectorChip(
                    label = lbl,
                    selected = state.autoRekeyEvery == cnt,
                    onClick = { onSetAutoRekeyEvery(cnt) },
                    modifier = Modifier.weight(1f),
                  )
                }
              }

              SettingSwitchRow(
                title = "Show Invalid / Forged Blocks",
                subtitle = "Hidden by default unless diagnosing tampering",
                checked = state.transportSettings.showInvalid,
                onCheckedChange = onToggleShowInvalid,
              )
              SettingSwitchRow(
                title = "Allow Legacy V2 Envelopes",
                subtitle = "Off by default; applies only to legacy v2/v3 rooms",
                checked = state.transportSettings.allowLegacyV2,
                onCheckedChange = onToggleAllowLegacyV2,
                activeColor = OpenBitColors.Amber,
              )
              SettingSwitchRow(
                title = "Allow Unverified Peer Pay",
                subtitle = "Unsafe override: skips safety-number verification check",
                checked = state.transportSettings.allowUnverifiedPay,
                onCheckedChange = onToggleAllowUnverifiedPay,
                activeColor = OpenBitColors.Alert,
              )
            }
          }

          OutlinedButton(
            onClick = { showNukeConfirm = true },
            modifier = Modifier.fillMaxWidth(),
          ) {
            Icon(Icons.Filled.DeleteForever, contentDescription = null, tint = OpenBitColors.Alert, modifier = Modifier.size(18.dp))
            Spacer(modifier = Modifier.width(6.dp))
            Text("Wipe Session & Settings (/nuke)", color = OpenBitColors.Alert)
          }

          Spacer(modifier = Modifier.height(10.dp))
        }
      }
    }
  }

  if (showNukeConfirm) {
    AlertDialog(
      onDismissRequest = { showNukeConfirm = false },
      containerColor = OpenBitColors.Surface,
      title = { Text("Wipe All Local Data?", color = OpenBitColors.Alert, fontWeight = FontWeight.Bold) },
      text = {
        Text(
          "This wipes all in-memory keys, NWC Keystore vault, Tor cache, and saved preferences.",
          color = OpenBitColors.TextMuted,
          fontSize = 13.sp,
        )
      },
      confirmButton = {
        Button(
          colors = ButtonDefaults.buttonColors(containerColor = OpenBitColors.Alert, contentColor = Color.White),
          onClick = {
            showNukeConfirm = false
            onDismiss()
            onNukeAll()
          },
        ) {
          Text("Wipe Everything")
        }
      },
      dismissButton = {
        TextButton(onClick = { showNukeConfirm = false }) {
          Text("Cancel", color = OpenBitColors.TextMuted)
        }
      },
    )
  }
}

@Composable
private fun InfoFeatureRow(
  icon: ImageVector,
  tint: Color,
  title: String,
  body: String,
) {
  Row(verticalAlignment = Alignment.Top, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
    Icon(icon, contentDescription = null, tint = tint, modifier = Modifier.padding(top = 2.dp).size(20.dp))
    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
      Text(title, color = OpenBitColors.TextPrimary, fontWeight = FontWeight.SemiBold, fontSize = 14.sp)
      Text(body, color = OpenBitColors.TextMuted, fontSize = 12.sp)
    }
  }
}

@Composable
private fun HowToRow(icon: ImageVector, text: String) {
  Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
    Icon(icon, contentDescription = null, tint = OpenBitColors.Green, modifier = Modifier.size(18.dp))
    Text(text, color = OpenBitColors.TextPrimary, fontSize = 12.5.sp)
  }
}

@Composable
private fun SelectorChip(
  label: String,
  selected: Boolean,
  onClick: () -> Unit,
  modifier: Modifier = Modifier,
) {
  Surface(
    color = if (selected) OpenBitColors.Green else OpenBitColors.Elevated,
    shape = RoundedCornerShape(10.dp),
    modifier = modifier.clickable(onClick = onClick),
  ) {
    Text(
      text = label,
      color = if (selected) OpenBitColors.Bg else OpenBitColors.TextPrimary,
      fontFamily = FontFamily.Monospace,
      fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium,
      fontSize = 12.sp,
      textAlign = TextAlign.Center,
      modifier = Modifier.padding(vertical = 10.dp, horizontal = 8.dp),
    )
  }
}

@Composable
private fun SettingSwitchRow(
  title: String,
  subtitle: String,
  checked: Boolean,
  onCheckedChange: (Boolean) -> Unit,
  activeColor: Color = OpenBitColors.Green,
) {
  Row(
    modifier = Modifier.fillMaxWidth(),
    verticalAlignment = Alignment.CenterVertically,
  ) {
    Column(modifier = Modifier.weight(1f)) {
      Text(title, color = OpenBitColors.TextPrimary, fontSize = 13.5.sp, fontWeight = FontWeight.Medium)
      Text(subtitle, color = OpenBitColors.TextMuted, fontSize = 11.5.sp)
    }
    Switch(
      checked = checked,
      onCheckedChange = onCheckedChange,
      colors = SwitchDefaults.colors(
        checkedThumbColor = OpenBitColors.Bg,
        checkedTrackColor = activeColor,
      ),
    )
  }
}
