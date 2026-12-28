package io.openbit.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.AlternateEmail
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.CurrencyBitcoin
import androidx.compose.material.icons.filled.DeleteForever
import androidx.compose.material.icons.filled.Hub
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.QrCode2
import androidx.compose.material.icons.filled.Timer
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
import androidx.compose.ui.draw.clip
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
import io.openbit.net.BleMeshStatus
import io.openbit.net.NostrMeshProtocol
import io.openbit.net.Socks5HttpClient
import io.openbit.net.TorBridgeMode
import io.openbit.net.TorBridgeProtocol
import io.openbit.net.TorMode
import io.openbit.net.TorState
import io.openbit.net.TransportBackend
import io.openbit.net.TransportClient
import io.openbit.ui.theme.OpenBitColors

@Composable
fun AboutSettingsSheet(
  state: MainUiState,
  initialTab: Int = 0,
  onDismiss: () -> Unit,
  onSaveTransport: (
    relayUrl: String,
    torMode: TorMode,
    proxyUrl: String,
    backend: TransportBackend,
    nostrRelays: List<String>,
  ) -> Unit,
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

  val ts = state.transportSettings
  var backendDraft by remember(ts.effectiveBackend) {
    mutableStateOf(ts.effectiveBackend)
  }
  var relayDraft by remember(ts.relayUrl) {
    mutableStateOf(ts.relayUrl)
  }
  var nostrRelaysDraft by remember(ts.nostrRelays) {
    mutableStateOf(ts.nostrRelays.joinToString("\n"))
  }
  var torEnabledDraft by remember(ts.torMode) {
    mutableStateOf(ts.torEnabled)
  }
  var externalProxyDraft by remember(ts.torMode) {
    mutableStateOf(ts.torMode == TorMode.EXTERNAL_PROXY)
  }
  var proxyDraft by remember(ts.proxyUrl) {
    mutableStateOf(ts.proxyUrl)
  }
  var bridgeModeDraft by remember(ts.torBridgeMode) {
    mutableStateOf(ts.torBridgeMode)
  }
  var bridgeLinesDraft by remember(ts.torBridgeLines) {
    mutableStateOf(ts.torBridgeLines.joinToString("\n"))
  }
  var ptPathDraft by remember(ts.torPtPath) {
    mutableStateOf(ts.torPtPath)
  }
  var esploraDraft by remember(ts.esploraMirrors) {
    mutableStateOf(ts.esploraMirrors.joinToString("\n"))
  }
  var electrumDraft by remember(ts.electrumUrl) {
    mutableStateOf(ts.electrumUrl)
  }
  var btcRpcDraft by remember(ts.btcRpcUrl) {
    mutableStateOf(ts.btcRpcUrl)
  }
  var btcVerifyStatusMsg by remember { mutableStateOf<Pair<String, Boolean>?>(null) }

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
      // Compact OpenBit header
      Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
      ) {
        OpenBitLogoMark(
          size = 34.dp,
          onTripleTap = {
            onDismiss()
            onPanicLock()
          },
        )
        Spacer(modifier = Modifier.width(10.dp))
        Column(modifier = Modifier.weight(1f)) {
          Text(
            text = "OpenBit",
            color = OpenBitColors.TextPrimary,
            fontWeight = FontWeight.Bold,
            fontSize = 18.sp,
          )
          Text(
            text = "v2.0 · Triple-tap emblem to lock",
            color = OpenBitColors.TextMuted,
            fontSize = 11.sp,
          )
        }
        IconButton(onClick = onDismiss) {
          Icon(Icons.Filled.Close, contentDescription = "Close", tint = OpenBitColors.TextMuted)
        }
      }

      Spacer(modifier = Modifier.height(10.dp))

      // Segmented pill switcher (OpenBit style)
      Surface(
        color = OpenBitColors.Surface,
        shape = RoundedCornerShape(12.dp),
        modifier = Modifier
          .fillMaxWidth()
          .border(1.dp, OpenBitColors.Border, RoundedCornerShape(12.dp)),
      ) {
        Row(modifier = Modifier.padding(4.dp), horizontalArrangement = Arrangement.spacedBy(4.dp)) {
          SegmentPill(
            label = "Preferences",
            selected = selectedTab == 0,
            onClick = { selectedTab = 0 },
            modifier = Modifier.weight(1f),
          )
          SegmentPill(
            label = "Security Guide",
            selected = selectedTab == 1,
            onClick = { selectedTab = 1 },
            modifier = Modifier.weight(1f),
          )
        }
      }

      Spacer(modifier = Modifier.height(14.dp))

      if (selectedTab == 1) {
        Column(
          modifier = Modifier
            .weight(1f)
            .verticalScroll(rememberScrollState()),
          verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
          GuideCard(
            icon = Icons.Filled.Lock,
            accent = OpenBitColors.Green,
            title = "Cryptography & Ephemeral Keys",
            body = "Rooms derive keys locally with Argon2id + HKDF. Messages are encrypted with AES-256-GCM (fixed-bucket padding) and signed by per-session ECDSA P-256 keys.",
          )
          GuideCard(
            icon = Icons.Filled.Hub,
            accent = OpenBitColors.Cyan,
            title = "Zero-Server Nostr + Tor",
            body = "Events wrap your ciphertext with a fresh one-time outer key, ±300s timestamp jitter, and daily rotated room tags routed over built-in Tor.",
          )
          GuideCard(
            icon = Icons.Filled.CurrencyBitcoin,
            accent = OpenBitColors.BtcOrange,
            title = "Bitcoin & Lightning Settlement",
            body = "Supports mainnet bc1 addresses, BOLT-11 Lightning invoices, split bills, and NWC wallets encrypted in Android Keystore. Verify safety numbers (/verifypeer) before paying peers.",
          )

          Text(
            text = "Quick Actions",
            color = OpenBitColors.TextPrimary,
            fontWeight = FontWeight.SemiBold,
            fontSize = 14.sp,
            modifier = Modifier.padding(top = 4.dp),
          )
          QuickGuideItem(Icons.Filled.QrCode2, "Share a room using Copy Invite or QR from Rooms & Network.")
          QuickGuideItem(Icons.Filled.AlternateEmail, "Tap your @alias in the chat bar to switch your session handle.")
          QuickGuideItem(Icons.Filled.Timer, "Use /drop 30s <msg> for self-destructing burn messages.")
          QuickGuideItem(Icons.Filled.Lock, "Tap Lock or triple-tap the OpenBit emblem to clear keys from RAM.")
        }
      } else {
        Column(
          modifier = Modifier
            .weight(1f)
            .verticalScroll(rememberScrollState()),
          verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
          // 1. Chat Layout with visual mini-previews
          Surface(
            color = OpenBitColors.Surface,
            shape = RoundedCornerShape(16.dp),
            modifier = Modifier
              .fillMaxWidth()
              .border(1.dp, OpenBitColors.Border, RoundedCornerShape(16.dp)),
          ) {
            Column(
              modifier = Modifier.padding(14.dp),
              verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
              Text(
                text = "Chat Display",
                color = OpenBitColors.TextPrimary,
                fontWeight = FontWeight.SemiBold,
                fontSize = 14.5.sp,
              )
              Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
              ) {
                ChatStylePreviewCard(
                  title = "Bubbles",
                  subtitle = "Left/right chat cards",
                  selected = state.transportSettings.chatStyle == ChatStyle.BUBBLES,
                  isTerminalPreview = false,
                  onClick = { onSetChatStyle(ChatStyle.BUBBLES) },
                  modifier = Modifier.weight(1f),
                )
                ChatStylePreviewCard(
                  title = "Terminal",
                  subtitle = "Compact CLI stream",
                  selected = state.transportSettings.chatStyle == ChatStyle.TERMINAL,
                  isTerminalPreview = true,
                  onClick = { onSetChatStyle(ChatStyle.TERMINAL) },
                  modifier = Modifier.weight(1f),
                )
              }
            }
          }

          // 2. Network & Tor
          Surface(
            color = OpenBitColors.Surface,
            shape = RoundedCornerShape(16.dp),
            modifier = Modifier
              .fillMaxWidth()
              .border(1.dp, OpenBitColors.Border, RoundedCornerShape(16.dp)),
          ) {
            Column(
              modifier = Modifier.padding(14.dp),
              verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
              Text(
                text = "Network & Tor",
                color = OpenBitColors.TextPrimary,
                fontWeight = FontWeight.SemiBold,
                fontSize = 14.5.sp,
              )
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
                title = "Built-in Tor Privacy",
                subtitle = torSubtitle,
                checked = torEnabledDraft,
                onCheckedChange = { torEnabledDraft = it },
              )
              if (torEnabledDraft) {
                SettingSwitchRow(
                  title = "Use External Proxy",
                  subtitle = "Optional override (e.g. 127.0.0.1:9050)",
                  checked = externalProxyDraft,
                  onCheckedChange = { externalProxyDraft = it },
                )
                if (externalProxyDraft) {
                  OutlinedTextField(
                    value = proxyDraft,
                    onValueChange = { proxyDraft = it },
                    label = { Text("SOCKS5h proxy address") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                  )
                }
              }

              Text(
                text = "Sync Backend",
                color = OpenBitColors.TextPrimary,
                fontWeight = FontWeight.Medium,
                fontSize = 13.sp,
              )
              Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
              ) {
                SegmentPill(
                  label = "Nostr Mesh",
                  selected = backendDraft == TransportBackend.NOSTR_MESH && relayDraft.isBlank(),
                  onClick = {
                    backendDraft = TransportBackend.NOSTR_MESH
                    relayDraft = ""
                  },
                  modifier = Modifier.weight(1f),
                )
                SegmentPill(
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
                  label = { Text("Relay URL (https:// or .onion)") },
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
                  fontSize = 12.sp,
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
                    networkStatusMsg = "Network settings saved." to false
                    onSaveTransport(cleanRelay, nextMode, proxyDraft, nextBackend, parsedRelays)
                  } catch (e: Exception) {
                    networkStatusMsg = (e.message ?: "Invalid network settings") to true
                  }
                },
                modifier = Modifier.fillMaxWidth(),
              ) {
                Text("Save Network Settings", fontWeight = FontWeight.Bold)
              }

              SettingSwitchRow(
                title = "Offline Bluetooth Mesh",
                subtitle = when (val bs = state.bleStatus) {
                  is BleMeshStatus.Active -> "Active · ${bs.peerCount} peer(s) · ${bs.relayedCount} relayed"
                  is BleMeshStatus.PermissionRequired ->
                    "Needs '${io.openbit.net.BleMeshTransport.requiredPermissionLabel()}' permission"
                  is BleMeshStatus.Unavailable -> bs.reason
                  BleMeshStatus.Disabled -> if (ts.bleMeshEnabled) {
                    "Standby (Bluetooth ON · starts inside room)"
                  } else {
                    "Off · asks permission & Bluetooth only when turned on"
                  }
                },
                checked = ts.bleMeshEnabled,
                onCheckedChange = onToggleBleMesh,
                activeColor = OpenBitColors.Cyan,
              )
              BleMeshFeedbackBanner(
                state = state,
                onOpenAppSettings = onOpenAppSettings,
                onOpenLocationSettings = onOpenLocationSettings,
              )
            }
          }

          // 2b. Tor Bridges & Multi-Node Bitcoin Verification
          Surface(
            color = OpenBitColors.Surface,
            shape = RoundedCornerShape(16.dp),
            modifier = Modifier
              .fillMaxWidth()
              .border(1.dp, OpenBitColors.Border, RoundedCornerShape(16.dp)),
          ) {
            Column(
              modifier = Modifier.padding(14.dp),
              verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
              Text(
                text = "Tor Bridges & Bitcoin Nodes",
                color = OpenBitColors.TextPrimary,
                fontWeight = FontWeight.SemiBold,
                fontSize = 14.5.sp,
              )
              Text("Tor Bridges (Censorship Bypass)", color = OpenBitColors.TextMuted, fontSize = 12.sp)
              Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
              ) {
                listOf(
                  TorBridgeMode.OFF to "Off",
                  TorBridgeMode.OBFS4 to "obfs4",
                  TorBridgeMode.SNOWFLAKE to "Snowflake",
                  TorBridgeMode.CUSTOM to "Custom",
                ).forEach { (mode, label) ->
                  SegmentPill(
                    label = label,
                    selected = bridgeModeDraft == mode,
                    onClick = { bridgeModeDraft = mode },
                    modifier = Modifier.weight(1f),
                  )
                }
              }
              if (bridgeModeDraft != TorBridgeMode.OFF) {
                OutlinedTextField(
                  value = bridgeLinesDraft,
                  onValueChange = { bridgeLinesDraft = it },
                  label = {
                    Text(
                      if (bridgeModeDraft == TorBridgeMode.SNOWFLAKE) {
                        "Bridge lines (leave blank for default Snowflake)"
                      } else {
                        "Bridge lines (1 per line)"
                      },
                    )
                  },
                  minLines = 2,
                  maxLines = 4,
                  modifier = Modifier.fillMaxWidth(),
                )
                if (bridgeModeDraft == TorBridgeMode.OBFS4 || bridgeModeDraft == TorBridgeMode.SNOWFLAKE) {
                  OutlinedTextField(
                    value = ptPathDraft,
                    onValueChange = { ptPathDraft = it },
                    label = { Text("Pluggable Transport binary path (or use Orbot proxy)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                  )
                }
              }

              OutlinedTextField(
                value = esploraDraft,
                onValueChange = { esploraDraft = it },
                label = { Text("Esplora / Mempool Mirrors (1 per line)") },
                minLines = 2,
                maxLines = 4,
                modifier = Modifier.fillMaxWidth(),
              )
              OutlinedTextField(
                value = electrumDraft,
                onValueChange = { electrumDraft = it },
                label = { Text("Optional Electrum Server (ssl://host:50002)") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
              )
              OutlinedTextField(
                value = btcRpcDraft,
                onValueChange = { btcRpcDraft = it },
                label = { Text("Optional Bitcoin Core RPC (https:// or .onion)") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
              )
              if (btcVerifyStatusMsg != null) {
                val (msg, isErr) = btcVerifyStatusMsg!!
                Text(
                  text = msg,
                  color = if (isErr) OpenBitColors.Alert else OpenBitColors.Green,
                  fontSize = 12.sp,
                )
              }
              OutlinedButton(
                onClick = {
                  val lines = bridgeLinesDraft.split(Regex("[\\r\\n]+")).map { it.trim() }.filter { it.isNotEmpty() }
                  val mirrors = esploraDraft.split(Regex("[\\r\\n,;]+")).map { it.trim() }.filter { it.isNotEmpty() }
                  try {
                    val hasProxy = ts.torMode != TorMode.DIRECT
                    val cfg = io.openbit.net.TorBridgeConfig(bridgeModeDraft, lines, ptPathDraft.trim())
                    TorBridgeProtocol.buildTorrcContent(
                      cfg,
                      requirePtBinary = ts.torMode == TorMode.BUILTIN,
                    )
                    mirrors.forEach {
                      if (!it.lowercase().contains(".onion") || hasProxy) {
                        TransportClient.validateEsploraUrl(it, hasProxy)
                      }
                    }
                    if (electrumDraft.trim().isNotEmpty()) TransportClient.parseElectrumUrl(electrumDraft)
                    if (btcRpcDraft.trim().isNotEmpty()) TransportClient.validateRelayUrl(btcRpcDraft, hasProxy)
                    btcVerifyStatusMsg = "Bridge & Bitcoin node settings saved." to false
                    onSaveBridgeAndBitcoin(
                      bridgeModeDraft,
                      lines,
                      ptPathDraft.trim(),
                      mirrors.ifEmpty { TransportClient.DEFAULT_ESPLORA_MIRRORS },
                      electrumDraft.trim(),
                      btcRpcDraft.trim(),
                    )
                  } catch (e: Exception) {
                    btcVerifyStatusMsg = (e.message ?: "Invalid bridge or Bitcoin node settings") to true
                  }
                },
                modifier = Modifier.fillMaxWidth(),
              ) {
                Text("Save Bridges & Node Settings", color = OpenBitColors.Green, fontWeight = FontWeight.SemiBold)
              }
            }
          }

          // 3. Ledger & Security
          Surface(
            color = OpenBitColors.Surface,
            shape = RoundedCornerShape(16.dp),
            modifier = Modifier
              .fillMaxWidth()
              .border(1.dp, OpenBitColors.Border, RoundedCornerShape(16.dp)),
          ) {
            Column(
              modifier = Modifier.padding(14.dp),
              verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
              Text(
                text = "Ledger & Security",
                color = OpenBitColors.TextPrimary,
                fontWeight = FontWeight.SemiBold,
                fontSize = 14.5.sp,
              )
              Text("Default Burn Timer (/ttl)", color = OpenBitColors.TextMuted, fontSize = 12.5.sp)
              Text(
                text = "Photos & voice notes default to 1h unless a shorter /ttl or /drop timer is set.",
                color = OpenBitColors.TextMuted.copy(alpha = 0.8f),
                fontSize = 11.sp,
              )
              Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                listOf(null to "Off", 60 to "60s", 300 to "5m", 3600 to "1h").forEach { (sec, lbl) ->
                  SegmentPill(
                    label = lbl,
                    selected = state.defaultTtlSeconds == sec,
                    onClick = { onSetDefaultTtl(sec) },
                    modifier = Modifier.weight(1f),
                  )
                }
              }

              Text("Auto-Rekey Interval", color = OpenBitColors.TextMuted, fontSize = 12.5.sp)
              Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                listOf(20 to "20 msgs", 50 to "50 msgs", 0 to "Off").forEach { (cnt, lbl) ->
                  SegmentPill(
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
            Text("Erase Local Data (/nuke)", color = OpenBitColors.Alert)
          }

          Spacer(modifier = Modifier.height(8.dp))
        }
      }
    }
  }

  if (showNukeConfirm) {
    AlertDialog(
      onDismissRequest = { showNukeConfirm = false },
      containerColor = OpenBitColors.Surface,
      title = { Text("Erase All Local Data?", color = OpenBitColors.Alert, fontWeight = FontWeight.Bold) },
      text = {
        Text(
          "This wipes all in-memory keys, your NWC Keystore vault, Tor cache, and saved preferences.",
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
          Text("Erase Everything")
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
private fun ChatStylePreviewCard(
  title: String,
  subtitle: String,
  selected: Boolean,
  isTerminalPreview: Boolean,
  onClick: () -> Unit,
  modifier: Modifier = Modifier,
) {
  val border = if (selected) OpenBitColors.Green else OpenBitColors.Border
  Surface(
    color = if (selected) OpenBitColors.Green.copy(alpha = 0.08f) else OpenBitColors.Elevated,
    shape = RoundedCornerShape(12.dp),
    modifier = modifier
      .border(if (selected) 1.5.dp else 1.dp, border, RoundedCornerShape(12.dp))
      .clickable(onClick = onClick),
  ) {
    Column(
      modifier = Modifier.padding(10.dp),
      verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
      // Visual mini preview
      Box(
        modifier = Modifier
          .fillMaxWidth()
          .clip(RoundedCornerShape(8.dp))
          .background(OpenBitColors.Bg)
          .padding(8.dp),
      ) {
        if (isTerminalPreview) {
          Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(
              text = "@kazo: hey",
              color = OpenBitColors.TextMuted,
              fontFamily = FontFamily.Monospace,
              fontSize = 9.5.sp,
              maxLines = 1,
            )
            Text(
              text = "> @you: 25k sats",
              color = OpenBitColors.Green,
              fontFamily = FontFamily.Monospace,
              fontSize = 9.5.sp,
              maxLines = 1,
            )
          }
        } else {
          Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Surface(
              color = OpenBitColors.Elevated,
              shape = RoundedCornerShape(8.dp, 8.dp, 8.dp, 2.dp),
            ) {
              Text(
                text = "hey",
                color = OpenBitColors.TextPrimary,
                fontSize = 9.5.sp,
                modifier = Modifier.padding(horizontal = 7.dp, vertical = 2.dp),
              )
            }
            Surface(
              color = Color(0xFF163022),
              shape = RoundedCornerShape(8.dp, 8.dp, 2.dp, 8.dp),
              modifier = Modifier.align(Alignment.End),
            ) {
              Text(
                text = "25k sats",
                color = OpenBitColors.Green,
                fontSize = 9.5.sp,
                modifier = Modifier.padding(horizontal = 7.dp, vertical = 2.dp),
              )
            }
          }
        }
      }
      Text(
        text = title,
        color = if (selected) OpenBitColors.Green else OpenBitColors.TextPrimary,
        fontWeight = FontWeight.SemiBold,
        fontSize = 13.sp,
      )
      Text(
        text = subtitle,
        color = OpenBitColors.TextMuted,
        fontSize = 11.sp,
      )
    }
  }
}

@Composable
private fun GuideCard(
  icon: ImageVector,
  accent: Color,
  title: String,
  body: String,
) {
  Surface(
    color = OpenBitColors.Surface,
    shape = RoundedCornerShape(14.dp),
    modifier = Modifier
      .fillMaxWidth()
      .border(1.dp, OpenBitColors.Border, RoundedCornerShape(14.dp)),
  ) {
    Row(modifier = Modifier.padding(14.dp), verticalAlignment = Alignment.Top) {
      Box(
        modifier = Modifier
          .size(34.dp)
          .clip(RoundedCornerShape(9.dp))
          .background(accent.copy(alpha = 0.14f)),
        contentAlignment = Alignment.Center,
      ) {
        Icon(icon, contentDescription = null, tint = accent, modifier = Modifier.size(18.dp))
      }
      Spacer(modifier = Modifier.width(12.dp))
      Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
        Text(title, color = OpenBitColors.TextPrimary, fontWeight = FontWeight.SemiBold, fontSize = 14.sp)
        Text(body, color = OpenBitColors.TextMuted, fontSize = 12.sp, lineHeight = 17.sp)
      }
    }
  }
}

@Composable
private fun QuickGuideItem(icon: ImageVector, text: String) {
  Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
    Icon(icon, contentDescription = null, tint = OpenBitColors.Green, modifier = Modifier.size(17.dp))
    Text(text, color = OpenBitColors.TextPrimary, fontSize = 12.5.sp)
  }
}

@Composable
private fun SegmentPill(
  label: String,
  selected: Boolean,
  onClick: () -> Unit,
  modifier: Modifier = Modifier,
) {
  Surface(
    color = if (selected) OpenBitColors.Green else OpenBitColors.Elevated,
    shape = RoundedCornerShape(9.dp),
    modifier = modifier.clickable(onClick = onClick),
  ) {
    Text(
      text = label,
      color = if (selected) OpenBitColors.Bg else OpenBitColors.TextPrimary,
      fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium,
      fontSize = 12.sp,
      textAlign = TextAlign.Center,
      modifier = Modifier.padding(vertical = 9.dp, horizontal = 8.dp),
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
