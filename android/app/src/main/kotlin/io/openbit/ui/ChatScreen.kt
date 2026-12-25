package io.openbit.ui

import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.Intent
import android.graphics.Bitmap
import android.net.Uri
import android.view.WindowManager
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.Send
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.CurrencyBitcoin
import androidx.compose.material.icons.filled.Hub
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.QrCode2
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Tab
import androidx.compose.material3.TabRow
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.google.zxing.BarcodeFormat
import com.google.zxing.qrcode.QRCodeWriter
import io.openbit.ChatStyle
import io.openbit.MainUiState
import io.openbit.btc.AmountParseResult
import io.openbit.btc.BtcAddressResult
import io.openbit.btc.BtcEngine
import io.openbit.btc.HIGH_VALUE_THRESHOLD_SATS
import io.openbit.btc.LightningResult
import io.openbit.btc.SettlementState
import io.openbit.net.TorBridgeMode
import io.openbit.net.TorMode
import io.openbit.net.TorState
import io.openbit.net.TransportBackend
import io.openbit.state.ChainEngine
import io.openbit.state.DecodedBlock
import io.openbit.state.FoldedChainState
import io.openbit.ui.theme.OpenBitColors
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonPrimitive
import java.util.Locale

@Composable
fun ChatScreen(
  state: MainUiState,
  onSubmitInput: (String) -> Unit,
  onSendEnvelope: (kind: String, text: String, meta: JsonObject?, ttl: Int?) -> Unit,
  onSendWallet: (String) -> Unit,
  onOpenPaySheet: (String?) -> Unit,
  onVerifyTx: (height: Int?, txid: String) -> Unit,
  onSettle: (height: Int?) -> Unit,
  onConnectNwc: (String) -> Unit,
  onRefreshNwcBalance: () -> Unit,
  onDisconnectNwc: () -> Unit,
  onPayWithNwc: (DecodedBlock) -> Unit,
  onVerifyChain: () -> Unit,
  onVerifyPeer: (String) -> Unit = {},
  onSetTorMode: (TorMode) -> Unit = {},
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
  onNewPrivateRoom: () -> Unit = {},
  onJoinRoom: (roomInput: String, pin: String, nick: String) -> Unit = { _, _, _ -> },
  onSaveTransport: (
    relayUrl: String,
    torMode: TorMode,
    proxyUrl: String,
    backend: TransportBackend,
    nostrRelays: List<String>,
  ) -> Unit = { _, _, _, _, _ -> },
  onSetChatStyle: (ChatStyle) -> Unit = {},
  onSetDefaultTtl: (Int?) -> Unit = {},
  onSetAutoRekeyEvery: (Int) -> Unit = {},
  onToggleAllowLegacyV2: (Boolean) -> Unit = {},
  onToggleShowInvalid: (Boolean) -> Unit = {},
  onToggleAllowUnverifiedPay: (Boolean) -> Unit = {},
  onRotateNick: (String) -> Unit = {},
  onRekey: () -> Unit,
  onPanicLock: () -> Unit,
  onNukeAll: () -> Unit = {},
  onDismissNotice: () -> Unit,
) {
  val context = LocalContext.current
  val activity = context as? Activity

  // Enforce FLAG_SECURE on Chat / Wallet UI (never clear on dispose so screen stays protected after /lock).
  DisposableEffect(activity) {
    activity?.window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
    onDispose {}
  }

  var composerText by remember { mutableStateOf("") }
  var qrUri by remember { mutableStateOf<String?>(null) }
  var verifyTxBlockHeight by remember { mutableStateOf<Long?>(null) }
  var confirmNwcBlock by remember { mutableStateOf<DecodedBlock?>(null) }
  var verifyPeerPrompt by remember { mutableStateOf<Pair<String, String>?>(null) }
  var confirmDisableTor by remember { mutableStateOf(false) }
  var showRoomsSheet by remember { mutableStateOf(false) }
  var showAboutSettings by remember { mutableStateOf(false) }
  var showNickDialog by remember { mutableStateOf(false) }
  val listState = rememberLazyListState()

  val visibleBlocks = state.folded.visibleBlocks
  val hasHiddenInvalidBanner = !state.transportSettings.showInvalid && state.folded.hiddenInvalidCount > 0
  LaunchedEffect(visibleBlocks.size, hasHiddenInvalidBanner) {
    if (visibleBlocks.isNotEmpty()) {
      val lastIdx = (visibleBlocks.size - 1) + (if (hasHiddenInvalidBanner) 1 else 0)
      listState.animateScrollToItem(lastIdx)
    }
  }

  val slashMatches = remember(composerText) {
    if (!composerText.startsWith("/")) emptyList()
    else {
      val head = composerText.split(" ").firstOrNull().orEmpty().lowercase(Locale.US)
      if (composerText.contains(" ")) {
        BtcEngine.SLASH_COMMANDS.filter { it.name == head }
      } else {
        BtcEngine.SLASH_COMMANDS.filter { it.name.startsWith(head) }
      }
    }
  }

  Column(
    modifier = Modifier
      .fillMaxSize()
      .background(OpenBitColors.Bg)
      .safeDrawingPadding()
      .imePadding(),
  ) {
    // Top Header
    Surface(color = OpenBitColors.Surface) {
      Row(
        modifier = Modifier
          .fillMaxWidth()
          .padding(horizontal = 12.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
      ) {
        Column(modifier = Modifier.weight(1f)) {
          Row(verticalAlignment = Alignment.CenterVertically) {
            OpenBitLogoMark(size = 20.dp, onTripleTap = onPanicLock)
            Spacer(modifier = Modifier.width(6.dp))
            Text(
              text = state.roomLabel.ifEmpty { "channel" },
              color = OpenBitColors.TextPrimary,
              fontWeight = FontWeight.Bold,
              fontSize = 15.5.sp,
              maxLines = 1,
              overflow = TextOverflow.Ellipsis,
              modifier = Modifier
                .weight(1f, fill = false)
                .clickable { showRoomsSheet = true },
            )
            Spacer(modifier = Modifier.width(6.dp))
            Surface(color = OpenBitColors.Elevated, shape = RoundedCornerShape(6.dp)) {
              Text(
                text = "e${state.epoch}",
                color = OpenBitColors.Green,
                fontFamily = FontFamily.Monospace,
                fontSize = 10.5.sp,
                maxLines = 1,
                softWrap = false,
                modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
              )
            }
            Spacer(modifier = Modifier.width(6.dp))
            TorStatusPill(
              torMode = state.transportSettings.torMode,
              torState = state.torState,
              onClick = {
                if (state.transportSettings.torMode == TorMode.DIRECT) {
                  onSetTorMode(TorMode.BUILTIN)
                } else {
                  confirmDisableTor = true
                }
              },
            )
          }
          Text(
            text = "@${state.alias} #${state.pubFp.take(4)} · ${state.modeLabel} · fp ${state.fingerprint.take(8)}…",
            color = OpenBitColors.TextMuted,
            fontFamily = FontFamily.Monospace,
            fontSize = 11.sp,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.clickable { showNickDialog = true },
          )
        }

        IconButton(onClick = { onOpenPaySheet("send") }, modifier = Modifier.size(38.dp)) {
          Icon(Icons.Filled.CurrencyBitcoin, contentDescription = "Bitcoin Pay", tint = OpenBitColors.BtcOrange, modifier = Modifier.size(20.dp))
        }
        IconButton(onClick = { showRoomsSheet = true }, modifier = Modifier.size(38.dp)) {
          Icon(Icons.Filled.Hub, contentDescription = "Rooms & Invite", tint = OpenBitColors.Cyan, modifier = Modifier.size(20.dp))
        }
        IconButton(onClick = onVerifyChain, modifier = Modifier.size(38.dp)) {
          Icon(Icons.Filled.VerifiedUser, contentDescription = "Verify Mesh", tint = OpenBitColors.Green, modifier = Modifier.size(20.dp))
        }
        IconButton(onClick = { showAboutSettings = true }, modifier = Modifier.size(38.dp)) {
          Icon(Icons.Filled.Settings, contentDescription = "Preferences & Info", tint = OpenBitColors.TextMuted, modifier = Modifier.size(20.dp))
        }
        IconButton(onClick = onPanicLock, modifier = Modifier.size(38.dp)) {
          Icon(Icons.Filled.Lock, contentDescription = "Panic Lock", tint = OpenBitColors.Alert, modifier = Modifier.size(20.dp))
        }
      }
    }

    HorizontalDivider(color = OpenBitColors.Border)

    // Notice Banner
    val notice = state.notice
    if (notice != null) {
      Surface(
        color = if (notice.isError) OpenBitColors.Alert.copy(alpha = 0.16f) else OpenBitColors.Elevated,
        modifier = Modifier.fillMaxWidth(),
      ) {
        Row(
          modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
          verticalAlignment = Alignment.CenterVertically,
        ) {
          Text(
            text = notice.text,
            color = if (notice.isError) OpenBitColors.Alert else OpenBitColors.Green,
            fontSize = 12.sp,
            fontFamily = FontFamily.Monospace,
            modifier = Modifier.weight(1f),
          )
          IconButton(onClick = onDismissNotice, modifier = Modifier.size(24.dp)) {
            Icon(Icons.Filled.Close, contentDescription = "Dismiss", tint = OpenBitColors.TextMuted, modifier = Modifier.size(16.dp))
          }
        }
      }
    }

    // Encrypted Block Stream
    val isTerminalMode = state.transportSettings.chatStyle == ChatStyle.TERMINAL
    LazyColumn(
      state = listState,
      modifier = Modifier
        .weight(1f)
        .fillMaxWidth(),
      contentPadding = if (isTerminalMode) {
        PaddingValues(horizontal = 10.dp, vertical = 8.dp)
      } else {
        PaddingValues(horizontal = 12.dp, vertical = 10.dp)
      },
      verticalArrangement = Arrangement.spacedBy(if (isTerminalMode) 4.dp else 8.dp),
    ) {
      if (!state.transportSettings.showInvalid && state.folded.hiddenInvalidCount > 0) {
        item(key = "__hidden_invalid__") {
          if (isTerminalMode) {
            Text(
              text = "[${state.folded.hiddenInvalidCount} unauthenticated blocks hidden]",
              color = OpenBitColors.TextMuted,
              fontFamily = FontFamily.Monospace,
              fontSize = 11.5.sp,
              modifier = Modifier.padding(horizontal = 4.dp, vertical = 4.dp),
            )
          } else {
            Surface(
              color = OpenBitColors.Surface,
              shape = RoundedCornerShape(10.dp),
              modifier = Modifier.fillMaxWidth(),
            ) {
              Text(
                text = "[${state.folded.hiddenInvalidCount} unauthenticated blocks hidden]",
                color = OpenBitColors.TextMuted,
                fontFamily = FontFamily.Monospace,
                fontSize = 11.5.sp,
                modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
              )
            }
          }
        }
      }

      if (visibleBlocks.isEmpty()) {
        item {
          if (isTerminalMode) {
            Text(
              text = "> encrypted ledger ready — type a message or / for commands (/drop, /poll, /wallet, /rekey, /lock)",
              color = OpenBitColors.Green,
              fontFamily = FontFamily.Monospace,
              fontSize = 12.sp,
              lineHeight = 17.sp,
              modifier = Modifier.padding(horizontal = 4.dp, vertical = 6.dp),
            )
          } else {
            Surface(
              color = OpenBitColors.Surface,
              shape = RoundedCornerShape(16.dp),
              modifier = Modifier
                .fillMaxWidth()
                .border(1.dp, OpenBitColors.Border, RoundedCornerShape(16.dp)),
            ) {
              Column(modifier = Modifier.padding(16.dp)) {
                Text("Encrypted Ledger Ready", color = OpenBitColors.Green, fontWeight = FontWeight.Bold)
                Spacer(modifier = Modifier.height(4.dp))
                Text(
                  text = "Type a message, tap ₿ for Bitcoin /pay, or type / for encrypted commands (/drop, /poll, /wallet, /rekey, /lock).",
                  color = OpenBitColors.TextMuted,
                  fontSize = 12.5.sp,
                )
              }
            }
          }
        }
      }

      items(visibleBlocks, key = { it.id }) { block ->
        BlockCard(
          block = block,
          state = state.folded,
          chatStyle = state.transportSettings.chatStyle,
          btcUsd = state.btcUsd,
          myPubFp = state.pubFp,
          nwcConnected = state.nwc.connected,
          nwcPayingHeight = state.nwc.payingBlockHeight,
          onOpenWallet = { uri ->
            try {
              context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(uri)))
            } catch (_: ActivityNotFoundException) {
              qrUri = uri
            }
          },
          onPayNwc = { targetBlock ->
            val sats = ChainEngine.getBlockExpectedSats(state.folded, targetBlock) ?: 0L
            if (sats >= HIGH_VALUE_THRESHOLD_SATS) {
              confirmNwcBlock = targetBlock
            } else {
              onPayWithNwc(targetBlock)
            }
          },
          onShowQr = { uri -> qrUri = uri },
          onVerifyPeerClick = { pubFp, aliasName -> verifyPeerPrompt = pubFp to aliasName },
          onVerifyTxClick = { height -> verifyTxBlockHeight = height },
          onSettleLightning = { height -> onSettle(height.toInt()) },
          onVote = { pollHeight, optIdx ->
            onSendEnvelope(
              "vote",
              optIdx.toString(),
              buildJsonObject {
                put("target", JsonPrimitive(pollHeight))
                put("option", JsonPrimitive(optIdx))
              },
              null,
            )
          },
          onRsvp = { eventHeight, choice ->
            onSendEnvelope(
              "rsvp",
              choice,
              buildJsonObject {
                put("target", JsonPrimitive(eventHeight))
                put("status", JsonPrimitive(choice))
              },
              null,
            )
          },
          onAckPanic = { panicHeight ->
            onSendEnvelope(
              "ack",
              "ack",
              buildJsonObject { put("target", JsonPrimitive(panicHeight)) },
              null,
            )
          },
        )
      }
    }

    // Slash Command Popup
    if (slashMatches.isNotEmpty()) {
      Surface(
        color = OpenBitColors.Elevated,
        shape = RoundedCornerShape(topStart = 12.dp, topEnd = 12.dp),
        modifier = Modifier
          .fillMaxWidth()
          .heightIn(max = 190.dp)
          .border(1.dp, OpenBitColors.Border, RoundedCornerShape(topStart = 12.dp, topEnd = 12.dp)),
      ) {
        Column(modifier = Modifier.verticalScroll(rememberScrollState())) {
          for (spec in slashMatches.take(6)) {
            Row(
              modifier = Modifier
                .fillMaxWidth()
                .clickable {
                  composerText = if (spec.args.isEmpty()) spec.name else "${spec.name} "
                }
                .padding(horizontal = 14.dp, vertical = 9.dp),
              verticalAlignment = Alignment.CenterVertically,
            ) {
              Text(
                text = spec.name,
                color = OpenBitColors.Green,
                fontFamily = FontFamily.Monospace,
                fontWeight = FontWeight.Bold,
                fontSize = 13.sp,
              )
              if (spec.args.isNotEmpty()) {
                Spacer(modifier = Modifier.width(6.dp))
                Text(
                  text = spec.args,
                  color = OpenBitColors.TextMuted,
                  fontFamily = FontFamily.Monospace,
                  fontSize = 11.5.sp,
                )
              }
              Spacer(modifier = Modifier.weight(1f))
              Text(
                text = spec.hint,
                color = OpenBitColors.TextMuted,
                fontSize = 11.sp,
                maxLines = 1,
              )
            }
            HorizontalDivider(color = OpenBitColors.Border.copy(alpha = 0.5f))
          }
        }
      }
    }

    // Composer Row
    Surface(color = OpenBitColors.Surface) {
      Row(
        modifier = Modifier
          .fillMaxWidth()
          .padding(horizontal = 10.dp, vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
      ) {
        val composerShape = if (isTerminalMode) RoundedCornerShape(8.dp) else RoundedCornerShape(24.dp)
        val sendShape = if (isTerminalMode) RoundedCornerShape(8.dp) else CircleShape
        OutlinedTextField(
          value = composerText,
          onValueChange = { composerText = it },
          placeholder = {
            Text(
              text = if (isTerminalMode) "> command or message…" else "Message or /command…",
              fontFamily = if (isTerminalMode) FontFamily.Monospace else FontFamily.Default,
              fontSize = 13.5.sp,
            )
          },
          textStyle = if (isTerminalMode) {
            TextStyle(
              color = OpenBitColors.TextPrimary,
              fontFamily = FontFamily.Monospace,
              fontSize = 13.5.sp,
            )
          } else {
            TextStyle(
              color = OpenBitColors.TextPrimary,
              fontSize = 14.sp,
            )
          },
          singleLine = true,
          shape = composerShape,
          modifier = Modifier.weight(1f),
        )
        Spacer(modifier = Modifier.width(8.dp))
        Box(
          modifier = Modifier
            .size(46.dp)
            .clip(sendShape)
            .background(if (composerText.isNotBlank() && !state.sending) OpenBitColors.Green else OpenBitColors.Elevated)
            .clickable(enabled = composerText.isNotBlank() && !state.sending) {
              val text = composerText
              composerText = ""
              onSubmitInput(text)
            },
          contentAlignment = Alignment.Center,
        ) {
          Icon(
            imageVector = Icons.AutoMirrored.Filled.Send,
            contentDescription = "Send",
            tint = if (composerText.isNotBlank()) OpenBitColors.Bg else OpenBitColors.TextMuted,
            modifier = Modifier.size(20.dp),
          )
        }
      }
    }
  }

  // BTC Pay / Split / Wallet Modal
  val payTab = state.paySheetInitialTab
  if (payTab != null) {
    PaySheetDialog(
      initialTab = payTab,
      state = state,
      onDismiss = { onOpenPaySheet(null) },
      onSendEnvelope = onSendEnvelope,
      onSendWallet = onSendWallet,
      onConnectNwc = onConnectNwc,
      onRefreshNwcBalance = onRefreshNwcBalance,
      onDisconnectNwc = onDisconnectNwc,
    )
  }

  // High-value NWC confirmation dialog
  val highValBlock = confirmNwcBlock
  if (highValBlock != null) {
    val highSats = ChainEngine.getBlockExpectedSats(state.folded, highValBlock) ?: 0L
    AlertDialog(
      onDismissRequest = { confirmNwcBlock = null },
      containerColor = OpenBitColors.Surface,
      title = { Text("Confirm NWC Lightning Payment", color = OpenBitColors.Amber, fontWeight = FontWeight.Bold) },
      text = {
        Text(
          "Pay ${BtcEngine.formatSats(highSats)} (${BtcEngine.formatBtc(highSats)}) immediately via your paired NWC wallet?",
          color = OpenBitColors.TextPrimary,
          fontSize = 13.sp,
        )
      },
      confirmButton = {
        Button(
          colors = ButtonDefaults.buttonColors(containerColor = OpenBitColors.Green, contentColor = OpenBitColors.Bg),
          onClick = {
            confirmNwcBlock = null
            onPayWithNwc(highValBlock)
          },
        ) {
          Text("Pay Now (NWC)")
        }
      },
      dismissButton = {
        TextButton(onClick = { confirmNwcBlock = null }) {
          Text("Cancel", color = OpenBitColors.TextMuted)
        }
      },
    )
  }

  // QR Code Dialog
  val activeQr = qrUri
  if (activeQr != null) {
    QrCodeDialog(uri = activeQr, onDismiss = { qrUri = null })
  }

  // Verify TxID Dialog
  val targetHeight = verifyTxBlockHeight
  if (targetHeight != null) {
    var txInput by remember { mutableStateOf("") }
    AlertDialog(
      onDismissRequest = { verifyTxBlockHeight = null },
      containerColor = OpenBitColors.Surface,
      title = { Text("Verify TxID · Block #$targetHeight", color = OpenBitColors.Amber, fontWeight = FontWeight.Bold) },
      text = {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
          Text("Checks multi-source Esplora mirrors / Electrum / Core RPC for exact bc1 output & confirmations.", color = OpenBitColors.TextMuted, fontSize = 12.sp)
          OutlinedTextField(
            value = txInput,
            onValueChange = { txInput = it },
            label = { Text("64-hex Bitcoin TxID") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
          )
        }
      },
      confirmButton = {
        Button(
          enabled = BtcEngine.isValidTxId(txInput),
          colors = ButtonDefaults.buttonColors(containerColor = OpenBitColors.Green, contentColor = OpenBitColors.Bg),
          onClick = {
            val clean = txInput.trim()
            verifyTxBlockHeight = null
            onVerifyTx(targetHeight.toInt(), clean)
          },
        ) {
          Text("Verify")
        }
      },
      dismissButton = {
        TextButton(onClick = { verifyTxBlockHeight = null }) {
          Text("Cancel", color = OpenBitColors.TextMuted)
        }
      },
    )
  }

  val pendingVerifyPeer = verifyPeerPrompt
  if (pendingVerifyPeer != null) {
    val (targetFp, targetAliasName) = pendingVerifyPeer
    val safety = ChainEngine.computePeerSafetyNumber(targetFp)
    AlertDialog(
      onDismissRequest = { verifyPeerPrompt = null },
      containerColor = OpenBitColors.Surface,
      title = {
        Text("Verify @$targetAliasName Key", color = OpenBitColors.TextPrimary, fontWeight = FontWeight.Bold)
      },
      text = {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
          Text(
            "Compare this safety number out-of-band before trusting addresses or payments from this key (session-only for ephemeral keys):",
            color = OpenBitColors.TextMuted,
            fontSize = 12.5.sp,
          )
          Text(
            "Safety: $safety",
            color = OpenBitColors.Amber,
            fontWeight = FontWeight.Bold,
            fontFamily = FontFamily.Monospace,
            fontSize = 16.sp,
          )
          Text(
            "pubFp: $targetFp",
            color = OpenBitColors.TextMuted,
            fontFamily = FontFamily.Monospace,
            fontSize = 10.5.sp,
          )
        }
      },
      confirmButton = {
        Button(
          colors = ButtonDefaults.buttonColors(containerColor = OpenBitColors.Green, contentColor = OpenBitColors.Bg),
          onClick = {
            verifyPeerPrompt = null
            onVerifyPeer(targetFp)
          },
        ) {
          Text("Confirm Verified", fontWeight = FontWeight.Bold)
        }
      },
      dismissButton = {
        TextButton(onClick = { verifyPeerPrompt = null }) {
          Text("Cancel", color = OpenBitColors.TextMuted)
        }
      },
    )
  }

  if (confirmDisableTor) {
    AlertDialog(
      onDismissRequest = { confirmDisableTor = false },
      containerColor = OpenBitColors.Surface,
      title = {
        Text("Turn Off Tor Kill Switch?", color = OpenBitColors.Amber, fontWeight = FontWeight.Bold)
      },
      text = {
        Text(
          "Switching to Direct mode disables built-in Tor and exposes your IP address to the relay and Mempool servers. Continue?",
          color = OpenBitColors.TextPrimary,
          fontSize = 13.sp,
        )
      },
      confirmButton = {
        Button(
          colors = ButtonDefaults.buttonColors(containerColor = OpenBitColors.Amber, contentColor = OpenBitColors.Bg),
          onClick = {
            confirmDisableTor = false
            onSetTorMode(TorMode.DIRECT)
          },
        ) {
          Text("Use Direct Mode", fontWeight = FontWeight.Bold)
        }
      },
      dismissButton = {
        TextButton(onClick = { confirmDisableTor = false }) {
          Text("Keep Tor On", color = OpenBitColors.Green)
        }
      },
    )
  }

  if (showRoomsSheet) {
    RoomsSheet(
      state = state,
      onDismiss = { showRoomsSheet = false },
      onNewPrivateRoom = onNewPrivateRoom,
      onJoinRoom = onJoinRoom,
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
      initialTab = 0,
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

  if (showNickDialog) {
    var nickDraft by remember(state.alias) { mutableStateOf(state.alias) }
    AlertDialog(
      onDismissRequest = { showNickDialog = false },
      containerColor = OpenBitColors.Surface,
      title = { Text("Change Ephemeral Alias", color = OpenBitColors.TextPrimary, fontWeight = FontWeight.Bold) },
      text = {
        OutlinedTextField(
          value = nickDraft,
          onValueChange = { nickDraft = it },
          label = { Text("Display name") },
          singleLine = true,
          modifier = Modifier.fillMaxWidth(),
        )
      },
      confirmButton = {
        Button(
          colors = ButtonDefaults.buttonColors(containerColor = OpenBitColors.Green, contentColor = OpenBitColors.Bg),
          onClick = {
            onRotateNick(nickDraft)
            showNickDialog = false
          },
        ) {
          Text("Save")
        }
      },
      dismissButton = {
        TextButton(onClick = { showNickDialog = false }) {
          Text("Cancel", color = OpenBitColors.TextMuted)
        }
      },
    )
  }
}

@Composable
private fun BlockCard(
  block: DecodedBlock,
  state: FoldedChainState,
  chatStyle: ChatStyle = ChatStyle.BUBBLES,
  btcUsd: Double?,
  myPubFp: String,
  nwcConnected: Boolean,
  nwcPayingHeight: Long?,
  onOpenWallet: (String) -> Unit,
  onPayNwc: (DecodedBlock) -> Unit,
  onShowQr: (String) -> Unit,
  onVerifyPeerClick: (pubFp: String, alias: String) -> Unit,
  onVerifyTxClick: (Long) -> Unit,
  onSettleLightning: (Long) -> Unit,
  onVote: (Long, Int) -> Unit,
  onRsvp: (Long, String) -> Unit,
  onAckPanic: (Long) -> Unit,
) {
  if (chatStyle == ChatStyle.TERMINAL) {
    TerminalBlockRow(
      block = block,
      state = state,
      btcUsd = btcUsd,
      myPubFp = myPubFp,
      nwcConnected = nwcConnected,
      nwcPayingHeight = nwcPayingHeight,
      onOpenWallet = onOpenWallet,
      onPayNwc = onPayNwc,
      onShowQr = onShowQr,
      onVerifyPeerClick = onVerifyPeerClick,
      onVerifyTxClick = onVerifyTxClick,
      onSettleLightning = onSettleLightning,
      onVote = onVote,
      onRsvp = onRsvp,
      onAckPanic = onAckPanic,
    )
  } else {
    BubbleBlockRow(
      block = block,
      state = state,
      btcUsd = btcUsd,
      myPubFp = myPubFp,
      nwcConnected = nwcConnected,
      nwcPayingHeight = nwcPayingHeight,
      onOpenWallet = onOpenWallet,
      onPayNwc = onPayNwc,
      onShowQr = onShowQr,
      onVerifyPeerClick = onVerifyPeerClick,
      onVerifyTxClick = onVerifyTxClick,
      onSettleLightning = onSettleLightning,
      onVote = onVote,
      onRsvp = onRsvp,
      onAckPanic = onAckPanic,
    )
  }
}

@Composable
private fun TerminalBlockRow(
  block: DecodedBlock,
  state: FoldedChainState,
  btcUsd: Double?,
  myPubFp: String,
  nwcConnected: Boolean,
  nwcPayingHeight: Long?,
  onOpenWallet: (String) -> Unit,
  onPayNwc: (DecodedBlock) -> Unit,
  onShowQr: (String) -> Unit,
  onVerifyPeerClick: (pubFp: String, alias: String) -> Unit,
  onVerifyTxClick: (Long) -> Unit,
  onSettleLightning: (Long) -> Unit,
  onVote: (Long, Int) -> Unit,
  onRsvp: (Long, String) -> Unit,
  onAckPanic: (Long) -> Unit,
) {
  val isAlert = block.kind == "panic" || !block.sigValid || block.aliasConflict

  if (block.shredded || block.burnedLocally || block.sealed) {
    val statusText = if (block.shredded || block.burnedLocally) {
      "#${block.height} · 🔥 shredded / burned from memory"
    } else {
      "#${block.height} · 🔒 sealed (other epoch or room)"
    }
    Text(
      text = statusText,
      color = OpenBitColors.TextMuted,
      fontFamily = FontFamily.Monospace,
      fontSize = 11.5.sp,
      modifier = Modifier
        .fillMaxWidth()
        .padding(horizontal = 4.dp, vertical = 2.dp),
    )
    return
  }

  val isSimpleStreamLine = (block.kind == "msg" || block.kind == "drop" || block.kind == "vibe") && !isAlert
  if (isSimpleStreamLine) {
    val authorColor = if (block.mine) OpenBitColors.Green else OpenBitColors.Cyan
    val line = buildAnnotatedString {
      if (block.mine) {
        withStyle(SpanStyle(color = OpenBitColors.Green, fontWeight = FontWeight.Bold)) {
          append("> ")
        }
      }
      withStyle(SpanStyle(color = OpenBitColors.TextMuted, fontSize = 11.sp)) {
        append("#${block.height} ")
      }
      withStyle(SpanStyle(color = authorColor, fontWeight = FontWeight.Bold)) {
        append("@${block.alias}")
      }
      if (!block.pubFp.isNullOrEmpty()) {
        withStyle(SpanStyle(color = OpenBitColors.TextMuted, fontSize = 11.sp)) {
          append("#${block.pubFp.take(4)}")
        }
      }
      if (block.kind != "msg") {
        withStyle(SpanStyle(color = OpenBitColors.Amber, fontWeight = FontWeight.SemiBold)) {
          append(" [${block.kind.uppercase(Locale.US)}]")
        }
      }
      withStyle(SpanStyle(color = OpenBitColors.TextMuted)) {
        append(": ")
      }
      withStyle(SpanStyle(color = OpenBitColors.TextPrimary)) {
        append(block.text)
      }
      val effectiveTtl = block.ttl ?: block.meta?.get("ttl")?.jsonPrimitive?.intOrNull
      if (effectiveTtl != null && effectiveTtl > 0) {
        withStyle(SpanStyle(color = OpenBitColors.Amber, fontSize = 11.sp)) {
          append("  [burn ${effectiveTtl}s]")
        }
      }
    }
    Text(
      text = line,
      fontFamily = FontFamily.Monospace,
      fontSize = 12.5.sp,
      lineHeight = 18.sp,
      modifier = Modifier
        .fillMaxWidth()
        .padding(horizontal = 4.dp, vertical = 2.dp),
    )
    return
  }

  val accentColor = when {
    isAlert -> OpenBitColors.Alert
    block.kind == "pay" || block.kind == "split" -> OpenBitColors.Amber
    block.kind == "wallet" -> OpenBitColors.Green
    else -> OpenBitColors.Cyan
  }
  val bgModifier = if (isAlert) {
    Modifier.background(OpenBitColors.Alert.copy(alpha = 0.08f))
  } else {
    Modifier
  }

  Column(
    modifier = Modifier
      .fillMaxWidth()
      .then(bgModifier)
      .drawBehind {
        drawRect(
          color = accentColor,
          size = Size(2.dp.toPx(), size.height),
        )
      }
      .padding(start = 10.dp, end = 4.dp, top = 4.dp, bottom = 5.dp),
    verticalArrangement = Arrangement.spacedBy(4.dp),
  ) {
    val header = buildAnnotatedString {
      if (block.mine) {
        withStyle(SpanStyle(color = OpenBitColors.Green, fontWeight = FontWeight.Bold)) {
          append("> ")
        }
      }
      withStyle(SpanStyle(color = OpenBitColors.TextMuted, fontSize = 11.sp)) {
        append("#${block.height} ")
      }
      withStyle(SpanStyle(color = if (block.mine) OpenBitColors.Green else OpenBitColors.Cyan, fontWeight = FontWeight.Bold)) {
        append("@${block.alias}")
      }
      if (!block.pubFp.isNullOrEmpty()) {
        withStyle(SpanStyle(color = OpenBitColors.TextMuted, fontSize = 11.sp)) {
          append("#${block.pubFp.take(4)}")
        }
      }
      if (block.kind != "msg") {
        withStyle(SpanStyle(color = accentColor, fontWeight = FontWeight.Bold)) {
          append(" [${block.kind.uppercase(Locale.US)}]")
        }
      }
      if (!block.sigValid) {
        withStyle(SpanStyle(color = OpenBitColors.Alert, fontWeight = FontWeight.Bold)) {
          append(" [FORGED SIG]")
        }
      } else if (block.aliasConflict) {
        withStyle(SpanStyle(color = OpenBitColors.Alert, fontWeight = FontWeight.Bold)) {
          append(" [KEY MISMATCH]")
        }
      }
    }
    Text(
      text = header,
      fontFamily = FontFamily.Monospace,
      fontSize = 11.5.sp,
    )

    BlockBodyContent(
      block = block,
      state = state,
      isTerminal = true,
      btcUsd = btcUsd,
      myPubFp = myPubFp,
      nwcConnected = nwcConnected,
      nwcPayingHeight = nwcPayingHeight,
      onOpenWallet = onOpenWallet,
      onPayNwc = onPayNwc,
      onShowQr = onShowQr,
      onVerifyPeerClick = onVerifyPeerClick,
      onVerifyTxClick = onVerifyTxClick,
      onSettleLightning = onSettleLightning,
      onVote = onVote,
      onRsvp = onRsvp,
      onAckPanic = onAckPanic,
    )
  }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun BubbleBlockRow(
  block: DecodedBlock,
  state: FoldedChainState,
  btcUsd: Double?,
  myPubFp: String,
  nwcConnected: Boolean,
  nwcPayingHeight: Long?,
  onOpenWallet: (String) -> Unit,
  onPayNwc: (DecodedBlock) -> Unit,
  onShowQr: (String) -> Unit,
  onVerifyPeerClick: (pubFp: String, alias: String) -> Unit,
  onVerifyTxClick: (Long) -> Unit,
  onSettleLightning: (Long) -> Unit,
  onVote: (Long, Int) -> Unit,
  onRsvp: (Long, String) -> Unit,
  onAckPanic: (Long) -> Unit,
) {
  if (block.shredded || block.burnedLocally || block.sealed) {
    Box(modifier = Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
      Surface(
        color = OpenBitColors.Surface.copy(alpha = 0.72f),
        shape = CircleShape,
        modifier = Modifier.border(1.dp, OpenBitColors.Border.copy(alpha = 0.6f), CircleShape),
      ) {
        Text(
          text = if (block.shredded || block.burnedLocally) {
            "#${block.height} · 🔥 burned from memory"
          } else {
            "#${block.height} · 🔒 sealed (other epoch or room)"
          },
          color = OpenBitColors.TextMuted,
          fontFamily = FontFamily.Monospace,
          fontSize = 11.sp,
          modifier = Modifier.padding(horizontal = 12.dp, vertical = 5.dp),
        )
      }
    }
    return
  }

  val isMine = block.mine
  val isAlert = block.kind == "panic" || !block.sigValid || block.aliasConflict
  val isRichBlock = block.kind in setOf("wallet", "pay", "split", "poll", "event", "code", "panic")

  val bubbleShape = if (isMine) {
    RoundedCornerShape(topStart = 18.dp, topEnd = 18.dp, bottomStart = 18.dp, bottomEnd = 4.dp)
  } else {
    RoundedCornerShape(topStart = 18.dp, topEnd = 18.dp, bottomStart = 4.dp, bottomEnd = 18.dp)
  }

  val bubbleColor = when {
    isAlert -> OpenBitColors.Alert.copy(alpha = 0.14f)
    block.kind == "pay" || block.kind == "split" -> if (isMine) Color(0xFF202518) else OpenBitColors.Elevated
    isMine -> Color(0xFF163022)
    else -> OpenBitColors.Elevated
  }
  val borderColor = when {
    isAlert -> OpenBitColors.Alert
    block.kind == "pay" || block.kind == "split" -> OpenBitColors.Amber.copy(alpha = 0.45f)
    block.kind == "wallet" -> OpenBitColors.Green.copy(alpha = 0.45f)
    isMine -> OpenBitColors.Green.copy(alpha = 0.28f)
    else -> OpenBitColors.Border
  }

  BoxWithConstraints(modifier = Modifier.fillMaxWidth()) {
    val maxBubbleWidth = (maxWidth * if (isRichBlock) 0.90f else 0.82f)
      .coerceAtLeast(200.dp.coerceAtMost(maxWidth))

    Surface(
      color = bubbleColor,
      shape = bubbleShape,
      modifier = Modifier
        .align(if (isMine) Alignment.CenterEnd else Alignment.CenterStart)
        .widthIn(max = maxBubbleWidth)
        .border(1.dp, borderColor, bubbleShape),
    ) {
      Column(
        modifier = Modifier.padding(horizontal = 12.dp, vertical = 9.dp),
        verticalArrangement = Arrangement.spacedBy(5.dp),
      ) {
        FlowRow(
          horizontalArrangement = Arrangement.spacedBy(5.dp),
          verticalArrangement = Arrangement.spacedBy(2.dp),
        ) {
          Text(
            text = if (isMine) "You" else "@${block.alias}",
            color = if (isMine) OpenBitColors.Green else OpenBitColors.Cyan,
            fontWeight = FontWeight.SemiBold,
            fontSize = 11.5.sp,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.align(Alignment.CenterVertically),
          )
          if (!isMine && !block.pubFp.isNullOrEmpty()) {
            Text(
              text = "#${block.pubFp.take(4)}",
              color = OpenBitColors.TextMuted,
              fontSize = 10.5.sp,
              fontFamily = FontFamily.Monospace,
              modifier = Modifier.align(Alignment.CenterVertically),
            )
          }
          Text(
            text = "#${block.height}",
            color = OpenBitColors.TextMuted,
            fontSize = 10.5.sp,
            fontFamily = FontFamily.Monospace,
            modifier = Modifier.align(Alignment.CenterVertically),
          )
          if (block.kind != "msg") {
            Surface(
              color = OpenBitColors.Bg.copy(alpha = 0.7f),
              shape = RoundedCornerShape(6.dp),
              modifier = Modifier.align(Alignment.CenterVertically),
            ) {
              Text(
                text = block.kind.uppercase(Locale.US),
                color = if (block.kind == "pay" || block.kind == "split") OpenBitColors.Amber else OpenBitColors.Cyan,
                fontSize = 9.5.sp,
                fontFamily = FontFamily.Monospace,
                modifier = Modifier.padding(horizontal = 5.dp, vertical = 1.5.dp),
              )
            }
          }
          if (!block.sigValid) {
            Text(
              text = "[FORGED SIG]",
              color = OpenBitColors.Alert,
              fontSize = 10.sp,
              fontWeight = FontWeight.Bold,
              modifier = Modifier.align(Alignment.CenterVertically),
            )
          } else if (block.aliasConflict) {
            Text(
              text = "[KEY MISMATCH]",
              color = OpenBitColors.Alert,
              fontSize = 10.sp,
              fontWeight = FontWeight.Bold,
              modifier = Modifier.align(Alignment.CenterVertically),
            )
          }
        }

        BlockBodyContent(
          block = block,
          state = state,
          isTerminal = false,
          btcUsd = btcUsd,
          myPubFp = myPubFp,
          nwcConnected = nwcConnected,
          nwcPayingHeight = nwcPayingHeight,
          onOpenWallet = onOpenWallet,
          onPayNwc = onPayNwc,
          onShowQr = onShowQr,
          onVerifyPeerClick = onVerifyPeerClick,
          onVerifyTxClick = onVerifyTxClick,
          onSettleLightning = onSettleLightning,
          onVote = onVote,
          onRsvp = onRsvp,
          onAckPanic = onAckPanic,
        )
      }
    }
  }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun BlockBodyContent(
  block: DecodedBlock,
  state: FoldedChainState,
  isTerminal: Boolean,
  btcUsd: Double?,
  myPubFp: String,
  nwcConnected: Boolean,
  nwcPayingHeight: Long?,
  onOpenWallet: (String) -> Unit,
  onPayNwc: (DecodedBlock) -> Unit,
  onShowQr: (String) -> Unit,
  onVerifyPeerClick: (pubFp: String, alias: String) -> Unit,
  onVerifyTxClick: (Long) -> Unit,
  onSettleLightning: (Long) -> Unit,
  onVote: (Long, Int) -> Unit,
  onRsvp: (Long, String) -> Unit,
  onAckPanic: (Long) -> Unit,
) {
  when {
    block.shredded || block.burnedLocally -> {
      Text("🔥 shredded / burned from memory", color = OpenBitColors.TextMuted, fontSize = 12.sp, fontFamily = FontFamily.Monospace)
    }
    block.sealed -> {
      Text("🔒 sealed (other epoch or room)", color = OpenBitColors.TextMuted, fontSize = 12.sp, fontFamily = FontFamily.Monospace)
    }
    block.kind == "wallet" -> {
      val rawAddr = block.meta?.get("address")?.jsonPrimitive?.contentOrNull ?: block.text
      val check = BtcEngine.validateBtcAddress(rawAddr)
      if (check is BtcAddressResult.Valid && block.sigValid && !block.aliasConflict) {
        AddressEdgesText(check.address)
        val peerFp = block.pubFp.orEmpty()
        val safety = ChainEngine.computePeerSafetyNumber(peerFp)
        val keyVerified = block.mine || ChainEngine.isPeerVerified(state, peerFp)
        if (keyVerified) {
          Text(
            "✓ Key verified · mainnet ${check.type}${if (safety.isNotEmpty()) " (safety $safety)" else ""}",
            color = OpenBitColors.Green,
            fontFamily = if (isTerminal) FontFamily.Monospace else FontFamily.Default,
            fontSize = 11.5.sp,
          )
        } else {
          Text(
            "⚠ UNVERIFIED KEY · safety $safety — compare out-of-band before paying",
            color = OpenBitColors.Alert,
            fontFamily = if (isTerminal) FontFamily.Monospace else FontFamily.Default,
            fontSize = 11.5.sp,
            fontWeight = FontWeight.Bold,
          )
          if (peerFp.length == 64) {
            OutlinedButton(
              onClick = { onVerifyPeerClick(peerFp, block.alias) },
              contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
            ) {
              Text("Verify Key", fontSize = 11.5.sp)
            }
          }
        }
      } else {
        Text("⚠ Invalid or forged /wallet blocked", color = OpenBitColors.Alert, fontSize = 12.sp)
      }
    }
    block.kind == "pay" || block.kind == "split" -> {
      val sats = ChainEngine.getBlockExpectedSats(state, block)
      val rail = block.meta?.get("rail")?.jsonPrimitive?.contentOrNull ?: "onchain"
      val fiat = if (sats != null) BtcEngine.formatFiatEstimate(sats, btcUsd) else null
      Text(
        text = block.text,
        color = OpenBitColors.TextPrimary,
        fontWeight = FontWeight.SemiBold,
        fontFamily = if (isTerminal) FontFamily.Monospace else FontFamily.Default,
        fontSize = if (isTerminal) 13.sp else 14.sp,
      )
      if (sats != null) {
        Text(
          text = "${BtcEngine.formatSats(sats)} · ${BtcEngine.formatBtc(sats)}${if (fiat != null) " $fiat" else ""}",
          color = OpenBitColors.Amber,
          fontFamily = FontFamily.Monospace,
          fontSize = 12.sp,
        )
      }
      val resolved = ChainEngine.resolveTargetAddressForBlock(state, block)
      if (resolved is BtcAddressResult.Valid) {
        AddressEdgesText(resolved.address)
      } else if (resolved is BtcAddressResult.Invalid) {
        Text("⚠ Blocked: ${resolved.reason}", color = OpenBitColors.Alert, fontSize = 11.5.sp)
      }

      val lnBlockCheck = ChainEngine.validateLightningBlockAmount(block)
      if (rail == "lightning" && !lnBlockCheck.valid) {
        Text("⚠ Blocked: ${lnBlockCheck.reason ?: "Invalid BOLT-11 invoice"}", color = OpenBitColors.Alert, fontSize = 11.5.sp)
      }
      val mySettlement = state.settlements[block.height]?.get(myPubFp)
      val alreadyPaidViaNwc = mySettlement != null && !mySettlement.replayBlocked && mySettlement.settledVia == "nwc"
      val keyStatus = ChainEngine.getTargetKeyStatus(state, block, myPubFp)
      val blockedUnverified = keyStatus.required && !keyStatus.verified
      val walletUri = ChainEngine.getBlockWalletUri(
        state,
        block,
        requireVerified = true,
        myPubFp = myPubFp,
      )
      if (blockedUnverified) {
        Text(
          "⚠ UNVERIFIED KEY${keyStatus.alias?.let { " (@$it)" }.orEmpty()} · safety ${keyStatus.safetyNumber.orEmpty()} — verify out-of-band before paying",
          color = OpenBitColors.Alert,
          fontFamily = if (isTerminal) FontFamily.Monospace else FontFamily.Default,
          fontSize = 11.5.sp,
          fontWeight = FontWeight.Bold,
        )
        if (keyStatus.pubFp != null) {
          OutlinedButton(
            onClick = { onVerifyPeerClick(keyStatus.pubFp, keyStatus.alias ?: block.alias) },
            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
          ) {
            Text("Verify Key", fontSize = 11.5.sp)
          }
        }
      }
      if (walletUri != null) {
        FlowRow(
          horizontalArrangement = Arrangement.spacedBy(8.dp),
          verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
          if (rail == "lightning" && nwcConnected) {
            val payingThis = nwcPayingHeight == block.height
            Button(
              enabled = nwcPayingHeight == null && !alreadyPaidViaNwc,
              onClick = { onPayNwc(block) },
              colors = ButtonDefaults.buttonColors(containerColor = OpenBitColors.Green, contentColor = OpenBitColors.Bg),
              contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
            ) {
              if (payingThis) {
                CircularProgressIndicator(
                  color = OpenBitColors.Bg,
                  strokeWidth = 2.dp,
                  modifier = Modifier.size(14.dp),
                )
                Spacer(modifier = Modifier.width(6.dp))
              }
              Text(
                text = when {
                  payingThis -> "Paying…"
                  alreadyPaidViaNwc -> "Paid (NWC) ✓"
                  else -> "Pay Now (NWC)"
                },
                fontSize = 12.sp,
                fontWeight = FontWeight.Bold,
              )
            }
          }
          Button(
            onClick = { onOpenWallet(walletUri) },
            colors = ButtonDefaults.buttonColors(containerColor = OpenBitColors.Amber, contentColor = OpenBitColors.Bg),
            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
          ) {
            Text("Pay in Wallet", fontSize = 12.sp, fontWeight = FontWeight.Bold)
          }
          OutlinedButton(
            onClick = { onShowQr(walletUri) },
            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
          ) {
            Icon(Icons.Filled.QrCode2, contentDescription = "QR", modifier = Modifier.size(16.dp))
            Spacer(modifier = Modifier.width(4.dp))
            Text("QR", fontSize = 12.sp)
          }
          if (rail == "lightning") {
            OutlinedButton(
              onClick = { onSettleLightning(block.height) },
              contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
            ) {
              Text("Mark Paid", fontSize = 12.sp)
            }
          } else {
            OutlinedButton(
              onClick = { onVerifyTxClick(block.height) },
              contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
            ) {
              Text("Verify TxID", fontSize = 12.sp)
            }
          }
        }
      }

      val settlements = state.settlements[block.height]?.values.orEmpty()
      for (s in settlements) {
        val txt = when {
          s.replayBlocked || s.state == SettlementState.REPLAY_BLOCKED -> "⚠ ${s.alias}: TxID replay blocked"
          s.verifiedOnChain -> "✓ ${s.alias}: addr received (${s.confirmations ?: 0} conf · claimant self-reported)"
          s.state == SettlementState.CLAIMED_UNVERIFIED && s.txid != null ->
            "⏳ ${s.alias}: claimed txid ${s.txid.take(8)}… (unverified & claimant unproven on-chain)"
          s.settledVia == "nwc" -> "⚡ ${s.alias}: Paid via NWC${if (s.paidSats != null) " (${BtcEngine.formatSats(s.paidSats)})" else ""}"
          else -> "⚡ ${s.alias}: marked paid"
        }
        Text(
          text = txt,
          color = if (s.replayBlocked) OpenBitColors.Alert else if (s.verifiedOnChain || s.settledVia == "nwc") OpenBitColors.Green else OpenBitColors.Amber,
          fontFamily = FontFamily.Monospace,
          fontSize = 11.5.sp,
        )
      }
    }
    block.kind == "poll" -> {
      Text(
        text = block.text,
        color = OpenBitColors.TextPrimary,
        fontWeight = FontWeight.Bold,
        fontFamily = if (isTerminal) FontFamily.Monospace else FontFamily.Default,
        fontSize = if (isTerminal) 13.sp else 14.sp,
      )
      val opts = block.meta?.get("options")?.jsonArray?.mapNotNull { it.jsonPrimitive.contentOrNull }.orEmpty()
      val votes = state.pollVotes[block.height].orEmpty()
      opts.forEachIndexed { idx, opt ->
        val count = votes.values.count { it == idx }
        val mineVoted = votes[myPubFp] == idx
        Surface(
          color = if (mineVoted) OpenBitColors.Green.copy(alpha = 0.2f) else OpenBitColors.Bg.copy(alpha = 0.7f),
          shape = RoundedCornerShape(if (isTerminal) 4.dp else 10.dp),
          modifier = Modifier
            .fillMaxWidth()
            .clickable { onVote(block.height, idx) },
        ) {
          Row(modifier = Modifier.padding(horizontal = 10.dp, vertical = 7.dp)) {
            Text(
              text = opt,
              color = OpenBitColors.TextPrimary,
              fontFamily = if (isTerminal) FontFamily.Monospace else FontFamily.Default,
              fontSize = 13.sp,
              modifier = Modifier.weight(1f),
            )
            Text("$count", color = OpenBitColors.Green, fontFamily = FontFamily.Monospace, fontSize = 12.sp)
          }
        }
      }
    }
    block.kind == "event" -> {
      val whenStr = block.meta?.get("when")?.jsonPrimitive?.contentOrNull.orEmpty()
      val spot = block.meta?.get("spot")?.jsonPrimitive?.contentOrNull.orEmpty()
      Text(
        text = block.text,
        color = OpenBitColors.TextPrimary,
        fontWeight = FontWeight.Bold,
        fontFamily = if (isTerminal) FontFamily.Monospace else FontFamily.Default,
        fontSize = if (isTerminal) 13.sp else 14.sp,
      )
      Text(
        text = "When: $whenStr${if (spot.isNotEmpty()) " · $spot" else ""}",
        color = OpenBitColors.TextMuted,
        fontFamily = if (isTerminal) FontFamily.Monospace else FontFamily.Default,
        fontSize = 12.sp,
      )
      val rsvps = state.rsvps[block.height].orEmpty()
      FlowRow(
        horizontalArrangement = Arrangement.spacedBy(8.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp),
      ) {
        listOf("in", "maybe", "out").forEach { choice ->
          val c = rsvps.values.count { it.second == choice }
          OutlinedButton(
            onClick = { onRsvp(block.height, choice) },
            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
          ) {
            Text("${choice.uppercase(Locale.US)} ($c)", fontSize = 11.sp)
          }
        }
      }
    }
    block.kind == "code" -> {
      Surface(
        color = OpenBitColors.Bg.copy(alpha = 0.85f),
        shape = RoundedCornerShape(if (isTerminal) 4.dp else 8.dp),
        modifier = Modifier.fillMaxWidth(),
      ) {
        Text(
          text = block.text,
          color = OpenBitColors.Green,
          fontFamily = FontFamily.Monospace,
          fontSize = 12.sp,
          modifier = Modifier.padding(10.dp),
        )
      }
    }
    block.kind == "panic" -> {
      Text(
        text = block.text,
        color = OpenBitColors.Alert,
        fontWeight = FontWeight.Bold,
        fontFamily = if (isTerminal) FontFamily.Monospace else FontFamily.Default,
        fontSize = if (isTerminal) 13.sp else 14.sp,
      )
      val acks = state.acks[block.height].orEmpty()
      Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Button(
          onClick = { onAckPanic(block.height) },
          colors = ButtonDefaults.buttonColors(containerColor = OpenBitColors.Alert, contentColor = Color.White),
          contentPadding = PaddingValues(horizontal = 12.dp, vertical = 4.dp),
        ) {
          Text("Acknowledge", fontSize = 11.5.sp)
        }
        if (acks.isNotEmpty()) {
          Text("Acked by ${acks.size}", color = OpenBitColors.TextMuted, fontSize = 11.5.sp)
        }
      }
    }
    else -> {
      Text(
        text = block.text,
        color = OpenBitColors.TextPrimary,
        fontFamily = if (isTerminal) FontFamily.Monospace else FontFamily.Default,
        fontSize = if (isTerminal) 13.sp else 14.5.sp,
        lineHeight = if (isTerminal) 18.sp else 20.sp,
      )
      val effectiveTtl = block.ttl ?: block.meta?.get("ttl")?.jsonPrimitive?.intOrNull
      if (effectiveTtl != null && effectiveTtl > 0) {
        Text(
          text = "🔥 burn ${effectiveTtl}s",
          color = OpenBitColors.Amber,
          fontSize = 10.5.sp,
          fontFamily = FontFamily.Monospace,
        )
      }
    }
  }
}

@Composable
private fun AddressEdgesText(address: String) {
  val edges = BtcEngine.splitAddressEdges(address)
  val annotated = buildAnnotatedString {
    withStyle(SpanStyle(color = OpenBitColors.Green, fontWeight = FontWeight.Bold)) {
      append(edges.prefix)
    }
    withStyle(SpanStyle(color = OpenBitColors.TextMuted)) {
      append(edges.middle)
    }
    withStyle(SpanStyle(color = OpenBitColors.Green, fontWeight = FontWeight.Bold)) {
      append(edges.suffix)
    }
  }
  Text(text = annotated, fontFamily = FontFamily.Monospace, fontSize = 12.sp)
}

@Composable
private fun QrCodeDialog(uri: String, onDismiss: () -> Unit) {
  val bitmap = remember(uri) {
    try {
      val matrix = QRCodeWriter().encode(uri, BarcodeFormat.QR_CODE, 512, 512)
      val bmp = Bitmap.createBitmap(matrix.width, matrix.height, Bitmap.Config.RGB_565)
      for (x in 0 until matrix.width) {
        for (y in 0 until matrix.height) {
          bmp.setPixel(x, y, if (matrix[x, y]) android.graphics.Color.BLACK else android.graphics.Color.WHITE)
        }
      }
      bmp.asImageBitmap()
    } catch (_: Exception) {
      null
    }
  }

  AlertDialog(
    onDismissRequest = onDismiss,
    containerColor = OpenBitColors.Surface,
    title = { Text("Bitcoin Wallet QR", color = OpenBitColors.Amber, fontWeight = FontWeight.Bold) },
    text = {
      Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(10.dp)) {
        if (bitmap != null) {
          Image(
            bitmap = bitmap,
            contentDescription = "Bitcoin QR Code",
            modifier = Modifier
              .size(220.dp)
              .clip(RoundedCornerShape(10.dp)),
          )
        }
        Text(uri, color = OpenBitColors.TextMuted, fontFamily = FontFamily.Monospace, fontSize = 11.sp)
      }
    },
    confirmButton = {
      TextButton(onClick = onDismiss) {
        Text("Done", color = OpenBitColors.Green)
      }
    },
  )
}

@Composable
private fun PaySheetDialog(
  initialTab: String,
  state: MainUiState,
  onDismiss: () -> Unit,
  onSendEnvelope: (kind: String, text: String, meta: JsonObject?, ttl: Int?) -> Unit,
  onSendWallet: (String) -> Unit,
  onConnectNwc: (String) -> Unit,
  onRefreshNwcBalance: () -> Unit,
  onDisconnectNwc: () -> Unit,
) {
  val tabs = listOf("send", "split", "wallet")
  var tabIdx by remember { mutableIntStateOf(tabs.indexOf(initialTab).coerceAtLeast(0)) }
  var destInput by remember { mutableStateOf("") }
  var amountInput by remember { mutableStateOf("") }
  var noteInput by remember { mutableStateOf("") }
  var walletInput by remember { mutableStateOf(state.folded.wallets[state.pubFp]?.address.orEmpty()) }
  var nwcUriInput by remember { mutableStateOf("") }
  var errorMsg by remember { mutableStateOf<String?>(null) }

  LaunchedEffect(state.nwc.connected) {
    if (state.nwc.connected) {
      nwcUriInput = ""
    }
  }

  AlertDialog(
    onDismissRequest = onDismiss,
    containerColor = OpenBitColors.Surface,
    title = {
      Row(verticalAlignment = Alignment.CenterVertically) {
        Box(
          modifier = Modifier
            .size(30.dp)
            .clip(CircleShape)
            .background(OpenBitColors.Elevated),
          contentAlignment = Alignment.Center,
        ) {
          Icon(
            imageVector = Icons.Filled.CurrencyBitcoin,
            contentDescription = "Bitcoin Logo",
            tint = OpenBitColors.BtcOrange,
            modifier = Modifier.size(20.dp),
          )
        }
        Spacer(modifier = Modifier.width(10.dp))
        Text("Bitcoin /pay", color = OpenBitColors.BtcOrange, fontWeight = FontWeight.Bold)
      }
    },
    text = {
      Column(modifier = Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        TabRow(selectedTabIndex = tabIdx, containerColor = OpenBitColors.Elevated) {
          Tab(selected = tabIdx == 0, onClick = { tabIdx = 0; errorMsg = null }, text = { Text("Send") })
          Tab(selected = tabIdx == 1, onClick = { tabIdx = 1; errorMsg = null }, text = { Text("Split") })
          Tab(selected = tabIdx == 2, onClick = { tabIdx = 2; errorMsg = null }, text = { Text("Wallet") })
        }

        if (tabIdx == 0) {
          OutlinedTextField(
            value = destInput,
            onValueChange = { destInput = it; errorMsg = null },
            label = { Text("bc1q/bc1p, lnbc..., or @alias") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
          )
          OutlinedTextField(
            value = amountInput,
            onValueChange = { amountInput = it; errorMsg = null },
            label = { Text("Amount (e.g. 25000 sats, 10k, 0.00025 btc)") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
          )
          OutlinedTextField(
            value = noteInput,
            onValueChange = { noteInput = it },
            label = { Text("Note (optional)") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
          )
        } else if (tabIdx == 1) {
          OutlinedTextField(
            value = amountInput,
            onValueChange = { amountInput = it; errorMsg = null },
            label = { Text("Total amount (sats, 10k, or btc)") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
          )
          OutlinedTextField(
            value = destInput,
            onValueChange = { destInput = it; errorMsg = null },
            label = { Text("Receive bc1 address (optional)") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
          )
          OutlinedTextField(
            value = noteInput,
            onValueChange = { noteInput = it },
            label = { Text("Split note") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
          )
        } else {
          OutlinedTextField(
            value = walletInput,
            onValueChange = { walletInput = it; errorMsg = null },
            label = { Text("Mainnet bc1q / bc1p address") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
          )
          Text(
            "Signed with your ECDSA P-256 key to prevent address swaps. Mainnet only.",
            color = OpenBitColors.TextMuted,
            fontSize = 11.5.sp,
          )
          HorizontalDivider(color = OpenBitColors.Border)
          Text(
            "NWC 1-Click Wallet (Lightning)",
            color = OpenBitColors.Green,
            fontWeight = FontWeight.Bold,
            fontSize = 13.sp,
          )
          Text(
            "Stored encrypted via Android Keystore. Never synced to chat. Zero seed phrases.",
            color = OpenBitColors.TextMuted,
            fontSize = 11.sp,
          )
          if (state.nwc.connected) {
            Surface(
              color = OpenBitColors.Elevated,
              shape = RoundedCornerShape(10.dp),
              modifier = Modifier.fillMaxWidth(),
            ) {
              Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(
                  text = state.nwc.lud16 ?: "Wallet ${state.nwc.walletPubkey?.take(12).orEmpty()}…",
                  color = OpenBitColors.TextPrimary,
                  fontFamily = FontFamily.Monospace,
                  fontSize = 12.sp,
                )
                Text(
                  text = when {
                    state.nwc.loading -> "Balance: querying…"
                    state.nwc.balanceSats != null -> "Balance: ${BtcEngine.formatSats(state.nwc.balanceSats)}"
                    else -> "Balance: tap Refresh"
                  },
                  color = OpenBitColors.BtcOrange,
                  fontFamily = FontFamily.Monospace,
                  fontSize = 12.sp,
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                  OutlinedButton(
                    enabled = !state.nwc.loading,
                    onClick = onRefreshNwcBalance,
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                  ) {
                    Text("Refresh", fontSize = 11.5.sp)
                  }
                  OutlinedButton(
                    onClick = onDisconnectNwc,
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                  ) {
                    Text("Disconnect", color = OpenBitColors.Alert, fontSize = 11.5.sp)
                  }
                }
              }
            }
          } else {
            OutlinedTextField(
              value = nwcUriInput,
              onValueChange = { nwcUriInput = it },
              label = { Text("nostr+walletconnect://...") },
              singleLine = true,
              modifier = Modifier.fillMaxWidth(),
            )
            OutlinedButton(
              enabled = nwcUriInput.isNotBlank() && !state.nwc.loading,
              onClick = { onConnectNwc(nwcUriInput) },
            ) {
              Text(if (state.nwc.loading) "Connecting…" else "Connect NWC Wallet")
            }
          }
          if (state.nwc.error != null) {
            Text(state.nwc.error, color = OpenBitColors.Alert, fontSize = 11.5.sp)
          }
        }

        if (errorMsg != null) {
          Text(errorMsg!!, color = OpenBitColors.Alert, fontSize = 12.sp)
        }
      }
    },
    confirmButton = {
      Button(
        colors = ButtonDefaults.buttonColors(containerColor = OpenBitColors.Green, contentColor = OpenBitColors.Bg),
        onClick = {
          when (tabIdx) {
            2 -> {
              when (val res = BtcEngine.validateBtcAddress(walletInput)) {
                is BtcAddressResult.Invalid -> errorMsg = res.reason
                is BtcAddressResult.Valid -> onSendWallet(res.address)
              }
            }
            1 -> {
              val amt = BtcEngine.parseInteractiveAmount(amountInput)
              if (amt is AmountParseResult.Error) {
                errorMsg = amt.message
                return@Button
              }
              val sats = (amt as AmountParseResult.Ok).sats
              var addr: String? = null
              if (destInput.isNotBlank()) {
                when (val check = BtcEngine.validateBtcAddress(destInput)) {
                  is BtcAddressResult.Invalid -> {
                    errorMsg = check.reason
                    return@Button
                  }
                  is BtcAddressResult.Valid -> addr = check.address
                }
              }
              val note = noteInput.trim().ifEmpty { "Bitcoin group split" }
              val (snapParticipants, snapCount, snapPerPeer) =
                ChainEngine.createSplitSnapshot(state.folded, sats, state.pubFp)
              onSendEnvelope(
                "split",
                note,
                buildJsonObject {
                  put("sats", JsonPrimitive(sats))
                  put("btc", JsonPrimitive(BtcEngine.satsToBtc(sats)))
                  put("asset", JsonPrimitive("BTC"))
                  put("participants", buildJsonArray { snapParticipants.forEach { add(JsonPrimitive(it)) } })
                  put("participantCount", JsonPrimitive(snapCount))
                  put("perPeerSats", JsonPrimitive(snapPerPeer))
                  if (addr != null) put("address", JsonPrimitive(addr))
                },
                null,
              )
              onDismiss()
            }
            else -> {
              val dest = destInput.trim()
              if (dest.isEmpty()) {
                errorMsg = "Destination address, invoice, or @alias is required"
                return@Button
              }
              val destLower = dest.lowercase(Locale.US)
              if (destLower.startsWith("lnbc") || destLower.startsWith("lntb") ||
                destLower.startsWith("lnsb") || destLower.startsWith("lightning:")
              ) {
                when (val ln = BtcEngine.parseLightningInvoice(dest)) {
                  is LightningResult.Invalid -> {
                    errorMsg = ln.reason
                    return@Button
                  }
                  is LightningResult.Valid -> {
                    val sats = ln.sats ?: when (val amt = BtcEngine.parseInteractiveAmount(amountInput)) {
                      is AmountParseResult.Error -> {
                        errorMsg = amt.message
                        return@Button
                      }
                      is AmountParseResult.Ok -> amt.sats
                    }
                    val btc = BtcEngine.satsToBtc(sats)
                    val note = noteInput.trim()
                    onSendEnvelope(
                      "pay",
                      "${BtcEngine.formatSats(sats)} ($btc BTC) → lightning",
                      buildJsonObject {
                        put("sats", JsonPrimitive(sats))
                        put("btc", JsonPrimitive(btc))
                        put("asset", JsonPrimitive("BTC"))
                        put("rail", JsonPrimitive("lightning"))
                        put("invoice", JsonPrimitive(ln.invoice))
                        put("to", JsonPrimitive("lightning"))
                        if (note.isNotEmpty()) put("note", JsonPrimitive(note))
                      },
                      null,
                    )
                    onDismiss()
                    return@Button
                  }
                }
              }

              val amt = BtcEngine.parseInteractiveAmount(amountInput)
              if (amt is AmountParseResult.Error) {
                errorMsg = amt.message
                return@Button
              }
              val sats = (amt as AmountParseResult.Ok).sats
              val btc = BtcEngine.satsToBtc(sats)
              val note = noteInput.trim()

              if (dest.startsWith("@")) {
                val aliasName = dest.substring(1).trim()
                if (aliasName.isEmpty()) {
                  errorMsg = "Enter a valid @alias"
                  return@Button
                }
                val matches = state.folded.peers.values.filter { it.alias.equals(aliasName, ignoreCase = true) }
                if (matches.size > 1) {
                  errorMsg = "Multiple keys use @$aliasName — paste exact bc1 address instead"
                  return@Button
                }
                val toPubFp = matches.firstOrNull()?.pubFp
                val peerAddr = toPubFp?.let { state.folded.wallets[it]?.address }
                onSendEnvelope(
                  "pay",
                  "${BtcEngine.formatSats(sats)} ($btc BTC) → @$aliasName",
                  buildJsonObject {
                    put("sats", JsonPrimitive(sats))
                    put("btc", JsonPrimitive(btc))
                    put("asset", JsonPrimitive("BTC"))
                    put("rail", JsonPrimitive("onchain"))
                    put("to", JsonPrimitive("@$aliasName"))
                    if (toPubFp != null) put("toPubFp", JsonPrimitive(toPubFp))
                    if (peerAddr != null) put("address", JsonPrimitive(peerAddr))
                    if (note.isNotEmpty()) put("note", JsonPrimitive(note))
                  },
                  null,
                )
                onDismiss()
              } else {
                when (val check = BtcEngine.validateBtcAddress(dest)) {
                  is BtcAddressResult.Invalid -> {
                    errorMsg = check.reason
                    return@Button
                  }
                  is BtcAddressResult.Valid -> {
                    val warnHigh = sats > HIGH_VALUE_THRESHOLD_SATS
                    onSendEnvelope(
                      "pay",
                      "${BtcEngine.formatSats(sats)} ($btc BTC) → ${BtcEngine.shortBtcAddress(check.address)}${if (warnHigh) " ⚡" else ""}",
                      buildJsonObject {
                        put("sats", JsonPrimitive(sats))
                        put("btc", JsonPrimitive(btc))
                        put("asset", JsonPrimitive("BTC"))
                        put("rail", JsonPrimitive("onchain"))
                        put("address", JsonPrimitive(check.address))
                        put("addressType", JsonPrimitive(check.type))
                        put("to", JsonPrimitive(BtcEngine.shortBtcAddress(check.address)))
                        if (note.isNotEmpty()) put("note", JsonPrimitive(note))
                      },
                      null,
                    )
                    onDismiss()
                  }
                }
              }
            }
          }
        },
      ) {
        Text(if (tabIdx == 2) "Sign & Broadcast" else "Seal & Commit")
      }
    },
    dismissButton = {
      TextButton(onClick = onDismiss) {
        Text("Cancel", color = OpenBitColors.TextMuted)
      }
    },
  )
}
