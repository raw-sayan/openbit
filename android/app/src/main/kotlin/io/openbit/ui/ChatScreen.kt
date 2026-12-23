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
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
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
  LaunchedEffect(visibleBlocks.size) {
    if (visibleBlocks.isNotEmpty()) {
      listState.animateScrollToItem(visibleBlocks.size - 1)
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
              modifier = Modifier.clickable { showRoomsSheet = true },
            )
            Spacer(modifier = Modifier.width(6.dp))
            Surface(color = OpenBitColors.Elevated, shape = RoundedCornerShape(6.dp)) {
              Text(
                text = "e${state.epoch}",
                color = OpenBitColors.Green,
                fontFamily = FontFamily.Monospace,
                fontSize = 10.5.sp,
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
          Icon(Icons.Filled.Settings, contentDescription = "Info & Settings", tint = OpenBitColors.TextMuted, modifier = Modifier.size(20.dp))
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
    LazyColumn(
      state = listState,
      modifier = Modifier
        .weight(1f)
        .fillMaxWidth(),
      contentPadding = PaddingValues(12.dp),
      verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
      if (!state.transportSettings.showInvalid && state.folded.hiddenInvalidCount > 0) {
        item(key = "__hidden_invalid__") {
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

      if (visibleBlocks.isEmpty()) {
        item {
          Surface(
            color = OpenBitColors.Surface,
            shape = RoundedCornerShape(14.dp),
            modifier = Modifier.fillMaxWidth(),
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
        OutlinedTextField(
          value = composerText,
          onValueChange = { composerText = it },
          placeholder = { Text("Message or /command…", fontSize = 13.5.sp) },
          singleLine = true,
          shape = RoundedCornerShape(24.dp),
          modifier = Modifier.weight(1f),
        )
        Spacer(modifier = Modifier.width(8.dp))
        Box(
          modifier = Modifier
            .size(46.dp)
            .clip(CircleShape)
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
          Text("Checks mempool.space for exact bc1 output & confirmations.", color = OpenBitColors.TextMuted, fontSize = 12.sp)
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
    )
  }

  if (showAboutSettings) {
    AboutSettingsSheet(
      state = state,
      initialTab = 1,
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

@OptIn(ExperimentalLayoutApi::class)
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
  val isTerminal = chatStyle == ChatStyle.TERMINAL
  val isAlert = block.kind == "panic" || !block.sigValid || block.aliasConflict
  val cardColor = when {
    isTerminal -> OpenBitColors.Bg
    block.shredded || block.burnedLocally -> OpenBitColors.Surface.copy(alpha = 0.6f)
    block.kind == "panic" -> OpenBitColors.Alert.copy(alpha = 0.14f)
    block.kind == "pay" || block.kind == "split" -> OpenBitColors.Elevated
    else -> OpenBitColors.Surface
  }
  val borderColor = when {
    isAlert -> OpenBitColors.Alert
    block.kind == "pay" || block.kind == "split" -> OpenBitColors.Amber.copy(alpha = 0.45f)
    block.kind == "wallet" -> OpenBitColors.Green.copy(alpha = 0.45f)
    isTerminal -> OpenBitColors.Border.copy(alpha = 0.55f)
    else -> OpenBitColors.Border
  }

  Surface(
    color = cardColor,
    shape = RoundedCornerShape(if (isTerminal) 6.dp else 14.dp),
    modifier = Modifier
      .fillMaxWidth()
      .border(1.dp, borderColor, RoundedCornerShape(if (isTerminal) 6.dp else 14.dp)),
  ) {
    Column(
      modifier = Modifier.padding(if (isTerminal) 8.dp else 12.dp),
      verticalArrangement = Arrangement.spacedBy(if (isTerminal) 4.dp else 6.dp),
    ) {
      Row(verticalAlignment = Alignment.CenterVertically) {
        Text(
          text = "#${block.height} @${block.alias}",
          color = if (block.mine) OpenBitColors.Green else OpenBitColors.TextPrimary,
          fontWeight = FontWeight.Bold,
          fontSize = 12.5.sp,
          fontFamily = FontFamily.Monospace,
        )
        if (!block.pubFp.isNullOrEmpty()) {
          Text(
            text = " #${block.pubFp.take(4)}",
            color = OpenBitColors.TextMuted,
            fontSize = 11.5.sp,
            fontFamily = FontFamily.Monospace,
          )
        }
        Spacer(modifier = Modifier.width(6.dp))
        if (block.kind != "msg") {
          Surface(color = OpenBitColors.Bg, shape = RoundedCornerShape(6.dp)) {
            Text(
              text = block.kind.uppercase(Locale.US),
              color = if (block.kind == "pay" || block.kind == "split") OpenBitColors.Amber else OpenBitColors.Cyan,
              fontSize = 10.sp,
              fontFamily = FontFamily.Monospace,
              modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
            )
          }
        }
        if (!block.sigValid) {
          Spacer(modifier = Modifier.width(6.dp))
          Text("[FORGED SIG]", color = OpenBitColors.Alert, fontSize = 10.5.sp, fontWeight = FontWeight.Bold)
        } else if (block.aliasConflict) {
          Spacer(modifier = Modifier.width(6.dp))
          Text("[KEY MISMATCH]", color = OpenBitColors.Alert, fontSize = 10.5.sp, fontWeight = FontWeight.Bold)
        }
      }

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
                fontSize = 11.5.sp,
              )
            } else {
              Text(
                "⚠ UNVERIFIED KEY · safety $safety — compare out-of-band before paying",
                color = OpenBitColors.Alert,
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
          Text(block.text, color = OpenBitColors.TextPrimary, fontWeight = FontWeight.SemiBold, fontSize = 14.sp)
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
          Text(block.text, color = OpenBitColors.TextPrimary, fontWeight = FontWeight.Bold, fontSize = 14.sp)
          val opts = block.meta?.get("options")?.jsonArray?.mapNotNull { it.jsonPrimitive.contentOrNull }.orEmpty()
          val votes = state.pollVotes[block.height].orEmpty()
          opts.forEachIndexed { idx, opt ->
            val count = votes.values.count { it == idx }
            val mineVoted = votes[myPubFp] == idx
            Surface(
              color = if (mineVoted) OpenBitColors.Green.copy(alpha = 0.2f) else OpenBitColors.Bg,
              shape = RoundedCornerShape(8.dp),
              modifier = Modifier
                .fillMaxWidth()
                .clickable { onVote(block.height, idx) },
            ) {
              Row(modifier = Modifier.padding(horizontal = 10.dp, vertical = 7.dp)) {
                Text(opt, color = OpenBitColors.TextPrimary, fontSize = 13.sp, modifier = Modifier.weight(1f))
                Text("$count", color = OpenBitColors.Green, fontFamily = FontFamily.Monospace, fontSize = 12.sp)
              }
            }
          }
        }
        block.kind == "event" -> {
          val whenStr = block.meta?.get("when")?.jsonPrimitive?.contentOrNull.orEmpty()
          val spot = block.meta?.get("spot")?.jsonPrimitive?.contentOrNull.orEmpty()
          Text(block.text, color = OpenBitColors.TextPrimary, fontWeight = FontWeight.Bold, fontSize = 14.sp)
          Text("When: $whenStr${if (spot.isNotEmpty()) " · $spot" else ""}", color = OpenBitColors.TextMuted, fontSize = 12.sp)
          val rsvps = state.rsvps[block.height].orEmpty()
          Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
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
          Surface(color = OpenBitColors.Bg, shape = RoundedCornerShape(8.dp), modifier = Modifier.fillMaxWidth()) {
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
          Text(block.text, color = OpenBitColors.Alert, fontWeight = FontWeight.Bold, fontSize = 14.sp)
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
          )
          if (block.ttl != null && block.ttl > 0) {
            Text("🔥 burn TTL ${block.ttl}s", color = OpenBitColors.Amber, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
          }
        }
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
  var tabIdx by remember { mutableStateOf(tabs.indexOf(initialTab).coerceAtLeast(0)) }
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
