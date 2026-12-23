package io.openbit

import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.compose.runtime.getValue
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.openbit.ui.ChatScreen
import io.openbit.ui.GatePasscodeDialog
import io.openbit.ui.LauncherScreen
import io.openbit.ui.PrivacyOnboardingScreen
import io.openbit.ui.theme.OpenBitTheme

class MainActivity : ComponentActivity() {
  private val vm: MainViewModel by viewModels()

  override fun onCreate(savedInstanceState: Bundle?) {
    super.onCreate(savedInstanceState)
    window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
    enableEdgeToEdge()
    setContent {
      OpenBitTheme {
        val state by vm.uiState.collectAsStateWithLifecycle()
        when {
          !state.onboardingDone && !state.unlocked -> {
            PrivacyOnboardingScreen(
              state = state,
              onContinue = vm::completeOnboarding,
            )
          }
          !state.unlocked -> {
            LauncherScreen(
              state = state,
              onNewPrivateRoom = vm::createNewPrivateRoom,
              onJoinRoom = vm::joinRoomInput,
              onSaveTransport = vm::saveTransportSettings,
              onSetTorMode = vm::setTorMode,
              onSetChatStyle = vm::setChatStyle,
              onSetDefaultTtl = vm::setDefaultTtlSeconds,
              onSetAutoRekeyEvery = vm::setAutoRekeyEvery,
              onToggleAllowLegacyV2 = vm::setAllowLegacyV2,
              onToggleShowInvalid = vm::setShowInvalid,
              onToggleAllowUnverifiedPay = vm::setAllowUnverifiedPay,
              onPanicLock = vm::panicLock,
              onNukeAll = vm::nukeAll,
            )
          }
          else -> {
            ChatScreen(
              state = state,
              onSubmitInput = vm::submitInput,
              onSendEnvelope = vm::sendEnvelope,
              onSendWallet = vm::sendWalletAddress,
              onOpenPaySheet = vm::openPaySheet,
              onVerifyTx = vm::verifyTxOnChain,
              onSettle = vm::settleBlock,
              onConnectNwc = vm::connectNwc,
              onRefreshNwcBalance = vm::refreshNwcBalance,
              onDisconnectNwc = vm::disconnectNwc,
              onPayWithNwc = vm::payBlockWithNwc,
              onVerifyChain = vm::verifyChainIntegrity,
              onVerifyPeer = vm::verifyPeer,
              onSetTorMode = vm::setTorMode,
              onNewPrivateRoom = { vm.createNewPrivateRoom() },
              onJoinRoom = vm::joinRoomInput,
              onSaveTransport = vm::saveTransportSettings,
              onSetChatStyle = vm::setChatStyle,
              onSetDefaultTtl = vm::setDefaultTtlSeconds,
              onSetAutoRekeyEvery = vm::setAutoRekeyEvery,
              onToggleAllowLegacyV2 = vm::setAllowLegacyV2,
              onToggleShowInvalid = vm::setShowInvalid,
              onToggleAllowUnverifiedPay = vm::setAllowUnverifiedPay,
              onRotateNick = vm::rotateNick,
              onRekey = { vm.triggerRekey() },
              onPanicLock = vm::panicLock,
              onNukeAll = vm::nukeAll,
              onDismissNotice = vm::dismissNotice,
            )
          }
        }
        val gate = state.gatePrompt
        if (gate != null) {
          GatePasscodeDialog(
            gate = gate,
            onSubmit = vm::submitGatePasscode,
            onDismiss = vm::dismissGatePrompt,
          )
        }
      }
    }
  }

  override fun onStart() {
    super.onStart()
    vm.onAppForegrounded()
  }

  override fun onStop() {
    vm.onAppBackgrounded()
    super.onStop()
  }
}
