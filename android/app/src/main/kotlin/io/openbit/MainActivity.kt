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
import io.openbit.ui.DialerScreen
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
        if (!state.unlocked) {
          DialerScreen(
            state = state,
            onDigit = vm::onDialDigit,
            onBackspace = vm::onDialBackspace,
            onClear = vm::onDialClear,
            onCall = vm::unlockWithDial,
            onUnlockPhrase = vm::unlockWithPhrase,
            onSubmitGatePasscode = vm::submitGatePasscode,
            onDismissGatePrompt = vm::dismissGatePrompt,
            onSaveTransport = vm::saveTransportSettings,
            onToggleAllowLegacyV2 = vm::setAllowLegacyV2,
          )
        } else {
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
            onRekey = { vm.triggerRekey() },
            onPanicLock = vm::panicLock,
            onDismissNotice = vm::dismissNotice,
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
