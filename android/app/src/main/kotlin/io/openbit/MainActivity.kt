package io.openbit

import android.Manifest
import android.bluetooth.BluetoothAdapter
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Bundle
import android.provider.Settings
import android.view.WindowManager
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.openbit.net.BleMeshTransport
import io.openbit.net.CallTransportMode
import io.openbit.ui.ChatScreen
import io.openbit.ui.GatePasscodeDialog
import io.openbit.ui.LauncherScreen
import io.openbit.ui.PrivacyOnboardingScreen
import io.openbit.ui.theme.OpenBitTheme

class MainActivity : ComponentActivity() {
  private val vm: MainViewModel by viewModels()

  private val blePermissionLauncher = registerForActivityResult(
    ActivityResultContracts.RequestMultiplePermissions(),
  ) { _ ->
    val required = BleMeshTransport.requiredPermissions()
    val denied = required.filter { perm ->
      ContextCompat.checkSelfPermission(this, perm) != PackageManager.PERMISSION_GRANTED
    }
    val allGranted = denied.isEmpty()
    val canAskAgain = denied.isEmpty() || denied.all { perm ->
      ActivityCompat.shouldShowRequestPermissionRationale(this, perm)
    }
    vm.onBlePermissionsResult(allGranted, canAskAgain)
  }

  private val bleEnableLauncher = registerForActivityResult(
    ActivityResultContracts.StartActivityForResult(),
  ) {
    vm.onBleEnableResult()
  }

  private val photoPickerLauncher = registerForActivityResult(
    ActivityResultContracts.PickVisualMedia(),
  ) { uri ->
    if (uri != null) {
      vm.sendImageFromUri(uri)
    }
  }

  private val cameraCaptureLauncher = registerForActivityResult(
    ActivityResultContracts.TakePicture(),
  ) { success ->
    vm.onCameraCaptureResult(success)
  }

  private var pendingMicAction: (() -> Unit)? = null

  private val micPermissionLauncher = registerForActivityResult(
    ActivityResultContracts.RequestPermission(),
  ) { granted ->
    val action = pendingMicAction
    pendingMicAction = null
    if (granted) {
      action?.invoke()
    } else {
      Toast.makeText(this, "Microphone permission is required for voice notes and calls", Toast.LENGTH_SHORT).show()
    }
  }

  private val cameraPermissionLauncher = registerForActivityResult(
    ActivityResultContracts.RequestPermission(),
  ) { granted ->
    if (granted) {
      launchCameraInternal()
    } else {
      Toast.makeText(this, "Camera permission is required to take a photo", Toast.LENGTH_SHORT).show()
    }
  }

  private fun launchPhotoPicker() {
    vm.markExternalPickerLaunched()
    photoPickerLauncher.launch(
      PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageOnly),
    )
  }

  private fun launchCameraWithPermission() {
    if (ContextCompat.checkSelfPermission(this, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) {
      launchCameraInternal()
    } else {
      cameraPermissionLauncher.launch(Manifest.permission.CAMERA)
    }
  }

  private fun launchCameraInternal() {
    val uri = vm.createCameraTempUri() ?: return
    vm.markExternalPickerLaunched()
    cameraCaptureLauncher.launch(uri)
  }

  private fun runWithMicPermission(action: () -> Unit) {
    if (ContextCompat.checkSelfPermission(this, Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED) {
      action()
    } else {
      pendingMicAction = action
      micPermissionLauncher.launch(Manifest.permission.RECORD_AUDIO)
    }
  }

  private fun openAppSettings() {
    try {
      startActivity(
        Intent(
          Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
          Uri.fromParts("package", packageName, null),
        ),
      )
    } catch (_: Exception) {
    }
  }

  private fun openLocationSettings() {
    try {
      startActivity(Intent(Settings.ACTION_LOCATION_SOURCE_SETTINGS))
    } catch (_: Exception) {
    }
  }

  override fun onCreate(savedInstanceState: Bundle?) {
    super.onCreate(savedInstanceState)
    window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
    enableEdgeToEdge()
    setContent {
      OpenBitTheme {
        val state by vm.uiState.collectAsStateWithLifecycle()
        LaunchedEffect(state.blePermissionPromptNonce) {
          if (state.blePermissionPromptNonce > 0) {
            blePermissionLauncher.launch(BleMeshTransport.requiredPermissions())
          }
        }
        LaunchedEffect(state.bleEnablePromptNonce) {
          if (state.bleEnablePromptNonce > 0) {
            try {
              bleEnableLauncher.launch(Intent(BluetoothAdapter.ACTION_REQUEST_ENABLE))
            } catch (_: Exception) {
              vm.onBleEnableResult()
            }
          }
        }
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
              onToggleBleMesh = vm::setBleMeshEnabled,
              onOpenAppSettings = ::openAppSettings,
              onOpenLocationSettings = ::openLocationSettings,
              onSaveBridgeAndBitcoin = vm::saveBridgeAndBitcoinSettings,
              onToggleOnionRendezvous = vm::toggleOnionRendezvous,
              onSetChatStyle = vm::setChatStyle,
              onSetDefaultTtl = vm::setDefaultTtlSeconds,
              onSetAutoRekeyEvery = vm::setAutoRekeyEvery,
              onToggleAllowLegacyV2 = vm::setAllowLegacyV2,
              onToggleShowInvalid = vm::setShowInvalid,
              onToggleAllowUnverifiedPay = vm::setAllowUnverifiedPay,
              onRetryPending = vm::retryAllPending,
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
              onToggleBleMesh = vm::setBleMeshEnabled,
              onOpenAppSettings = ::openAppSettings,
              onOpenLocationSettings = ::openLocationSettings,
              onSaveBridgeAndBitcoin = vm::saveBridgeAndBitcoinSettings,
              onToggleOnionRendezvous = vm::toggleOnionRendezvous,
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
              onPickImage = ::launchPhotoPicker,
              onTakePhoto = ::launchCameraWithPermission,
              onStartVoiceRecord = { runWithMicPermission { vm.startVoiceRecording() } },
              onStopAndSendVoice = vm::stopAndSendVoiceRecording,
              onCancelVoiceRecord = vm::cancelVoiceRecording,
              onTogglePlayVoice = vm::togglePlayVoice,
              onToggleVoiceSpeed = vm::toggleVoicePlaybackSpeed,
              onStartCall = { mode, peerFp, peerAlias -> runWithMicPermission { vm.startCall(mode, peerFp, peerAlias) } },
              onStartGroupCall = { mode, peerFps -> runWithMicPermission { vm.startGroupCall(mode, peerFps) } },
              onAcceptCall = { runWithMicPermission { vm.acceptIncomingCall() } },
              onRejectCall = vm::rejectIncomingCall,
              onHangupCall = vm::hangupCall,
              onToggleCallMute = vm::toggleCallMute,
              onToggleCallSpeaker = vm::toggleCallSpeaker,
              onToggleCallPttMode = vm::toggleCallPttMode,
              onSetCallPttPressed = vm::setCallPttPressed,
              onRetryOutboxItem = vm::retryOutboxItem,
              onCancelOutboxItem = vm::cancelOutboxItem,
              onRetryPending = vm::retryAllPending,
              onResumeUpload = vm::resumeUpload,
              onCancelUpload = vm::cancelActiveUpload,
              onRetryMedia = vm::retryMediaDownload,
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
