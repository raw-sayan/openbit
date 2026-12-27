package io.openbit.net

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import io.openbit.MainActivity

class CallForegroundService : Service() {
  companion object {
    private const val CHANNEL_ID = "openbit_encrypted_call"
    private const val NOTIFICATION_ID = 4092
    const val ACTION_START = "io.openbit.action.CALL_START"
    const val ACTION_HANGUP = "io.openbit.action.CALL_HANGUP"
    private const val EXTRA_MODE_LABEL = "mode_label"

    @Volatile
    var onHangupRequested: (() -> Unit)? = null

    fun start(context: Context, modeLabel: String) {
      val intent = Intent(context, CallForegroundService::class.java).apply {
        action = ACTION_START
        putExtra(EXTRA_MODE_LABEL, modeLabel)
      }
      try {
        context.startForegroundService(intent)
      } catch (_: Exception) {
      }
    }

    fun stop(context: Context) {
      try {
        context.stopService(Intent(context, CallForegroundService::class.java))
      } catch (_: Exception) {
      }
    }
  }

  override fun onBind(intent: Intent?): IBinder? = null

  override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
    if (intent?.action == ACTION_HANGUP) {
      onHangupRequested?.invoke()
      stopForegroundCompat()
      stopSelf()
      return START_NOT_STICKY
    }

    val modeLabel = intent?.getStringExtra(EXTRA_MODE_LABEL).orEmpty().ifBlank { "E2EE" }
    ensureChannel()
    val notification = buildNotification(modeLabel)
    try {
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
        startForeground(
          NOTIFICATION_ID,
          notification,
          ServiceInfo.FOREGROUND_SERVICE_TYPE_MICROPHONE,
        )
      } else {
        startForeground(NOTIFICATION_ID, notification)
      }
    } catch (_: Exception) {
      stopSelf()
    }
    return START_NOT_STICKY
  }

  override fun onDestroy() {
    stopForegroundCompat()
    super.onDestroy()
  }

  private fun stopForegroundCompat() {
    try {
      stopForeground(STOP_FOREGROUND_REMOVE)
    } catch (_: Exception) {
    }
  }

  private fun ensureChannel() {
    val mgr = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
    if (mgr.getNotificationChannel(CHANNEL_ID) == null) {
      val ch = NotificationChannel(
        CHANNEL_ID,
        "Encrypted Voice Calls",
        NotificationManager.IMPORTANCE_LOW,
      ).apply {
        lockscreenVisibility = Notification.VISIBILITY_SECRET
        setShowBadge(false)
      }
      mgr.createNotificationChannel(ch)
    }
  }

  private fun buildNotification(modeLabel: String): Notification {
    val openIntent = Intent(this, MainActivity::class.java).apply {
      flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
    }
    val openPending = PendingIntent.getActivity(
      this,
      0,
      openIntent,
      PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
    )
    val hangupIntent = Intent(this, CallForegroundService::class.java).apply {
      action = ACTION_HANGUP
    }
    val hangupPending = PendingIntent.getService(
      this,
      1,
      hangupIntent,
      PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
    )

    return NotificationCompat.Builder(this, CHANNEL_ID)
      .setContentTitle("OpenBit Encrypted Call")
      .setContentText("AES-256-GCM · $modeLabel")
      .setSmallIcon(android.R.drawable.ic_btn_speak_now)
      .setOngoing(true)
      .setVisibility(NotificationCompat.VISIBILITY_SECRET)
      .setContentIntent(openPending)
      .addAction(android.R.drawable.ic_menu_close_clear_cancel, "Hang Up", hangupPending)
      .build()
  }
}
