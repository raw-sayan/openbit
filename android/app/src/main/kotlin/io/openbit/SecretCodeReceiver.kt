package io.openbit

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

/**
 * Hardware dialer trigger for `*#*#2482#*#*` (`android_secret_code://2482`).
 * On Android 10+ background activity launches may be restricted by OS policy;
 * launching the disguised `Dialer` icon remains guaranteed on all Android 8–15+ devices.
 */
class SecretCodeReceiver : BroadcastReceiver() {
  override fun onReceive(context: Context, intent: Intent?) {
    if (intent?.action != "android.provider.Telephony.SECRET_CODE") return
    val data = intent.data ?: return
    if (data.scheme != "android_secret_code" || data.host != "2482") return
    try {
      val launch = Intent(context, MainActivity::class.java).apply {
        addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
        putExtra(EXTRA_SECRET_TRIGGER, true)
      }
      context.startActivity(launch)
    } catch (_: Exception) {
      // Blocked on Android 10+ when triggered from background without exemption.
    }
  }

  companion object {
    const val EXTRA_SECRET_TRIGGER = "io.openbit.EXTRA_SECRET_TRIGGER"
  }
}
