package io.openbit.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.border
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
import androidx.compose.material.icons.filled.CurrencyBitcoin
import androidx.compose.material.icons.filled.Hub
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.openbit.MainUiState
import io.openbit.net.TorMode
import io.openbit.net.TorState
import io.openbit.ui.theme.OpenBitColors

@Composable
fun PrivacyOnboardingScreen(
  state: MainUiState,
  onContinue: () -> Unit,
) {
  Column(
    modifier = Modifier
      .fillMaxSize()
      .background(OpenBitColors.Bg)
      .safeDrawingPadding()
      .padding(horizontal = 20.dp, vertical = 20.dp),
  ) {
    Column(
      modifier = Modifier
        .weight(1f)
        .verticalScroll(rememberScrollState()),
      verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
      Spacer(modifier = Modifier.height(6.dp))
      Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(14.dp),
      ) {
        OpenBitLogoMark(size = 48.dp)
        Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
          Text(
            text = "OpenBit",
            color = OpenBitColors.TextPrimary,
            fontWeight = FontWeight.Bold,
            fontSize = 26.sp,
          )
          Text(
            text = "Private chat & Bitcoin settlement. Zero central servers.",
            color = OpenBitColors.TextMuted,
            fontSize = 13.sp,
          )
        }
      }

      Spacer(modifier = Modifier.height(4.dp))

      FeatureCard(
        icon = Icons.Filled.Shield,
        accent = OpenBitColors.Green,
        title = "Tor-First Protection",
        description = when (state.transportSettings.torMode) {
          TorMode.DIRECT -> "Direct network selected (your IP is visible)."
          TorMode.EXTERNAL_PROXY -> "Routing via custom proxy (${state.transportSettings.proxyUrl})."
          TorMode.BUILTIN -> when (val ts = state.torState) {
            is TorState.Ready -> "Built-in Tor is ready. Non-Tor traffic is blocked automatically."
            is TorState.Starting -> "Built-in Tor is starting (${ts.percent}%) — connections wait safely until ready."
            is TorState.Error -> "Tor standby (${ts.message})."
            is TorState.Stopped -> "Built-in Tor starts automatically every time you open OpenBit."
          }
        },
      )

      FeatureCard(
        icon = Icons.Filled.Hub,
        accent = OpenBitColors.Cyan,
        title = "Multi-Relay Encrypted Mesh",
        description = "Messages are sealed with Argon2id, AES-256-GCM & ECDSA P-256 and spread across ${state.transportSettings.nostrRelays.size} independent Nostr relays with ephemeral keys.",
      )

      FeatureCard(
        icon = Icons.Filled.CurrencyBitcoin,
        accent = OpenBitColors.BtcOrange,
        title = "Non-Custodial Bitcoin & NWC",
        description = "Verify mainnet bc1 addresses, BOLT-11 invoices, and split bills with your own Lightning NWC wallet stored in Android Keystore.",
      )

      FeatureCard(
        icon = Icons.Filled.Lock,
        accent = OpenBitColors.Amber,
        title = "Screen & Memory Hardening",
        description = "Screenshots are blocked, keys wipe when locked or backgrounded, and no accounts or phone numbers are ever used.",
      )
    }

    Spacer(modifier = Modifier.height(14.dp))

    Button(
      onClick = onContinue,
      colors = ButtonDefaults.buttonColors(
        containerColor = OpenBitColors.Green,
        contentColor = OpenBitColors.Bg,
      ),
      shape = RoundedCornerShape(14.dp),
      modifier = Modifier
        .fillMaxWidth()
        .height(52.dp),
    ) {
      Text(
        text = "Continue to OpenBit",
        fontWeight = FontWeight.Bold,
        fontSize = 15.5.sp,
      )
    }
  }
}

@Composable
private fun FeatureCard(
  icon: ImageVector,
  accent: Color,
  title: String,
  description: String,
) {
  Surface(
    color = OpenBitColors.Surface,
    shape = RoundedCornerShape(16.dp),
    modifier = Modifier
      .fillMaxWidth()
      .border(1.dp, OpenBitColors.Border, RoundedCornerShape(16.dp)),
  ) {
    Row(
      modifier = Modifier.padding(14.dp),
      verticalAlignment = Alignment.Top,
    ) {
      Box(
        modifier = Modifier
          .size(38.dp)
          .clip(RoundedCornerShape(10.dp))
          .background(accent.copy(alpha = 0.14f)),
        contentAlignment = Alignment.Center,
      ) {
        Icon(
          imageVector = icon,
          contentDescription = null,
          tint = accent,
          modifier = Modifier.size(20.dp),
        )
      }
      Spacer(modifier = Modifier.width(12.dp))
      Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
        Text(
          text = title,
          color = OpenBitColors.TextPrimary,
          fontWeight = FontWeight.SemiBold,
          fontSize = 14.5.sp,
        )
        Text(
          text = description,
          color = OpenBitColors.TextMuted,
          fontSize = 12.5.sp,
          lineHeight = 17.5.sp,
        )
      }
    }
  }
}
