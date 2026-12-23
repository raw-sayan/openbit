package io.openbit.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.border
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
import androidx.compose.material.icons.filled.CurrencyBitcoin
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Public
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontFamily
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
      .padding(horizontal = 20.dp, vertical = 18.dp),
  ) {
    Column(
      modifier = Modifier
        .weight(1f)
        .verticalScroll(rememberScrollState()),
      verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
      Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
      ) {
        OpenBitLogoMark(size = 42.dp)
        Column {
          Text(
            text = "openbit",
            color = OpenBitColors.TextPrimary,
            fontFamily = FontFamily.Monospace,
            fontWeight = FontWeight.Bold,
            fontSize = 24.sp,
          )
          Text(
            text = "Zero-server E2EE chat & Bitcoin ledger",
            color = OpenBitColors.TextMuted,
            fontSize = 12.5.sp,
          )
        }
      }

      Surface(
        color = OpenBitColors.Surface,
        shape = RoundedCornerShape(14.dp),
        modifier = Modifier
          .fillMaxWidth()
          .border(1.dp, OpenBitColors.Border, RoundedCornerShape(14.dp)),
      ) {
        Column(
          modifier = Modifier.padding(16.dp),
          verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
          Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
          ) {
            Icon(
              imageVector = Icons.Filled.Shield,
              contentDescription = null,
              tint = OpenBitColors.Green,
              modifier = Modifier.size(20.dp),
            )
            Text(
              text = "Your Privacy is Protected",
              color = OpenBitColors.TextPrimary,
              fontWeight = FontWeight.Bold,
              fontSize = 15.5.sp,
            )
          }
          Text(
            text = "• No accounts, phone numbers, or central database",
            color = OpenBitColors.TextMuted,
            fontSize = 12.5.sp,
          )
          Text(
            text = "• End-to-end encrypted with Argon2id, AES-256-GCM & ECDSA P-256",
            color = OpenBitColors.TextMuted,
            fontSize = 12.5.sp,
          )
          Text(
            text = "• Multi-relay Nostr mesh with ephemeral keys & ±300s timing jitter",
            color = OpenBitColors.TextMuted,
            fontSize = 12.5.sp,
          )
          Text(
            text = "• Built-in Tor kill switch blocks non-Tor traffic by default",
            color = OpenBitColors.TextMuted,
            fontSize = 12.5.sp,
          )
        }
      }

      Text(
        text = "PRIVACY READINESS",
        color = OpenBitColors.TextMuted,
        fontFamily = FontFamily.Monospace,
        fontSize = 11.5.sp,
      )

      val torSubtitle = when (state.transportSettings.torMode) {
        TorMode.DIRECT -> "Direct mode selected (Tor off — IP visible)"
        TorMode.EXTERNAL_PROXY -> "External SOCKS5h proxy configured (${state.transportSettings.proxyUrl})"
        TorMode.BUILTIN -> when (val ts = state.torState) {
          is TorState.Ready -> "Built-in Tor ready · traffic isolated over SOCKS5h"
          is TorState.Starting -> "Bootstrapping built-in Tor (${ts.percent}%)… fail-closed until ready"
          is TorState.Error -> "Tor standby (${ts.message})"
          is TorState.Stopped -> "Built-in Tor standby · starts automatically"
        }
      }

      ReadinessRow(
        icon = Icons.Filled.Security,
        tint = OpenBitColors.Green,
        title = "Tor Privacy Network",
        subtitle = torSubtitle,
      )
      ReadinessRow(
        icon = Icons.Filled.Public,
        tint = OpenBitColors.Cyan,
        title = "Decentralized Nostr Mesh",
        subtitle = "${state.transportSettings.nostrRelays.size} clearnet & .onion relays · blinded daily room tags",
      )
      ReadinessRow(
        icon = Icons.Filled.CurrencyBitcoin,
        tint = OpenBitColors.BtcOrange,
        title = "Native Bitcoin Payments",
        subtitle = "Mainnet bc1q/bc1p, BOLT-11 Lightning & local NWC Keystore vault",
      )
      ReadinessRow(
        icon = Icons.Filled.Lock,
        tint = OpenBitColors.Amber,
        title = "Screen & Memory Protection",
        subtitle = "FLAG_SECURE active · ephemeral keys wiped on lock or background",
      )
    }

    Spacer(modifier = Modifier.height(12.dp))

    Button(
      onClick = onContinue,
      colors = ButtonDefaults.buttonColors(
        containerColor = OpenBitColors.Green,
        contentColor = OpenBitColors.Bg,
      ),
      shape = RoundedCornerShape(12.dp),
      modifier = Modifier
        .fillMaxWidth()
        .height(50.dp),
    ) {
      Text(
        text = "Enter OpenBit",
        fontWeight = FontWeight.Bold,
        fontSize = 15.5.sp,
      )
    }
  }
}

@Composable
private fun ReadinessRow(
  icon: ImageVector,
  tint: Color,
  title: String,
  subtitle: String,
) {
  Row(
    modifier = Modifier
      .fillMaxWidth()
      .padding(vertical = 4.dp),
    verticalAlignment = Alignment.Top,
  ) {
    Icon(
      imageVector = icon,
      contentDescription = null,
      tint = tint,
      modifier = Modifier
        .padding(top = 2.dp)
        .size(20.dp),
    )
    Spacer(modifier = Modifier.width(12.dp))
    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
      Text(
        text = title,
        color = OpenBitColors.TextPrimary,
        fontWeight = FontWeight.SemiBold,
        fontSize = 14.sp,
      )
      Text(
        text = subtitle,
        color = OpenBitColors.TextMuted,
        fontSize = 12.sp,
      )
    }
  }
}
