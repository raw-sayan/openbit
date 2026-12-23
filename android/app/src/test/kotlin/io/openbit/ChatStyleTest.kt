package io.openbit

import io.openbit.net.TorMode
import io.openbit.net.TransportBackend
import org.junit.Assert.assertEquals
import org.junit.Test

class ChatStyleTest {
  @Test
  fun chatStyleDefaultsToBubblesAndParsesPrefs() {
    assertEquals(ChatStyle.BUBBLES, TransportSettings().chatStyle)
    assertEquals(ChatStyle.BUBBLES, ChatStyle.fromPref(null))
    assertEquals(ChatStyle.BUBBLES, ChatStyle.fromPref(""))
    assertEquals(ChatStyle.BUBBLES, ChatStyle.fromPref("unknown"))
    assertEquals(ChatStyle.BUBBLES, ChatStyle.fromPref("bubbles"))
    assertEquals(ChatStyle.TERMINAL, ChatStyle.fromPref("terminal"))
    assertEquals("bubbles", ChatStyle.BUBBLES.prefValue)
    assertEquals("terminal", ChatStyle.TERMINAL.prefValue)
  }

  @Test
  fun transportSettingsPreservesChatStyleAcrossNetworkUpdates() {
    val terminal = TransportSettings().copy(chatStyle = ChatStyle.TERMINAL)
    val updated = terminal.copy(
      relayUrl = "https://relay.example",
      torMode = TorMode.DIRECT,
      backend = TransportBackend.RELAY,
    )
    assertEquals(ChatStyle.TERMINAL, updated.chatStyle)
    assertEquals(TransportBackend.RELAY, updated.effectiveBackend)
  }
}
