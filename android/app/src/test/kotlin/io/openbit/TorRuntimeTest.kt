package io.openbit

import io.openbit.btc.BtcEngine
import io.openbit.btc.ParsedCommand
import io.openbit.net.TorMode
import io.openbit.net.TorRuntime
import io.openbit.net.TorState
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

private class FakeTorRuntime(initial: TorState = TorState.Stopped) : TorRuntime {
  private val _state = MutableStateFlow(initial)
  override val state: StateFlow<TorState> = _state.asStateFlow()
  var startCount = 0
  var stopCount = 0
  var wipeCount = 0

  override fun start() {
    startCount += 1
    _state.value = TorState.Ready("127.0.0.1", 39050)
  }

  override fun stop() {
    stopCount += 1
    _state.value = TorState.Stopped
  }

  override fun wipeCache() {
    wipeCount += 1
    stop()
  }

  override suspend fun awaitReady(timeoutMs: Long): TorState = _state.value
}

class TorRuntimeTest {
  @Test
  fun torModeDefaultsToBuiltinAndParsesPrefs() {
    assertEquals(TorMode.BUILTIN, TorMode.fromPref(null))
    assertEquals(TorMode.BUILTIN, TorMode.fromPref("unknown"))
    assertEquals(TorMode.BUILTIN, TorMode.fromPref("builtin"))
    assertEquals(TorMode.EXTERNAL_PROXY, TorMode.fromPref("external"))
    assertEquals(TorMode.DIRECT, TorMode.fromPref("direct"))

    val defaults = TransportSettings()
    assertEquals(TorMode.BUILTIN, defaults.torMode)
    assertTrue(defaults.torEnabled)
    assertFalse(TransportSettings(torMode = TorMode.DIRECT).torEnabled)
  }

  @Test
  fun torStateReadyFormatsSocks5hProxyUrl() {
    val ready = TorState.Ready("127.0.0.1", 41234)
    assertEquals("socks5h://127.0.0.1:41234", ready.proxyUrl)
  }

  @Test
  fun btcEngineParsesTorSlashCommand() {
    assertEquals(ParsedCommand.Local("/tor", ""), BtcEngine.parseCommand("/tor"))
    assertEquals(ParsedCommand.Local("/tor", "off"), BtcEngine.parseCommand("/tor off"))
    assertEquals(ParsedCommand.Local("/tor", "on"), BtcEngine.parseCommand("/tor on"))
    assertEquals(ParsedCommand.Local("/tor", "status"), BtcEngine.parseCommand("/tor status"))
  }

  @Test
  fun fakeTorRuntimeLifecycle() = runTest {
    val rt = FakeTorRuntime()
    assertEquals(TorState.Stopped, rt.state.value)
    rt.start()
    val ready = rt.awaitReady()
    assertTrue(ready is TorState.Ready)
    assertEquals("socks5h://127.0.0.1:39050", (ready as TorState.Ready).proxyUrl)
    rt.wipeCache()
    assertEquals(1, rt.wipeCount)
    assertEquals(1, rt.stopCount)
    assertEquals(TorState.Stopped, rt.state.value)
  }
}
