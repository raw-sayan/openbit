package io.openbit.media

import android.content.Context
import android.media.MediaPlayer
import android.media.MediaRecorder
import android.os.Build
import io.openbit.crypto.CryptoEngine
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.File
import kotlin.math.min
import kotlin.math.roundToInt

data class RecordedVoiceNote(
  val bytes: ByteArray,
  val mime: String,
  val durationMs: Long,
  val waveform: List<Int>,
)

data class VoiceRecordingUiState(
  val recording: Boolean = false,
  val elapsedMs: Long = 0L,
  val maxDurationMs: Long = VoiceAudioManager.STANDARD_MAX_DURATION_MS,
  val liveBars: List<Int> = emptyList(),
)

data class VoicePlaybackUiState(
  val activeMediaId: String? = null,
  val playing: Boolean = false,
  val positionMs: Long = 0L,
  val durationMs: Long = 0L,
  val speed: Float = 1.0f,
)

object VoiceWaveform {
  fun normalize(samples: List<Int>, targetBars: Int = 32): List<Int> {
    if (targetBars <= 0) return emptyList()
    if (samples.isEmpty()) return List(targetBars) { 12 }
    val peak = maxOf(1, samples.maxOrNull() ?: 1)
    val out = ArrayList<Int>(targetBars)
    for (i in 0 until targetBars) {
      val start = (i * samples.size) / targetBars
      val end = maxOf(start + 1, ((i + 1) * samples.size) / targetBars)
      var bucketMax = 0
      for (j in start until min(end, samples.size)) {
        if (samples[j] > bucketMax) bucketMax = samples[j]
      }
      val pct = ((bucketMax.toFloat() / peak.toFloat()) * 100f).roundToInt().coerceIn(8, 100)
      out.add(pct)
    }
    return out
  }
}

class VoiceAudioManager(
  context: Context,
  private val tempCache: MediaTempCache,
) {
  companion object {
    const val STANDARD_MAX_DURATION_MS = 60_000L
    const val BLE_MAX_DURATION_MS = 15_000L
    const val MIN_DURATION_MS = 500L
    private const val SAMPLE_RATE = 16_000
    private const val BIT_RATE = 24_000
  }

  private val appContext = context.applicationContext
  private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

  private val _recordingState = MutableStateFlow(VoiceRecordingUiState())
  val recordingState: StateFlow<VoiceRecordingUiState> = _recordingState.asStateFlow()

  private val _playbackState = MutableStateFlow(VoicePlaybackUiState())
  val playbackState: StateFlow<VoicePlaybackUiState> = _playbackState.asStateFlow()

  private var recorder: MediaRecorder? = null
  private var recordingFile: File? = null
  private var recordStartMs: Long = 0L
  private var activeMaxMs: Long = STANDARD_MAX_DURATION_MS
  private val rawSamples = ArrayList<Int>()
  private var meteringJob: Job? = null
  private var onAutoLimitReached: ((RecordedVoiceNote) -> Unit)? = null
  @Volatile private var autoStoppedRecently: Boolean = false

  private var player: MediaPlayer? = null
  private var activePlaybackFileId: String? = null
  private var playbackTickJob: Job? = null

  @Synchronized
  fun startRecording(
    maxDurationMs: Long = STANDARD_MAX_DURATION_MS,
    onAutoStop: ((RecordedVoiceNote) -> Unit)? = null,
  ): Boolean {
    if (recorder != null) return false
    stopPlayback()
    autoStoppedRecently = false

    val outFile = tempCache.createVoiceTempFile()
    val rec = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
      MediaRecorder(appContext)
    } else {
      @Suppress("DEPRECATION")
      MediaRecorder()
    }

    return try {
      rec.setAudioSource(MediaRecorder.AudioSource.MIC)
      rec.setOutputFormat(MediaRecorder.OutputFormat.MPEG_4)
      rec.setAudioEncoder(MediaRecorder.AudioEncoder.AAC)
      rec.setAudioChannels(1)
      rec.setAudioSamplingRate(SAMPLE_RATE)
      rec.setAudioEncodingBitRate(BIT_RATE)
      rec.setMaxDuration(maxDurationMs.toInt())
      rec.setMaxFileSize(CryptoEngine.MAX_MEDIA_VOICE_BYTES.toLong())
      rec.setOutputFile(outFile.absolutePath)
      rec.setOnInfoListener { _, what, _ ->
        if (
          what == MediaRecorder.MEDIA_RECORDER_INFO_MAX_DURATION_REACHED ||
          what == MediaRecorder.MEDIA_RECORDER_INFO_MAX_FILESIZE_REACHED
        ) {
          scope.launch {
            handleAutoLimitStop()
          }
        }
      }
      rec.prepare()
      rec.start()

      recorder = rec
      recordingFile = outFile
      recordStartMs = System.currentTimeMillis()
      activeMaxMs = maxDurationMs
      onAutoLimitReached = onAutoStop
      rawSamples.clear()
      _recordingState.value = VoiceRecordingUiState(
        recording = true,
        elapsedMs = 0L,
        maxDurationMs = maxDurationMs,
        liveBars = emptyList(),
      )

      meteringJob?.cancel()
      meteringJob = scope.launch {
        while (isActive && recorder != null) {
          val amp = try {
            recorder?.maxAmplitude ?: 0
          } catch (_: Exception) {
            0
          }
          rawSamples.add(amp)
          val elapsed = System.currentTimeMillis() - recordStartMs
          _recordingState.value = VoiceRecordingUiState(
            recording = true,
            elapsedMs = elapsed,
            maxDurationMs = activeMaxMs,
            liveBars = rawSamples.takeLast(24).map { ((it.coerceIn(0, 20000) / 20000f) * 100f).roundToInt().coerceIn(8, 100) },
          )
          if (elapsed >= activeMaxMs) {
            handleAutoLimitStop()
            break
          }
          delay(80L)
        }
      }
      true
    } catch (_: Exception) {
      try {
        rec.reset()
        rec.release()
      } catch (_: Exception) {
      }
      wipeFile(outFile)
      recorder = null
      recordingFile = null
      onAutoLimitReached = null
      _recordingState.value = VoiceRecordingUiState()
      false
    }
  }

  private fun handleAutoLimitStop() {
    val cb: ((RecordedVoiceNote) -> Unit)?
    val finished: RecordedVoiceNote?
    synchronized(this) {
      if (recorder == null) return
      cb = onAutoLimitReached
      finished = stopAndCollect()
      if (finished != null) {
        autoStoppedRecently = true
      }
    }
    if (finished != null) {
      cb?.invoke(finished)
    }
  }

  fun consumeAutoStoppedRecently(): Boolean {
    val v = autoStoppedRecently
    autoStoppedRecently = false
    return v
  }

  @Synchronized
  fun stopAndCollect(): RecordedVoiceNote? {
    meteringJob?.cancel()
    meteringJob = null
    val rec = recorder ?: return null
    val file = recordingFile
    val elapsed = System.currentTimeMillis() - recordStartMs
    val samplesCopy = rawSamples.toList()
    recorder = null
    recordingFile = null
    onAutoLimitReached = null
    rawSamples.clear()
    _recordingState.value = VoiceRecordingUiState()

    try {
      rec.stop()
    } catch (_: Exception) {
    }
    try {
      rec.reset()
      rec.release()
    } catch (_: Exception) {
    }

    if (file == null || !file.exists()) return null
    return try {
      if (elapsed < MIN_DURATION_MS) return null
      val bytes = file.readBytes()
      if (bytes.isEmpty() || bytes.size > CryptoEngine.MAX_MEDIA_VOICE_BYTES) return null
      RecordedVoiceNote(
        bytes = bytes,
        mime = "audio/mp4",
        durationMs = elapsed.coerceAtLeast(MIN_DURATION_MS),
        waveform = VoiceWaveform.normalize(samplesCopy, 32),
      )
    } catch (_: Exception) {
      null
    } finally {
      wipeFile(file)
    }
  }

  @Synchronized
  fun cancelRecording() {
    meteringJob?.cancel()
    meteringJob = null
    val rec = recorder
    val file = recordingFile
    recorder = null
    recordingFile = null
    onAutoLimitReached = null
    rawSamples.clear()
    _recordingState.value = VoiceRecordingUiState()

    if (rec != null) {
      try {
        rec.stop()
      } catch (_: Exception) {
      }
      try {
        rec.reset()
        rec.release()
      } catch (_: Exception) {
      }
    }
    wipeFile(file)
  }

  @Synchronized
  fun togglePlay(mediaId: String, audioBytes: ByteArray, fallbackDurationMs: Long = 0L) {
    val cur = _playbackState.value
    if (cur.activeMediaId == mediaId && player != null) {
      val mp = player!!
      if (mp.isPlaying) {
        mp.pause()
        _playbackState.value = cur.copy(playing = false, positionMs = mp.currentPosition.toLong())
        playbackTickJob?.cancel()
      } else {
        applyPlaybackSpeed(mp, cur.speed)
        mp.start()
        _playbackState.value = cur.copy(playing = true)
        startPlaybackTicker()
      }
      return
    }

    stopPlayback()
    val audioFile = tempCache.writeDecryptedVoiceFile(mediaId, audioBytes)
    val mp = MediaPlayer()
    try {
      mp.setDataSource(audioFile.absolutePath)
      mp.prepare()
      val speed = cur.speed
      applyPlaybackSpeed(mp, speed)
      val totalDur = mp.duration.toLong().takeIf { it > 0L } ?: fallbackDurationMs
      mp.setOnCompletionListener {
        playbackTickJob?.cancel()
        _playbackState.value = _playbackState.value.copy(
          playing = false,
          positionMs = 0L,
        )
      }
      mp.start()
      player = mp
      activePlaybackFileId = mediaId
      _playbackState.value = VoicePlaybackUiState(
        activeMediaId = mediaId,
        playing = true,
        positionMs = 0L,
        durationMs = totalDur,
        speed = speed,
      )
      startPlaybackTicker()
    } catch (_: Exception) {
      try {
        mp.release()
      } catch (_: Exception) {
      }
      tempCache.wipeDecryptedVoiceFile(mediaId)
      activePlaybackFileId = null
      _playbackState.value = VoicePlaybackUiState(speed = cur.speed)
    }
  }

  @Synchronized
  fun toggleSpeed() {
    val nextSpeed = if (_playbackState.value.speed >= 1.4f) 1.0f else 1.5f
    _playbackState.value = _playbackState.value.copy(speed = nextSpeed)
    player?.let { mp ->
      if (mp.isPlaying) {
        applyPlaybackSpeed(mp, nextSpeed)
      }
    }
  }

  private fun applyPlaybackSpeed(mp: MediaPlayer, speed: Float) {
    try {
      mp.playbackParams = mp.playbackParams.setSpeed(speed)
    } catch (_: Exception) {
    }
  }

  private fun startPlaybackTicker() {
    playbackTickJob?.cancel()
    playbackTickJob = scope.launch {
      while (isActive && player != null && player!!.isPlaying) {
        _playbackState.value = _playbackState.value.copy(
          positionMs = player!!.currentPosition.toLong(),
        )
        delay(100L)
      }
    }
  }

  @Synchronized
  fun stopPlayback() {
    playbackTickJob?.cancel()
    playbackTickJob = null
    player?.let { mp ->
      try {
        if (mp.isPlaying) mp.stop()
      } catch (_: Exception) {
      }
      try {
        mp.release()
      } catch (_: Exception) {
      }
    }
    player = null
    activePlaybackFileId?.let { tempCache.wipeDecryptedVoiceFile(it) }
    activePlaybackFileId = null
    _playbackState.value = VoicePlaybackUiState(speed = _playbackState.value.speed)
  }

  @Synchronized
  fun wipeDecryptedMedia(mediaId: String) {
    if (_playbackState.value.activeMediaId == mediaId || activePlaybackFileId == mediaId) {
      stopPlayback()
    } else {
      tempCache.wipeDecryptedVoiceFile(mediaId)
    }
  }

  fun wipeAll() {
    cancelRecording()
    stopPlayback()
    tempCache.wipeDecryptedDir()
  }

  private fun wipeFile(file: File?) {
    if (file == null) return
    try {
      if (file.exists()) {
        val len = file.length().toInt().coerceIn(0, 256 * 1024)
        if (len > 0) file.writeBytes(ByteArray(len))
        file.delete()
      }
    } catch (_: Exception) {
    }
  }
}
