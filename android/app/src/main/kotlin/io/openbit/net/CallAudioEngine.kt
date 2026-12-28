package io.openbit.net

import android.annotation.SuppressLint
import android.content.Context
import android.media.AudioAttributes
import android.media.AudioDeviceInfo
import android.media.AudioFormat
import android.media.AudioManager
import android.media.AudioRecord
import android.media.AudioTrack
import android.media.MediaRecorder
import android.media.audiofx.AcousticEchoCanceler
import android.media.audiofx.NoiseSuppressor
import android.os.Build
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.concurrent.thread

class CallAudioEngine(context: Context) {
  companion object {
    const val SAMPLE_RATE = 16_000
    const val FRAME_SAMPLES = 640 // 40ms @ 16kHz -> ~324 bytes IMA-ADPCM (64 kbps)
  }

  private val appContext = context.applicationContext
  private val audioManager = appContext.getSystemService(Context.AUDIO_SERVICE) as? AudioManager

  private val running = AtomicBoolean(false)
  private var recordThread: Thread? = null
  private var audioRecord: AudioRecord? = null
  private var audioTrack: AudioTrack? = null
  private var aec: AcousticEchoCanceler? = null
  private var ns: NoiseSuppressor? = null

  @Volatile var muted: Boolean = false
  @Volatile var pttMode: Boolean = false
  @Volatile var pttPressed: Boolean = false
  @Volatile var speakerOn: Boolean = false
    private set

  fun start(onEncodedAudioFrame: (ByteArray) -> Unit) {
    startInternal(onEncodedAudioFrame = onEncodedAudioFrame, onRawPcmFrame = null)
  }

  fun startRawPcmCapture(onRawPcmFrame: (ShortArray) -> Unit) {
    startInternal(onEncodedAudioFrame = null, onRawPcmFrame = onRawPcmFrame)
  }

  @SuppressLint("MissingPermission")
  private fun startInternal(
    onEncodedAudioFrame: ((ByteArray) -> Unit)?,
    onRawPcmFrame: ((ShortArray) -> Unit)?,
  ) {
    if (!running.compareAndSet(false, true)) return

    try {
      audioManager?.mode = AudioManager.MODE_IN_COMMUNICATION
      setSpeakerphone(false)
    } catch (_: Exception) {
    }

    val minPlayBuf = AudioTrack.getMinBufferSize(
      SAMPLE_RATE,
      AudioFormat.CHANNEL_OUT_MONO,
      AudioFormat.ENCODING_PCM_16BIT,
    ).coerceAtLeast(FRAME_SAMPLES * 8)

    val track = AudioTrack.Builder()
      .setAudioAttributes(
        AudioAttributes.Builder()
          .setUsage(AudioAttributes.USAGE_VOICE_COMMUNICATION)
          .setContentType(AudioAttributes.CONTENT_TYPE_SPEECH)
          .build(),
      )
      .setAudioFormat(
        AudioFormat.Builder()
          .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
          .setSampleRate(SAMPLE_RATE)
          .setChannelMask(AudioFormat.CHANNEL_OUT_MONO)
          .build(),
      )
      .setBufferSizeInBytes(minPlayBuf)
      .setTransferMode(AudioTrack.MODE_STREAM)
      .build()
    audioTrack = track
    try {
      track.play()
    } catch (_: Exception) {
    }

    val minRecBuf = AudioRecord.getMinBufferSize(
      SAMPLE_RATE,
      AudioFormat.CHANNEL_IN_MONO,
      AudioFormat.ENCODING_PCM_16BIT,
    ).coerceAtLeast(FRAME_SAMPLES * 4)

    val rec = try {
      AudioRecord(
        MediaRecorder.AudioSource.VOICE_COMMUNICATION,
        SAMPLE_RATE,
        AudioFormat.CHANNEL_IN_MONO,
        AudioFormat.ENCODING_PCM_16BIT,
        minRecBuf,
      )
    } catch (_: SecurityException) {
      running.set(false)
      stop()
      return
    }

    if (rec.state != AudioRecord.STATE_INITIALIZED) {
      try {
        rec.release()
      } catch (_: Exception) {
      }
      running.set(false)
      stop()
      return
    }

    audioRecord = rec
    try {
      if (AcousticEchoCanceler.isAvailable()) {
        aec = AcousticEchoCanceler.create(rec.audioSessionId)?.apply { enabled = true }
      }
    } catch (_: Exception) {
    }
    try {
      if (NoiseSuppressor.isAvailable()) {
        ns = NoiseSuppressor.create(rec.audioSessionId)?.apply { enabled = true }
      }
    } catch (_: Exception) {
    }

    try {
      rec.startRecording()
    } catch (_: Exception) {
      running.set(false)
      stop()
      return
    }

    recordThread = thread(start = true, name = "openbit-call-rec") {
      val pcm = ShortArray(FRAME_SAMPLES)
      while (running.get()) {
        val read = try {
          rec.read(pcm, 0, FRAME_SAMPLES)
        } catch (_: Exception) {
          -1
        }
        if (read <= 0) {
          if (!running.get()) break
          continue
        }
        val shouldTransmit = !muted && (!pttMode || pttPressed)
        if (onRawPcmFrame != null) {
          if (shouldTransmit && read > 0) {
            val copy = ShortArray(FRAME_SAMPLES)
            System.arraycopy(pcm, 0, copy, 0, minOf(read, FRAME_SAMPLES))
            onRawPcmFrame(copy)
          } else {
            onRawPcmFrame(ShortArray(FRAME_SAMPLES))
          }
        } else if (shouldTransmit && onEncodedAudioFrame != null) {
          val encoded = ImaAdpcmCodec.encode(pcm, read)
          if (encoded.isNotEmpty()) {
            onEncodedAudioFrame(encoded)
          }
        }
      }
    }
  }

  fun playEncodedFrame(adpcmBytes: ByteArray) {
    if (!running.get()) return
    if (adpcmBytes.size < 4 || adpcmBytes.size > 4096) return
    val track = audioTrack ?: return
    val pcm = ImaAdpcmCodec.decode(adpcmBytes)
    if (pcm.isEmpty()) return
    try {
      track.write(pcm, 0, pcm.size)
    } catch (_: Exception) {
    }
  }

  fun playPcmFrame(pcm: ShortArray) {
    if (!running.get() || pcm.isEmpty()) return
    val track = audioTrack ?: return
    try {
      track.write(pcm, 0, pcm.size)
    } catch (_: Exception) {
    }
  }

  fun setSpeakerphone(enabled: Boolean) {
    speakerOn = enabled
    val am = audioManager ?: return
    try {
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
        if (enabled) {
          val speaker = am.availableCommunicationDevices
            .firstOrNull { it.type == AudioDeviceInfo.TYPE_BUILTIN_SPEAKER }
          if (speaker != null) {
            am.setCommunicationDevice(speaker)
          }
        } else {
          val earpiece = am.availableCommunicationDevices
            .firstOrNull { it.type == AudioDeviceInfo.TYPE_BUILTIN_EARPIECE }
          if (earpiece != null) {
            am.setCommunicationDevice(earpiece)
          } else {
            am.clearCommunicationDevice()
          }
        }
      } else {
        @Suppress("DEPRECATION")
        am.isSpeakerphoneOn = enabled
      }
    } catch (_: Exception) {
    }
  }

  fun stop() {
    running.set(false)
    try {
      recordThread?.join(350)
    } catch (_: Exception) {
    }
    recordThread = null

    try {
      aec?.release()
    } catch (_: Exception) {
    }
    aec = null

    try {
      ns?.release()
    } catch (_: Exception) {
    }
    ns = null

    try {
      audioRecord?.stop()
    } catch (_: Exception) {
    }
    try {
      audioRecord?.release()
    } catch (_: Exception) {
    }
    audioRecord = null

    try {
      audioTrack?.stop()
    } catch (_: Exception) {
    }
    try {
      audioTrack?.release()
    } catch (_: Exception) {
    }
    audioTrack = null

    try {
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
        audioManager?.clearCommunicationDevice()
      } else {
        @Suppress("DEPRECATION")
        audioManager?.isSpeakerphoneOn = false
      }
      audioManager?.mode = AudioManager.MODE_NORMAL
    } catch (_: Exception) {
    }
  }
}
