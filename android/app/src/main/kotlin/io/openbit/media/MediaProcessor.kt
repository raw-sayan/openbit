package io.openbit.media

import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.ImageDecoder
import android.graphics.Matrix
import android.media.ExifInterface
import android.net.Uri
import android.os.Build
import io.openbit.crypto.CryptoEngine
import java.io.ByteArrayOutputStream
import java.io.File
import kotlin.math.max
import kotlin.math.roundToInt

data class ProcessedImageResult(
  val bytes: ByteArray,
  val mime: String,
  val width: Int,
  val height: Int,
  val thumbB64: String?,
)

object MediaProcessor {
  const val STANDARD_MAX_EDGE = 1280
  const val COMPACT_MAX_EDGE = 512
  private const val THUMB_MAX_EDGE = 48
  private const val THUMB_MAX_BYTES = 1536

  fun processImageUri(
    context: Context,
    uri: Uri,
    compactMode: Boolean = false,
    maxBytes: Int = CryptoEngine.MAX_MEDIA_IMAGE_BYTES,
  ): ProcessedImageResult {
    val targetMaxEdge = if (compactMode) COMPACT_MAX_EDGE else STANDARD_MAX_EDGE
    val decoded: Bitmap = decodeSinglePass(context, uri, targetMaxEdge)
      ?: throw IllegalArgumentException("Unsupported or corrupt image file")

    try {
      val (encoded, thumbSource) = encodeBoundedCleanBitmap(decoded, targetMaxEdge, maxBytes)
      val thumbB64 = try {
        generateThumbnailB64(thumbSource)
      } finally {
        if (thumbSource !== decoded && !thumbSource.isRecycled) {
          thumbSource.recycle()
        }
      }
      return ProcessedImageResult(
        bytes = encoded.first,
        mime = encoded.second,
        width = encoded.third.first,
        height = encoded.third.second,
        thumbB64 = thumbB64,
      )
    } finally {
      if (!decoded.isRecycled) {
        decoded.recycle()
      }
    }
  }

  /**
   * Uses ImageDecoder on API 28+ to read, EXIF-orient, and downsample the URI in a single pass.
   * Falls back to BitmapFactory on API 26-27 or if ImageDecoder declines the source.
   */
  private fun decodeSinglePass(context: Context, uri: Uri, targetMaxEdge: Int): Bitmap? {
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
      val single = decodeWithImageDecoder(context, uri, targetMaxEdge)
      if (single != null) return single
    }
    val orientation = readExifOrientation(context, uri)
    val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
    val boundsStream = context.contentResolver.openInputStream(uri)
      ?: throw IllegalArgumentException("Unable to read selected image")
    boundsStream.use { inp ->
      BitmapFactory.decodeStream(inp, null, bounds)
    }
    val rawW = bounds.outWidth
    val rawH = bounds.outHeight
    if (rawW <= 0 || rawH <= 0) return null
    val sampleSize = computeInSampleSize(rawW, rawH, targetMaxEdge)
    val decodeOpts = BitmapFactory.Options().apply {
      inSampleSize = sampleSize
      inPreferredConfig = Bitmap.Config.ARGB_8888
    }
    val pixelStream = context.contentResolver.openInputStream(uri)
      ?: throw IllegalArgumentException("Unable to read selected image")
    val bmp = pixelStream.use { inp ->
      BitmapFactory.decodeStream(inp, null, decodeOpts)
    } ?: return null
    val oriented = applyExifOrientation(bmp, orientation)
    if (oriented !== bmp) {
      bmp.recycle()
    }
    return oriented
  }

  internal fun computeInSampleSize(rawW: Int, rawH: Int, targetMaxEdge: Int): Int {
    var sampleSize = 1
    while (max(rawW / sampleSize, rawH / sampleSize) > targetMaxEdge * 2) {
      sampleSize *= 2
    }
    return sampleSize
  }

  private fun decodeWithImageDecoder(context: Context, uri: Uri, targetMaxEdge: Int): Bitmap? {
    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) return null
    return try {
      val src = ImageDecoder.createSource(context.contentResolver, uri)
      ImageDecoder.decodeBitmap(src) { decoder, info, _ ->
        decoder.allocator = ImageDecoder.ALLOCATOR_SOFTWARE
        val w = info.size.width
        val h = info.size.height
        if (w > 0 && h > 0) {
          val sample = computeInSampleSize(w, h, targetMaxEdge)
          if (sample > 1) {
            decoder.setTargetSampleSize(sample)
          }
        }
      }
    } catch (_: Exception) {
      null
    }
  }

  fun processImageFileAndWipe(
    context: Context,
    tempFile: File,
    compactMode: Boolean = false,
    maxBytes: Int = CryptoEngine.MAX_MEDIA_IMAGE_BYTES,
  ): ProcessedImageResult {
    return try {
      processImageUri(context, Uri.fromFile(tempFile), compactMode, maxBytes)
    } finally {
      try {
        if (tempFile.exists()) {
          val len = tempFile.length().coerceAtMost(32L * 1024L * 1024L)
          if (len > 0L) {
            val zeros = ByteArray(minOf(len, 65_536L).toInt())
            tempFile.outputStream().use { out ->
              var remaining = len
              while (remaining > 0L) {
                val n = minOf(remaining, zeros.size.toLong()).toInt()
                out.write(zeros, 0, n)
                remaining -= n.toLong()
              }
            }
          }
          tempFile.delete()
        }
      } catch (_: Exception) {
      }
    }
  }

  private fun readExifOrientation(context: Context, uri: Uri): Int {
    return try {
      context.contentResolver.openInputStream(uri)?.use { inp ->
        ExifInterface(inp).getAttributeInt(
          ExifInterface.TAG_ORIENTATION,
          ExifInterface.ORIENTATION_NORMAL,
        )
      } ?: ExifInterface.ORIENTATION_NORMAL
    } catch (_: Exception) {
      ExifInterface.ORIENTATION_NORMAL
    }
  }

  private fun applyExifOrientation(src: Bitmap, orientation: Int): Bitmap {
    val matrix = Matrix()
    when (orientation) {
      ExifInterface.ORIENTATION_ROTATE_90 -> matrix.postRotate(90f)
      ExifInterface.ORIENTATION_ROTATE_180 -> matrix.postRotate(180f)
      ExifInterface.ORIENTATION_ROTATE_270 -> matrix.postRotate(270f)
      ExifInterface.ORIENTATION_FLIP_HORIZONTAL -> matrix.postScale(-1f, 1f)
      ExifInterface.ORIENTATION_FLIP_VERTICAL -> matrix.postScale(1f, -1f)
      ExifInterface.ORIENTATION_TRANSPOSE -> {
        matrix.postRotate(90f)
        matrix.postScale(-1f, 1f)
      }
      ExifInterface.ORIENTATION_TRANSVERSE -> {
        matrix.postRotate(270f)
        matrix.postScale(-1f, 1f)
      }
      else -> return src
    }
    return Bitmap.createBitmap(src, 0, 0, src.width, src.height, matrix, true)
  }

  @Suppress("DEPRECATION")
  private fun webpFormat(): Bitmap.CompressFormat =
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
      Bitmap.CompressFormat.WEBP_LOSSY
    } else {
      Bitmap.CompressFormat.WEBP
    }

  /**
   * Adaptive size-targeted WebP compression that avoids brute-forcing up to 25 encodes.
   * Preserves strict zero-EXIF/XMP verification on the final output bytes.
   */
  private fun encodeBoundedCleanBitmap(
    source: Bitmap,
    initialMaxEdge: Int,
    maxBytes: Int,
  ): Pair<Triple<ByteArray, String, Pair<Int, Int>>, Bitmap> {
    val edges = listOf(initialMaxEdge, minOf(initialMaxEdge, 960), minOf(initialMaxEdge, 720), 512, 360)
      .distinct()
    val format = webpFormat()
    val baos = ByteArrayOutputStream(minOf(maxBytes, 65_536))

    var edgeIdx = 0
    while (edgeIdx < edges.size) {
      val edge = edges[edgeIdx]
      val scaled = downscaleToEdge(source, edge)
      var keptForThumb = false
      try {
        val qualities = intArrayOf(78, 58, 38)
        for (qIdx in qualities.indices) {
          val q = qualities[qIdx]
          baos.reset()
          // Bitmap.compress writes pure pixel-encoded WebP with zero EXIF/GPS/XMP headers.
          scaled.compress(format, q, baos)
          val bytes = baos.toByteArray()
          if (bytes.size <= maxBytes && !MediaAssembler.containsExifOrXmpMarkers(bytes)) {
            keptForThumb = true
            return Triple(bytes, "image/webp", scaled.width to scaled.height) to scaled
          }
          // Jump directly to a smaller edge when way over budget instead of burning CPU on low qualities.
          if (qIdx == 0 && bytes.size > maxBytes * 2 && edgeIdx + 1 < edges.size) {
            val ratio = kotlin.math.sqrt(maxBytes.toDouble() / bytes.size.toDouble())
            val estEdge = (max(scaled.width, scaled.height) * ratio * 1.15).roundToInt()
            var nextIdx = edgeIdx + 1
            while (nextIdx + 1 < edges.size && edges[nextIdx] > estEdge) {
              nextIdx += 1
            }
            edgeIdx = nextIdx - 1
            break
          }
        }
      } finally {
        if (!keptForThumb && scaled !== source && !scaled.isRecycled) {
          scaled.recycle()
        }
      }
      edgeIdx += 1
    }
    throw IllegalArgumentException("Image exceeds ${maxBytes / 1024} KB limit after compression")
  }

  private fun generateThumbnailB64(source: Bitmap): String? {
    val thumb = downscaleToEdge(source, THUMB_MAX_EDGE)
    return try {
      val baos = ByteArrayOutputStream()
      thumb.compress(Bitmap.CompressFormat.JPEG, 45, baos)
      val bytes = baos.toByteArray()
      if (bytes.size <= THUMB_MAX_BYTES && !MediaAssembler.containsExifOrXmpMarkers(bytes)) {
        CryptoEngine.b64(bytes)
      } else {
        null
      }
    } catch (_: Exception) {
      null
    } finally {
      if (thumb !== source && !thumb.isRecycled) {
        thumb.recycle()
      }
    }
  }

  private fun downscaleToEdge(src: Bitmap, maxEdge: Int): Bitmap {
    val longest = max(src.width, src.height)
    if (longest <= maxEdge) return src
    val scale = maxEdge.toFloat() / longest.toFloat()
    val w = max(1, (src.width * scale).roundToInt())
    val h = max(1, (src.height * scale).roundToInt())
    return Bitmap.createScaledBitmap(src, w, h, true)
  }
}
