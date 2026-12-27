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
    val orientation = readExifOrientation(context, uri)
    val targetMaxEdge = if (compactMode) COMPACT_MAX_EDGE else STANDARD_MAX_EDGE
    val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
    val boundsStream = context.contentResolver.openInputStream(uri)
      ?: throw IllegalArgumentException("Unable to read selected image")
    boundsStream.use { inp ->
      // Note: BitmapFactory.decodeStream always returns null when inJustDecodeBounds = true.
      BitmapFactory.decodeStream(inp, null, bounds)
    }

    val rawW = bounds.outWidth
    val rawH = bounds.outHeight
    val decoded: Bitmap = if (rawW > 0 && rawH > 0) {
      val sampleSize = computeInSampleSize(rawW, rawH, targetMaxEdge)
      val decodeOpts = BitmapFactory.Options().apply {
        inSampleSize = sampleSize
        inPreferredConfig = Bitmap.Config.ARGB_8888
      }
      val pixelStream = context.contentResolver.openInputStream(uri)
        ?: throw IllegalArgumentException("Unable to read selected image")
      val bmp = pixelStream.use { inp ->
        BitmapFactory.decodeStream(inp, null, decodeOpts)
      }
      bmp ?: decodeWithImageDecoder(context, uri, targetMaxEdge)
        ?: throw IllegalArgumentException("Failed to decode image pixels")
    } else {
      decodeWithImageDecoder(context, uri, targetMaxEdge)
        ?: throw IllegalArgumentException("Unsupported or corrupt image file")
    }

    var oriented: Bitmap = decoded
    try {
      oriented = applyExifOrientation(decoded, orientation)
      if (oriented !== decoded) {
        decoded.recycle()
      }
      val encoded = encodeBoundedCleanBitmap(oriented, targetMaxEdge, maxBytes)
      val thumbB64 = generateThumbnailB64(oriented)
      return ProcessedImageResult(
        bytes = encoded.first,
        mime = encoded.second,
        width = encoded.third.first,
        height = encoded.third.second,
        thumbB64 = thumbB64,
      )
    } finally {
      if (!oriented.isRecycled) {
        oriented.recycle()
      }
    }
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
          val len = tempFile.length().toInt().coerceIn(0, 1024 * 1024)
          if (len > 0) tempFile.writeBytes(ByteArray(len))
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

  private fun encodeBoundedCleanBitmap(
    source: Bitmap,
    initialMaxEdge: Int,
    maxBytes: Int,
  ): Triple<ByteArray, String, Pair<Int, Int>> {
    val edges = listOf(initialMaxEdge, minOf(initialMaxEdge, 960), minOf(initialMaxEdge, 720), 512, 360)
      .distinct()
    val qualities = listOf(82, 70, 58, 44, 32)
    val format = webpFormat()

    for (edge in edges) {
      val scaled = downscaleToEdge(source, edge)
      try {
        for (q in qualities) {
          val baos = ByteArrayOutputStream()
          // Bitmap.compress writes pure pixel-encoded WebP/JPEG with zero EXIF/GPS/XMP headers.
          scaled.compress(format, q, baos)
          val bytes = baos.toByteArray()
          if (bytes.size <= maxBytes && !MediaAssembler.containsExifOrXmpMarkers(bytes)) {
            return Triple(bytes, "image/webp", scaled.width to scaled.height)
          }
        }
      } finally {
        if (scaled !== source && !scaled.isRecycled) {
          scaled.recycle()
        }
      }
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
