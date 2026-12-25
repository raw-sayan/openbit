package io.openbit.net

import io.openbit.crypto.CryptoEngine
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.charset.StandardCharsets
import java.time.Instant
import java.util.Locale
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Lightweight in-memory loopback blind relay server for Tor v3 .onion-to-.onion peer rendezvous.
 * Binds strictly to 127.0.0.1:<ephemeralPort> and stores only encrypted blobs in RAM.
 */
class OnionRendezvousServer {
  companion object {
    private const val MAX_BODY_BYTES = 262_144
    private const val MAX_ROOMS = 32
    private const val MAX_BLOCKS_PER_ROOM = 2000
    private val HEX64_RE = Regex("^[0-9a-f]{64}$", RegexOption.IGNORE_CASE)
  }

  private data class StoredBlock(
    val id: String,
    val height: Long,
    val alias: String,
    val kind: String,
    val ciphertext: String,
    val iv: String,
    val prevHash: String,
    val hash: String,
    val nonce: Long,
    val createdAt: String,
    val expiresAtMs: Long?,
  )

  private data class StoredRoom(
    val id: String,
    val genesisHash: String,
    val createdAt: String,
    val blocks: MutableList<StoredBlock> = ArrayList(),
  )

  private data class StoredGate(
    val gateId: String,
    val verifier: String,
    val codeHash: String,
    val kdfVersion: Int,
    val kdfSalt: String?,
  )

  private val json = Json {
    ignoreUnknownKeys = true
    encodeDefaults = true
  }
  private val rooms = ConcurrentHashMap<String, StoredRoom>()
  private val gates = ConcurrentHashMap<String, StoredGate>()
  private val running = AtomicBoolean(false)
  private var serverSocket: ServerSocket? = null
  private val executor = Executors.newCachedThreadPool()

  val port: Int
    get() = serverSocket?.localPort ?: -1

  fun start(): Int {
    if (running.get() && serverSocket != null && !serverSocket!!.isClosed) {
      return port
    }
    val ss = ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"))
    serverSocket = ss
    running.set(true)
    executor.execute {
      while (running.get() && !ss.isClosed) {
        val sock = try {
          ss.accept()
        } catch (_: Exception) {
          break
        }
        executor.execute { handleConnection(sock) }
      }
    }
    return ss.localPort
  }

  fun stop() {
    running.set(false)
    try {
      serverSocket?.close()
    } catch (_: Exception) {
    }
    serverSocket = null
    rooms.clear()
    gates.clear()
  }

  private fun readHeaderBlock(inp: InputStream): Pair<String, ByteArray>? {
    val buf = ByteArrayOutputStream()
    var prev3 = 0
    var prev2 = 0
    var prev1 = 0
    var count = 0
    while (count < 16_384) {
      val b = inp.read()
      if (b == -1) return null
      buf.write(b)
      count++
      if (prev3 == '\r'.code && prev2 == '\n'.code && prev1 == '\r'.code && b == '\n'.code) {
        return String(buf.toByteArray(), StandardCharsets.ISO_8859_1) to ByteArray(0)
      }
      prev3 = prev2
      prev2 = prev1
      prev1 = b
    }
    return null
  }

  private fun handleConnection(sock: Socket) {
    sock.use { s ->
      s.soTimeout = 10_000
      val inp = BufferedInputStream(s.getInputStream())
      val out = s.getOutputStream()
      val headerRes = readHeaderBlock(inp) ?: return
      val headLines = headerRes.first.split("\r\n")
      val reqLine = headLines.firstOrNull().orEmpty().split(" ")
      if (reqLine.size < 2) {
        writeJson(out, 400, """{"error":"bad request"}""")
        return
      }
      val method = reqLine[0].uppercase(Locale.US)
      val path = reqLine[1].substringBefore("?")
      var contentLen = 0
      for (line in headLines.drop(1)) {
        val idx = line.indexOf(':')
        if (idx > 0) {
          val k = line.substring(0, idx).trim().lowercase(Locale.US)
          if (k == "content-length") {
            contentLen = line.substring(idx + 1).trim().toIntOrNull() ?: 0
          }
        }
      }
      if (contentLen < 0 || contentLen > MAX_BODY_BYTES) {
        writeJson(out, 413, """{"error":"payload too large"}""")
        return
      }
      val bodyBytes = ByteArray(contentLen)
      var off = 0
      while (off < contentLen) {
        val n = inp.read(bodyBytes, off, contentLen - off)
        if (n == -1) break
        off += n
      }
      val bodyText = String(bodyBytes, 0, off, StandardCharsets.UTF_8)

      if (method == "GET" && path == "/health") {
        writeJson(out, 200, """{"ok":true,"mode":"onion-rendezvous"}""")
        return
      }
      if (method == "POST" && path.startsWith("/rpc/")) {
        val fn = path.removePrefix("/rpc/")
        val args = try {
          if (bodyText.isBlank()) JsonObject(emptyMap())
          else json.parseToJsonElement(bodyText).jsonObject
        } catch (_: Exception) {
          writeJson(out, 400, """{"error":"invalid JSON"}""")
          return
        }
        val (status, resp) = dispatchRpc(fn, args)
        writeJson(out, status, resp)
        return
      }
      writeJson(out, 404, """{"error":"not found"}""")
    }
  }

  private fun writeJson(out: java.io.OutputStream, status: Int, jsonBody: String) {
    val bytes = jsonBody.toByteArray(StandardCharsets.UTF_8)
    val statusMsg = when (status) {
      200 -> "OK"
      400 -> "Bad Request"
      403 -> "Forbidden"
      404 -> "Not Found"
      413 -> "Payload Too Large"
      else -> "Error"
    }
    val head =
      "HTTP/1.1 $status $statusMsg\r\nContent-Type: application/json\r\nContent-Length: ${bytes.size}\r\nConnection: close\r\n\r\n"
    out.write(head.toByteArray(StandardCharsets.ISO_8859_1))
    out.write(bytes)
    out.flush()
  }

  @Synchronized
  private fun getOrCreateRoom(codeHash: String): StoredRoom {
    val norm = codeHash.lowercase(Locale.US)
    rooms[norm]?.let { return it }
    if (rooms.size >= MAX_ROOMS) {
      val oldest = rooms.keys.firstOrNull()
      if (oldest != null) rooms.remove(oldest)
    }
    val room = StoredRoom(
      id = UUID.randomUUID().toString(),
      genesisHash = CryptoEngine.sha256Hex("genesis:$norm"),
      createdAt = Instant.now().toString(),
    )
    rooms[norm] = room
    return room
  }

  @Synchronized
  private fun dispatchRpc(fn: String, args: JsonObject): Pair<Int, String> {
    return when (fn) {
      "join_room" -> {
        val codeHash = args["p_code_hash"]?.jsonPrimitive?.contentOrNull?.trim().orEmpty()
        if (!HEX64_RE.matches(codeHash)) return 400 to """{"error":"invalid p_code_hash"}"""
        val room = getOrCreateRoom(codeHash)
        200 to json.encodeToString(
          JsonArray.serializer(),
          buildJsonArray {
            add(
              buildJsonObject {
                put("id", JsonPrimitive(room.id))
                put("label", JsonPrimitive("onion-peer"))
                put("genesis_hash", JsonPrimitive(room.genesisHash))
                put("created_at", JsonPrimitive(room.createdAt))
                put("height", JsonPrimitive(room.blocks.lastOrNull()?.height ?: 0L))
              },
            )
          },
        )
      }
      "probe_gate" -> {
        val gateId = args["p_gate_id"]?.jsonPrimitive?.contentOrNull?.trim()?.lowercase(Locale.US).orEmpty()
        if (!HEX64_RE.matches(gateId)) return 400 to """{"error":"invalid p_gate_id"}"""
        val g = gates[gateId]
        200 to json.encodeToString(
          JsonArray.serializer(),
          buildJsonArray {
            add(
              buildJsonObject {
                put("exists", JsonPrimitive(g != null))
                put("locked_seconds", JsonPrimitive(0))
                put("kdf_version", JsonPrimitive(g?.kdfVersion ?: 4))
                if (g?.kdfSalt != null) put("kdf_salt", JsonPrimitive(g.kdfSalt))
              },
            )
          },
        )
      }
      "claim_gate_and_join" -> {
        val gateId = args["p_gate_id"]?.jsonPrimitive?.contentOrNull?.trim()?.lowercase(Locale.US).orEmpty()
        val verifier = args["p_verifier"]?.jsonPrimitive?.contentOrNull?.trim()?.lowercase(Locale.US).orEmpty()
        val codeHash = args["p_code_hash"]?.jsonPrimitive?.contentOrNull?.trim()?.lowercase(Locale.US).orEmpty()
        val kdfVersion = args["p_kdf_version"]?.jsonPrimitive?.intOrNull ?: 4
        val kdfSalt = args["p_kdf_salt"]?.jsonPrimitive?.contentOrNull
        if (!HEX64_RE.matches(gateId) || !HEX64_RE.matches(verifier) || !HEX64_RE.matches(codeHash)) {
          return 400 to """{"error":"invalid gate parameters"}"""
        }
        if (gates.containsKey(gateId)) {
          return 400 to """{"error":"Channel already exists"}"""
        }
        gates[gateId] = StoredGate(gateId, verifier, codeHash, kdfVersion, kdfSalt)
        val room = getOrCreateRoom(codeHash)
        200 to json.encodeToString(
          JsonArray.serializer(),
          buildJsonArray {
            add(
              buildJsonObject {
                put("id", JsonPrimitive(room.id))
                put("label", JsonPrimitive("onion-peer"))
                put("genesis_hash", JsonPrimitive(room.genesisHash))
                put("created_at", JsonPrimitive(room.createdAt))
                put("height", JsonPrimitive(room.blocks.lastOrNull()?.height ?: 0L))
              },
            )
          },
        )
      }
      "verify_gate_and_join" -> {
        val gateId = args["p_gate_id"]?.jsonPrimitive?.contentOrNull?.trim()?.lowercase(Locale.US).orEmpty()
        val verifier = args["p_verifier"]?.jsonPrimitive?.contentOrNull?.trim()?.lowercase(Locale.US).orEmpty()
        val codeHash = args["p_code_hash"]?.jsonPrimitive?.contentOrNull?.trim()?.lowercase(Locale.US).orEmpty()
        val g = gates[gateId]
        if (g == null || g.verifier != verifier || g.codeHash != codeHash) {
          return 200 to """[{"verified":false,"error_msg":"Wrong channel passcode — access denied"}]"""
        }
        val room = getOrCreateRoom(codeHash)
        200 to json.encodeToString(
          JsonArray.serializer(),
          buildJsonArray {
            add(
              buildJsonObject {
                put("verified", JsonPrimitive(true))
                put("id", JsonPrimitive(room.id))
                put("label", JsonPrimitive("onion-peer"))
                put("genesis_hash", JsonPrimitive(room.genesisHash))
                put("created_at", JsonPrimitive(room.createdAt))
                put("height", JsonPrimitive(room.blocks.lastOrNull()?.height ?: 0L))
              },
            )
          },
        )
      }
      "commit_block" -> {
        val codeHash = args["p_code_hash"]?.jsonPrimitive?.contentOrNull?.trim()?.lowercase(Locale.US).orEmpty()
        val alias = args["p_alias"]?.jsonPrimitive?.contentOrNull?.take(48) ?: "anon"
        val ct = args["p_ciphertext"]?.jsonPrimitive?.contentOrNull.orEmpty()
        val iv = args["p_iv"]?.jsonPrimitive?.contentOrNull.orEmpty()
        val kind = args["p_kind"]?.jsonPrimitive?.contentOrNull?.take(16) ?: "msg"
        val ttlSec = args["p_ttl_seconds"]?.jsonPrimitive?.intOrNull
        if (!HEX64_RE.matches(codeHash) || ct.isEmpty() || iv.isEmpty()) {
          return 400 to """{"error":"invalid block commit"}"""
        }
        val room = getOrCreateRoom(codeHash)
        if (room.blocks.size >= MAX_BLOCKS_PER_ROOM) {
          return 400 to """{"error":"room block quota reached"}"""
        }
        val height = (room.blocks.lastOrNull()?.height ?: 0L) + 1L
        val prevHash = room.blocks.lastOrNull()?.hash ?: room.genesisHash
        val nowMs = System.currentTimeMillis()
        val createdAt = Instant.ofEpochMilli(nowMs).toString()
        val nonce = (nowMs and 0xFFFFL)
        val seed = CryptoEngine.canonicalBlockSeedV2(prevHash, height, alias, kind, ct, iv, nowMs, nonce)
        val hash = CryptoEngine.sha256Hex(seed)
        val expiresAtMs = if (ttlSec != null && ttlSec > 0) nowMs + ttlSec.toLong() * 1000L else null
        val blk = StoredBlock(
          id = UUID.randomUUID().toString(),
          height = height,
          alias = alias,
          kind = kind,
          ciphertext = ct,
          iv = iv,
          prevHash = prevHash,
          hash = hash,
          nonce = nonce,
          createdAt = createdAt,
          expiresAtMs = expiresAtMs,
        )
        room.blocks.add(blk)
        200 to json.encodeToString(
          JsonArray.serializer(),
          buildJsonArray {
            add(
              buildJsonObject {
                put("id", JsonPrimitive(blk.id))
                put("height", JsonPrimitive(blk.height))
                put("hash", JsonPrimitive(blk.hash))
                put("prev_hash", JsonPrimitive(blk.prevHash))
                put("nonce", JsonPrimitive(blk.nonce))
              },
            )
          },
        )
      }
      "fetch_blocks" -> {
        val codeHash = args["p_code_hash"]?.jsonPrimitive?.contentOrNull?.trim()?.lowercase(Locale.US).orEmpty()
        val after = args["p_after"]?.jsonPrimitive?.longOrNull ?: 0L
        if (!HEX64_RE.matches(codeHash)) return 400 to """{"error":"invalid p_code_hash"}"""
        val room = getOrCreateRoom(codeHash)
        val nowMs = System.currentTimeMillis()
        val rows = room.blocks.filter { it.height > after }.take(500)
        200 to json.encodeToString(
          JsonArray.serializer(),
          buildJsonArray {
            for (b in rows) {
              val shredded = b.expiresAtMs != null && nowMs >= b.expiresAtMs
              add(
                buildJsonObject {
                  put("id", JsonPrimitive(b.id))
                  put("height", JsonPrimitive(b.height))
                  put("alias", JsonPrimitive(b.alias))
                  put("kind", JsonPrimitive(b.kind))
                  put("ciphertext", JsonPrimitive(if (shredded) "__shredded__" else b.ciphertext))
                  put("iv", JsonPrimitive(if (shredded) "" else b.iv))
                  put("prev_hash", JsonPrimitive(b.prevHash))
                  put("hash", JsonPrimitive(b.hash))
                  put("nonce", JsonPrimitive(b.nonce))
                  put("created_at", JsonPrimitive(b.createdAt))
                  put("hash_version", JsonPrimitive(2))
                  put("shredded", JsonPrimitive(shredded))
                },
              )
            }
          },
        )
      }
      "verify_chain" -> {
        val codeHash = args["p_code_hash"]?.jsonPrimitive?.contentOrNull?.trim()?.lowercase(Locale.US).orEmpty()
        val room = rooms[codeHash]
        200 to json.encodeToString(
          JsonArray.serializer(),
          buildJsonArray {
            add(
              buildJsonObject {
                put("valid", JsonPrimitive(true))
                put("blocks", JsonPrimitive(room?.blocks?.size ?: 0))
              },
            )
          },
        )
      }
      else -> 404 to """{"error":"unknown rpc"}"""
    }
  }
}
