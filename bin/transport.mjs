/**
 * Pluggable transport for OpenBit CLI:
 *  - Supabase encrypted RPCs (default when configured)
 *  - Self-hosted blind relay (`--relay http://...` or `.onion`)
 *  - Zero-dependency SOCKS5h proxy (`--tor` / `OPENBIT_PROXY=socks5h://127.0.0.1:9050`)
 *    so DNS resolution happens inside Tor with zero local IP or DNS leaks.
 */

import { spawn, spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import tls from "node:tls";
import zlib from "node:zlib";
import { createClient } from "@supabase/supabase-js";
import { createNostrMeshTransport } from "./nostr-transport.mjs";

export function parseProxyUrl(raw) {
  if (!raw) return null;
  const normalized = raw.includes("://") ? raw : `socks5h://${raw}`;
  const u = new URL(normalized);
  if (!u.protocol.startsWith("socks5")) {
    throw new Error(`Unsupported proxy scheme "${u.protocol}" — expected socks5h://host:port`);
  }
  return {
    host: u.hostname || "127.0.0.1",
    port: Number(u.port || 9050),
  };
}

function readBytes(socket, n, timeoutMs = 15_000) {
  return new Promise((resolve, reject) => {
    let buf = Buffer.alloc(0);
    const timer = setTimeout(() => {
      cleanup();
      reject(new Error("SOCKS5 timeout"));
    }, timeoutMs);

    function onData(chunk) {
      buf = Buffer.concat([buf, chunk]);
      if (buf.length >= n) {
        const out = buf.subarray(0, n);
        const rest = buf.subarray(n);
        cleanup();
        if (rest.length > 0) socket.unshift(rest);
        resolve(out);
      }
    }
    function onErr(err) {
      cleanup();
      reject(err);
    }
    function onClose() {
      cleanup();
      reject(new Error("SOCKS5 socket closed"));
    }
    function cleanup() {
      clearTimeout(timer);
      socket.pause();
      socket.off("data", onData);
      socket.off("error", onErr);
      socket.off("close", onClose);
    }

    socket.on("data", onData);
    socket.on("error", onErr);
    socket.on("close", onClose);
    socket.resume();
  });
}

const MAX_SOCKS_RESPONSE_BYTES = 4 * 1024 * 1024;
const SOCKS_IO_TIMEOUT_MS = 20_000;
const HEADER_TOKEN_RE = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;
const CTL_OR_CRLF_RE = /[\r\n\0]/;

function assertSafeHeaderLine(name, value) {
  if (!HEADER_TOKEN_RE.test(name)) {
    throw new Error(`Invalid HTTP header name: ${name}`);
  }
  if (CTL_OR_CRLF_RE.test(value)) {
    throw new Error(`Invalid HTTP header value for ${name}`);
  }
}

/** Open a TCP (or TLS) tunnel through a SOCKS5h proxy (domain resolved remotely by proxy). */
export async function openSocks5Socket(
  proxy,
  targetHost,
  targetPort,
  useTls,
  { ioTimeoutMs = SOCKS_IO_TIMEOUT_MS } = {},
) {
  const hostBytes = Buffer.from(targetHost, "utf8");
  if (hostBytes.length === 0 || hostBytes.length > 255) {
    throw new Error(`Invalid target hostname length (${hostBytes.length}) for SOCKS5`);
  }
  if (!Number.isInteger(targetPort) || targetPort < 1 || targetPort > 65535) {
    throw new Error(`Invalid target port for SOCKS5: ${targetPort}`);
  }

  const socket = net.connect(proxy.port, proxy.host);
  socket.setTimeout(SOCKS_IO_TIMEOUT_MS, () => {
    socket.destroy(new Error("SOCKS5 connection timed out"));
  });
  await new Promise((resolve, reject) => {
    socket.once("connect", resolve);
    socket.once("error", reject);
  });

  // Greeting: version 5, 1 auth method (0x00 = no auth)
  socket.write(Buffer.from([0x05, 0x01, 0x00]));
  const authReply = await readBytes(socket, 2);
  if (authReply[0] !== 0x05 || authReply[1] !== 0x00) {
    socket.destroy();
    throw new Error("SOCKS5 proxy rejected no-auth handshake");
  }

  // CONNECT request with ATYP=0x03 (domain name — prevents local DNS leaks)
  const req = Buffer.alloc(7 + hostBytes.length);
  req[0] = 0x05;
  req[1] = 0x01; // CONNECT
  req[2] = 0x00;
  req[3] = 0x03; // DOMAINNAME
  req[4] = hostBytes.length;
  hostBytes.copy(req, 5);
  req.writeUInt16BE(targetPort, 5 + hostBytes.length);
  socket.write(req);

  const head = await readBytes(socket, 4);
  if (head[1] !== 0x00) {
    socket.destroy();
    throw new Error(`SOCKS5 CONNECT failed (code ${head[1]})`);
  }
  const atyp = head[3];
  if (atyp === 0x01) await readBytes(socket, 6);
  else if (atyp === 0x04) await readBytes(socket, 18);
  else if (atyp === 0x03) {
    const lenBuf = await readBytes(socket, 1);
    await readBytes(socket, lenBuf[0] + 2);
  }

  if (ioTimeoutMs !== SOCKS_IO_TIMEOUT_MS) {
    socket.setTimeout(ioTimeoutMs);
  }

  if (!useTls) return socket;

  return new Promise((resolve, reject) => {
    const tlsSock = tls.connect({ socket, servername: targetHost }, () => resolve(tlsSock));
    tlsSock.once("error", reject);
  });
}

function decodeChunkedBody(rawBuf) {
  const out = [];
  let offset = 0;
  let total = 0;
  while (offset < rawBuf.length) {
    const crlf = rawBuf.indexOf("\r\n", offset);
    if (crlf === -1) break;
    const sizeHex = rawBuf.subarray(offset, crlf).toString("ascii").split(";")[0].trim();
    if (!/^[0-9a-fA-F]+$/.test(sizeHex)) break;
    const len = parseInt(sizeHex, 16);
    if (!Number.isFinite(len) || len <= 0) break;
    const start = crlf + 2;
    if (start + len > rawBuf.length) break;
    total += len;
    if (total > MAX_SOCKS_RESPONSE_BYTES) {
      throw new Error("SOCKS5 chunked response exceeded max size");
    }
    out.push(rawBuf.subarray(start, start + len));
    offset = start + len + 2;
  }
  return Buffer.concat(out);
}

/** Minimal HTTP/1.1 fetch implementation routed via SOCKS5h proxy (for Tor `--tor`). */
export function createSocksFetch(proxyUrl) {
  const proxy = parseProxyUrl(proxyUrl);
  if (!proxy) return fetch;

  return async function socksFetch(input, init = {}) {
    const url = new URL(typeof input === "string" ? input : input.url);
    if (url.protocol !== "https:" && url.protocol !== "http:") {
      throw new Error(`Unsupported protocol over SOCKS5: ${url.protocol}`);
    }
    const isHttps = url.protocol === "https:";
    const port = Number(url.port || (isHttps ? 443 : 80));
    const method = (init.method ?? "GET").toUpperCase();
    if (!/^[A-Z]+$/.test(method)) {
      throw new Error(`Invalid HTTP method: ${method}`);
    }
    const pathAndQuery = `${url.pathname}${url.search}`;
    if (CTL_OR_CRLF_RE.test(pathAndQuery) || pathAndQuery.includes(" ")) {
      throw new Error("Unsafe HTTP request path");
    }

    const headers = new Headers(init.headers);
    if (!headers.has("host")) headers.set("host", url.host);
    headers.set("connection", "close");

    let bodyBuf = Buffer.alloc(0);
    if (init.body !== undefined && init.body !== null) {
      bodyBuf = Buffer.isBuffer(init.body) ? init.body : Buffer.from(String(init.body), "utf8");
      if (!headers.has("content-length")) headers.set("content-length", String(bodyBuf.length));
    }

    let rawReq = `${method} ${pathAndQuery} HTTP/1.1\r\n`;
    headers.forEach((v, k) => {
      assertSafeHeaderLine(k, v);
      rawReq += `${k}: ${v}\r\n`;
    });
    rawReq += "\r\n";

    const socket = await openSocks5Socket(proxy, url.hostname, port, isHttps);
    socket.write(rawReq);
    if (bodyBuf.length > 0) socket.write(bodyBuf);

    const chunks = [];
    let totalBytes = 0;
    await new Promise((resolve, reject) => {
      const cleanup = () => {
        socket.off("data", onData);
        socket.off("end", onEnd);
        socket.off("error", onErr);
      };
      const onData = (c) => {
        totalBytes += c.length;
        if (totalBytes > MAX_SOCKS_RESPONSE_BYTES) {
          cleanup();
          socket.destroy();
          reject(new Error("HTTP response over SOCKS5 exceeded max buffer (4 MB)"));
          return;
        }
        chunks.push(c);
      };
      const onEnd = () => {
        cleanup();
        resolve();
      };
      const onErr = (err) => {
        cleanup();
        reject(err);
      };
      socket.on("data", onData);
      socket.on("end", onEnd);
      socket.on("error", onErr);
      socket.resume();
    });

    const full = Buffer.concat(chunks);
    const sep = full.indexOf("\r\n\r\n");
    if (sep === -1) throw new Error("Malformed HTTP response over SOCKS5");
    const headLines = full.subarray(0, sep).toString("latin1").split("\r\n");
    const statusMatch = /^HTTP\/\d\.\d\s+(\d{3})/.exec(headLines[0] ?? "");
    const status = statusMatch ? Number(statusMatch[1]) : 502;
    const resHeaders = new Headers();
    for (const line of headLines.slice(1)) {
      const idx = line.indexOf(":");
      if (idx > 0) resHeaders.append(line.slice(0, idx).trim(), line.slice(idx + 1).trim());
    }
    let resBody = full.subarray(sep + 4);
    if ((resHeaders.get("transfer-encoding") ?? "").toLowerCase().includes("chunked")) {
      resBody = decodeChunkedBody(resBody);
    }
    const nullBodyStatus = status === 204 || status === 205 || status === 304;
    return new Response(nullBodyStatus ? null : resBody, { status, headers: resHeaders });
  };
}

export function validateRelayEndpointUrl(rawUrl, { hasProxy = false } = {}) {
  const clean = String(rawUrl ?? "")
    .trim()
    .replace(/\/+$/, "");
  if (!clean) return "";
  let u;
  try {
    u = new URL(clean);
  } catch {
    throw new Error(`Invalid relay URL: "${rawUrl}"`);
  }
  if (u.protocol === "https:") {
    return clean;
  }
  if (u.protocol === "http:") {
    if (isLoopbackEndpoint(clean)) {
      return clean;
    }
    if (isOnionEndpoint(clean)) {
      if (!hasProxy) {
        throw new Error("Refusing .onion relay without active Tor SOCKS5h proxy (fail-closed)");
      }
      return clean;
    }
    throw new Error(
      `Refusing cleartext http:// remote relay "${clean}" — HTTPS or .onion over Tor required`,
    );
  }
  throw new Error(`Unsupported relay scheme "${u.protocol}" — expected https:// or .onion`);
}

/**
 * Create a unified ledger + Mempool transport client supporting:
 *  - Multi-relay Nostr Mesh (`mode: "nostr-mesh"` — zero-server default)
 *  - Custom blind relay (`--relay`)
 *  - Optional legacy Supabase RPCs (`--supabase`)
 *  - Tor SOCKS5h proxy (`--tor` or `proxyUrl`)
 */
export function createCliTransport({
  supabaseUrl = "",
  supabaseKey = "",
  relayUrl = "",
  proxyUrl = "",
  mode = "",
  nostrRelays = null,
  allowDirect = false,
  powBits,
  jitterWindowSec,
  minAcks,
} = {}) {
  const fetcher = proxyUrl ? createSocksFetch(proxyUrl) : fetch;
  const cleanRelay = validateRelayEndpointUrl(relayUrl, { hasProxy: Boolean(proxyUrl) });

  if (cleanRelay) {
    return {
      mode: proxyUrl ? "relay+tor" : "relay",
      endpoint: cleanRelay,
      fetcher,
      async rpc(fn, args) {
        try {
          const res = await fetcher(`${cleanRelay}/rpc/${fn}`, {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify(args),
          });
          const payload = await res.json();
          if (!res.ok) {
            return { data: null, error: { message: payload?.error ?? `Relay HTTP ${res.status}` } };
          }
          return { data: payload, error: null };
        } catch (err) {
          return {
            data: null,
            error: { message: err instanceof Error ? err.message : "Relay network error" },
          };
        }
      },
    };
  }

  if (mode === "nostr-mesh" || (!supabaseUrl && !supabaseKey)) {
    const mesh = createNostrMeshTransport({
      relays: nostrRelays,
      proxyUrl,
      allowDirect,
      ...(powBits !== undefined ? { powBits } : {}),
      ...(jitterWindowSec !== undefined ? { jitterWindowSec } : {}),
      ...(minAcks !== undefined ? { minAcks } : {}),
    });
    return {
      mode: mesh.mode,
      endpoint: mesh.relays.join(","),
      fetcher,
      mesh,
      publishSealedBlock(opts) {
        return mesh.publishSealedBlock(opts);
      },
      fetchSealedBlocks(opts) {
        return mesh.fetchSealedBlocks(opts);
      },
      close() {
        mesh.close();
      },
      async rpc(fn) {
        return {
          data: null,
          error: { message: `RPC ${fn} is disabled in zero-server nostr-mesh mode` },
        };
      },
    };
  }

  if (!supabaseUrl || !supabaseKey) {
    throw new Error("Missing SUPABASE_URL / SUPABASE_PUBLISHABLE_KEY (or pass --relay <url>)");
  }
  validateRelayEndpointUrl(supabaseUrl, { hasProxy: Boolean(proxyUrl) });

  const supabase = createClient(supabaseUrl, supabaseKey, {
    auth: { persistSession: false },
    ...(proxyUrl ? { global: { fetch: fetcher } } : {}),
  });

  return {
    mode: proxyUrl ? "supabase+tor" : "supabase",
    endpoint: supabaseUrl,
    fetcher,
    rpc(fn, args) {
      return supabase.rpc(fn, args);
    },
  };
}

export function isLoopbackEndpoint(rawUrl) {
  if (!rawUrl) return false;
  try {
    const u = new URL(rawUrl);
    const h = u.hostname.toLowerCase();
    return h === "127.0.0.1" || h === "localhost" || h === "::1" || h === "[::1]";
  } catch {
    return false;
  }
}

export function isOnionEndpoint(rawUrl) {
  if (!rawUrl) return false;
  try {
    const u = new URL(rawUrl);
    return u.hostname.toLowerCase().endsWith(".onion");
  } catch {
    return false;
  }
}

export function probeSocks5Port(host = "127.0.0.1", port = 9050, timeoutMs = 450) {
  return new Promise((resolve) => {
    let done = false;
    const socket = net.connect({ host, port });
    const finish = (ok) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      socket.destroy();
      resolve(ok);
    };
    const timer = setTimeout(() => finish(false), timeoutMs);
    socket.once("error", () => finish(false));
    socket.once("connect", () => {
      socket.write(Buffer.from([0x05, 0x01, 0x00]));
      socket.once("data", (chunk) => {
        finish(chunk.length >= 2 && chunk[0] === 0x05 && chunk[1] === 0x00);
      });
    });
  });
}

export async function detectTorProxy({
  host = "127.0.0.1",
  ports = [9050, 9150],
  timeoutMs = 450,
} = {}) {
  for (const port of ports) {
    if (await probeSocks5Port(host, port, timeoutMs)) {
      return `socks5h://${host}:${port}`;
    }
  }
  return null;
}

export const TOR_EXPERT_BUNDLE_VERSION = "16.0.4";
export const TOR_EXPERT_BUNDLE_BASE_URL = `https://archive.torproject.org/tor-package-archive/torbrowser/${TOR_EXPERT_BUNDLE_VERSION}`;

export const TOR_EXPERT_BUNDLE_TARGETS = {
  "win32:x64": {
    filename: `tor-expert-bundle-windows-x86_64-${TOR_EXPERT_BUNDLE_VERSION}.tar.gz`,
    sha256: "a604c095282582fb7a466a47c945715f0ea148cbe8bbfe71a070970c702dbbd9",
    binRel: path.join("tor", "tor.exe"),
  },
  "win32:ia32": {
    filename: `tor-expert-bundle-windows-i686-${TOR_EXPERT_BUNDLE_VERSION}.tar.gz`,
    sha256: "321a3a27026edbf40d0576515ea0c133b9848e36dd0e4c0e3c318d1704ce9db9",
    binRel: path.join("tor", "tor.exe"),
  },
  "linux:x64": {
    filename: `tor-expert-bundle-linux-x86_64-${TOR_EXPERT_BUNDLE_VERSION}.tar.gz`,
    sha256: "a5ac5838df392c793e98170ff86b4de01d85e9ac11a6471e5c8b6b60c83fc6c7",
    binRel: path.join("tor", "tor"),
  },
  "linux:arm64": {
    filename: `tor-expert-bundle-linux-aarch64-${TOR_EXPERT_BUNDLE_VERSION}.tar.gz`,
    sha256: "e0d3c391e5e94a9052e2a88c3d37548923b6f4a1b6011645d399a0ee7932ce98",
    binRel: path.join("tor", "tor"),
  },
  "darwin:arm64": {
    filename: `tor-expert-bundle-macos-aarch64-${TOR_EXPERT_BUNDLE_VERSION}.tar.gz`,
    sha256: "cad68d130daeaa24a10a6dd3c42174f5c20cbc0a91e84a9e0a88422fafebf0c8",
    binRel: path.join("tor", "tor"),
  },
  "darwin:x64": {
    filename: `tor-expert-bundle-macos-x86_64-${TOR_EXPERT_BUNDLE_VERSION}.tar.gz`,
    sha256: "ef8d2b4e251b4649816caccac4b1006c0b44aa1d61ee7f08f3e10bb7724a6fd0",
    binRel: path.join("tor", "tor"),
  },
};

export function getOpenBitConfigDir() {
  return process.env.OPENBIT_CONFIG_DIR?.trim() || path.join(os.homedir(), ".openbit");
}

export function getManagedTorRuntimeDir(configDir = getOpenBitConfigDir()) {
  return path.join(configDir, "tor-runtime");
}

export function getManagedTorDataDir(configDir = getOpenBitConfigDir()) {
  return path.join(configDir, "tor-data");
}

export function resetTorData(configDir = getOpenBitConfigDir()) {
  const dataDir = getManagedTorDataDir(configDir);
  try {
    if (fs.existsSync(dataDir)) {
      fs.rmSync(dataDir, { recursive: true, force: true });
    }
  } catch {
    /* ignore */
  }
}

function readTarString(buf, start, len) {
  let end = start;
  const max = start + len;
  while (end < max && buf[end] !== 0) end++;
  return buf.subarray(start, end).toString("utf8");
}

function isSafeRelativeTarPath(entryName) {
  if (!entryName || entryName.includes("\0")) return false;
  if (entryName.startsWith("/") || entryName.startsWith("\\")) return false;
  if (/^[A-Za-z]:/.test(entryName)) return false;
  const parts = entryName.replace(/\\/g, "/").split("/");
  return !parts.some((p) => p === "..");
}

/**
 * Safely extract a gzipped tar archive into destDir, rejecting path traversal,
 * symlinks, hardlinks, and device nodes.
 */
export function extractTarGzSafely(tarGzBuffer, destDir) {
  const tarBuf = zlib.gunzipSync(tarGzBuffer);
  const resolvedDest = path.resolve(destDir);
  fs.mkdirSync(resolvedDest, { recursive: true, mode: 0o700 });

  let offset = 0;
  let gnuLongName = null;

  while (offset + 512 <= tarBuf.length) {
    const header = tarBuf.subarray(offset, offset + 512);
    offset += 512;

    if (header.every((b) => b === 0)) {
      break;
    }

    const nameRaw = readTarString(header, 0, 100);
    const modeOctal = readTarString(header, 100, 8).trim();
    const sizeOctal = readTarString(header, 124, 12).trim().replace(/\0/g, "");
    const typeFlag = String.fromCharCode(header[156] || 48);
    const prefix = readTarString(header, 345, 155);

    const size = sizeOctal ? parseInt(sizeOctal, 8) : 0;
    if (!Number.isFinite(size) || size < 0) {
      throw new Error("Invalid tar entry size");
    }
    const paddedSize = Math.ceil(size / 512) * 512;
    if (offset + paddedSize > tarBuf.length) {
      throw new Error("Truncated tar archive entry");
    }
    const data = tarBuf.subarray(offset, offset + size);
    offset += paddedSize;

    if (typeFlag === "L") {
      gnuLongName = data.toString("utf8").replace(/\0+$/, "");
      continue;
    }
    if (typeFlag === "x" || typeFlag === "g" || typeFlag === "K") {
      continue;
    }

    const relRaw = gnuLongName ?? (prefix ? `${prefix}/${nameRaw}` : nameRaw);
    gnuLongName = null;
    const relClean = relRaw.replace(/^\.\/+/, "");
    if (!relClean || relClean === ".") continue;

    if (!isSafeRelativeTarPath(relClean)) {
      throw new Error(`Unsafe tar entry path rejected: ${relRaw}`);
    }
    // Block symlinks ('2'), hardlinks ('1'), char/block/fifo nodes ('3','4','6')
    if (typeFlag !== "0" && typeFlag !== "\0" && typeFlag !== "5") {
      throw new Error(`Unsupported tar entry type "${typeFlag}" for ${relClean}`);
    }

    const outPath = path.resolve(resolvedDest, relClean);
    if (outPath !== resolvedDest && !outPath.startsWith(resolvedDest + path.sep)) {
      throw new Error(`Path traversal rejected: ${relRaw}`);
    }

    if (typeFlag === "5") {
      fs.mkdirSync(outPath, { recursive: true, mode: 0o700 });
      continue;
    }

    fs.mkdirSync(path.dirname(outPath), { recursive: true, mode: 0o700 });
    const parsedMode = modeOctal ? parseInt(modeOctal, 8) & 0o777 : 0o644;
    const fileMode = parsedMode & 0o111 ? 0o755 : 0o644;
    fs.writeFileSync(outPath, data, { mode: fileMode });
    if (process.platform !== "win32") {
      try {
        fs.chmodSync(outPath, fileMode);
      } catch {
        /* ignore */
      }
    }
  }
}

export async function installManagedTorBinary({
  configDir = getOpenBitConfigDir(),
  platform = process.platform,
  arch = process.arch,
  baseUrl = TOR_EXPERT_BUNDLE_BASE_URL,
  fetchImpl = fetch,
  onStatus = () => {},
} = {}) {
  const key = `${platform}:${arch}`;
  const target = TOR_EXPERT_BUNDLE_TARGETS[key];
  if (!target) {
    throw new Error(
      `No built-in Tor Expert Bundle target for ${key}. Install Tor manually or set OPENBIT_TOR_BIN.`,
    );
  }
  const url = `${baseUrl.replace(/\/+$/, "")}/${target.filename}`;
  onStatus(`Downloading Tor ${TOR_EXPERT_BUNDLE_VERSION} (${key})…`);

  const res = await fetchImpl(url);
  if (!res.ok) {
    throw new Error(`Tor download failed (HTTP ${res.status})`);
  }
  const buf = Buffer.from(await res.arrayBuffer());
  const actualSha = crypto.createHash("sha256").update(buf).digest("hex").toLowerCase();
  if (actualSha !== target.sha256.toLowerCase()) {
    throw new Error(
      `Tor archive SHA-256 mismatch (expected ${target.sha256}, got ${actualSha}) — aborted for safety`,
    );
  }

  fs.mkdirSync(configDir, { recursive: true, mode: 0o700 });
  const runtimeDir = getManagedTorRuntimeDir(configDir);
  const stagingDir = path.join(configDir, `tor-runtime.tmp-${process.pid}`);
  try {
    if (fs.existsSync(stagingDir)) fs.rmSync(stagingDir, { recursive: true, force: true });
    extractTarGzSafely(buf, stagingDir);
    const binPath = path.join(stagingDir, target.binRel);
    if (!fs.existsSync(binPath)) {
      throw new Error(`Extracted Tor bundle is missing expected binary (${target.binRel})`);
    }
    if (platform !== "win32") {
      fs.chmodSync(binPath, 0o755);
    }
    fs.writeFileSync(
      path.join(stagingDir, ".version.json"),
      JSON.stringify(
        { version: TOR_EXPERT_BUNDLE_VERSION, sha256: actualSha, target: key },
        null,
        2,
      ),
      { mode: 0o600 },
    );
    if (fs.existsSync(runtimeDir)) {
      fs.rmSync(runtimeDir, { recursive: true, force: true });
    }
    fs.renameSync(stagingDir, runtimeDir);
    return path.join(runtimeDir, target.binRel);
  } catch (err) {
    try {
      if (fs.existsSync(stagingDir)) fs.rmSync(stagingDir, { recursive: true, force: true });
    } catch {
      /* ignore */
    }
    throw err;
  }
}

export function findLocalTorBinary({ configDir = getOpenBitConfigDir() } = {}) {
  const override = process.env.OPENBIT_TOR_BIN?.trim();
  if (override && fs.existsSync(override)) return override;

  const managedKey = `${process.platform}:${process.arch}`;
  const managedRel =
    TOR_EXPERT_BUNDLE_TARGETS[managedKey]?.binRel ??
    path.join("tor", process.platform === "win32" ? "tor.exe" : "tor");
  const managedBin = path.join(getManagedTorRuntimeDir(configDir), managedRel);
  if (fs.existsSync(managedBin)) return managedBin;

  const cmd = process.platform === "win32" ? "where.exe" : "which";
  const binName = process.platform === "win32" ? "tor.exe" : "tor";
  const res = spawnSync(cmd, [binName], { encoding: "utf8", timeout: 2000 });
  if (res.status === 0 && res.stdout) {
    const first = res.stdout
      .split(/\r?\n/)
      .map((s) => s.trim())
      .find(Boolean);
    if (first && fs.existsSync(first)) return first;
  }

  if (process.platform === "win32") {
    const candidates = [
      path.join(
        process.env.LOCALAPPDATA || "",
        "Tor Browser",
        "Browser",
        "TorBrowser",
        "Tor",
        "tor.exe",
      ),
      path.join(os.homedir(), "Desktop", "Tor Browser", "Browser", "TorBrowser", "Tor", "tor.exe"),
      "C:\\Program Files\\Tor\\tor.exe",
    ];
    for (const c of candidates) {
      if (c && fs.existsSync(c)) return c;
    }
  } else if (process.platform === "darwin") {
    const macCandidates = [
      "/Applications/Tor Browser.app/Contents/MacOS/Tor/tor",
      "/opt/homebrew/bin/tor",
      "/usr/local/bin/tor",
    ];
    for (const c of macCandidates) {
      if (fs.existsSync(c)) return c;
    }
  }
  return null;
}

export const TOR_BRIDGE_MODES = Object.freeze(["off", "obfs4", "snowflake", "custom"]);

export const DEFAULT_SNOWFLAKE_BRIDGES = Object.freeze([
  "snowflake 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72 fingerprint=2B280B23E1107BB62ABFC40DDCC8824814F80A72 url=https://1098762253.rsc.cdn77.org/ fronts=www.cdn77.com,www.phpmyadmin.net ice=stun:stun.l.google.com:19302,stun:stun.antisip.com:3478,stun:stun.bluesip.net:3478,stun:stun.dus.net:3478,stun:stun.epygi.com:3478,stun:stun.sonetel.com:3478,stun:stun.uls.co.za:3478,stun:stun.voipgate.com:3478,stun:stun.voys.nl:3478 utls-imitate=hellorandomizedalpn",
  "snowflake 192.0.2.4:80 8838024498816A039FCBBAB14E6F40A0843051FA fingerprint=8838024498816A039FCBBAB14E6F40A0843051FA url=https://1098762253.rsc.cdn77.org/ fronts=www.cdn77.com,www.phpmyadmin.net ice=stun:stun.l.google.com:19302,stun:stun.antisip.com:3478,stun:stun.bluesip.net:3478,stun:stun.dus.net:3478,stun:stun.epygi.com:3478,stun:stun.sonetel.com:3478,stun:stun.uls.co.za:3478,stun:stun.voipgate.com:3478,stun:stun.voys.nl:3478 utls-imitate=hellorandomizedalpn",
]);

export function validateTorBridgeLine(rawLine) {
  let line = String(rawLine ?? "").trim();
  if (!line) return "";
  // eslint-disable-next-line no-control-regex
  if (/[\r\n\0\x00-\x1f\x7f]/.test(line)) {
    throw new Error("Unsafe control characters in Tor bridge line");
  }
  if (/^bridge\s+/i.test(line)) {
    line = line.replace(/^bridge\s+/i, "").trim();
  }
  if (line.length < 7 || line.length > 2048 || line.startsWith("-")) {
    throw new Error("Invalid Tor bridge line format");
  }
  const tokens = line.split(/\s+/).filter(Boolean);
  if (tokens.length < 2) {
    throw new Error("Tor bridge line must include endpoint (and transport or fingerprint)");
  }
  return line;
}

export function findPluggableTransportBinary({
  configDir = getOpenBitConfigDir(),
  bridgeMode = "off",
  transportPluginPath = "",
} = {}) {
  const explicit =
    String(transportPluginPath ?? "").trim() || process.env.OPENBIT_TOR_PT_BIN?.trim() || "";
  if (explicit) {
    if (!fs.existsSync(explicit)) {
      throw new Error(`Configured Tor pluggable transport binary not found: ${explicit}`);
    }
    return explicit;
  }

  const ext = process.platform === "win32" ? ".exe" : "";
  const runtimeDir = getManagedTorRuntimeDir(configDir);
  const candidates = [
    path.join(runtimeDir, "tor", "pluggable_transports", `lyrebird${ext}`),
    path.join(runtimeDir, "pluggable_transports", `lyrebird${ext}`),
    path.join(runtimeDir, "tor", `lyrebird${ext}`),
  ];
  if (bridgeMode === "obfs4" || bridgeMode === "custom") {
    candidates.push(
      path.join(runtimeDir, "tor", "pluggable_transports", `obfs4proxy${ext}`),
      path.join(runtimeDir, "tor", `obfs4proxy${ext}`),
    );
  }
  if (bridgeMode === "snowflake" || bridgeMode === "custom") {
    candidates.push(
      path.join(runtimeDir, "tor", "pluggable_transports", `snowflake-client${ext}`),
      path.join(runtimeDir, "tor", `snowflake-client${ext}`),
    );
  }
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }

  const cmd = process.platform === "win32" ? "where.exe" : "which";
  const pathBins =
    bridgeMode === "snowflake"
      ? [`lyrebird${ext}`, `snowflake-client${ext}`]
      : bridgeMode === "obfs4"
        ? [`lyrebird${ext}`, `obfs4proxy${ext}`]
        : [`lyrebird${ext}`, `obfs4proxy${ext}`, `snowflake-client${ext}`];
  for (const binName of pathBins) {
    const res = spawnSync(cmd, [binName], { encoding: "utf8", timeout: 1500 });
    if (res.status === 0 && res.stdout) {
      const first = res.stdout
        .split(/\r?\n/)
        .map((s) => s.trim())
        .find(Boolean);
      if (first && fs.existsSync(first)) return first;
    }
  }
  return null;
}

export function buildTorBridgeArgs({
  bridgeMode = "off",
  bridgeLines = [],
  transportPluginPath = "",
  configDir = getOpenBitConfigDir(),
  findPtBinary = findPluggableTransportBinary,
} = {}) {
  const mode = String(bridgeMode ?? "off")
    .trim()
    .toLowerCase();
  if (!TOR_BRIDGE_MODES.includes(mode)) {
    throw new Error(`Unsupported Tor bridge mode "${bridgeMode}"`);
  }
  if (mode === "off") return [];

  const cleaned = (Array.isArray(bridgeLines) ? bridgeLines : [])
    .map((l) => validateTorBridgeLine(l))
    .filter(Boolean);
  const effectiveLines =
    mode === "snowflake" && cleaned.length === 0 ? [...DEFAULT_SNOWFLAKE_BRIDGES] : cleaned;

  if (effectiveLines.length === 0) {
    throw new Error(
      `Tor bridge mode "${mode}" requires at least one Bridge line (pass --tor-bridge "<line>")`,
    );
  }

  const transportsNeeded = new Set();
  for (const line of effectiveLines) {
    const head = line.split(/\s+/)[0].toLowerCase();
    if (head === "obfs4" || head === "snowflake" || head === "webtunnel" || head === "meek_lite") {
      transportsNeeded.add(head);
    }
  }

  const args = ["--UseBridges", "1"];
  if (transportsNeeded.size > 0) {
    const ptBin = findPtBinary({ configDir, bridgeMode: mode, transportPluginPath });
    if (!ptBin) {
      throw new Error(
        `Tor pluggable transport (${Array.from(transportsNeeded).join(",")}) binary not found. Set OPENBIT_TOR_PT_BIN or --tor-pt-bin.`,
      );
    }
    args.push("--ClientTransportPlugin", `${Array.from(transportsNeeded).join(",")} exec ${ptBin}`);
  }
  for (const line of effectiveLines) {
    args.push("--Bridge", line);
  }
  return args;
}

export async function sendTorControlCommands(
  { controlPort, cookiePath = "", timeoutMs = 6000 },
  commands = [],
) {
  const sock = net.connect(controlPort, "127.0.0.1");
  sock.setTimeout(timeoutMs, () => sock.destroy(new Error("Tor control port timeout")));
  await new Promise((resolve, reject) => {
    sock.once("connect", resolve);
    sock.once("error", reject);
  });

  const authArg =
    cookiePath && fs.existsSync(cookiePath) ? fs.readFileSync(cookiePath).toString("hex") : "";

  const allCmds = [authArg ? `AUTHENTICATE ${authArg}` : 'AUTHENTICATE ""', ...commands, "QUIT"];
  const replies = [];

  await new Promise((resolve, reject) => {
    let buf = "";
    let idx = 0;
    const sendNext = () => {
      if (idx < allCmds.length) {
        sock.write(`${allCmds[idx++]}\r\n`);
      }
    };
    const cleanup = () => {
      sock.off("data", onData);
      sock.off("error", onErr);
      sock.off("close", onClose);
    };
    const onErr = (err) => {
      cleanup();
      reject(err);
    };
    const onClose = () => {
      cleanup();
      resolve();
    };
    const onData = (chunk) => {
      buf += chunk.toString("utf8");
      while (true) {
        const nl = buf.indexOf("\r\n");
        if (nl === -1) break;
        const line = buf.slice(0, nl);
        buf = buf.slice(nl + 2);
        replies.push(line);
        if (/^[2-5]\d\d\s/.test(line)) {
          if (!line.startsWith("250")) {
            cleanup();
            sock.destroy();
            reject(new Error(`Tor control command failed: ${line}`));
            return;
          }
          if (idx < allCmds.length) {
            sendNext();
          } else {
            cleanup();
            sock.end();
            resolve();
            return;
          }
        }
      }
    };
    sock.on("data", onData);
    sock.on("error", onErr);
    sock.on("close", onClose);
    sendNext();
  });

  return replies;
}

export async function torControlAddOnion({
  controlPort,
  cookiePath = "",
  targetPort,
  virtualPort = 8787,
} = {}) {
  if (!Number.isInteger(targetPort) || targetPort < 1 || targetPort > 65535) {
    throw new Error(`Invalid targetPort for ADD_ONION: ${targetPort}`);
  }
  if (!Number.isInteger(virtualPort) || virtualPort < 1 || virtualPort > 65535) {
    throw new Error(`Invalid virtualPort for ADD_ONION: ${virtualPort}`);
  }
  const replies = await sendTorControlCommands({ controlPort, cookiePath }, [
    `ADD_ONION NEW:ED25519-V3 Flags=DiscardPK Port=${virtualPort},127.0.0.1:${targetPort}`,
  ]);
  const svcLine = replies.find((l) => /^250-ServiceID=/i.test(l));
  const serviceId = svcLine?.split("=")[1]?.trim().toLowerCase() ?? "";
  if (!/^[a-z2-7]{56}$/.test(serviceId)) {
    throw new Error("Tor ADD_ONION did not return a valid v3 onion ServiceID");
  }
  return {
    serviceId,
    onionHost: `${serviceId}.onion`,
    onionUrl: `http://${serviceId}.onion:${virtualPort}`,
    virtualPort,
    targetPort,
  };
}

export async function torControlDelOnion({ controlPort, cookiePath = "", serviceId } = {}) {
  const clean = String(serviceId ?? "")
    .trim()
    .toLowerCase()
    .replace(/\.onion$/, "");
  if (!/^[a-z2-7]{56}$/.test(clean)) return false;
  await sendTorControlCommands({ controlPort, cookiePath }, [`DEL_ONION ${clean}`]);
  return true;
}

async function allocateLoopbackPort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.once("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      const port = addr && typeof addr === "object" ? addr.port : 19050;
      srv.close(() => resolve(port));
    });
  });
}

export async function tryStartLocalTor({
  configDir = getOpenBitConfigDir(),
  timeoutMs = 45_000,
  onProgress = null,
  bridgeMode = "off",
  bridgeLines = [],
  transportPluginPath = "",
  enableControlPort = false,
} = {}) {
  const torBin = findLocalTorBinary({ configDir });
  if (!torBin) return null;

  const port = await allocateLoopbackPort();
  const controlPort = enableControlPort ? await allocateLoopbackPort() : null;
  const dataDir = getManagedTorDataDir(configDir);
  fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  if (process.platform !== "win32") {
    try {
      fs.chmodSync(dataDir, 0o700);
    } catch {
      /* ignore */
    }
  }

  const cookiePath = controlPort ? path.join(dataDir, "control_auth_cookie") : "";
  const bridgeArgs = buildTorBridgeArgs({
    bridgeMode,
    bridgeLines,
    transportPluginPath,
    configDir,
  });

  const args = [
    "--SocksPort",
    `127.0.0.1:${port}`,
    "--DataDirectory",
    dataDir,
    "--Log",
    "notice stdout",
    ...bridgeArgs,
  ];
  if (controlPort) {
    args.push(
      "--ControlPort",
      `127.0.0.1:${controlPort}`,
      "--CookieAuthentication",
      "1",
      "--CookieAuthFile",
      cookiePath,
    );
  }
  const runtimeDir = getManagedTorRuntimeDir(configDir);
  const geoip = path.join(runtimeDir, "data", "geoip");
  const geoip6 = path.join(runtimeDir, "data", "geoip6");
  if (fs.existsSync(geoip)) args.push("--GeoIPFile", geoip);
  if (fs.existsSync(geoip6)) args.push("--GeoIPv6File", geoip6);

  const child = spawn(torBin, args, {
    cwd: path.dirname(torBin),
    stdio: ["ignore", "pipe", "pipe"],
    windowsHide: true,
  });

  const stop = () => {
    try {
      child.kill("SIGTERM");
    } catch {
      /* ignore */
    }
  };

  let lastPct = -1;
  const ready = await new Promise((resolve) => {
    let settled = false;
    let out = "";
    const finish = (ok) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(ok);
    };
    const timer = setTimeout(() => finish(false), timeoutMs);
    child.once("error", () => finish(false));
    child.once("exit", () => finish(false));
    child.stdout?.on("data", (d) => {
      out += d.toString("utf8");
      const matches = out.matchAll(/Bootstrapped (\d+)%/g);
      for (const m of matches) {
        const pct = Number(m[1]);
        if (Number.isFinite(pct) && pct > lastPct) {
          lastPct = pct;
          onProgress?.(pct);
        }
      }
      if (out.includes("Bootstrapped 100%")) {
        void probeSocks5Port("127.0.0.1", port, 600).then((ok) => finish(ok));
      }
    });
  });

  if (!ready) {
    stop();
    return null;
  }

  return {
    proxyUrl: `socks5h://127.0.0.1:${port}`,
    pid: child.pid,
    controlPort,
    cookiePath,
    bridgeMode,
    stop,
    addOnion(targetPort, virtualPort = 8787) {
      if (!controlPort) {
        throw new Error("Tor ControlPort is not enabled on this managed Tor instance");
      }
      return torControlAddOnion({ controlPort, cookiePath, targetPort, virtualPort });
    },
    delOnion(serviceId) {
      if (!controlPort) return Promise.resolve(false);
      return torControlDelOnion({ controlPort, cookiePath, serviceId });
    },
  };
}

/**
 * Resolve Tor SOCKS5h proxy configuration.
 * Tor is ON by default (fail-closed) unless `allowDirect` (`--direct` / Kill Switch off)
 * or a loopback relay is used.
 */
export async function resolveTorTransport({
  relayUrl = "",
  nostrRelays = [],
  proxyUrl = "",
  explicitTor = false,
  allowDirect = false,
  autoStartTor = true,
  requirePrompt = true,
  bridgeMode = "off",
  bridgeLines = [],
  transportPluginPath = "",
  enableControlPort = false,
  isTTY = Boolean(process.stdin.isTTY),
  promptInstall = null,
  promptDirect = null,
  onStatus = () => {},
  onProgress = null,
  detectProxy = detectTorProxy,
  probePort = probeSocks5Port,
  hasBinary = () => Boolean(findLocalTorBinary()),
  installTor = installManagedTorBinary,
  startTor = tryStartLocalTor,
} = {}) {
  const cleanProxy = String(proxyUrl ?? "").trim();
  const cleanRelay = String(relayUrl ?? "").trim();
  const cleanNostr = Array.isArray(nostrRelays) ? nostrRelays.filter(Boolean) : [];
  const wantsBridges = String(bridgeMode ?? "off").toLowerCase() !== "off";

  if (cleanProxy) {
    if (enableControlPort) {
      throw new Error(
        "Tor v3 .onion rendezvous requires built-in managed Tor with ControlPort (cannot combine with external --proxy).",
      );
    }
    const parsed = parseProxyUrl(cleanProxy);
    const reachable = await probePort(parsed.host, parsed.port, 750);
    if (!reachable) {
      throw new Error(
        `Tor proxy (${cleanProxy}) is not running. Aborting fail-closed so your real IP is not exposed.`,
      );
    }
    return { proxyUrl: cleanProxy, managedTor: null, directFallback: false };
  }

  const requiresTor =
    explicitTor ||
    wantsBridges ||
    enableControlPort ||
    isOnionEndpoint(cleanRelay) ||
    cleanNostr.some((r) => isOnionEndpoint(r));
  const allLoopbackNostr =
    !cleanRelay && cleanNostr.length > 0 && cleanNostr.every((r) => isLoopbackEndpoint(r));
  if (!requiresTor && (isLoopbackEndpoint(cleanRelay) || allLoopbackNostr)) {
    if (cleanRelay) {
      validateRelayEndpointUrl(cleanRelay, { hasProxy: false });
    }
    return { proxyUrl: "", managedTor: null, directFallback: false };
  }

  if (!requiresTor && allowDirect) {
    onStatus("WARNING: Tor is OFF (Direct mode — your IP is visible to the relay/Mempool).");
    if (cleanRelay) {
      validateRelayEndpointUrl(cleanRelay, { hasProxy: false });
    }
    return { proxyUrl: "", managedTor: null, directFallback: true };
  }

  if (!wantsBridges && !enableControlPort) {
    const detected = await detectProxy();
    if (detected) {
      onStatus(`Tor privacy active (${detected})`);
      return { proxyUrl: detected, managedTor: null, directFallback: false };
    }
  }

  if (autoStartTor) {
    if (hasBinary()) {
      const started = await startTor({
        onProgress,
        bridgeMode,
        bridgeLines,
        transportPluginPath,
        enableControlPort,
      });
      if (started) {
        onStatus(
          `Tor privacy started (${started.proxyUrl}${wantsBridges ? ` · bridges:${bridgeMode}` : ""})`,
        );
        return { proxyUrl: started.proxyUrl, managedTor: started, directFallback: false };
      }
    } else if (typeof installTor === "function") {
      const canInstall =
        isTTY && typeof promptInstall === "function" ? await promptInstall() : false;
      if (canInstall) {
        try {
          await installTor({ onStatus });
          const started = await startTor({
            onProgress,
            bridgeMode,
            bridgeLines,
            transportPluginPath,
            enableControlPort,
          });
          if (started) {
            onStatus(
              `Tor privacy started (${started.proxyUrl}${wantsBridges ? ` · bridges:${bridgeMode}` : ""})`,
            );
            return { proxyUrl: started.proxyUrl, managedTor: started, directFallback: false };
          }
        } catch (err) {
          onStatus(
            `WARNING: Tor setup failed (${err instanceof Error ? err.message : String(err)})`,
          );
        }
      }
    }
  }

  if (requiresTor) {
    throw new Error(
      wantsBridges
        ? `Tor bridges (${bridgeMode}) requested, but Tor could not start. Aborting fail-closed.`
        : explicitTor
          ? "Tor (--tor) requested, but Tor is not running or could not start. Aborting fail-closed."
          : "This .onion address requires Tor, which is not running or could not start. Aborting fail-closed.",
    );
  }

  if (requirePrompt && isTTY && typeof promptDirect === "function") {
    const ok = await promptDirect();
    if (ok) {
      onStatus("WARNING: Tor is OFF — using direct connection (your IP is visible).");
      if (cleanRelay) {
        validateRelayEndpointUrl(cleanRelay, { hasProxy: false });
      }
      return { proxyUrl: "", managedTor: null, directFallback: true };
    }
  }

  throw new Error(
    "Tor privacy is enabled by default, but Tor is not installed or could not start. Aborting fail-closed (pass --direct to connect without Tor).",
  );
}
