/**
 * Pluggable transport for OpenBit CLI:
 *  - Supabase encrypted RPCs (default when configured)
 *  - Self-hosted blind relay (`--relay http://...` or `.onion`)
 *  - Zero-dependency SOCKS5h proxy (`--tor` / `OPENBIT_PROXY=socks5h://127.0.0.1:9050`)
 *    so DNS resolution happens inside Tor with zero local IP or DNS leaks.
 */

import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import tls from "node:tls";
import { createClient } from "@supabase/supabase-js";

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
 *  - Custom blind relay (`--relay`)
 *  - Supabase RPCs (default)
 *  - Tor SOCKS5h proxy (`--tor` or `proxyUrl`)
 */
export function createCliTransport({
  supabaseUrl,
  supabaseKey,
  relayUrl = "",
  proxyUrl = "",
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

export function findLocalTorBinary() {
  const override = process.env.OPENBIT_TOR_BIN?.trim();
  if (override && fs.existsSync(override)) return override;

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
  }
  return null;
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

export async function tryStartLocalTor({ timeoutMs = 12_000 } = {}) {
  const torBin = findLocalTorBinary();
  if (!torBin) return null;

  const port = await allocateLoopbackPort();
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "openbit-tor-"));
  const child = spawn(
    torBin,
    ["--SocksPort", `127.0.0.1:${port}`, "--DataDirectory", dataDir, "--Log", "notice stdout"],
    { stdio: ["ignore", "pipe", "pipe"], windowsHide: true },
  );

  const stop = () => {
    try {
      child.kill("SIGTERM");
    } catch {
      /* ignore */
    }
    try {
      fs.rmSync(dataDir, { recursive: true, force: true });
    } catch {
      /* ignore */
    }
  };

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
      if (out.includes("Bootstrapped 100%")) {
        void probeSocks5Port("127.0.0.1", port, 600).then((ok) => finish(ok));
      }
    });
  });

  if (!ready) {
    stop();
    return null;
  }

  return { proxyUrl: `socks5h://127.0.0.1:${port}`, pid: child.pid, stop };
}

/**
 * Resolve Tor SOCKS5h proxy configuration with fail-closed semantics for `--tor`,
 * `--proxy`, or `.onion` endpoints, and smooth auto-detect + direct fallback otherwise.
 */
export async function resolveTorTransport({
  relayUrl = "",
  proxyUrl = "",
  explicitTor = false,
  allowDirect = false,
  autoStartTor = true,
  requirePrompt = false,
  isTTY = Boolean(process.stdin.isTTY),
  promptDirect = null,
  onStatus = () => {},
  detectProxy = detectTorProxy,
  probePort = probeSocks5Port,
  startTor = tryStartLocalTor,
} = {}) {
  const cleanProxy = String(proxyUrl ?? "").trim();
  const cleanRelay = String(relayUrl ?? "").trim();

  if (cleanProxy) {
    const parsed = parseProxyUrl(cleanProxy);
    const reachable = await probePort(parsed.host, parsed.port, 750);
    if (!reachable) {
      throw new Error(
        `Tor proxy (${cleanProxy}) is not running. Aborting fail-closed so your real IP is not exposed.`,
      );
    }
    return { proxyUrl: cleanProxy, managedTor: null, directFallback: false };
  }

  const requiresTor = explicitTor || isOnionEndpoint(cleanRelay);
  if (!requiresTor && (allowDirect || isLoopbackEndpoint(cleanRelay))) {
    if (cleanRelay) {
      validateRelayEndpointUrl(cleanRelay, { hasProxy: false });
    }
    return { proxyUrl: "", managedTor: null, directFallback: !isLoopbackEndpoint(cleanRelay) };
  }

  const detected = await detectProxy();
  if (detected) {
    onStatus(`Tor privacy active (${detected})`);
    return { proxyUrl: detected, managedTor: null, directFallback: false };
  }

  if (autoStartTor) {
    const started = await startTor();
    if (started) {
      onStatus(`Tor privacy started (${started.proxyUrl})`);
      return { proxyUrl: started.proxyUrl, managedTor: started, directFallback: false };
    }
  }

  if (requiresTor) {
    throw new Error(
      explicitTor
        ? "Tor (--tor) requested, but Tor is not running on 127.0.0.1:9050 or 9150. Aborting fail-closed."
        : "This .onion address requires Tor running on 127.0.0.1:9050 or 9150. Aborting fail-closed.",
    );
  }

  onStatus("WARNING: Tor not detected — using direct connection (start Tor to hide your IP).");
  if (requirePrompt && isTTY && typeof promptDirect === "function") {
    const ok = await promptDirect();
    if (!ok) {
      throw new Error("Aborted: Tor is not running and direct fallback was declined.");
    }
  }
  if (cleanRelay) {
    validateRelayEndpointUrl(cleanRelay, { hasProxy: false });
  }
  return { proxyUrl: "", managedTor: null, directFallback: true };
}
