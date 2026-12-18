/**
 * Pluggable transport for OpenBit CLI:
 *  - Supabase encrypted RPCs (default when configured)
 *  - Self-hosted blind relay (`--relay http://...` or `.onion`)
 *  - Zero-dependency SOCKS5h proxy (`--tor` / `OPENBIT_PROXY=socks5h://127.0.0.1:9050`)
 *    so DNS resolution happens inside Tor with zero local IP or DNS leaks.
 */

import net from "node:net";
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
  const cleanRelay = relayUrl.trim().replace(/\/+$/, "");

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
