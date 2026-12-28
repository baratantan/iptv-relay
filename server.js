import http from "node:http";
import crypto from "node:crypto";
import { pathToFileURL } from "node:url";

const STB_UA =
  "Mozilla/5.0 (QtEmbedded; U; Linux; C) AppleWebKit/533.3 (KHTML, like Gecko) MAG200 stbapp ver: 2 rev: 250 Safari/533.3";
const MAX_REDIRECTS = 5;
const MAX_TEXT_BYTES = 2 * 1024 * 1024;
const MAX_BINARY_BYTES = 3 * 1024 * 1024;

function sendJson(res, statusCode, payload) {
  const data = JSON.stringify(payload);
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(data),
    "Cache-Control": "no-store",
  });
  res.end(data);
}

function safeEqual(a, b) {
  const ab = Buffer.from(String(a || ""), "utf8");
  const bb = Buffer.from(String(b || ""), "utf8");
  if (!ab.length || ab.length !== bb.length) return false;
  return crypto.timingSafeEqual(ab, bb);
}

function isPrivateHost(hostname) {
  const h = String(hostname || "").toLowerCase().replace(/^\[|\]$/g, "");
  if (!h) return true;
  if (h === "localhost" || h.endsWith(".local") || h.endsWith(".internal")) return true;
  if (h === "::1" || h.startsWith("fe80:") || h.startsWith("fc") || h.startsWith("fd")) return true;
  if (/^127\./.test(h) || /^10\./.test(h) || /^0\./.test(h) || /^169\.254\./.test(h)) return true;
  if (/^192\.168\./.test(h)) return true;
  const m172 = h.match(/^172\.(\d+)\./);
  if (m172 && Number(m172[1]) >= 16 && Number(m172[1]) <= 31) return true;
  const m100 = h.match(/^100\.(\d+)\./);
  if (m100 && Number(m100[1]) >= 64 && Number(m100[1]) <= 127) return true;
  return false;
}

function isPublicHttpUrl(rawUrl) {
  try {
    const u = new URL(String(rawUrl || "").trim());
    if (u.protocol !== "http:" && u.protocol !== "https:") return false;
    return !isPrivateHost(u.hostname);
  } catch {
    return false;
  }
}

function sanitizeForwardHeaders(input) {
  const out = {};
  if (input && typeof input === "object") {
    for (const [k, v] of Object.entries(input)) {
      if (v == null) continue;
      const lk = k.toLowerCase();
      if (["host", "connection", "content-length", "x-relay-secret"].includes(lk)) continue;
      out[k] = String(v);
    }
  }
  if (!Object.keys(out).some((k) => k.toLowerCase() === "user-agent")) {
    out["User-Agent"] = STB_UA;
  }
  return out;
}

function stbHeaders(portalBase, mac, extra = {}) {
  return {
    "User-Agent": STB_UA,
    "Accept": "*/*",
    "Accept-Encoding": "identity",
    "Referer": portalBase.replace(/\/+$/, "") + "/c/",
    "Cookie": `mac=${encodeURIComponent(mac)}; stb_lang=en; timezone=Europe/London`,
    "X-User-Agent": "Model: MAG250; Link: WiFi",
    ...extra,
  };
}

async function readBody(req) {
  if (req.body && typeof req.body === "object") return req.body;
  if (typeof req.body === "string") {
    try { return JSON.parse(req.body); } catch { return {}; }
  }
  const chunks = [];
  for await (const chunk of req) chunks.push(chunk);
  const raw = Buffer.concat(chunks).toString("utf8").trim();
  if (!raw) return {};
  try { return JSON.parse(raw); } catch { return {}; }
}

async function fetchWithRedirects(targetUrl, headers, followRedirects = true, timeoutMs = 15000) {
  let currentUrl = String(targetUrl || "").trim();
  const maxHops = followRedirects ? MAX_REDIRECTS : 0;

  for (let hop = 0; hop <= maxHops; hop++) {
    if (!isPublicHttpUrl(currentUrl)) throw new Error("Blocked private or invalid URL");
    const resp = await fetch(currentUrl, {
      method: "GET",
      headers,
      redirect: "manual",
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (followRedirects && resp.status >= 300 && resp.status < 400) {
      const loc = resp.headers.get("location");
      try { await resp.body?.cancel(); } catch {}
      if (!loc) return { resp, finalUrl: currentUrl };
      const nextUrl = new URL(loc, currentUrl).toString();
      if (!isPublicHttpUrl(nextUrl)) throw new Error("Blocked redirect to private or invalid URL");
      currentUrl = nextUrl;
      continue;
    }
    return { resp, finalUrl: currentUrl };
  }
  throw new Error("Too many redirects");
}

async function readLimitedBytes(resp, maxBytes) {
  if (!resp.body) return Buffer.alloc(0);
  const reader = resp.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        const err = new Error(`Upstream body exceeds ${maxBytes} bytes`);
        err.code = "BODY_TOO_LARGE";
        throw err;
      }
      chunks.push(Buffer.from(value));
    }
  } finally {
    try { reader.releaseLock(); } catch {}
  }
  return Buffer.concat(chunks, total);
}

async function handleCreateLink(body, res) {
  const portal = String(body.portal || "").trim().replace(/\/+$/, "");
  const mac = String(body.mac || "").trim().toUpperCase();
  const cmd = String(body.cmd || "").trim();
  const mediaType = body.type === "vod" || body.type === "series" ? body.type : "itv";

  if (!portal || !mac) return sendJson(res, 400, { ok: false, error: "missing portal or mac" });
  if (!cmd) return sendJson(res, 400, { ok: false, error: "missing cmd" });
  if (!isPublicHttpUrl(portal)) return sendJson(res, 403, { ok: false, error: "blocked portal url" });

  const prefixes = body.prefix
    ? [String(body.prefix)]
    : ["/portal.php", "/server/load.php", "/c/server/load.php"];

  let lastError = "handshake failed";
  for (const prefix of prefixes) {
    try {
      const hr = await fetch(
        `${portal}${prefix}?type=stb&action=handshake&token=&JsHttpRequest=1-xml`,
        { headers: stbHeaders(portal, mac), signal: AbortSignal.timeout(10000) }
      );
      if (hr.status !== 200) {
        lastError = `handshake(${prefix}): HTTP ${hr.status}`;
        continue;
      }
      const htxt = await hr.text();
      const tm =
        htxt.match(/"token"\s*:\s*"([^"]+)"/) ||
        htxt.match(/token["']?\s*[:=]\s*["']?([A-Za-z0-9]{8,})/i);
      const token = tm ? tm[1] : null;
      if (!token) {
        lastError = `handshake(${prefix}): empty token`;
        continue;
      }

      const authHdrs = stbHeaders(portal, mac, { Authorization: `Bearer ${token}` });
      await fetch(`${portal}${prefix}?type=stb&action=get_profile&JsHttpRequest=1-xml`, {
        headers: authHdrs,
        signal: AbortSignal.timeout(10000),
      }).catch(() => {});

      let cu = `${portal}${prefix}?type=${mediaType}&action=create_link&cmd=${encodeURIComponent(cmd)}&JsHttpRequest=1-xml`;
      if (body.series) cu += `&series=${encodeURIComponent(String(body.series))}`;

      const cr = await fetch(cu, { headers: authHdrs, signal: AbortSignal.timeout(10000) });
      if (cr.status !== 200) {
        lastError = `create_link(${prefix}): HTTP ${cr.status}`;
        continue;
      }
      const data = await cr.json().catch(() => null);
      const link = String(data?.js?.cmd || "").replace(/^ffmpeg\s+/i, "").trim();
      if (!link) {
        lastError = `create_link(${prefix}): empty js.cmd`;
        continue;
      }
      return sendJson(res, 200, { ok: true, url: link, prefix });
    } catch (e) {
      lastError = e?.message || "createlink error";
    }
  }
  return sendJson(res, 502, { ok: false, error: lastError });
}

async function handleProxy(body, res) {
  const targetUrl = String(body.url || "").trim();
  const followRedirects = body.followRedirects !== false;
  const wantBinary = Boolean(body.binary);

  if (!targetUrl) return sendJson(res, 400, { ok: false, error: "missing url" });
  if (!isPublicHttpUrl(targetUrl)) return sendJson(res, 403, { ok: false, error: "blocked target url" });

  const headers = sanitizeForwardHeaders(body.headers);

  let fetched;
  try {
    fetched = await fetchWithRedirects(targetUrl, headers, followRedirects, 15000);
  } catch (e) {
    const msg = e?.name === "TimeoutError" || e?.name === "AbortError" ? "timeout" : (e?.message || "fetch error");
    return sendJson(res, 200, { ok: false, status: 502, error: msg });
  }

  const { resp, finalUrl } = fetched;
  const contentType = resp.headers.get("content-type") || "application/octet-stream";
  const contentRange = resp.headers.get("content-range") || undefined;
  const acceptRanges = resp.headers.get("accept-ranges") || undefined;
  const upStatus = resp.status;

  if (upStatus >= 400) {
    const preview = await resp.text().catch(() => "");
    return sendJson(res, 200, {
      ok: false,
      status: upStatus,
      upstreamStatus: upStatus,
      finalUrl,
      contentType,
      error: `upstream HTTP ${upStatus}${preview ? ": " + preview.slice(0, 140) : ""}`,
    });
  }

  const looksText =
    !wantBinary &&
    /mpegurl|text\/|json|xml/i.test(contentType) &&
    !/^(?:video|audio)\//i.test(contentType);

  let buf;
  try {
    buf = await readLimitedBytes(resp, looksText ? MAX_TEXT_BYTES : MAX_BINARY_BYTES);
  } catch (e) {
    if (e?.code === "BODY_TOO_LARGE") {
      return sendJson(res, 200, { ok: false, status: 413, upstreamStatus: 413, finalUrl, error: e.message });
    }
    return sendJson(res, 200, { ok: false, status: 502, finalUrl, error: e?.message || "read error" });
  }

  const isM3u =
    /mpegurl/i.test(contentType) ||
    buf.subarray(0, 64).toString("utf8").replace(/^\uFEFF/, "").trimStart().startsWith("#EXTM3U");

  if (looksText || isM3u) {
    return sendJson(res, 200, {
      ok: true,
      status: upStatus,
      finalUrl,
      contentType,
      contentRange,
      acceptRanges,
      body: buf.toString("utf8"),
    });
  }

  return sendJson(res, 200, {
    ok: true,
    status: upStatus,
    finalUrl,
    contentType,
    contentRange,
    acceptRanges,
    bodyBase64: buf.toString("base64"),
  });
}

export default async function handler(req, res) {
  try {
    if (req.url === "/favicon.ico") {
      res.writeHead(204);
      res.end();
      return;
    }
    if (req.method === "GET") {
      return sendJson(res, 200, { ok: true, ops: ["createlink", "proxy"] });
    }
    if (req.method !== "POST") {
      return sendJson(res, 405, { ok: false, error: "method not allowed" });
    }

    const expectedSecret = String(process.env.RELAY_SECRET || "").trim();
    const providedSecret = String(req.headers["x-relay-secret"] || "").trim();
    if (!expectedSecret || !safeEqual(providedSecret, expectedSecret)) {
      return sendJson(res, 401, { ok: false, error: "unauthorized" });
    }

    const body = await readBody(req);
    const op = String(body.op || "createlink").toLowerCase();

    if (op === "proxy") return await handleProxy(body, res);
    if (op === "createlink") return await handleCreateLink(body, res);
    return sendJson(res, 400, { ok: false, error: `unsupported op: ${op}` });
  } catch (err) {
    if (!res.headersSent) {
      sendJson(res, 500, { ok: false, error: err?.message || "internal error" });
    }
  }
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (!process.env.VERCEL && isMain) {
  const port = Number(process.env.PORT) || 3000;
  http.createServer((req, res) => {
    handler(req, res).catch((err) => {
      if (!res.headersSent) sendJson(res, 500, { ok: false, error: err?.message || "internal error" });
    });
  }).listen(port, "0.0.0.0", () => {
    console.log(`iptv-relay listening on :${port}`);
  });
}
