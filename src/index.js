// dash.afnano.com - status dashboard for all sites/subdomains.
import ADMIN_HTML from "../admin/index.html";

const COOKIE = "dash_admin";
const SESSION_TTL = 60 * 60 * 8;
const MAX_FAILS = 5;
const LOCK_WINDOW = 15 * 60;
const CHECK_TIMEOUT = 10_000;
const KEEP_DAYS = 30;
const enc = new TextEncoder();

/* ---------- crypto helpers ---------- */
function b64url(buf) {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function b64urlDecode(str) {
  const pad = str.length % 4 ? "=".repeat(4 - (str.length % 4)) : "";
  const bin = atob(str.replace(/-/g, "+").replace(/_/g, "/") + pad);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}
async function hmac(secret, data) {
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(data)));
}
async function sha256(str) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(str)));
}
function timingSafeEqual(a, b) {
  const x = typeof a === "string" ? enc.encode(a) : a;
  const y = typeof b === "string" ? enc.encode(b) : b;
  if (x.length !== y.length) return false;
  let diff = 0;
  for (let i = 0; i < x.length; i++) diff |= x[i] ^ y[i];
  return diff === 0;
}
async function checkPassword(env, password) {
  if (!env.DASH_PASSWORD) return false;
  const stored = env.DASH_PASSWORD.trim();
  const [a, b] = await Promise.all([sha256(password || ""), sha256(stored)]);
  return timingSafeEqual(a, b);
}
async function createSessionCookie(env, secure) {
  const nonce = b64url(crypto.getRandomValues(new Uint8Array(16)));
  const payload = b64url(enc.encode(JSON.stringify({ exp: Math.floor(Date.now() / 1000) + SESSION_TTL, nonce })));
  const sig = b64url(await hmac(env.SESSION_SECRET, payload));
  const s = secure ? "; Secure" : "";
  return `${COOKIE}=${payload}.${sig}; HttpOnly${s}; SameSite=Lax; Path=/; Max-Age=${SESSION_TTL}`;
}
function clearSessionCookie() {
  return `${COOKIE}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0`;
}
function getCookie(request, name) {
  const header = request.headers.get("Cookie") || "";
  for (const part of header.split(";")) {
    const i = part.indexOf("=");
    if (i > 0 && part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
  }
  return null;
}
async function getSession(request, env) {
  const raw = getCookie(request, COOKIE);
  if (!raw || !env.SESSION_SECRET) return null;
  const [payload, sig] = raw.split(".");
  if (!payload || !sig) return null;
  const expected = b64url(await hmac(env.SESSION_SECRET, payload));
  if (!timingSafeEqual(sig, expected)) return null;
  try {
    const data = JSON.parse(new TextDecoder().decode(b64urlDecode(payload)));
    if (!data.exp || data.exp < Math.floor(Date.now() / 1000)) return null;
    return data;
  } catch { return null; }
}
async function csrfFor(env, session) {
  return b64url(await hmac(env.SESSION_SECRET, "csrf:" + session.nonce));
}
function checkOrigin(request) {
  const origin = request.headers.get("Origin");
  if (!origin) return true;
  try { return new URL(origin).host === new URL(request.url).host; } catch { return false; }
}

/* ---------- monitoring ---------- */
async function runChecks(env) {
  const { results } = await env.DB.prepare("SELECT url FROM targets ORDER BY sort").all();
  const now = Date.now();
  for (const { url } of results) {
    const start = Date.now();
    let ok = 0;
    try {
      const ctl = new AbortController();
      const timer = setTimeout(() => ctl.abort(), CHECK_TIMEOUT);
      const res = await fetch(url, {
        signal: ctl.signal,
        redirect: "follow",
        headers: { "User-Agent": "afno-status-monitor/1.0" },
        cf: { cacheTtl: 0 }
      });
      clearTimeout(timer);
      ok = res.status < 500 ? 1 : 0;
    } catch {
      ok = 0;
    }
    await env.DB.prepare("INSERT INTO checks (target, ts, ok, ms) VALUES (?, ?, ?, ?)")
      .bind(url, now, ok, Date.now() - start).run();
  }
  await env.DB.prepare("DELETE FROM checks WHERE ts < ?").bind(now - KEEP_DAYS * 864e5).run();
}

/* ---------- main ---------- */
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.protocol === "http:") {
      url.protocol = "https:";
      return Response.redirect(url.toString(), 301);
    }
    const res = await handle(request, env, url);
    const out = new Response(res.body, res);
    out.headers.set("X-Robots-Tag", "noindex, nofollow, noarchive");
    out.headers.set("X-Content-Type-Options", "nosniff");
    out.headers.set("Referrer-Policy", "strict-origin-when-cross-origin");
    out.headers.set("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
    out.headers.set("Content-Security-Policy",
      "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'");
    return out;
  },

  async scheduled(event, env, ctx) {
    ctx.waitUntil(runChecks(env));
  }
};

async function handle(request, env, url) {
  const path = url.pathname;
  const method = request.method;
  if (path.startsWith("/api/")) return api(request, env, url);
  if (path === "/robots.txt") return new Response("User-agent: *\nDisallow: /\n", { headers: { "Content-Type": "text/plain" } });
  if (path === "/" && method === "GET") {
    return new Response(ADMIN_HTML, { headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" } });
  }
  return new Response("Not found", { status: 404 });
}

async function api(request, env, url) {
  const path = url.pathname;
  const method = request.method;
  const ip = request.headers.get("CF-Connecting-IP") || "local";

  if (path === "/api/login" && method === "POST") {
    if (!checkOrigin(request)) return json({ error: "Bad origin" }, 403);
    const row = await env.DB.prepare("SELECT count, last_ts FROM login_fails WHERE ip = ?").bind(ip).first();
    const now = Math.floor(Date.now() / 1000);
    if (row && row.count >= MAX_FAILS && now - row.last_ts < LOCK_WINDOW) {
      return json({ error: "Too many attempts - try again in 15 minutes" }, 429);
    }
    let password = "";
    try { password = (await request.json()).password || ""; } catch {}
    if (!(await checkPassword(env, password))) {
      await env.DB.prepare(
        `INSERT INTO login_fails (ip, count, last_ts) VALUES (?, 1, ?)
         ON CONFLICT(ip) DO UPDATE SET count = CASE WHEN ? - last_ts > ? THEN 1 ELSE count + 1 END, last_ts = ?`
      ).bind(ip, now, now, LOCK_WINDOW, now).run();
      return json({ error: "Wrong password" }, 401);
    }
    await env.DB.prepare("DELETE FROM login_fails WHERE ip = ?").bind(ip).run();
    return json({ ok: true }, 200, { "Set-Cookie": await createSessionCookie(env, url.protocol === "https:") });
  }

  if (path === "/api/session" && method === "GET") {
    const session = await getSession(request, env);
    if (!session) return json({ authed: false });
    return json({ authed: true, csrf: await csrfFor(env, session) });
  }

  if (path === "/api/logout" && method === "POST") {
    return json({ ok: true }, 200, { "Set-Cookie": clearSessionCookie() });
  }

  const session = await getSession(request, env);
  if (!session) return json({ error: "Unauthorized" }, 401);
  if (method !== "GET") {
    if (!checkOrigin(request)) return json({ error: "Bad origin" }, 403);
    const csrf = request.headers.get("X-CSRF-Token") || "";
    if (!timingSafeEqual(csrf, await csrfFor(env, session))) return json({ error: "Bad CSRF token" }, 403);
  }

  if (path === "/api/status" && method === "GET") {
    const { results: targets } = await env.DB.prepare("SELECT url, label FROM targets ORDER BY sort").all();
    const now = Date.now();
    const day = now - 864e5;
    const week = now - 7 * 864e5;
    const out = [];
    for (const t of targets) {
      const last = await env.DB.prepare("SELECT ts, ok, ms FROM checks WHERE target = ? ORDER BY ts DESC LIMIT 1").bind(t.url).first();
      const stats = await env.DB.prepare(
        `SELECT
           SUM(CASE WHEN ts > ? THEN 1 ELSE 0 END) AS n_day,
           SUM(CASE WHEN ts > ? THEN ok ELSE 0 END) AS ok_day,
           COUNT(*) AS n_week,
           SUM(CASE WHEN ts > ? THEN ok ELSE 0 END) AS ok_week,
           AVG(CASE WHEN ts > ? THEN ms END) AS avg_ms
         FROM checks WHERE target = ?`
      ).bind(day, day, week, week, t.url).first();
      const { results: history } = await env.DB.prepare(
        "SELECT ts, ok, ms FROM checks WHERE target = ? ORDER BY ts DESC LIMIT 24"
      ).bind(t.url).all();
      out.push({
        url: t.url,
        label: t.label,
        last: last || null,
        uptime24: stats?.n_day ? Math.round((stats.ok_day / stats.n_day) * 1000) / 10 : null,
        uptime7d: stats?.n_week ? Math.round((stats.ok_week / stats.n_week) * 1000) / 10 : null,
        avgMs: stats?.avg_ms ? Math.round(stats.avg_ms) : null,
        history: history.reverse().map((h) => ({ ts: h.ts, ok: h.ok, ms: h.ms }))
      });
    }
    return json({ targets: out, checkedAt: now });
  }

  if (path === "/api/check-now" && method === "POST") {
    await runChecks(env);
    return json({ ok: true });
  }

  if (path === "/api/targets" && method === "POST") {
    let data;
    try { data = await request.json(); } catch { return json({ error: "Invalid JSON" }, 400); }
    let target;
    try {
      target = new URL(String(data.url || "").trim());
      if (!/^https?:$/.test(target.protocol)) throw new Error();
    } catch { return json({ error: "Enter a valid http(s) URL" }, 400); }
    const label = String(data.label || target.hostname).slice(0, 100);
    await env.DB.prepare("INSERT OR IGNORE INTO targets (url, label, sort) VALUES (?, ?, (SELECT COALESCE(MAX(sort), 0) + 1 FROM targets))")
      .bind(target.origin, label).run();
    return json({ ok: true });
  }

  if (path === "/api/targets" && method === "DELETE") {
    const u = url.searchParams.get("url") || "";
    await env.DB.prepare("DELETE FROM targets WHERE url = ?").bind(u).run();
    await env.DB.prepare("DELETE FROM checks WHERE target = ?").bind(u).run();
    return json({ ok: true });
  }

  return json({ error: "Not found" }, 404);
}

function json(obj, status = 200, headers = {}) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", ...headers }
  });
}
