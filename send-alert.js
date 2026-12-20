const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
const te = new TextEncoder();
const b64u = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const unb64u = (s) => Uint8Array.from(atob(String(s).replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (String(s).length % 4)) % 4)), (c) => c.charCodeAt(0));
const cat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
};
async function hmac(key, data) {
  const k = await crypto.subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, data));
}

export async function encrypt(payload, p256dh, auth, opts = {}) {
  const uaPub = unb64u(p256dh), authSecret = unb64u(auth);
  if (uaPub.length !== 65 || authSecret.length !== 16) throw new Error("clés d'abonnement invalides");
  const kp = opts.asJwk
    ? { privateKey: await crypto.subtle.importKey("jwk", opts.asJwk, { name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]),
        publicKey: await crypto.subtle.importKey("jwk", { kty: "EC", crv: "P-256", x: opts.asJwk.x, y: opts.asJwk.y }, { name: "ECDH", namedCurve: "P-256" }, true, []) }
    : await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const asPub = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
  const uaKey = await crypto.subtle.importKey("raw", uaPub, { name: "ECDH", namedCurve: "P-256" }, false, []);
  const ecdh = new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: uaKey }, kp.privateKey, 256));
  const salt = opts.salt || crypto.getRandomValues(new Uint8Array(16));
  const ikm = await hmac(await hmac(authSecret, ecdh), cat(te.encode("WebPush: info\0"), uaPub, asPub, new Uint8Array([1])));
  const prk = await hmac(salt, ikm);
  const cek = (await hmac(prk, cat(te.encode("Content-Encoding: aes128gcm\0"), new Uint8Array([1])))).slice(0, 16);
  const nonce = (await hmac(prk, cat(te.encode("Content-Encoding: nonce\0"), new Uint8Array([1])))).slice(0, 12);
  const aes = await crypto.subtle.importKey("raw", cek, "AES-GCM", false, ["encrypt"]);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce }, aes, cat(te.encode(payload), new Uint8Array([2]))));
  const rs = new Uint8Array(4); new DataView(rs.buffer).setUint32(0, 4096);
  return cat(salt, rs, new Uint8Array([asPub.length]), asPub, ct);
}

export async function newVapid() {
  const kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  return { public: b64u(await crypto.subtle.exportKey("raw", kp.publicKey)), private: await crypto.subtle.exportKey("jwk", kp.privateKey) };
}
export async function vapidHeader(cfg, endpoint, contact) {
  const head = b64u(te.encode(JSON.stringify({ typ: "JWT", alg: "ES256" })));
  const body = b64u(te.encode(JSON.stringify({ aud: new URL(endpoint).origin, exp: Math.floor(Date.now() / 1000) + 12 * 3600, sub: contact })));
  const jwk = { kty: "EC", crv: "P-256", x: cfg.private.x, y: cfg.private.y, d: cfg.private.d };
  const key = await crypto.subtle.importKey("jwk", jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, te.encode(`${head}.${body}`));
  return `vapid t=${head}.${body}.${b64u(sig)}, k=${cfg.public}`;
}

const PUSH_HOSTS = [/\.googleapis\.com$/, /\.mozilla\.com$/, /\.mozaws\.net$/, /\.push\.apple\.com$/, /\.notify\.windows\.com$/];
const allowed = (ep) => {
  try {
    const u = new URL(ep);
    if (Deno.env.get("PUSH_ALLOW_ANY") === "1") return true;
    return u.protocol === "https:" && PUSH_HOSTS.some((r) => r.test(u.hostname));
  } catch { return false; }
};

async function sendOne(cfg, sub, data) {
  if (!allowed(sub.endpoint)) return { ok: false, gone: true };
  const res = await fetch(sub.endpoint, {
    method: "POST",
    headers: {
      Authorization: await vapidHeader(cfg, sub.endpoint, Deno.env.get("PUSH_CONTACT") || "mailto:securite@example.com"),
      "Content-Encoding": "aes128gcm",
      "Content-Type": "application/octet-stream",
      TTL: "3600",
      Urgency: "high",
    },
    body: await encrypt(JSON.stringify(data), sub.p256dh, sub.auth),
  });
  return { ok: res.ok, gone: res.status === 404 || res.status === 410 };
}

const json = (obj, status = 200) => new Response(JSON.stringify(obj), { status, headers: { ...CORS, "Content-Type": "application/json" } });

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: CORS });
  try {
    const body = await req.json();
    const base = Deno.env.get("SUPABASE_URL");
    const apikey = req.headers.get("apikey") || (req.headers.get("authorization") || "").replace(/^Bearer\s+/i, "");
    const rpc = async (fn, args) => {
      const r = await fetch(`${base}/rest/v1/rpc/${fn}`, {
        method: "POST",
        headers: { "Content-Type": "application/json", apikey, ...(apikey.startsWith("eyJ") ? { Authorization: `Bearer ${apikey}` } : {}) },
        body: JSON.stringify(args),
      });
      const t = await r.text();
      if (!r.ok) throw new Error((t && (JSON.parse(t).message || t)) || `erreur ${r.status}`);
      return t ? JSON.parse(t) : null;
    };
    let cfg = await rpc("push_config", { p_secret: body.secret });
    if (!cfg?.public) { const k = await newVapid(); cfg = await rpc("push_config_set", { p_secret: body.secret, p_public: k.public, p_private: k.private }); }
    if (body.action === "key") return json({ public: cfg.public });

    const targets = await rpc("push_targets", { p_secret: body.secret, p_endpoint: body.action === "test" ? body.endpoint : null });
    const data = body.action === "test"
      ? { title: "Test de notification", body: "Les alertes d'évacuation arriveront ainsi sur ce téléphone.", tag: "evac-test", alert: false }
      : { title: String(body.title || "ÉVACUATION EN COURS"), body: String(body.body || ""), tag: "evac", alert: body.alert !== false };
    const results = await Promise.all(targets.map((s) => sendOne(cfg, s, data).catch(() => ({ ok: false, gone: false }))));
    const gone = targets.filter((_, i) => results[i].gone).map((s) => s.endpoint);
    if (gone.length) await rpc("push_remove", { p_secret: body.secret, p_endpoints: gone });
    return json({ sent: results.filter((r) => r.ok).length, failed: results.filter((r) => !r.ok).length });
  } catch (e) {
    return json({ error: e.message || String(e) }, 400);
  }
});
