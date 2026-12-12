// ENDuro X — бэкенд на Cloudflare Pages Functions + KV (binding "DB")
// Переменные: ADMIN_PASSWORD (обязательно), SESSION_SECRET (рекомендуется)

const J = (o, s = 200, h = {}) =>
  new Response(JSON.stringify(o), { status: s, headers: { "Content-Type": "application/json", "Cache-Control": "no-store", ...h } });
const enc = new TextEncoder();
const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, "0")).join("");
const key = env => env.SESSION_SECRET || env.ADMIN_PASSWORD || "";

async function sign(k, msg) {
  const ck = await crypto.subtle.importKey("raw", enc.encode(k), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return hex(await crypto.subtle.sign("HMAC", ck, enc.encode(msg)));
}
const same = (a, b) => {
  if (a.length !== b.length) return false;
  let r = 0;
  for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
};
async function isAdmin(req, env) {
  const m = (req.headers.get("Cookie") || "").match(/exa=(\d+)\.([a-f0-9]{64})/);
  if (!m || !key(env) || Date.now() > +m[1]) return false;
  return same(m[2], await sign(key(env), "adm" + m[1]));
}
// Лимит запросов по ключу (скользящее окно через KV)
async function hit(env, k, max, ttl) {
  const n = +((await env.DB.get(k)) || 0);
  if (n >= max) return false;
  await env.DB.put(k, String(n + 1), { expirationTtl: ttl });
  return true;
}
const txt = (s, n) => String(s ?? "").replace(/<[^>]*>/g, "").replace(/[\u0000-\u001f]/g, " ").trim().slice(0, n);
const num = (v, d = 0) => (Number.isFinite(+v) ? +v : d);

export async function onRequest({ request: req, env, params }) {
  const path = [].concat(params.path || []).join("/");
  const m = req.method;
  const ip = req.headers.get("CF-Connecting-IP") || "0";
  const url = new URL(req.url);

  if (!env.DB) return J({ error: "KV binding DB is missing" }, 500);

  // Защита от межсайтовых запросов
  if (m !== "GET") {
    const o = req.headers.get("Origin");
    if (o && new URL(o).host !== url.host) return J({ error: "forbidden" }, 403);
  }

  let body = {};
  if (m === "POST" || m === "PUT") {
    const t = await req.text();
    if (t.length > 200000) return J({ error: "too large" }, 413);
    try { body = JSON.parse(t || "{}"); } catch (e) { return J({ error: "bad json" }, 400); }
  }

  const admin = await isAdmin(req, env);

  if (path === "me") return J({ admin });

  if (path === "login" && m === "POST") {
    if (!env.ADMIN_PASSWORD) return J({ error: "ADMIN_PASSWORD is not set" }, 500);
    if (!(await hit(env, "lg:" + ip, 5, 900))) return J({ error: "too many attempts" }, 429);
    const ok = same(await sign("k", String(body.password || "")), await sign("k", env.ADMIN_PASSWORD));
    if (!ok) return J({ error: "bad password" }, 401);
    const exp = Date.now() + 6048e5;
    return J({ ok: true }, 200, {
      "Set-Cookie": `exa=${exp}.${await sign(key(env), "adm" + exp)}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=604800`,
    });
  }

  if (path === "logout" && m === "POST")
    return J({ ok: true }, 200, { "Set-Cookie": "exa=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0" });

  if (path === "config") {
    if (m === "GET") return J({ config: await env.DB.get("config", "json") });
    if (m === "PUT") {
      if (!admin) return J({ error: "auth" }, 401);
      const c = {
        wa: String(body.wa || "").replace(/\D/g, "").slice(0, 15),
        tg: String(body.tg || "").replace(/[^A-Za-z0-9_]/g, "").slice(0, 40),
        banner: txt(body.banner, 160),
      };
      if (Array.isArray(body.bikes))
        c.bikes = body.bikes.slice(0, 200).map((b, i) => ({
          id: Math.trunc(num(b.id, i + 1)), brand: txt(b.brand, 40), name: txt(b.name, 60),
          cc: num(b.cc), hp: num(b.hp), price: num(b.price), year: Math.trunc(num(b.year, 2024)),
          cond: b.cond === "used" ? "used" : "new", r: num(b.r, 8), desc: txt(b.desc, 300),
        })).filter(b => b.brand && b.name);
      await env.DB.put("config", JSON.stringify(c));
      return J({ ok: true });
    }
  }

  // Публичная форма заявок — с защитой от ботов
  if (path === "lead" && m === "POST") {
    if (body.web) return J({ ok: true });                    // honeypot: боту говорим «успех»
    if (num(body.el) < 3000) return J({ error: "too fast" }, 400); // слишком быстро для человека
    if (!(await hit(env, "ld:" + ip, 3, 600))) return J({ error: "rate limit" }, 429); // 3 заявки / 10 мин с IP
    const l = { name: txt(body.name, 80), phone: txt(body.phone, 30), model: txt(body.model, 80), msg: txt(body.msg, 1000), t: Date.now(), done: false };
    if (l.name.length < 2 || l.phone.replace(/\D/g, "").length < 10 || /https?:|www[.]/i.test(l.msg))
      return J({ error: "invalid" }, 400);
    await env.DB.put("lead:" + l.t + ":" + crypto.randomUUID().slice(0, 8), JSON.stringify(l));
    return J({ ok: true });
  }

  if (path === "leads") {
    if (!admin) return J({ error: "auth" }, 401);
    const id = url.searchParams.get("id");
    if (m === "GET") {
      const ks = (await env.DB.list({ prefix: "lead:", limit: 200 })).keys;
      const leads = (await Promise.all(ks.map(async k => ({ id: k.name, ...(await env.DB.get(k.name, "json")) })))).sort((a, b) => b.t - a.t);
      return J({ leads });
    }
    if (!id || !id.startsWith("lead:")) return J({ error: "bad id" }, 400);
    if (m === "DELETE") { await env.DB.delete(id); return J({ ok: true }); }
    if (m === "PATCH") {
      const v = await env.DB.get(id, "json");
      if (!v) return J({ error: "not found" }, 404);
      v.done = true;
      await env.DB.put(id, JSON.stringify(v));
      return J({ ok: true });
    }
  }

  return J({ error: "not found" }, 404);
}
