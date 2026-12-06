/**
 * Adatech store / license server — Cloudflare Worker.
 *
 * Apps Script serves its HTML inside a sandboxed iframe that only renders under a
 * Google origin, so proxying that HTML through a custom domain shows a blank page.
 * Instead this Worker SERVES the storefront and admin pages itself (plain HTML)
 * and only PROXIES the JSON API (GET ?data=..., and all POSTs) to Apps Script,
 * which still does the RSA signing with the private key.
 *
 * If you redeploy the Apps Script to a NEW deployment id, update TARGET.
 */
const TARGET =
  "https://script.google.com/macros/s/AKfycbyIaVcEKc-iEt79pD8HYAcXwfd5B4We2ajwQObpdekpzoIlRI09NzBqq6LfvCJmVPIt-w/exec";

// Where new users download the installer, and where in-app updates come from.
const DOWNLOAD_URL =
  "https://github.com/adamu3k/adatech-antivirus/releases/latest/download/AdatechSetup.exe";
const RELEASES_URL = "https://github.com/adamu3k/adatech-antivirus/releases/latest";

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const method = request.method.toUpperCase();
    const path = url.pathname.replace(/\/+$/, "");

    // Public (non-secret) front-end config: which pay methods are enabled.
    if (method === "GET" && path === "/config.json") {
      const fxRate = await getFxRate(env);
      return json200({
        paystackPublicKey: (env && env.PAYSTACK_PUBLIC_KEY) || "",
        paystackCurrency: (env && env.PAYSTACK_CURRENCY) || "NGN",
        fxRate: fxRate,
        flwPublicKey: (env && env.FLW_PUBLIC_KEY) || "",
        flwCurrency: (env && env.FLW_CURRENCY) || "USD",
        btcpay: !!(env && env.BTCPAY_URL),
      });
    }
    // Sales webhooks / crypto invoice creation.
    if (method === "POST" && path === "/webhook/lemonsqueezy") return handleLemonWebhook(request, env);
    if (method === "POST" && path === "/webhook/paystack") return handlePaystackWebhook(request, env);
    if (method === "POST" && path === "/webhook/flutterwave") return handleFlutterwaveWebhook(request, env);
    if (method === "POST" && path === "/pay/btcpay") return handleBtcpayCreate(request, env);
    if (method === "POST" && path === "/webhook/btcpay") return handleBtcpayWebhook(request, env);
    if (method === "OPTIONS" && (path === "/pay/btcpay" || path === "/config.json")) {
      return new Response(null, { status: 204, headers: corsHeaders() });
    }

    // Pages (plain GET, no ?data=) are rendered by the Worker.
    if (method === "GET" && !url.searchParams.has("data")) {
      if (url.searchParams.get("page") === "admin") return htmlResponse(ADMIN_HTML);
      // Convenience: /download redirects straight to the latest installer.
      if (path === "/download") {
        return Response.redirect(DOWNLOAD_URL, 302);
      }
      return htmlResponse(STORE_HTML);
    }
    // Everything else is the API → Apps Script.
    return proxy(request, url);
  },
};

/* ====================  LIVE FX (USD -> charge currency)  ====================
 * Prices are stored/displayed in USD; Paystack charges in your account currency
 * (e.g. GHS). We convert at the latest USD->currency rate so the buyer pays the
 * right local amount. The rate is cached per isolate for 6h. To pin a rate
 * manually, set the Worker variable FX_RATE (a number); that overrides the feed.
 */
let FX_CACHE = { cur: "", rate: 0, ts: 0 };
async function getFxRate(env) {
  const cur = (((env && env.PAYSTACK_CURRENCY) || "USD") + "").toUpperCase();
  if (cur === "USD") return 1;
  const override = env && env.FX_RATE ? Number(env.FX_RATE) : 0;
  if (override > 0) return override;
  const now = Date.now();
  if (FX_CACHE.cur === cur && FX_CACHE.rate > 0 && now - FX_CACHE.ts < 6 * 3600 * 1000) {
    return FX_CACHE.rate;
  }
  try {
    const r = await fetch("https://open.er-api.com/v6/latest/USD", { cf: { cacheTtl: 3600 } });
    const j = await r.json();
    const rate = j && j.rates && Number(j.rates[cur]);
    if (rate && rate > 0) {
      FX_CACHE = { cur: cur, rate: rate, ts: now };
      return rate;
    }
  } catch (e) {}
  if (FX_CACHE.cur === cur && FX_CACHE.rate > 0) return FX_CACHE.rate; // stale is better than nothing
  const defaults = { GHS: 15.5, NGN: 1600, ZAR: 18, KES: 129 };
  return defaults[cur] || 1;
}

/* ====================  LEMON SQUEEZY WEBHOOK  ====================
 * Set these as Worker Variables & Secrets (encrypted) in the Cloudflare dashboard:
 *   LEMON_WEBHOOK_SECRET  — the signing secret you enter when creating the LS webhook
 *   ISSUE_SECRET          — must match the ISSUE_SECRET Script Property in Apps Script
 * Point the Lemon Squeezy webhook at:  https://antivirus.adamun8n.online/webhook/lemonsqueezy
 * and subscribe to the "order_created" event. Map the plan by adding custom data to each
 * buy link:  ...&checkout[custom][plan]=lifetime   (or monthly / yearly).
 */
async function handleLemonWebhook(request, env) {
  if (!env || !env.LEMON_WEBHOOK_SECRET || !env.ISSUE_SECRET) {
    return new Response("webhook not configured", { status: 503 });
  }
  const raw = await request.text();
  const sig = request.headers.get("X-Signature") || "";
  const event = request.headers.get("X-Event-Name") || "";

  const ok = await verifyHmacSha256Hex(raw, sig, env.LEMON_WEBHOOK_SECRET);
  if (!ok) return new Response("invalid signature", { status: 401 });

  let payload;
  try { payload = JSON.parse(raw); } catch (e) { return new Response("bad json", { status: 400 }); }

  // Only fulfil completed orders.
  if (event && event !== "order_created") return new Response("ignored (" + event + ")", { status: 200 });
  const attrs = (payload.data && payload.data.attributes) || {};
  if (attrs.status && String(attrs.status).toLowerCase() !== "paid") {
    return new Response("ignored (status " + attrs.status + ")", { status: 200 });
  }

  const custom = (payload.meta && payload.meta.custom_data) || {};
  const plan = String(custom.plan || inferPlan(attrs) || "").trim();
  const email = String(attrs.user_email || "").trim();
  const orderRef = "lemonsqueezy " + ((payload.data && payload.data.id) || attrs.identifier || Date.now());
  if (!plan) return new Response("no plan mapping; add checkout[custom][plan] to the buy link", { status: 422 });

  const resp = await fetch(TARGET, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    redirect: "follow",
    body: JSON.stringify({ action: "issue", secret: env.ISSUE_SECRET, plan, email, order_ref: orderRef }),
  });
  const text = await resp.text();
  // Always 200 to Lemon Squeezy on a verified event so it doesn't retry a handled order;
  // the body carries the result for your logs.
  return new Response(text, { status: 200, headers: { "content-type": "application/json" } });
}

/** Best-effort plan guess from the order's product/variant name. */
function inferPlan(attrs) {
  const n = String(
    attrs.variant_name || attrs.product_name ||
    (attrs.first_order_item && (attrs.first_order_item.variant_name || attrs.first_order_item.product_name)) || ""
  ).toLowerCase();
  if (n.indexOf("life") >= 0) return "lifetime";
  if (n.indexOf("year") >= 0 || n.indexOf("annual") >= 0) return "yearly";
  if (n.indexOf("month") >= 0) return "monthly";
  return "";
}

/** Verify a hex HMAC signature over the raw body, constant-time. algo: "SHA-256" | "SHA-512". */
async function verifyHmacHex(raw, sigHex, secret, algo) {
  try {
    const enc = new TextEncoder();
    const key = await crypto.subtle.importKey(
      "raw", enc.encode(secret), { name: "HMAC", hash: algo || "SHA-256" }, false, ["sign"]
    );
    const mac = await crypto.subtle.sign("HMAC", key, enc.encode(raw));
    const hex = [...new Uint8Array(mac)].map((b) => b.toString(16).padStart(2, "0")).join("");
    return timingSafeEqualHex(hex, String(sigHex || "").toLowerCase());
  } catch (e) {
    return false;
  }
}

/** Verify a hex HMAC-SHA256 signature over the raw body, constant-time. */
async function verifyHmacSha256Hex(raw, sigHex, secret) {
  return verifyHmacHex(raw, sigHex, secret, "SHA-256");
}

function timingSafeEqualHex(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

function htmlResponse(body) {
  return new Response(body, {
    headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" },
  });
}

async function proxy(request, inUrl) {
  const outUrl = new URL(TARGET);
  outUrl.search = inUrl.search; // preserve ?data=plans etc.

  const headers = new Headers(request.headers);
  headers.delete("host");
  headers.delete("content-length");

  const method = request.method.toUpperCase();
  if (method === "OPTIONS") {
    return new Response(null, { status: 204, headers: corsHeaders() });
  }
  const body =
    method === "GET" || method === "HEAD" ? undefined : await request.arrayBuffer();

  const resp = await fetch(outUrl.toString(), { method, headers, body, redirect: "follow" });
  const outHeaders = new Headers(resp.headers);
  for (const [k, v] of Object.entries(corsHeaders())) outHeaders.set(k, v);
  return new Response(resp.body, { status: resp.status, statusText: resp.statusText, headers: outHeaders });
}

function corsHeaders() {
  return {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
  };
}

function json200(obj) {
  return new Response(JSON.stringify(obj), {
    status: 200,
    headers: Object.assign({ "content-type": "application/json" }, corsHeaders()),
  });
}

/* ====================  PAYSTACK WEBHOOK  ====================
 * Worker Secret:    PAYSTACK_SECRET_KEY, ISSUE_SECRET
 * Worker Variables: PAYSTACK_PUBLIC_KEY (public, injected into the store),
 *                   PAYSTACK_CURRENCY (NGN / GHS / USD / ZAR / KES ...)
 * Paystack dashboard → Settings → API Keys & Webhooks → Webhook URL:
 *   https://antivirus.adamun8n.online/webhook/paystack
 * Paystack signs the body with HMAC-SHA512 using your SECRET key (x-paystack-signature).
 * The store sends metadata.plan so we know which key to issue.
 */
async function handlePaystackWebhook(request, env) {
  if (!env || !env.PAYSTACK_SECRET_KEY || !env.ISSUE_SECRET) {
    return new Response("not configured", { status: 503 });
  }
  const raw = await request.text();
  const sig = request.headers.get("x-paystack-signature") || "";
  const ok = await verifyHmacHex(raw, sig, env.PAYSTACK_SECRET_KEY, "SHA-512");
  if (!ok) return new Response("invalid signature", { status: 401 });

  let body;
  try { body = JSON.parse(raw); } catch (e) { return new Response("bad json", { status: 400 }); }
  if (body.event !== "charge.success") return new Response("ignored (" + body.event + ")", { status: 200 });

  const data = body.data || {};
  if (String(data.status || "").toLowerCase() !== "success") {
    return new Response("ignored (status " + data.status + ")", { status: 200 });
  }
  // Re-verify server-side with Paystack so a spoofed body can't mint a key.
  let v = data;
  try {
    const vr = await fetch(
      "https://api.paystack.co/transaction/verify/" + encodeURIComponent(data.reference),
      { headers: { Authorization: "Bearer " + env.PAYSTACK_SECRET_KEY } }
    );
    const vj = await vr.json();
    if (vj && vj.status === true && vj.data && String(vj.data.status).toLowerCase() === "success") {
      v = vj.data;
    } else {
      return new Response("verify failed", { status: 200 });
    }
  } catch (e) {
    return new Response("verify error", { status: 200 });
  }

  const meta = v.metadata || data.metadata || {};
  const plan = String(meta.plan || "").trim();
  const email = String((v.customer && v.customer.email) || "").trim();
  const orderRef = "paystack " + (v.reference || data.reference);
  if (!plan) return new Response("no plan mapping", { status: 200 });

  const resp = await fetch(TARGET, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    redirect: "follow",
    body: JSON.stringify({ action: "issue", secret: env.ISSUE_SECRET, plan, email, order_ref: orderRef }),
  });
  return new Response(await resp.text(), { status: 200, headers: { "content-type": "application/json" } });
}

/* ====================  FLUTTERWAVE WEBHOOK  ====================
 * Worker Secrets:  FLW_SECRET_KEY, FLW_SECRET_HASH, ISSUE_SECRET
 * Worker Variable: FLW_PUBLIC_KEY (public, injected into the store), FLW_CURRENCY (e.g. USD, GHS, NGN)
 * In the Flutterwave dashboard set the webhook URL to:
 *   https://antivirus.adamun8n.online/webhook/flutterwave
 * and set the "Secret hash" to the same value as FLW_SECRET_HASH.
 * The store sends meta.plan on each payment so we know which key to issue.
 */
async function handleFlutterwaveWebhook(request, env) {
  if (!env || !env.FLW_SECRET_HASH || !env.FLW_SECRET_KEY || !env.ISSUE_SECRET) {
    return new Response("not configured", { status: 503 });
  }
  const hash = request.headers.get("verif-hash") || "";
  if (!timingSafeEqualHex(hash, env.FLW_SECRET_HASH)) {
    return new Response("invalid signature", { status: 401 });
  }
  const raw = await request.text();
  let body;
  try { body = JSON.parse(raw); } catch (e) { return new Response("bad json", { status: 400 }); }

  const data = body.data || {};
  if (String(data.status || "").toLowerCase() !== "successful") {
    return new Response("ignored (status " + data.status + ")", { status: 200 });
  }
  // Re-verify server-side with Flutterwave so a spoofed body can't mint a key.
  let v = data;
  try {
    const vr = await fetch(
      "https://api.flutterwave.com/v3/transactions/" + encodeURIComponent(data.id) + "/verify",
      { headers: { Authorization: "Bearer " + env.FLW_SECRET_KEY } }
    );
    const vj = await vr.json();
    if (vj && vj.status === "success" && vj.data && String(vj.data.status).toLowerCase() === "successful") {
      v = vj.data;
    } else {
      return new Response("verify failed", { status: 200 });
    }
  } catch (e) {
    return new Response("verify error", { status: 200 });
  }

  const meta = v.meta || data.meta || {};
  const plan = String(meta.plan || meta.Plan || "").trim();
  const email = String((v.customer && v.customer.email) || "").trim();
  const orderRef = "flutterwave " + (v.tx_ref || v.id);
  if (!plan) return new Response("no plan mapping", { status: 200 });

  const resp = await fetch(TARGET, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    redirect: "follow",
    body: JSON.stringify({ action: "issue", secret: env.ISSUE_SECRET, plan, email, order_ref: orderRef }),
  });
  return new Response(await resp.text(), { status: 200, headers: { "content-type": "application/json" } });
}

/* ====================  BTCPAY SERVER (self-hosted crypto, 0% fee)  ====================
 * Worker Variables/Secrets:
 *   BTCPAY_URL          e.g. https://btcpay.yourdomain.com   (your self-hosted instance)
 *   BTCPAY_API_KEY      a Greenfield API key with invoice create/view on your store
 *   BTCPAY_STORE_ID     your BTCPay store id
 *   BTCPAY_WEBHOOK_SECRET  the signing secret you set on the BTCPay webhook
 *   BTCPAY_CURRENCY     optional, defaults to USD
 *   STORE_URL           optional, where to send the buyer after paying
 * Set the BTCPay webhook to:  https://antivirus.adamun8n.online/webhook/btcpay  (event: Invoice Settled)
 */
async function handleBtcpayCreate(request, env) {
  if (!env || !env.BTCPAY_URL || !env.BTCPAY_API_KEY || !env.BTCPAY_STORE_ID) {
    return json200({ error: "crypto payments are not set up yet" });
  }
  let b;
  try { b = await request.json(); } catch (e) { return json200({ error: "bad request" }); }
  const planId = String((b && b.plan) || "").trim();
  const email = String((b && b.email) || "").trim();
  if (!planId) return json200({ error: "missing plan" });

  // Never trust a client-sent amount — look the price up from the plans.
  let price = 0;
  const currency = env.BTCPAY_CURRENCY || "USD";
  try {
    const pr = await fetch(TARGET + "?data=plans");
    const pj = await pr.json();
    const plans = (pj && pj.plans) || [];
    const p = plans.find(function (x) { return String(x.plan_id) === planId; });
    if (!p) return json200({ error: "unknown plan" });
    price = Number(p.price) || 0;
  } catch (e) {
    return json200({ error: "could not load plan" });
  }
  if (price <= 0) return json200({ error: "this plan is not for sale" });

  const base = env.BTCPAY_URL.replace(/\/+$/, "");
  const invoice = {
    amount: price,
    currency: currency,
    metadata: { plan: planId, buyerEmail: email, orderSource: "adatech-store" },
    checkout: { redirectURL: (env.STORE_URL || "https://antivirus.adamun8n.online") + "/?paid=crypto" },
  };
  try {
    const r = await fetch(base + "/api/v1/stores/" + encodeURIComponent(env.BTCPAY_STORE_ID) + "/invoices", {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: "token " + env.BTCPAY_API_KEY },
      body: JSON.stringify(invoice),
    });
    const j = await r.json();
    if (j && j.checkoutLink) return json200({ checkoutLink: j.checkoutLink });
    return json200({ error: "could not create invoice" });
  } catch (e) {
    return json200({ error: "could not reach the crypto server" });
  }
}

async function handleBtcpayWebhook(request, env) {
  if (!env || !env.BTCPAY_URL || !env.BTCPAY_WEBHOOK_SECRET || !env.BTCPAY_API_KEY || !env.BTCPAY_STORE_ID || !env.ISSUE_SECRET) {
    return new Response("not configured", { status: 503 });
  }
  const raw = await request.text();
  const sigHeader = request.headers.get("BTCPay-Sig") || "";
  const sig = sigHeader.indexOf("sha256=") === 0 ? sigHeader.slice(7) : sigHeader;
  const ok = await verifyHmacSha256Hex(raw, sig, env.BTCPAY_WEBHOOK_SECRET);
  if (!ok) return new Response("invalid signature", { status: 401 });

  let body;
  try { body = JSON.parse(raw); } catch (e) { return new Response("bad json", { status: 400 }); }
  const type = body.type || "";
  if (type !== "InvoiceSettled" && type !== "InvoicePaymentSettled") {
    return new Response("ignored (" + type + ")", { status: 200 });
  }
  const invoiceId = body.invoiceId || body.invoiceID || "";
  if (!invoiceId) return new Response("no invoice id", { status: 200 });

  const base = env.BTCPAY_URL.replace(/\/+$/, "");
  let meta = {};
  try {
    const ir = await fetch(
      base + "/api/v1/stores/" + encodeURIComponent(env.BTCPAY_STORE_ID) + "/invoices/" + encodeURIComponent(invoiceId),
      { headers: { Authorization: "token " + env.BTCPAY_API_KEY } }
    );
    const ij = await ir.json();
    meta = (ij && ij.metadata) || {};
  } catch (e) {
    return new Response("meta error", { status: 200 });
  }
  const plan = String(meta.plan || "").trim();
  const email = String(meta.buyerEmail || "").trim();
  if (!plan) return new Response("no plan mapping", { status: 200 });

  const resp = await fetch(TARGET, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    redirect: "follow",
    body: JSON.stringify({ action: "issue", secret: env.ISSUE_SECRET, plan, email, order_ref: "btcpay " + invoiceId }),
  });
  return new Response(await resp.text(), { status: 200, headers: { "content-type": "application/json" } });
}

/* ====================  STOREFRONT  ==================== */
const STORE_HTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Adatech Antivirus — Modern protection for Windows</title>
<meta name="description" content="Fast, modern malware protection for Windows. Real-time defense, ransomware shield, phishing protection, and one-click updates.">
<style>
  :root{
    --bg:#070b16; --bg2:#0b1324; --card:#111b31; --card2:#0e1830;
    --line:#223150; --txt:#eaf1ff; --muted:#93a3c0; --accent:#3b82f6;
    --accent2:#22d3ee; --good:#22c55e; --warn:#f59e0b; --radius:18px;
  }
  *{box-sizing:border-box}
  html{scroll-behavior:smooth}
  body{margin:0;font-family:'Segoe UI',system-ui,-apple-system,sans-serif;background:var(--bg);color:var(--txt);line-height:1.55;-webkit-font-smoothing:antialiased}
  a{color:inherit;text-decoration:none}
  .wrap{max-width:1120px;margin:0 auto;padding:0 20px}
  .btn{display:inline-flex;align-items:center;gap:8px;justify-content:center;background:linear-gradient(135deg,var(--accent),#2563eb);color:#fff;padding:13px 22px;border-radius:12px;font-weight:650;border:none;cursor:pointer;font-size:15px;transition:transform .12s ease,box-shadow .12s ease;box-shadow:0 8px 24px rgba(37,99,235,.35)}
  .btn:hover{transform:translateY(-2px);box-shadow:0 12px 30px rgba(37,99,235,.5)}
  .btn.ghost{background:transparent;border:1px solid var(--line);box-shadow:none;color:var(--txt)}
  .btn.ghost:hover{border-color:var(--accent);background:rgba(59,130,246,.08)}
  .pill{display:inline-block;padding:5px 12px;border-radius:999px;font-size:12.5px;font-weight:600;background:rgba(34,211,238,.12);color:var(--accent2);border:1px solid rgba(34,211,238,.25)}

  /* nav */
  nav{position:sticky;top:0;z-index:50;backdrop-filter:blur(12px);background:rgba(7,11,22,.72);border-bottom:1px solid var(--line)}
  nav .wrap{display:flex;align-items:center;justify-content:space-between;height:64px}
  .brand{display:flex;align-items:center;gap:10px;font-weight:750;font-size:18px}
  .brand .logo{width:30px;height:30px;display:grid;place-items:center;background:linear-gradient(135deg,var(--accent),var(--accent2));border-radius:9px;font-size:17px}
  .navlinks{display:flex;align-items:center;gap:26px;font-size:14.5px;color:var(--muted)}
  .navlinks a:hover{color:var(--txt)}
  .navlinks .btn{padding:9px 16px;font-size:14px}
  @media(max-width:720px){.navlinks a.nl{display:none}}

  /* hero */
  .hero{position:relative;overflow:hidden;padding:84px 0 72px;text-align:center}
  .hero::before{content:"";position:absolute;inset:0;background:
    radial-gradient(60% 55% at 50% 0%,rgba(59,130,246,.22),transparent 70%),
    radial-gradient(40% 40% at 80% 20%,rgba(34,211,238,.14),transparent 70%);
    pointer-events:none}
  .hero h1{position:relative;font-size:clamp(34px,6vw,58px);line-height:1.08;margin:18px auto 14px;max-width:820px;letter-spacing:-1px}
  .hero h1 .grad{background:linear-gradient(120deg,var(--accent2),var(--accent));-webkit-background-clip:text;background-clip:text;color:transparent}
  .hero p.lead{position:relative;color:var(--muted);font-size:clamp(16px,2.2vw,20px);max-width:620px;margin:0 auto 30px}
  .cta{position:relative;display:flex;gap:14px;justify-content:center;flex-wrap:wrap}
  .meta{position:relative;margin-top:20px;color:var(--muted);font-size:13.5px;display:flex;gap:18px;justify-content:center;flex-wrap:wrap}
  .meta span{display:inline-flex;align-items:center;gap:6px}
  .dot{width:7px;height:7px;border-radius:50%;background:var(--good);box-shadow:0 0 10px var(--good)}

  /* shield mock */
  .shieldwrap{position:relative;margin:48px auto 0;max-width:420px}
  .shieldcard{background:linear-gradient(180deg,var(--card),var(--card2));border:1px solid var(--line);border-radius:22px;padding:26px;text-align:left;box-shadow:0 30px 80px rgba(0,0,0,.5)}
  .shieldcard .top{display:flex;align-items:center;gap:14px}
  .bigshield{width:58px;height:58px;display:grid;place-items:center;background:linear-gradient(135deg,var(--good),#15803d);border-radius:16px;font-size:30px;box-shadow:0 0 30px rgba(34,197,94,.45)}
  .shieldcard h3{margin:0;font-size:19px}
  .shieldcard .st{color:var(--good);font-size:13.5px;font-weight:600}
  .srow{display:flex;align-items:center;justify-content:space-between;padding:11px 0;border-top:1px solid var(--line);font-size:14px;color:var(--muted)}
  .srow b{color:var(--txt);font-weight:600}
  .on{color:var(--good);font-weight:600}

  /* sections */
  section{padding:64px 0}
  .eyebrow{text-align:center;color:var(--accent2);font-weight:700;letter-spacing:1.5px;font-size:12.5px;text-transform:uppercase}
  h2.sec{text-align:center;font-size:clamp(26px,4vw,38px);margin:10px auto 8px;letter-spacing:-.5px}
  .sub{text-align:center;color:var(--muted);max-width:620px;margin:0 auto 42px;font-size:16px}

  /* features */
  .grid{display:grid;grid-template-columns:repeat(3,1fr);gap:18px}
  @media(max-width:900px){.grid{grid-template-columns:repeat(2,1fr)}}
  @media(max-width:600px){.grid{grid-template-columns:1fr}}
  .feat{background:linear-gradient(180deg,var(--card),var(--card2));border:1px solid var(--line);border-radius:var(--radius);padding:24px;transition:transform .15s ease,border-color .15s ease}
  .feat:hover{transform:translateY(-4px);border-color:var(--accent)}
  .feat .ic{width:46px;height:46px;border-radius:12px;display:grid;place-items:center;background:rgba(59,130,246,.14);margin-bottom:14px}
  .feat .ic svg{width:24px;height:24px;stroke:var(--accent2);fill:none;stroke-width:2;stroke-linecap:round;stroke-linejoin:round}
  .feat h3{margin:0 0 6px;font-size:17px}
  .feat p{margin:0;color:var(--muted);font-size:14px}

  /* pricing */
  #pricing{background:linear-gradient(180deg,transparent,rgba(59,130,246,.04))}
  .plans{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:20px;max-width:1000px;margin:0 auto;align-items:stretch}
  .plan{position:relative;background:linear-gradient(180deg,var(--card),var(--card2));border:1px solid var(--line);border-radius:var(--radius);padding:28px 24px;display:flex;flex-direction:column}
  .plan.featured{border-color:var(--accent);box-shadow:0 0 0 1px var(--accent),0 20px 50px rgba(37,99,235,.25)}
  .plan .tag{position:absolute;top:-12px;left:50%;transform:translateX(-50%);background:linear-gradient(135deg,var(--accent),var(--accent2));color:#02101f;font-weight:700;font-size:11.5px;padding:4px 12px;border-radius:999px;letter-spacing:.5px}
  .plan h3{margin:0 0 4px;font-size:19px}
  .plan .price{font-size:38px;font-weight:800;margin:8px 0 2px;letter-spacing:-1px}
  .plan .price small{font-size:14px;color:var(--muted);font-weight:500}
  .plan .per{color:var(--muted);font-size:13px;margin-bottom:6px}
  .plan .conv{color:var(--accent2);font-size:12.5px;font-weight:600;margin-bottom:12px}
  .plan ul{list-style:none;padding:0;margin:8px 0 20px;flex:1}
  .plan li{padding:7px 0;color:var(--muted);font-size:14px;display:flex;gap:9px;align-items:flex-start}
  .plan li svg{width:17px;height:17px;flex:none;margin-top:2px;stroke:var(--good);fill:none;stroke-width:2.5;stroke-linecap:round;stroke-linejoin:round}
  .plan .soon{display:block;text-align:center;color:var(--muted);font-size:13px;border:1px dashed var(--line);border-radius:12px;padding:12px}

  /* download band */
  .band{background:linear-gradient(135deg,rgba(59,130,246,.16),rgba(34,211,238,.1));border:1px solid var(--line);border-radius:26px;padding:48px 28px;text-align:center;margin:0 auto;max-width:900px}
  .band h2{font-size:clamp(24px,3.5vw,34px);margin:0 0 10px}
  .band p{color:var(--muted);max-width:520px;margin:0 auto 24px}
  .steps{display:flex;gap:16px;justify-content:center;flex-wrap:wrap;margin-top:28px;color:var(--muted);font-size:13.5px}
  .steps div{background:rgba(255,255,255,.03);border:1px solid var(--line);border-radius:12px;padding:12px 16px;max-width:240px}
  .steps b{color:var(--txt)}

  /* redeem */
  .redeem{max-width:540px;margin:0 auto;background:linear-gradient(180deg,var(--card),var(--card2));border:1px solid var(--line);border-radius:var(--radius);padding:30px;text-align:center}
  .redeem h3{margin:0 0 6px;font-size:20px}
  .redeem p{color:var(--muted);font-size:14px;margin:0 0 14px}
  .redeem input{width:100%;padding:13px;border-radius:12px;border:1px solid var(--line);background:#060c18;color:var(--txt);font-size:16px;text-align:center;letter-spacing:2px;margin-bottom:12px;text-transform:uppercase}
  .redeem input:focus{outline:none;border-color:var(--accent)}
  .result{margin-top:14px;font-size:14px;min-height:18px;font-weight:500}

  /* faq */
  .faq{max-width:760px;margin:0 auto}
  details{border:1px solid var(--line);border-radius:12px;padding:4px 18px;margin-bottom:12px;background:var(--card2)}
  details summary{cursor:pointer;padding:14px 0;font-weight:600;list-style:none;display:flex;justify-content:space-between;align-items:center}
  details summary::-webkit-details-marker{display:none}
  details summary::after{content:"+";color:var(--accent2);font-size:22px;font-weight:400}
  details[open] summary::after{content:"\\2212"}
  details p{color:var(--muted);font-size:14.5px;margin:0 0 16px}

  footer{border-top:1px solid var(--line);padding:30px 0;color:var(--muted);font-size:13px}
  footer .wrap{display:flex;justify-content:space-between;flex-wrap:wrap;gap:12px}

  /* checkout modal */
  .backdrop{display:none;position:fixed;inset:0;background:rgba(2,6,16,.78);z-index:100;align-items:center;justify-content:center;padding:20px}
  .modal{background:linear-gradient(180deg,var(--card),var(--card2));border:1px solid var(--line);border-radius:18px;padding:26px;max-width:420px;width:100%;box-shadow:0 30px 80px rgba(0,0,0,.6)}
  .modal h3{margin:0 0 4px;font-size:20px}
  .modal .x{float:right;cursor:pointer;color:var(--muted);font-size:24px;line-height:1}
  .modal .x:hover{color:var(--txt)}
  .modal p.note{text-align:left;margin:4px 0 0;font-size:13.5px;color:var(--muted)}
  .modal input{width:100%;padding:12px;border-radius:10px;border:1px solid var(--line);background:#060c18;color:var(--txt);font-size:15px;margin:14px 0 4px}
  .modal input:focus{outline:none;border-color:var(--accent)}
  .modal .mmsg{font-size:13px;min-height:16px;margin-top:12px}
  .modal .methods .btn{margin-top:10px}

  /* trust strip */
  .trust{border-top:1px solid var(--line);border-bottom:1px solid var(--line);background:rgba(255,255,255,.015)}
  .trust .wrap{display:flex;flex-wrap:wrap;gap:14px 34px;align-items:center;justify-content:center;padding:18px 20px}
  .trust .ti{display:inline-flex;align-items:center;gap:9px;color:var(--muted);font-size:14px;font-weight:600}
  .trust .ti svg{width:20px;height:20px;stroke:var(--accent2);fill:none;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round}

  /* stats band */
  .stats{display:grid;grid-template-columns:repeat(4,1fr);gap:16px;max-width:900px;margin:0 auto}
  @media(max-width:720px){.stats{grid-template-columns:repeat(2,1fr)}}
  .stat-b{text-align:center;background:linear-gradient(180deg,var(--card),var(--card2));border:1px solid var(--line);border-radius:var(--radius);padding:22px 12px}
  .stat-b b{display:block;font-size:30px;font-weight:800;background:linear-gradient(120deg,var(--accent2),var(--accent));-webkit-background-clip:text;background-clip:text;color:transparent;letter-spacing:-1px}
  .stat-b span{color:var(--muted);font-size:13px}

  /* app window mockup */
  .appshot{position:relative;margin:52px auto 0;max-width:760px}
  .appshot::after{content:"";position:absolute;left:8%;right:8%;bottom:-26px;height:60px;background:radial-gradient(50% 100% at 50% 0,rgba(59,130,246,.4),transparent 70%);filter:blur(16px);z-index:-1}
  .appwin{background:linear-gradient(180deg,var(--card),var(--card2));border:1px solid var(--line);border-radius:16px;overflow:hidden;box-shadow:0 40px 100px rgba(0,0,0,.6);text-align:left}
  .titlebar{display:flex;align-items:center;gap:8px;padding:12px 16px;border-bottom:1px solid var(--line);background:rgba(255,255,255,.02)}
  .tdot{width:11px;height:11px;border-radius:50%}
  .tdot.r{background:#ff5f57}.tdot.y{background:#febc2e}.tdot.g{background:#28c840}
  .ttitle{margin-left:10px;font-size:13px;color:var(--muted);font-weight:600}
  .appbody{display:flex;min-height:300px}
  .appnav{width:58px;border-right:1px solid var(--line);display:flex;flex-direction:column;align-items:center;gap:6px;padding:16px 0;background:rgba(0,0,0,.15)}
  .navi{width:38px;height:38px;border-radius:10px;display:grid;place-items:center;color:var(--muted)}
  .navi svg{width:20px;height:20px;stroke:currentColor;fill:none;stroke-width:2;stroke-linecap:round;stroke-linejoin:round}
  .navi.active{background:rgba(59,130,246,.16);color:var(--accent2)}
  .appmain{flex:1;padding:22px}
  .statusrow{display:flex;gap:22px;align-items:center;flex-wrap:wrap}
  .ring{position:relative;width:118px;height:118px;flex:none}
  .ring svg{transform:rotate(-90deg);width:118px;height:118px}
  .ring .rbg{stroke:var(--line);stroke-width:9;fill:none}
  .ring .rfg{stroke:var(--good);stroke-width:9;fill:none;stroke-linecap:round;stroke-dasharray:327;stroke-dashoffset:0;filter:drop-shadow(0 0 6px rgba(34,197,94,.6))}
  .rtext{position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center}
  .rtext b{font-size:24px}.rtext span{font-size:12px;color:var(--good);font-weight:600}
  .statgrid{flex:1;display:grid;grid-template-columns:repeat(2,1fr);gap:10px;min-width:220px}
  .statgrid .stat{background:rgba(255,255,255,.03);border:1px solid var(--line);border-radius:12px;padding:10px 12px}
  .statgrid .stat b{font-size:17px}.statgrid .stat span{display:block;color:var(--muted);font-size:12px}
  .statgrid .stat span.g{color:var(--good)}
  .actlist{margin-top:18px;border-top:1px solid var(--line);padding-top:14px;display:flex;flex-direction:column;gap:10px}
  .act{display:flex;align-items:center;gap:10px;font-size:13px;color:var(--muted)}
  .act b{color:var(--txt);font-weight:600}
  .act .at{margin-left:auto;font-size:12px;opacity:.8}
  .ai{width:22px;height:22px;border-radius:50%;display:grid;place-items:center;font-size:12px;flex:none}
  .ai.ok{background:rgba(34,197,94,.16);color:var(--good)}
  @media(max-width:600px){.appnav{display:none}.appmain{padding:16px}}
</style>
<script src="https://checkout.flutterwave.com/v3.js"></script>
<script src="https://js.paystack.co/v1/inline.js"></script>
</head>
<body>

<nav><div class="wrap">
  <a class="brand" href="#top"><span class="logo" id="brandLogo">&#128737;</span> <span id="brandName">Adatech</span></a>
  <div class="navlinks">
    <a class="nl" href="#features">Features</a>
    <a class="nl" href="#pricing">Pricing</a>
    <a class="nl" href="#faq">FAQ</a>
    <a class="btn" id="navdl">Download</a>
  </div>
</div></nav>

<a id="top"></a>
<header class="hero"><div class="wrap">
  <span class="pill">&#9889; Lightweight &middot; Real-time &middot; Made with Rust</span>
  <h1>Modern protection<br>that keeps your PC <span class="grad">safe & fast</span></h1>
  <p class="lead"><span id="brandLead">Adatech Antivirus</span> guards Windows in real time — blocking malware, ransomware, and phishing without slowing you down. Install in seconds, protected for good.</p>
  <div class="cta">
    <a class="btn" id="herodl">&#11015; Download for Windows</a>
    <a class="btn ghost" href="#pricing">See plans &amp; pricing</a>
  </div>
  <div class="meta">
    <span><span class="dot"></span> Free 14-day trial</span>
    <span><span class="dot"></span> Windows 10 &amp; 11</span>
    <span><span class="dot"></span> One-click updates</span>
  </div>

  <div class="appshot"><div class="appwin">
    <div class="titlebar"><span class="tdot r"></span><span class="tdot y"></span><span class="tdot g"></span><span class="ttitle" id="brandMock">&#128737; Adatech Antivirus</span></div>
    <div class="appbody">
      <aside class="appnav">
        <span class="navi active"><svg viewBox="0 0 24 24"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/></svg></span>
        <span class="navi"><svg viewBox="0 0 24 24"><circle cx="11" cy="11" r="7"/><path d="M21 21l-4-4"/></svg></span>
        <span class="navi"><svg viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="16" rx="2"/><path d="M3 9h18"/></svg></span>
        <span class="navi"><svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="3"/><path d="M19.4 13a7.9 7.9 0 000-2l2-1.5-2-3.5-2.4 1a7.6 7.6 0 00-1.7-1L15 3h-4l-.3 2.6a7.6 7.6 0 00-1.7 1l-2.4-1-2 3.5L6.6 11a7.9 7.9 0 000 2l-2 1.5 2 3.5 2.4-1a7.6 7.6 0 001.7 1L11 21h4l.3-2.6a7.6 7.6 0 001.7-1l2.4 1 2-3.5-2-1.5z"/></svg></span>
      </aside>
      <div class="appmain">
        <div class="statusrow">
          <div class="ring"><svg viewBox="0 0 118 118"><circle class="rbg" cx="59" cy="59" r="52"/><circle class="rfg" cx="59" cy="59" r="52"/></svg><div class="rtext"><b>100%</b><span>Protected</span></div></div>
          <div class="statgrid">
            <div class="stat"><b>1,284</b><span>Threats blocked</span></div>
            <div class="stat"><b>0</b><span>Active threats</span></div>
            <div class="stat"><b>Today</b><span>Last full scan</span></div>
            <div class="stat"><b>On</b><span class="g">Real-time shield</span></div>
          </div>
        </div>
        <div class="actlist">
          <div class="act"><span class="ai ok">&#10003;</span><span>Quarantined <b>trojan.win32.agent</b></span><span class="at">2m ago</span></div>
          <div class="act"><span class="ai ok">&#10003;</span><span>Blocked phishing page <b>secure-login-bank.co</b></span><span class="at">1h ago</span></div>
          <div class="act"><span class="ai ok">&#10003;</span><span>Threat database updated</span><span class="at">3h ago</span></div>
        </div>
      </div>
    </div>
  </div></div>
</div></header>

<div class="trust"><div class="wrap">
  <span class="ti"><svg viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="14" rx="2"/><path d="M8 21h8M12 18v3"/></svg> Windows 10 &amp; 11 (64-bit)</span>
  <span class="ti"><svg viewBox="0 0 24 24"><path d="M12 2l8 4v6c0 5-3.5 8-8 10-4.5-2-8-5-8-10V6l8-4z"/><path d="M9 12l2 2 4-4"/></svg> Cryptographically signed keys</span>
  <span class="ti"><svg viewBox="0 0 24 24"><path d="M13 2L3 14h7l-1 8 10-12h-7z"/></svg> Built in Rust</span>
  <span class="ti"><svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="10"/><path d="M8 12l3 3 5-6"/></svg> Open source on GitHub</span>
</div></div>

<section id="stats" style="padding:46px 0"><div class="wrap">
  <div class="stats">
    <div class="stat-b"><b>~9 MB</b><span>Tiny installer</span></div>
    <div class="stat-b"><b>0</b><span>Ads &amp; telemetry</span></div>
    <div class="stat-b"><b>1-click</b><span>Auto-updates</span></div>
    <div class="stat-b"><b>100%</b><span>Open source</span></div>
  </div>
</div></section>

<section id="features"><div class="wrap">
  <div class="eyebrow">Protection</div>
  <h2 class="sec">Everything you need, built in</h2>
  <p class="sub">A complete security toolkit — not a stripped-down free app. Every layer works together to stop threats before they reach your files.</p>
  <div class="grid">
    <div class="feat"><div class="ic"><svg viewBox="0 0 24 24"><path d="M12 2l8 4v6c0 5-3.5 8-8 10-4.5-2-8-5-8-10V6l8-4z"/></svg></div><h3>Real-time protection</h3><p>Scans files the moment they're created, downloaded, or opened — threats are caught instantly.</p></div>
    <div class="feat"><div class="ic"><svg viewBox="0 0 24 24"><path d="M12 2l8 4v6c0 5-3.5 8-8 10-4.5-2-8-5-8-10V6l8-4z"/><path d="M9 12l2 2 4-4"/></svg></div><h3>Ransomware shield</h3><p>Behavior monitoring spots mass-encryption attacks and stops them before your documents are lost.</p></div>
    <div class="feat"><div class="ic"><svg viewBox="0 0 24 24"><circle cx="11" cy="11" r="7"/><path d="M21 21l-4-4"/></svg></div><h3>Smart heuristics</h3><p>Detects brand-new and disguised malware by how it behaves — not just by known signatures.</p></div>
    <div class="feat"><div class="ic"><svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a15 15 0 010 18M12 3a15 15 0 000 18"/></svg></div><h3>Phishing &amp; web protection</h3><p>Flags malicious and phishing sites so you don't hand your passwords to scammers.</p></div>
    <div class="feat"><div class="ic"><svg viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="16" rx="2"/><path d="M3 9h18M8 14h8"/></svg></div><h3>Quarantine &amp; restore</h3><p>Threats are safely isolated, and anything flagged by mistake can be restored in one click.</p></div>
    <div class="feat"><div class="ic"><svg viewBox="0 0 24 24"><path d="M13 2L3 14h7l-1 8 10-12h-7z"/></svg></div><h3>Fast &amp; lightweight</h3><p>Written in Rust for speed and a tiny footprint — protection that won't bog your PC down.</p></div>
  </div>
</div></section>

<section id="pricing"><div class="wrap">
  <div class="eyebrow">Pricing</div>
  <h2 class="sec">Simple plans, one device each</h2>
  <p class="sub">Every license is signed and locked to one PC. Start free, upgrade any time. Pick a plan below.</p>
  <div class="plans" id="plans">Loading plans&hellip;</div>
</div></section>

<section id="download"><div class="wrap">
  <div class="band">
    <h2>Get Adatech on your PC</h2>
    <p>Download the installer, run it, and open the app. Paste your license key to activate — or start your free trial.</p>
    <a class="btn" id="banddl" style="font-size:16px;padding:15px 26px">&#11015; Download for Windows</a>
    <div class="steps">
      <div><b>1. Download &amp; install</b><br>Run AdatechSetup.exe — no admin needed.</div>
      <div><b>2. Activate</b><br>Open the app &rarr; Licensing &rarr; paste your key.</div>
      <div><b>3. Stay updated</b><br>The app updates itself with one click.</div>
    </div>
  </div>
</div></section>

<section id="redeem"><div class="wrap">
  <div class="redeem">
    <h3>Already have a key?</h3>
    <p>Activate inside the app (Licensing &rarr; paste key). You can check a key's status here:</p>
    <input id="key" placeholder="ADA-XXXX-XXXX-XXXX-XXXX" maxlength="23" autocomplete="off">
    <button class="btn" style="width:100%" onclick="checkKey()">Check status</button>
    <div class="result" id="result"></div>
  </div>
</div></section>

<section id="faq" style="padding-top:20px"><div class="wrap">
  <div class="eyebrow">Questions</div>
  <h2 class="sec">Frequently asked</h2>
  <div class="faq" style="margin-top:34px">
    <details><summary>Which Windows versions are supported?</summary><p>Adatech runs on Windows 10 and Windows 11 (64-bit). The installer sets everything up in your user profile — no administrator account required.</p></details>
    <details><summary>How many PCs can one key protect?</summary><p>Each key is locked to a single device the first time it's activated. Need it on a new PC? The seller can reset the device from the admin panel and you re-activate.</p></details>
    <details><summary>How do updates work?</summary><p>Click "Update now" inside the app and it downloads and installs the latest version automatically — no reinstalling. Threat definitions refresh on their own in the background.</p></details>
    <details><summary>What happens when my plan expires?</summary><p>Monthly and yearly plans prompt you to renew when they run out. Lifetime keys never expire. A 7-day offline grace period means short internet outages won't lock you out.</p></details>
    <details><summary>Is my license safe to buy?</summary><p>Every license is cryptographically signed, so keys can't be forged, and each is tied to your device. Your payment is handled by the checkout provider — Adatech never sees your card details.</p></details>
  </div>
</div></section>

<div class="backdrop" id="mBackdrop"><div class="modal">
  <span class="x" onclick="closeBuy()">&times;</span>
  <h3 id="mTitle">Buy</h3>
  <div id="mPrice" style="font-weight:700;font-size:15px;margin:2px 0 6px"></div>
  <p class="note">Enter your email &mdash; your licence key is sent there instantly after payment.</p>
  <input id="mEmail" type="email" placeholder="you@email.com" autocomplete="email">
  <div class="methods" id="mMethods"></div>
  <div class="mmsg" id="mMsg"></div>
</div></div>

<footer><div class="wrap">
  <span>&copy; <span id="brandFoot">Adatech</span> &bull; Signed, device-locked protection for Windows</span>
  <span><a href="#features">Features</a> &nbsp;&middot;&nbsp; <a href="#pricing">Pricing</a> &nbsp;&middot;&nbsp; <a id="footdl" href="#download">Download</a></span>
</div></footer>

<script>
  var DL=${JSON.stringify(DOWNLOAD_URL)};
  ["navdl","herodl","banddl"].forEach(function(id){var e=document.getElementById(id);if(e)e.setAttribute('href',DL);});

  function esc(s){return String(s==null?'':s).replace(/[&<>"]/g,function(c){return ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'})[c];});}
  var CHECK='<svg viewBox="0 0 24 24"><path d="M5 13l4 4L19 7"/></svg>';
  function curSym(){var c=((CFG.paystackPublicKey&&CFG.paystackCurrency)||(CFG.flwPublicKey&&CFG.flwCurrency)||'USD');var m={NGN:'\\u20a6',GHS:'GH\\u20b5',USD:'$',ZAR:'R',KES:'KSh',EUR:'\\u20ac',GBP:'\\u00a3'};return m[c]||(c+' ');}
  function willConvert(){return !!(CFG.fxRate&&CFG.fxRate!==1&&CFG.paystackPublicKey&&CFG.paystackCurrency&&CFG.paystackCurrency!=='USD');}
  function localAmount(usd){var v=usd*CFG.fxRate;return v>=50?String(Math.round(v)):v.toFixed(2);}
  function fmtConv(usd){if(!(usd>0)||!willConvert())return '';return '\\u2248 '+curSym()+localAmount(usd)+' today';}
  var CFG={paystackPublicKey:'',paystackCurrency:'NGN',fxRate:1,flwPublicKey:'',flwCurrency:'USD',btcpay:false};
  var PLANS=[];
  function planById(id){for(var i=0;i<PLANS.length;i++){if(String(PLANS[i].plan_id)===String(id))return PLANS[i];}return null;}
  function hasPay(){return !!(CFG.paystackPublicKey||CFG.flwPublicKey||CFG.btcpay);}

  function render(plans){
    PLANS=plans||[];
    var el=document.getElementById('plans');
    if(!PLANS.length){el.textContent='No plans available yet.';return;}
    var feat=PLANS.length>2?2:PLANS.length-1;
    el.innerHTML=PLANS.map(function(p,i){
      var feats=String(p.features||'').split(',').map(function(s){return s.trim();}).filter(Boolean);
      var days=Number(p.duration_days);
      var dur=days===0?'Lifetime license':(days+'-day access');
      var per=days===0?'one-time':(days>=365?'per year':(days>=28?'per month':(days+' days')));
      var seats=(Number(p.max_devices)||1)+' device'+((Number(p.max_devices)||1)>1?'s':'');
      var base=['<li>'+CHECK+'<span>'+dur+'</span></li>','<li>'+CHECK+'<span>'+seats+'</span></li>'];
      var extra=feats.map(function(f){return '<li>'+CHECK+'<span>'+esc(f)+'</span></li>';});
      var pr=p.price; var price=(pr===''||pr==null)?'Free':(isNaN(Number(pr))?String(pr):'$'+pr);
      var convStr=(price==='Free')?'':fmtConv(Number(pr));
      var buy;
      if(price==='Free'){buy='<a class="btn ghost" style="width:100%" href="'+esc(DL)+'">Download free trial</a>';}
      else if(hasPay()){buy='<button class="btn buybtn" style="width:100%" data-plan="'+esc(p.plan_id)+'">Buy now</button>';}
      else if(p.payment_link){buy='<a class="btn" style="width:100%" href="'+esc(p.payment_link)+'" target="_blank" rel="noopener">Buy now</a>';}
      else{buy='<span class="soon">Available soon &mdash; check back</span>';}
      return '<div class="plan '+(i===feat?'featured':'')+'">'+
        (i===feat?'<span class="tag">MOST POPULAR</span>':'')+
        '<h3>'+esc(p.display_name)+'</h3>'+
        '<div class="price">'+esc(price)+(price==='Free'?'':'<small></small>')+'</div>'+
        '<div class="per">'+per+'</div>'+
        (convStr?'<div class="conv">'+convStr+'</div>':'')+
        '<ul>'+base.concat(extra).join('')+'</ul>'+buy+'</div>';
    }).join('');
    Array.prototype.forEach.call(document.querySelectorAll('.buybtn'),function(b){
      b.addEventListener('click',function(){openBuy(b.getAttribute('data-plan'));});
    });
  }
  function loadPlans(){
    fetch('?data=plans').then(function(r){return r.json();}).then(function(d){
      render(d&&d.ok?d.plans:(Array.isArray(d)?d:[]));
    }).catch(function(){document.getElementById('plans').textContent='Could not load plans.';});
  }
  fetch('/config.json').then(function(r){return r.json();}).then(function(c){
    if(c){CFG.paystackPublicKey=c.paystackPublicKey||'';CFG.paystackCurrency=c.paystackCurrency||'NGN';CFG.fxRate=Number(c.fxRate)||1;CFG.flwPublicKey=c.flwPublicKey||'';CFG.flwCurrency=c.flwCurrency||'USD';CFG.btcpay=!!c.btcpay;}
  }).catch(function(){}).then(loadPlans);

  /* ---- branding (name + logo), editable from the admin page ---- */
  function applyBrand(b){
    if(!b)return;
    var nm=(b.name||'Adatech').trim()||'Adatech';
    function setTxt(id,t){var e=document.getElementById(id);if(e)e.textContent=t;}
    setTxt('brandName',nm); setTxt('brandFoot',nm); setTxt('brandLead',nm+' Antivirus');
    document.title=nm+' Antivirus \\u2014 Modern protection for Windows';
    var mock=document.getElementById('brandMock'); if(mock)mock.textContent='\\ud83d\\udee1\\ufe0f '+nm+' Antivirus';
    if(b.logo){
      var src=esc(b.logo);
      var lg=document.getElementById('brandLogo');
      if(lg){lg.innerHTML='<img src="'+src+'" alt="" style="width:100%;height:100%;object-fit:contain;border-radius:7px">';lg.style.background='transparent';}
      if(mock){mock.innerHTML='<img src="'+src+'" alt="" style="width:16px;height:16px;object-fit:contain;vertical-align:-3px"> '+esc(nm)+' Antivirus';}
    }
  }
  fetch('?data=branding').then(function(r){return r.json();}).then(function(d){applyBrand(d&&d.brand);}).catch(function(){});

  /* ---- checkout modal ---- */
  function openBuy(planId){
    var p=planById(planId); if(!p)return;
    document.getElementById('mTitle').textContent='Buy '+(p.display_name||planId);
    var _usd=amountNumber(p); var _conv=fmtConv(_usd);
    document.getElementById('mPrice').textContent='You pay $'+_usd+(_conv?' ('+_conv.replace(' today','')+')':'');
    document.getElementById('mEmail').value='';
    var msg=document.getElementById('mMsg'); msg.textContent=''; msg.style.color='';
    var box=document.getElementById('mMethods'); var h='';
    var both=(CFG.paystackPublicKey&&CFG.flwPublicKey);
    if(CFG.paystackPublicKey){h+='<button class="btn" style="width:100%" id="mPaystack">Pay with card / mobile money'+(both?' (Paystack)':'')+'</button>';}
    if(CFG.flwPublicKey){h+='<button class="btn'+(CFG.paystackPublicKey?' ghost':'')+'" style="width:100%" id="mCard">Pay with card / mobile money'+(both?' (Flutterwave)':'')+'</button>';}
    if(CFG.btcpay){h+='<button class="btn ghost" style="width:100%" id="mCrypto">Pay with crypto (Bitcoin)</button>';}
    box.innerHTML=h;
    if(CFG.paystackPublicKey){document.getElementById('mPaystack').addEventListener('click',function(){payPaystack(p);});}
    if(CFG.flwPublicKey){document.getElementById('mCard').addEventListener('click',function(){payFlutterwave(p);});}
    if(CFG.btcpay){document.getElementById('mCrypto').addEventListener('click',function(){payBtcpay(p);});}
    document.getElementById('mBackdrop').style.display='flex';
    document.getElementById('mEmail').focus();
  }
  function closeBuy(){document.getElementById('mBackdrop').style.display='none';}
  var bd=document.getElementById('mBackdrop');
  if(bd){bd.addEventListener('click',function(e){if(e.target===bd)closeBuy();});}

  function getEmail(){
    var e=document.getElementById('mEmail').value.trim();
    var at=e.indexOf('@'); var dot=e.lastIndexOf('.');
    var msg=document.getElementById('mMsg');
    if(at<1||dot<at+2||dot>=e.length-1){msg.style.color='#f87171';msg.textContent='Enter a valid email so we can send your key.';return null;}
    return e;
  }
  function amountNumber(p){var n=Number(p.price);return isNaN(n)?0:n;}

  function payPaystack(p){
    var email=getEmail(); if(!email)return;
    if(typeof PaystackPop==='undefined'){document.getElementById('mMsg').textContent='Payment library did not load. Refresh and try again.';return;}
    var ref='ADA-'+Date.now()+'-'+Math.floor(Math.random()*1000000);
    var handler=PaystackPop.setup({
      key:CFG.paystackPublicKey, email:email,
      amount:Math.round(amountNumber(p)*(CFG.fxRate||1)*100), currency:CFG.paystackCurrency||'NGN', ref:ref,
      metadata:{plan:p.plan_id, custom_fields:[{display_name:'Plan',variable_name:'plan',value:p.plan_id}]},
      callback:function(){var m=document.getElementById('mMsg');m.style.color='#4ade80';m.textContent='Payment received. Your licence key is on its way to '+email+'.';},
      onClose:function(){}
    });
    handler.openIframe();
  }

  function payFlutterwave(p){
    var email=getEmail(); if(!email)return;
    if(typeof FlutterwaveCheckout!=='function'){document.getElementById('mMsg').textContent='Payment library did not load. Refresh and try again.';return;}
    var txref='ADA-'+Date.now()+'-'+Math.floor(Math.random()*1000000);
    FlutterwaveCheckout({
      public_key:CFG.flwPublicKey, tx_ref:txref, amount:amountNumber(p), currency:CFG.flwCurrency||'USD',
      payment_options:'card,mobilemoney,mobilemoneyghana,ussd,banktransfer',
      customer:{email:email}, meta:{plan:p.plan_id},
      customizations:{title:'Adatech Antivirus',description:(p.display_name||'')+' licence'},
      callback:function(){var m=document.getElementById('mMsg');m.style.color='#4ade80';m.textContent='Payment received. Your licence key is on its way to '+email+'.';},
      onclose:function(){}
    });
  }
  function payBtcpay(p){
    var email=getEmail(); if(!email)return;
    var m=document.getElementById('mMsg'); m.style.color=''; m.textContent='Creating crypto invoice...';
    fetch('/pay/btcpay',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({plan:p.plan_id,email:email})})
      .then(function(r){return r.json();}).then(function(d){
        if(d&&d.checkoutLink){window.location.href=d.checkoutLink;}
        else{m.style.color='#f87171';m.textContent=(d&&d.error)||'Could not start crypto checkout.';}
      }).catch(function(){m.style.color='#f87171';m.textContent='Could not reach the server.';});
  }

  function checkKey(){
    var key=document.getElementById('key').value.trim().toUpperCase();
    var out=document.getElementById('result');
    if(!key){out.style.color='#f87171';out.textContent='Enter a key.';return;}
    out.style.color='';out.textContent='Checking\\u2026';
    fetch('/',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({action:'check',key:key})})
      .then(function(r){return r.json();}).then(function(d){
        if(d&&d.ok){out.style.color='#4ade80';out.textContent=d.message||'This key is valid.';}
        else{out.style.color='#f87171';out.textContent=(d&&d.error)||'This key is not valid.';}
      }).catch(function(){out.style.color='#f87171';out.textContent='Could not reach the server.';});
  }
</script>
</body>
</html>`;

/* ====================  ADMIN  ==================== */
const ADMIN_HTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Adatech - Admin</title>
<style>
  :root { --bg:#0f172a; --card:#1e293b; --line:#334155; --txt:#e2e8f0; --muted:#94a3b8; --accent:#2563eb; --good:#16a34a; --bad:#dc2626; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:'Segoe UI',system-ui,sans-serif; background:var(--bg); color:var(--txt); }
  .wrap { max-width:1000px; margin:0 auto; padding:24px; }
  h1 { font-size:24px; } h2 { font-size:18px; margin-top:28px; }
  .card { background:var(--card); border:1px solid var(--line); border-radius:12px; padding:18px; margin:14px 0; }
  input, select { padding:9px; border-radius:8px; border:1px solid var(--line); background:#0b1220; color:var(--txt); font-size:14px; }
  .btn { background:var(--accent); color:#fff; border:none; border-radius:8px; padding:9px 14px; font-weight:600; cursor:pointer; font-size:14px; }
  .btn:hover { filter:brightness(1.1); }
  .ghost { background:transparent; border:1px solid var(--line); color:var(--txt); }
  .danger { background:var(--bad); }
  table { width:100%; border-collapse:collapse; font-size:13px; }
  th, td { text-align:left; padding:7px 6px; border-bottom:1px solid var(--line); vertical-align:middle; }
  th { color:var(--muted); font-weight:600; }
  code { background:#0b1220; padding:2px 6px; border-radius:6px; }
  .pill { padding:2px 8px; border-radius:999px; font-size:11px; }
  .pill.active,.pill.unused { background:#064e3b; color:#4ade80; }
  .pill.revoked { background:#450a0a; color:#fca5a5; }
  .muted { color:var(--muted); font-size:13px; }
  .row { display:flex; gap:8px; flex-wrap:wrap; align-items:center; }
  #genOut { white-space:pre-wrap; margin-top:10px; }
</style>
</head>
<body>
<div class="wrap">
  <h1>&#128737;&#65039; Adatech Admin</h1>

  <div class="card" id="login">
    <div class="row">
      <input id="tok" type="password" placeholder="Admin token" style="flex:1;min-width:240px">
      <button class="btn" onclick="login()">Open admin</button>
    </div>
    <p class="muted" id="loginMsg"></p>
  </div>

  <div id="app" style="display:none">
    <p class="muted" id="stat"></p>

    <h2>Plans</h2>
    <div class="card"><div id="plans"></div>
      <button class="btn ghost" onclick="addPlan()" style="margin-top:10px">+ Add plan</button>
    </div>

    <h2>Branding (store name &amp; logo)</h2>
    <div class="card">
      <div class="row" style="margin-bottom:8px">
        <input id="brName" placeholder="Brand name (e.g. Adatech)" style="flex:1;min-width:200px">
      </div>
      <div class="row" style="margin-bottom:8px">
        <input id="brLogo" placeholder="Logo image URL (https://... or data:image/...)" style="flex:1;min-width:300px">
      </div>
      <div class="row" style="align-items:center">
        <button class="btn" onclick="saveBrand()">Save branding</button>
        <span class="muted" id="brMsg"></span>
        <span id="brPrev" style="margin-left:auto;display:inline-flex;align-items:center;gap:8px"></span>
      </div>
      <p class="muted" style="margin-top:10px">Put your real logo anywhere public (e.g. commit it to your GitHub repo and use the <b>raw</b> file URL, or any image host), then paste the URL above. You can also paste a <code>data:image/...</code> URI for a small logo. Leave it blank to use the default shield. Changes show on the store right away.</p>
    </div>

    <h2>Generate keys</h2>
    <div class="card">
      <div class="row">
        <select id="genPlan"></select>
        <input id="genCount" type="number" min="1" max="200" value="1" style="width:80px">
        <input id="genNote" placeholder="note (optional)" style="flex:1;min-width:160px">
        <button class="btn" onclick="generate()">Generate</button>
      </div>
      <div id="genOut"></div>
    </div>

    <h2>Keys</h2>
    <div class="card" style="overflow:auto"><table>
      <thead><tr><th>Key</th><th>Plan</th><th>Status</th><th>Expires</th><th>Buyer</th><th>Note</th><th></th></tr></thead>
      <tbody id="keys"></tbody>
    </table></div>
  </div>
</div>

<script>
  var TOKEN='', STATE={plans:[],keys:[]};
  function call(op,extra){
    var b=Object.assign({action:'admin',token:TOKEN,op:op},extra||{});
    return fetch('/',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(b)}).then(function(r){return r.json();});
  }
  function esc(s){return String(s==null?'':s).replace(/[&<>"]/g,function(c){return ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'})[c];});}

  function login(){
    TOKEN=document.getElementById('tok').value.trim();
    document.getElementById('loginMsg').textContent='Opening\\u2026';
    refresh(true);
  }
  function refresh(first){
    call('overview').then(function(d){
      if(!d.ok){document.getElementById('loginMsg').textContent=d.error||'Login failed';return;}
      document.getElementById('login').style.display='none';
      document.getElementById('app').style.display='block';
      STATE=d;
      document.getElementById('stat').textContent=d.keys.length+' keys \\u00b7 '+d.devices+' device activation(s)';
      renderPlans(d.plans); renderKeys(d.keys); fillPlanSelect(d.plans); loadBrand();
    }).catch(function(){document.getElementById('loginMsg').textContent='Could not reach the server.';});
  }

  function brPreview(b){
    var p=document.getElementById('brPrev'); if(!p)return;
    var nm=esc((b&&b.name)||'Adatech');
    var logo=(b&&b.logo)?'<img src="'+esc(b.logo)+'" alt="" style="width:26px;height:26px;object-fit:contain;border-radius:6px">':'\\ud83d\\udee1\\ufe0f';
    p.innerHTML=logo+' <b>'+nm+'</b>';
  }
  function loadBrand(){
    call('get_settings').then(function(d){
      if(d&&d.ok&&d.brand){document.getElementById('brName').value=d.brand.name||'';document.getElementById('brLogo').value=d.brand.logo||'';brPreview(d.brand);}
    }).catch(function(){});
  }
  function saveBrand(){
    var brand={name:document.getElementById('brName').value.trim(),logo:document.getElementById('brLogo').value.trim()};
    document.getElementById('brMsg').textContent='Saving\\u2026';
    call('set_settings',{brand:brand}).then(function(d){
      if(d&&d.ok){document.getElementById('brMsg').textContent='Saved \\u2713 (refresh the store to see it)';brPreview(d.brand||brand);}
      else document.getElementById('brMsg').textContent=(d&&d.error)||'Save failed';
    }).catch(function(){document.getElementById('brMsg').textContent='Could not reach the server.';});
  }

  function renderPlans(plans){
    document.getElementById('plans').innerHTML=plans.map(function(p,i){
      function f(k,v,w){return '<input data-i="'+i+'" data-k="'+k+'" value="'+esc(v==null?'':v)+'" style="width:'+(w||110)+'px" title="'+k+'">';}
      return '<div class="row" style="margin-bottom:8px" data-plan="'+i+'">'+
        f('plan_id',p.plan_id,110)+f('display_name',p.display_name,150)+
        f('price',p.price,80)+f('duration_days',p.duration_days,70)+
        f('max_devices',p.max_devices,60)+f('payment_link',p.payment_link,180)+
        f('features',p.features,160)+
        '<button class="btn" onclick="savePlan('+i+')">Save</button></div>';
    }).join('');
  }
  function savePlan(i){
    var box=document.querySelector('[data-plan="'+i+'"]'); var plan={};
    box.querySelectorAll('input').forEach(function(el){ plan[el.getAttribute('data-k')]=el.value; });
    call('save_plan',{plan:plan}).then(function(d){ if(d.ok){refresh();} else alert(d.error||'Save failed'); });
  }
  function addPlan(){ STATE.plans.push({plan_id:'',display_name:'',price:'',duration_days:30,max_devices:1,payment_link:'',features:''}); renderPlans(STATE.plans); }

  function fillPlanSelect(plans){
    document.getElementById('genPlan').innerHTML=plans.map(function(p){return '<option value="'+esc(p.plan_id)+'">'+esc(p.display_name||p.plan_id)+'</option>';}).join('');
  }
  function generate(){
    call('generate',{plan:document.getElementById('genPlan').value,count:document.getElementById('genCount').value,note:document.getElementById('genNote').value})
      .then(function(d){ if(!d.ok){alert(d.error||'Failed');return;} document.getElementById('genOut').textContent=d.keys.join('\\n'); refresh(); });
  }

  function renderKeys(keys){
    document.getElementById('keys').innerHTML=keys.map(function(k){
      var st=String(k.status||'unused').toLowerCase();
      var exp=Number(k.expires)?new Date(Number(k.expires)*1000).toISOString().slice(0,10):(st==='unused'?'-':'lifetime');
      var act=st==='revoked'
        ? '<button class="btn ghost" onclick="act(\\'unrevoke\\',\\''+k.key+'\\')">Un-revoke</button>'
        : '<button class="btn danger" onclick="act(\\'revoke\\',\\''+k.key+'\\')">Revoke</button>';
      return '<tr><td><code>'+esc(k.key)+'</code></td><td>'+esc(k.plan_id)+'</td>'+
        '<td><span class="pill '+st+'">'+st+'</span></td><td>'+exp+'</td>'+
        '<td>'+esc(k.buyer_email||'')+'</td><td>'+esc(k.note||'')+'</td>'+
        '<td class="row">'+act+
        '<button class="btn ghost" onclick="act(\\'reset_devices\\',\\''+k.key+'\\')">Reset devices</button>'+
        '<button class="btn ghost" onclick="extend(\\''+k.key+'\\')">+30d</button></td></tr>';
    }).join('');
  }
  function act(op,key){ call(op,{key:key}).then(function(d){ if(d.ok)refresh(); else alert(d.error||'Failed'); }); }
  function extend(key){ call('extend',{key:key,days:30}).then(function(d){ if(d.ok)refresh(); else alert(d.error||'Failed'); }); }
</script>
</body>
</html>`;
