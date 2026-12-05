# Accepting Payments — Adatech

Your store accepts payment through **your own backend** and delivers a licence key **automatically by
email** the moment payment is confirmed. Three methods are wired in:

| Method | Covers | Fee | Hosting |
|---|---|---|---|
| **Paystack** (primary) | Cards, **mobile money**, bank, USSD | ~1.5% local (no monthly/platform fee) | Paystack hosted popup |
| **Flutterwave** (alternative) | Cards, **mobile money**, bank, USSD | ~1.4% local (no monthly/platform fee) | Flutterwave hosted checkout |
| **BTCPay Server** | Bitcoin / Lightning (crypto) | **0%** (only blockchain network fees) | **Self-hosted** by you |
| Lemon Squeezy / Gumroad | Cards (global) | ~5–10% | Their platform |

> **Honest note on "0% for cards/mobile money":** it doesn't exist. The percentage on cards goes to
> Visa/Mastercard + banks; on mobile money it goes to the telco (MTN/Vodafone/AirtelTigo). Flutterwave's
> ~1.5% *is* those fees — you can't go lower for cards/MoMo. **BTCPay is the only true 0% option, and it's
> crypto-only.** That's why both are set up: Flutterwave for everyday buyers, BTCPay for fee-free crypto.

Everything below is already built and deployed. The endpoints are **dormant and safe** until you add the
secrets, so nothing can fire by accident.

---

## How a sale works (both methods)

1. Buyer clicks **Buy now** on the store → a small modal asks for their email.
2. **Card/mobile money:** Flutterwave's secure checkout opens (hosted by Flutterwave — you never touch card data).
   **Crypto:** the store creates a BTCPay invoice and sends the buyer to your BTCPay checkout.
3. On success the payment provider calls your Worker webhook. The Worker **verifies the signature**, then
   tells your backend to **mint a fresh Adatech key and email it to the buyer**.
4. Retries are **idempotent** — the same order never issues two keys.

---

## PART A — Paystack (cards + mobile money)  ← your choice

### 1. Create your Paystack account
Sign up at **https://paystack.com**, complete business verification, and add your settlement bank account.
In **Settings → API Keys & Webhooks**, copy your **Public Key** (`pk_live_…`) and **Secret Key** (`sk_live_…`).

### 2. Add the keys to the Cloudflare Worker
Dashboard → Workers & Pages → **adatech-store** → **Settings → Variables and Secrets → + Add**:

| Name | Type | Value |
|---|---|---|
| `PAYSTACK_PUBLIC_KEY` | Text (plain) | your Paystack **public** key (safe to expose) |
| `PAYSTACK_SECRET_KEY` | **Secret** (encrypted) | your Paystack **secret** key |
| `PAYSTACK_CURRENCY` | Text | `NGN`, `GHS`, `USD`, `ZAR`, or `KES` |
| `ISSUE_SECRET` | **Secret** (encrypted) | the `ISSUE_SECRET` value from `backend/keys/secrets.txt` |

Then **Deploy**. The moment `PAYSTACK_PUBLIC_KEY` is set, the store's **Buy now** button opens the Paystack
popup (card, mobile money, bank, USSD) — no code change needed.

### 3. Point the webhook at your backend
In Paystack → **Settings → API Keys & Webhooks → Webhook URL**:
- `https://antivirus.adamun8n.online/webhook/paystack`
- (No separate secret to set — Paystack signs each webhook with your secret key automatically, and the
  backend verifies that signature.)

### 4. Currency & amounts
The store sends the amount in the smallest unit automatically (kobo/pesewas/cents). Just set
`PAYSTACK_CURRENCY` and your **plan prices** (admin → Plans → price) to the same currency. For mobile money,
use `NGN` (Nigeria) or `GHS` (Ghana) and price accordingly.

### 5. Test
Use your **test** keys first (`pk_test_…`, `sk_test_…`) and Paystack's test cards/MoMo. A key should land in
the buyer's inbox and appear in **admin → Keys** with note `paystack <reference>`. Then switch to live keys.

---

## PART B — Flutterwave (alternative to Paystack)

> Only needed if you want Flutterwave *as well as* or *instead of* Paystack. If you only use Paystack, skip this.

### 1. Create your Flutterwave account
Sign up at **https://flutterwave.com**, complete business verification, and add your payout bank/MoMo
account. In **Settings → API Keys**, copy your **Public Key**, **Secret Key**, and set a **Secret Hash**
(make up a strong random string).

### 2. Add the keys to the Cloudflare Worker
Dashboard → Workers & Pages → **adatech-store** → **Settings → Variables and Secrets → + Add**:

| Name | Type | Value |
|---|---|---|
| `FLW_PUBLIC_KEY` | Text (plain) | your Flutterwave **public** key (safe to expose) |
| `FLW_SECRET_KEY` | **Secret** (encrypted) | your Flutterwave **secret** key |
| `FLW_SECRET_HASH` | **Secret** (encrypted) | the secret hash you chose |
| `FLW_CURRENCY` | Text | `USD` (or `GHS` / `NGN` — see note below) |
| `ISSUE_SECRET` | **Secret** (encrypted) | the `ISSUE_SECRET` value from `backend/keys/secrets.txt` |

Then **Deploy**. As soon as `FLW_PUBLIC_KEY` is set, the store's **Buy now** buttons become live and open
the card/mobile-money checkout — no code change needed.

### 3. Point the webhook at your backend
In Flutterwave → **Settings → Webhooks**:
- URL: `https://antivirus.adamun8n.online/webhook/flutterwave`
- Secret hash: the **same** value as `FLW_SECRET_HASH`.
- Save.

### 4. Currency & mobile money note
Mobile money is settled in **local currency**. If you want MTN/Vodafone MoMo, set `FLW_CURRENCY=GHS`
(Ghana) or `NGN` (Nigeria) **and set your plan prices in that currency** (admin → Plans → price). If you
keep `USD`, cards work worldwide but some mobile-money channels may not show. Pick the currency that
matches your buyers.

### 5. Test
Use Flutterwave **test mode** keys first (toggle in their dashboard). Make a test purchase → a key should
arrive in the buyer's inbox and appear in **admin → Keys** with note `flutterwave <tx_ref>`. Then switch
to live keys.

---

## PART C — BTCPay Server (self-hosted crypto, 0% fee)

BTCPay is **your own** payment server — no company in the middle, funds go straight to your wallet.

### 1. Install BTCPay Server
Easiest: a one-click deploy on a cheap VPS (~$5–10/mo) — see **https://docs.btcpayserver.org/Deployment/**
(LunaNode / Luna, or Docker on any VPS). You *can* run it on your PC, but a VPS is recommended so it's
always online to receive payments. During setup you create a wallet (or connect an existing one) — that's
where your money lands.

### 2. Create a store + API key + webhook in BTCPay
- Create a **Store** and connect your wallet.
- **Account → API Keys → Generate** a key with permissions to **create and view invoices** on that store.
- Note your **Store ID** (Store → Settings → general).
- **Store → Settings → Webhooks → Create**: URL `https://antivirus.adamun8n.online/webhook/btcpay`,
  event **Invoice Settled**, and set a **secret** (copy it).

### 3. Add these to the Cloudflare Worker (Variables and Secrets)

| Name | Type | Value |
|---|---|---|
| `BTCPAY_URL` | Text | your instance, e.g. `https://btcpay.yourdomain.com` |
| `BTCPAY_STORE_ID` | Text | your BTCPay store id |
| `BTCPAY_API_KEY` | **Secret** | the Greenfield API key from step 2 |
| `BTCPAY_WEBHOOK_SECRET` | **Secret** | the webhook secret from step 2 |
| `BTCPAY_CURRENCY` | Text | optional, defaults to `USD` |
| `ISSUE_SECRET` | **Secret** | same as in Part A |

**Deploy.** Once `BTCPAY_URL` is set, a **Pay with crypto (Bitcoin)** button appears in the checkout modal.

### 4. Test
Create a cheap test plan (or use testnet), buy with crypto, and confirm the key emails out and appears in
**admin → Keys** with note `btcpay <invoice-id>`.

---

## One more backend step (do once, for both)

Your Apps Script needs the latest `backend/Code.gs` so webhook retries can't double-issue a key
(idempotency via `order_ref`). Open the Apps Script project → replace its code with `backend/Code.gs` →
Save → **Deploy → New deployment** (or Manage deployments → edit → new version).
*(Ask me and I'll do this in the browser for you.)*

---

## Managing keys & sales
- **See / revoke / reset keys:** admin page → Keys table (note shows the order ref per sale).
- **Move a key to a new PC:** admin → find the key → **Reset devices** → buyer re-activates.
- **Change prices/plans:** admin → Plans → edit → Save (store updates instantly).
- You never pre-generate keys for Flutterwave/BTCPay — they're minted automatically per sale.

---

## Alternatives (also supported, no extra code)
- **Lemon Squeezy / Gumroad:** paste a product link into admin → Plans → **payment_link**. If no
  Flutterwave/BTCPay is configured, the Buy button uses that link. Lemon Squeezy's webhook is also wired
  (`/webhook/lemonsqueezy`, needs `LEMON_WEBHOOK_SECRET` + `ISSUE_SECRET`). Starter key batches for the
  "upload your own keys" method are in `backend/keys/gumroad/`.

## Worker secrets — quick reference
Set under Workers & Pages → adatech-store → Settings → Variables and Secrets. Mark the sensitive ones as
**Secret (encrypted)**. The store reads only the public `FLW_PUBLIC_KEY`/`FLW_CURRENCY`/`BTCPAY_URL`
presence via `/config.json`; all real secrets stay server-side and are never sent to the browser or the app.
