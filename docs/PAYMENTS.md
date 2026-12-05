# Accepting Payments — Gumroad / Lemon Squeezy (no monthly fees)

This is the simplest way to take money for Adatech **and deliver a licence key automatically**, with:
- **no monthly gateway fee** (they only take a small cut per sale),
- **no coding**, and
- **no manual work per sale** — the buyer pays and instantly gets a key by email.

The trick: you pre-generate a batch of Adatech keys and upload them to the platform. The platform hands out **one key per sale** automatically, and those keys already work with your app and admin panel.

> I already generated a starter batch for you: see `backend/keys/gumroad/monthly-keys.txt`, `yearly-keys.txt`, and `lifetime-keys.txt` (10 keys each). These are private — they live in the gitignored keys folder and are **not** on GitHub. Generate more any time from the admin page.

---

## Option A — Gumroad (recommended for simplicity)

### 1. Create your account
Go to **https://gumroad.com** → sign up (free). Add a payout method (bank or PayPal) in **Settings → Payments**.

### 2. Create one product per plan
For each plan (Monthly, Yearly, Lifetime), create a product:
- **Products → New product → "I want to sell… a digital product"**.
- Name: e.g. *"Adatech Antivirus — Lifetime (1 device)"*.
- Price: `$3` / `$20` / `$49` to match your plans.
- In the content/description, add the download link and short instructions (see template below).

### 3. Turn on automatic licence-key delivery
In the product editor:
- Open **Settings → "Generate a unique licence key per sale"**… **but** you want *your* keys, not Gumroad's random ones. So instead use the **"Content" / file or "Redirect / custom receipt"** approach:
  - Simplest reliable method: enable Gumroad's **"License keys"** toggle only if you're fine with *their* keys **and** you set up the webhook in Option C. 
  - **Easiest no-code method:** put your pre-made keys in the product as **stock-limited variants** or deliver via the **"Unique content per customer"** feature if your Gumroad plan has it. If not available, use the receipt email + the key list you hand out, or move to Lemon Squeezy (Option B), which has first-class "upload a list of keys" support.

> Gumroad's built-in key generator makes *its own* keys. To deliver *your* Adatech keys automatically with zero code, **Lemon Squeezy (Option B) is actually the better fit** — it lets you upload your own key list directly. Use Gumroad if you prefer its simplicity and are OK with Option C's small webhook, or with emailing keys from your batch.

### 4. Get the product link and wire it into your store
Copy each product's URL (e.g. `https://yourname.gumroad.com/l/adatech-lifetime`), then:
- Open **https://antivirus.adamun8n.online/?page=admin**
- Log in with your admin token.
- In **Plans**, paste the product URL into the **payment_link** box for that plan → **Save**.
- Your storefront's **"Available soon"** button instantly becomes a **"Buy now"** button that opens that checkout. ✅

---

## Option B — Lemon Squeezy (best for "upload my own keys")

Lemon Squeezy is built for selling software licences and **lets you upload your own key list** so buyers get *your* Adatech keys automatically. It's also a "merchant of record," meaning **they handle sales tax/VAT for you**.

### Steps
1. Sign up at **https://www.lemonsqueezy.com** (free; they take a per-sale cut).
2. Create a **Store**, then a **Product** per plan (Monthly / Yearly / Lifetime) with your prices.
3. In the product, choose **"License keys"** → **"I'll provide my own keys"** → **upload the matching file**:
   - Monthly → `backend/keys/gumroad/monthly-keys.txt`
   - Yearly → `backend/keys/gumroad/yearly-keys.txt`
   - Lifetime → `backend/keys/gumroad/lifetime-keys.txt`
4. Lemon Squeezy will **deliver one of your keys per sale** automatically, by email.
5. Copy each product's **Buy link** and paste it into the matching **payment_link** in your admin page (same as Gumroad step 4 above). Buttons go live instantly.

When a file runs low on keys, generate more in the admin (**Generate keys** → pick plan → count) and upload the new ones.

---

## Option C — Fully automatic via Lemon Squeezy webhook (BUILT ✅)

This is now set up. When someone buys, Lemon Squeezy calls a secure endpoint on your domain, which
verifies the signature, mints a fresh Adatech key, and **emails it to the buyer automatically** — you
never touch it and you never run out of keys.

**Endpoint (already live):** `https://antivirus.adamun8n.online/webhook/lemonsqueezy`
It is dormant until you set the two secrets below, so nothing happens by accident.

### Go-live checklist (do this once, when your Lemon Squeezy account is ready)

1. **Create your LS store + one product per plan** (Monthly / Yearly / Lifetime) with your prices.

2. **Tag each buy link with its plan** so the backend knows which key to issue. Add this to the end of
   each product's buy URL:
   - Monthly  → `?checkout[custom][plan]=monthly`
   - Yearly   → `?checkout[custom][plan]=yearly`
   - Lifetime → `?checkout[custom][plan]=lifetime`
   (If you forget, the backend also tries to guess from the product name containing "month/year/life".)
   Paste these tagged links into **admin → Plans → payment_link → Save** so the Buy buttons use them.

3. **Create the webhook** in Lemon Squeezy: **Settings → Webhooks → +**
   - Callback URL: `https://antivirus.adamun8n.online/webhook/lemonsqueezy`
   - Signing secret: make up a strong random string and **copy it** (you'll paste it in step 4).
   - Events: tick **order_created**.

4. **Add the two secrets to the Cloudflare Worker:** dashboard → Workers & Pages → **adatech-store**
   → **Settings → Variables and Secrets → + Add**, type = *Secret* (encrypted), for each:
   - `LEMON_WEBHOOK_SECRET` = the signing secret from step 3
   - `ISSUE_SECRET` = the value in `backend/keys/secrets.txt` (the `ISSUE_SECRET` line)
   Then **Deploy**.

5. **Update the Apps Script** (one time) so duplicate webhook retries can't issue two keys: open the
   Apps Script project, replace its code with the latest `backend/Code.gs`, Save, and **Deploy → New
   deployment** (or "Manage deployments → edit → new version"). *(Ask me and I can do this in the browser.)*

6. **Test:** use Lemon Squeezy's **"Send test"** on the webhook, or buy with their test mode. A key should
   land in the buyer's inbox and appear in **admin → Keys** with note `lemonsqueezy <order-id>`.

### How it stays safe
- The endpoint **rejects anything without a valid signature** (HMAC-SHA256 of the exact request body).
- It only acts on **order_created** events with status **paid**.
- Retries are **idempotent** — the same order never issues two keys (after step 5).
- Both secrets live **only** in the Worker (encrypted) and Apps Script — never in the app or the repo.

---

## Buyer instructions template (paste into the product description / receipt)

```
Thanks for buying Adatech Antivirus! 🛡️

1. Download the app:  https://antivirus.adamun8n.online/download
2. Run AdatechSetup.exe and open Adatech.
3. Go to Licensing and paste your key:  {{your key}}
4. You're protected. The app keeps itself updated automatically.

One key works on one PC. Need to move it to a new PC? Reply to this email.
```

---

## Managing it all
- **See / revoke / reset keys:** admin page → Keys table.
- **Move a key to a new PC:** admin → find the key → **Reset devices** → buyer re-activates.
- **Make more keys:** admin → **Generate keys** → choose plan + count → copy the list.
- **Change prices/plans:** admin → **Plans** → edit → Save (the storefront updates instantly).

## Fees at a glance (no monthly cost on any of these)
| Platform | Per-sale fee (approx.) | Handles tax? | Upload your own keys? |
|---|---|---|---|
| Gumroad | ~10% + card fees (flat on some plans) | Partly | Limited |
| Lemon Squeezy | ~5% + 50¢ | ✅ Yes (merchant of record) | ✅ Yes |
| Stripe Payment Links | ~2.9% + 30¢ | ❌ You handle it | N/A (needs webhook) |

**Recommendation:** **Lemon Squeezy** if you want fully-automatic delivery of your own keys with tax handled; **Gumroad** if you want the simplest possible setup and don't mind Option C or emailing keys.
