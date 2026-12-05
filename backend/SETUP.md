# Adatech licensing backend — setup (Google Sheets + Apps Script)

This turns a Google Sheet into your license server **and** your sales website:
it signs device-locked license keys, enforces plans/expiry, and serves a public
storefront plus a private admin page. No separate hosting needed.

Everything below is done once, in your own Google account.

---

## 0. What you have

```
backend/
  Code.gs            → paste into Apps Script
  Storefront.html    → paste into Apps Script (file named "Storefront")
  Admin.html         → paste into Apps Script (file named "Admin")
  appsscript.json    → the manifest (optional, shown for reference)
  keys/
    private_pkcs8.pem → SECRET signing key — goes into Script Properties
    public_spki.pem   → already embedded in the app (src/license.rs)
```

> **The private key is secret.** It is gitignored. Never commit it, email it, or
> paste it anywhere except Script Properties below. Anyone with it can mint keys.
> Your copy is currently at `backend/keys/private_pkcs8.pem` (copy it there with
> the command in the chat if the folder is empty).

---

## 1. Create the Sheet + script

1. Go to <https://sheets.google.com> → **Blank spreadsheet**. Name it `Adatech Licenses`.
2. **Extensions → Apps Script**. This opens the bound script editor.
3. In the editor, delete the sample `Code.gs` content and paste the contents of
   **backend/Code.gs**.
4. Click **+ → HTML** and create a file named exactly `Storefront`; paste
   **backend/Storefront.html** into it. Repeat for `Admin` with **backend/Admin.html**.
5. (Optional) Click the gear **Project Settings → Show "appsscript.json"**, then
   paste **backend/appsscript.json** over the manifest.

## 2. Set the secrets (Script Properties)

In the editor: **Project Settings (gear) → Script Properties → Add script property**.
Add three:

| Property | Value |
|---|---|
| `PRIVATE_KEY` | the **entire** text of `backend/keys/private_pkcs8.pem` (including the `-----BEGIN/END PRIVATE KEY-----` lines) |
| `ADMIN_TOKEN` | a long random string you invent (this is your admin-page password) |
| `ISSUE_SECRET` | a long random string (payment webhooks send this to auto-create keys) |

## 3. Build the tabs + starter plans

1. Back in the editor, open the function dropdown, choose **setup**, click **Run**.
2. Approve the permission prompt (your own account). It creates the `Plans`,
   `Keys`, `Devices`, `Log` tabs and four starter plans (monthly / yearly /
   lifetime / trial). Edit prices and plans later from the Sheet or the Admin page.

## 4. Deploy as a Web app

1. **Deploy → New deployment → (gear) Web app**.
2. Description: `Adatech license server`. Execute as: **Me**. Who has access:
   **Anyone**.
3. **Deploy**, approve, and copy the **Web app URL** — it ends in `/exec`.
   This is your `ACTIVATION_URL`.

> Every time you change `Code.gs`, do **Deploy → Manage deployments → edit (pencil)
> → Version: New version → Deploy** so the live URL updates (the URL stays the same).

## 5. Point the app at your server

On the PC, in the Adatech app → **Settings → Licensing**, paste the `/exec` URL,
or run:

```powershell
adatech config set activation_url "https://script.google.com/macros/s/XXXX/exec"
```

Until you do this, licensing stays **off** and the app runs fully unlocked — so
you can keep using it today and switch on selling whenever the server is ready.

## 6. Open the admin page

Visit `YOUR_EXEC_URL?page=admin`, enter your `ADMIN_TOKEN`. From there you can:
- edit/add plans (duration, seats, price, payment link, active),
- generate keys in bulk,
- revoke / un-revoke a key, reset its devices, extend by 30 days,
- see recent keys, buyers, and device counts.

The public storefront is just `YOUR_EXEC_URL` (no `?page=`).

---

## 7. Selling keys (payments)

Pick whichever fits your buyers. All of them end by creating a key — either
automatically (webhook) or by you generating one in the admin page.

### A. Manual / voucher (works immediately, no integration)
Generate keys in the Admin page and sell them anywhere (bank transfer, WhatsApp,
in person). Hand the buyer the `ADA-XXXX-…` code. This is the "voucher" model.

### B. Automatic with a payment link + webhook
1. Create a product/payment link with a provider (Paystack, Flutterwave, Stripe,
   Gumroad, Lemon Squeezy…). Put that link in the plan's **payment_link** field so
   the storefront "Buy" button opens it.
2. In the provider's dashboard, add a **webhook** that fires on successful payment
   and POSTs JSON to your `/exec` URL:

   ```json
   { "action": "issue", "secret": "YOUR_ISSUE_SECRET", "plan": "lifetime", "email": "{{customer_email}}" }
   ```

   The server creates a key and emails it to the buyer automatically.

> Provider webhooks differ in payload shape. If a provider can't send a custom
> JSON body, use a tiny "middleware" (another Apps Script, a Cloudflare Worker,
> or Zapier/Make) that receives the provider's webhook and re-POSTs the `issue`
> body above. Keep `ISSUE_SECRET` out of the storefront/client.

---

## 8. Connect your Cloudflare domain

Apps Script URLs are long. To sell from `adatech.yourdomain.com` you have two
clean options:

### Option 1 — Cloudflare Worker proxy (recommended, keeps your domain in the bar)
1. Cloudflare dashboard → **Workers & Pages → Create → Worker**.
2. Paste this and set `TARGET` to your `/exec` URL:

   ```js
   const TARGET = "https://script.google.com/macros/s/XXXX/exec";
   export default {
     async fetch(request) {
       const url = new URL(request.url);
       const target = TARGET + url.search;
       const init = { method: request.method, headers: { "Content-Type": "application/json" } };
       if (request.method === "POST") init.body = await request.text();
       const resp = await fetch(target, init);
       const body = await resp.text();
       return new Response(body, { status: 200, headers: { "Content-Type": resp.headers.get("content-type") || "text/html" } });
     }
   };
   ```
3. **Deploy**. Then **Triggers → Custom Domains → Add** `adatech.yourdomain.com`
   (Cloudflare creates the DNS + certificate automatically).
4. Use `https://adatech.yourdomain.com` as your storefront and, if you like, as
   the app's `activation_url`.

### Option 2 — Simple redirect (domain just forwards)
Cloudflare → your domain → **Rules → Redirect Rules → Create**: redirect
`adatech.yourdomain.com/*` (301) to your `/exec` URL. Simplest, but the Google URL
shows after the redirect.

> DNS note: for Option 1 the custom-domain wizard adds the record for you. For a
> plain CNAME you'd add `adatech` → the target host (proxied, orange cloud).

---

## 9. Test the whole loop

1. Admin page → generate one `lifetime` key.
2. App → **Activate** → paste the key → it should unlock and show "Lifetime".
3. Admin page → the key now shows `active` with your device name.
4. Try the same key on a second PC → it's refused ("already in use on 1 of 1").
5. Admin → **Reset devices** on that key → the second PC can now activate.
6. Admin → **Revoke** → the app locks on its next online re-check.
