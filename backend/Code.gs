/**
 * Adatech Antivirus — license backend (Google Apps Script).
 *
 * Responsibilities:
 *   - Activate license keys from the desktop app (doPost action "activate"),
 *     enforcing plan, expiry and per-device limits, and returning an
 *     RSA-SHA256 signed license token the app verifies offline.
 *   - Issue keys after a sale (doPost action "issue", guarded by a secret) and
 *     from the in-sheet admin menu / Admin web page.
 *   - Serve a public storefront page and a password-protected admin page (doGet).
 *
 * The RSA PRIVATE key lives ONLY here, in Script Properties — never in the app.
 *
 * One-time setup is in backend/SETUP.md. Required Script Properties:
 *   PRIVATE_KEY   PKCS#8 PEM (the private_pkcs8.pem file)
 *   ADMIN_TOKEN   a long random string; needed to open the admin page
 *   ISSUE_SECRET  a long random string; payment webhooks send this to mint keys
 */

const SHEET_PLANS = 'Plans';
const SHEET_KEYS = 'Keys';
const SHEET_DEVICES = 'Devices';
const SHEET_LOG = 'Log';

/* ------------------------------------------------------------------ *
 *  HTTP entry points
 * ------------------------------------------------------------------ */

function doPost(e) {
  try {
    const body = JSON.parse((e && e.postData && e.postData.contents) || '{}');
    switch (body.action) {
      case 'activate':
        return json(handleActivate(body));
      case 'check':
        return json(handleCheck(body));
      case 'issue':
        return json(handleIssue(body));
      case 'admin':
        return json(handleAdmin(body));
      default:
        return json({ ok: false, error: 'unknown action' });
    }
  } catch (err) {
    return json({ ok: false, error: 'server error: ' + err });
  }
}

function doGet(e) {
  const param = (e && e.parameter) || {};
  // Lightweight JSON endpoints, used by the Cloudflare-served pages so they can
  // show live data without embedding Apps Script's sandboxed HTML.
  if (param.data === 'plans') return json({ ok: true, plans: publicPlans() });
  if (param.data === 'branding') return json({ ok: true, brand: getBrand() });

  const page = param.page || 'store';
  if (page === 'admin') {
    const t = HtmlService.createTemplateFromFile('Admin');
    t.webAppUrl = ScriptApp.getService().getUrl();
    return t.evaluate().setTitle('Adatech — Admin').addMetaTag('viewport', 'width=device-width, initial-scale=1');
  }
  const t = HtmlService.createTemplateFromFile('Storefront');
  t.plans = JSON.stringify(publicPlans());
  t.webAppUrl = ScriptApp.getService().getUrl();
  return t.evaluate().setTitle('Adatech Antivirus').addMetaTag('viewport', 'width=device-width, initial-scale=1');
}

function json(obj) {
  return ContentService.createTextOutput(JSON.stringify(obj)).setMimeType(ContentService.MimeType.JSON);
}

/* ------------------------------------------------------------------ *
 *  Activation
 * ------------------------------------------------------------------ */

function handleActivate(body) {
  const key = String(body.key || '').trim().toUpperCase();
  const device = String(body.device || '').trim();
  const deviceName = String(body.device_name || '').slice(0, 60);
  if (!key || !device) return { ok: false, error: 'Enter a valid license key.' };

  const lock = LockService.getScriptLock();
  lock.waitLock(20000);
  try {
    const keys = sheet(SHEET_KEYS);
    const row = findRow(keys, 'key', key);
    if (!row) { logEvent('activate', key, device, 'not found'); return { ok: false, error: 'This license key was not found.' }; }

    const rec = row.data;
    if (String(rec.status).toLowerCase() === 'revoked') {
      logEvent('activate', key, device, 'revoked');
      return { ok: false, revoked: true, error: 'This license key has been revoked.' };
    }

    const plan = planById(rec.plan_id);
    if (!plan) return { ok: false, error: 'The plan for this key no longer exists. Contact support.' };
    if (String(plan.active).toUpperCase() === 'FALSE') return { ok: false, error: 'This plan is no longer available.' };

    const maxDevices = Number(plan.max_devices) || 1;

    // First activation sets the expiry window and status.
    let expires = Number(rec.expires) || 0;
    const nowSec = Math.floor(Date.now() / 1000);
    if (String(rec.status).toLowerCase() !== 'active') {
      const days = Number(plan.duration_days) || 0;
      expires = days > 0 ? nowSec + days * 86400 : 0; // 0 = lifetime
      setCell(keys, row.rowIndex, 'status', 'active');
      setCell(keys, row.rowIndex, 'expires', expires);
      setCell(keys, row.rowIndex, 'activated', new Date());
    }

    // Device binding / seat limit.
    const devSheet = sheet(SHEET_DEVICES);
    const existing = devicesForKey(devSheet, key);
    const known = existing.find(d => d.device === device);
    if (!known) {
      if (existing.length >= maxDevices) {
        logEvent('activate', key, device, 'device limit (' + existing.length + '/' + maxDevices + ')');
        return {
          ok: false,
          error: 'This key is already in use on ' + existing.length + ' of ' + maxDevices +
            ' allowed device(s). Deactivate another device or buy another license.'
        };
      }
      devSheet.appendRow([key, device, deviceName, new Date(), new Date()]);
    } else {
      setCell(devSheet, known.rowIndex, 'last_seen', new Date());
      if (deviceName) setCell(devSheet, known.rowIndex, 'device_name', deviceName);
    }

    // Expiry check (lifetime = 0 never expires).
    if (expires !== 0 && nowSec > expires) {
      logEvent('activate', key, device, 'expired');
      return { ok: false, error: 'This license expired on ' + new Date(expires * 1000).toDateString() + '. Please renew.' };
    }

    logEvent('activate', key, device, 'ok');
    return signedLicense({
      key: key,
      plan: rec.plan_id,
      device: device,
      issued: nowSec,
      expires: expires,
      name: plan.display_name || rec.plan_id,
      features: String(plan.features || '').split(',').map(s => s.trim()).filter(Boolean)
    });
  } finally {
    lock.releaseLock();
  }
}

/** Build the exact signed-string token the desktop app verifies. */
function signedLicense(payloadObj) {
  const payload = JSON.stringify(payloadObj); // this exact string is what gets signed
  const raw = PropertiesService.getScriptProperties().getProperty('PRIVATE_KEY');
  if (!raw) return { ok: false, error: 'server is missing its signing key' };
  const pem = normalizePem(raw);
  const sigBytes = Utilities.computeRsaSha256Signature(payload, pem);
  const sig = Utilities.base64Encode(sigBytes);
  return { ok: true, payload: payload, sig: sig };
}

/**
 * Rebuild a well-formed PKCS#8 PEM from a stored key whose line breaks may have
 * been lost (the Script-Property value field is single-line and strips newlines
 * on paste). We drop any header/footer and whitespace, then re-wrap the base64
 * body at 64 chars with proper BEGIN/END lines so computeRsaSha256Signature
 * always gets a valid PEM.
 */
function normalizePem(raw) {
  var b64 = String(raw)
    .replace(/-----BEGIN [^-]+-----/g, '')
    .replace(/-----END [^-]+-----/g, '')
    .replace(/\s+/g, '');
  var wrapped = b64.match(/.{1,64}/g).join('\n');
  return '-----BEGIN PRIVATE KEY-----\n' + wrapped + '\n-----END PRIVATE KEY-----\n';
}

/**
 * Read-only status lookup for the storefront. Never binds a device or changes
 * anything — safe to call just to tell a customer whether their key is good.
 */
function handleCheck(body) {
  const key = String(body.key || '').trim().toUpperCase();
  if (!key) return { ok: false, error: 'Enter a valid license key.' };
  const row = findRow(sheet(SHEET_KEYS), 'key', key);
  if (!row) return { ok: false, error: 'This license key was not found.' };
  const rec = row.data;
  const status = String(rec.status || 'unused').toLowerCase();
  if (status === 'revoked') return { ok: false, error: 'This license key has been revoked.' };

  const plan = planById(rec.plan_id);
  const planName = plan ? (plan.display_name || plan.plan_id) : rec.plan_id;
  const expires = Number(rec.expires) || 0;
  if (status === 'active' && expires !== 0 && Math.floor(Date.now() / 1000) > expires) {
    return { ok: false, error: 'This license expired on ' + new Date(expires * 1000).toDateString() + '.' };
  }
  const when = expires === 0
    ? (status === 'active' ? 'lifetime — never expires' : 'lifetime')
    : 'valid until ' + new Date(expires * 1000).toDateString();
  const msg = status === 'unused'
    ? 'Valid ' + planName + ' key, not yet activated. Activate it in the app.'
    : 'Valid ' + planName + ' key (' + when + ').';
  return { ok: true, status: status, plan: rec.plan_id, name: planName, expires: expires, message: msg };
}

/* ------------------------------------------------------------------ *
 *  Issuing keys (sales webhook / admin)
 * ------------------------------------------------------------------ */

function handleIssue(body) {
  const secret = PropertiesService.getScriptProperties().getProperty('ISSUE_SECRET');
  if (!secret || String(body.secret) !== secret) return { ok: false, error: 'unauthorized' };
  const planId = String(body.plan || '').trim();
  const email = String(body.email || '').trim();
  const plan = planById(planId);
  if (!plan) return { ok: false, error: 'unknown plan' };

  // Idempotency: payment webhooks are retried. If an order_ref was supplied and a
  // key for that exact order already exists, return it instead of issuing again.
  const orderRef = String(body.order_ref || '').trim();
  if (orderRef) {
    const existing = findRow(sheet(SHEET_KEYS), 'note', orderRef);
    if (existing) return { ok: true, key: existing.data.key, duplicate: true };
  }

  const note = orderRef || String(body.note || 'sale');
  const key = createKey(planId, email, note);
  if (email) emailKey(email, key, plan);
  return { ok: true, key: key };
}

/** Create a new unused key row and return the key string. */
function createKey(planId, email, note) {
  const keys = sheet(SHEET_KEYS);
  const key = generateKeyString();
  keys.appendRow([key, planId, 'unused', '', '', new Date(), '', 0, note || '', email || '']);
  logEvent('issue', key, '', 'plan=' + planId);
  return key;
}

/** ADA-XXXX-XXXX-XXXX-XXXX using an unambiguous alphabet. */
function generateKeyString() {
  const alpha = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'; // no I,O,0,1
  const groups = [];
  for (let g = 0; g < 4; g++) {
    let s = '';
    const rnd = Utilities.getUuid().replace(/-/g, '');
    for (let i = 0; i < 4; i++) {
      const n = parseInt(rnd.substr((g * 4 + i) * 2, 2), 16);
      s += alpha[n % alpha.length];
    }
    groups.push(s);
  }
  return 'ADA-' + groups.join('-');
}

function emailKey(email, key, plan) {
  try {
    MailApp.sendEmail({
      to: email,
      subject: 'Your Adatech Antivirus license key',
      htmlBody:
        '<p>Thank you for your purchase.</p>' +
        '<p>Your <b>' + (plan.display_name || plan.plan_id) + '</b> license key is:</p>' +
        '<p style="font-size:20px;font-weight:bold;letter-spacing:1px">' + key + '</p>' +
        '<p>Open Adatech Antivirus, go to <b>Activate</b>, and paste this key.</p>'
    });
  } catch (err) {
    logEvent('email', key, '', 'failed: ' + err);
  }
}

/* ------------------------------------------------------------------ *
 *  Admin actions (from the Admin web page, guarded by ADMIN_TOKEN)
 * ------------------------------------------------------------------ */

function handleAdmin(body) {
  const token = PropertiesService.getScriptProperties().getProperty('ADMIN_TOKEN');
  if (!token || String(body.token) !== token) return { ok: false, error: 'unauthorized' };
  switch (body.op) {
    case 'overview':
      return { ok: true, plans: allPlans(), keys: recentKeys(200), devices: deviceCount() };
    case 'generate': {
      const out = [];
      const n = Math.min(Number(body.count) || 1, 200);
      for (let i = 0; i < n; i++) out.push(createKey(String(body.plan), '', String(body.note || 'admin')));
      return { ok: true, keys: out };
    }
    case 'revoke':
      return { ok: setKeyStatus(String(body.key), 'revoked'), key: body.key };
    case 'unrevoke':
      return { ok: setKeyStatus(String(body.key), 'active'), key: body.key };
    case 'reset_devices':
      return { ok: true, removed: removeDevices(String(body.key)) };
    case 'extend':
      return { ok: extendKey(String(body.key), Number(body.days) || 0) };
    case 'save_plan':
      return { ok: savePlan(body.plan) };
    case 'get_settings':
      return { ok: true, brand: getBrand() };
    case 'set_settings':
      return { ok: setBrand(body.brand || {}), brand: getBrand() };
    default:
      return { ok: false, error: 'unknown op' };
  }
}

/* Branding (store name / tagline / logo) — editable from the admin page,
 * persisted in Script Properties. The storefront reads it via ?data=branding. */
function getBrand() {
  const p = PropertiesService.getScriptProperties();
  return {
    name: p.getProperty('BRAND_NAME') || 'Adatech',
    tagline: p.getProperty('BRAND_TAGLINE') || '',
    logo: p.getProperty('BRAND_LOGO') || ''
  };
}
function setBrand(b) {
  const p = PropertiesService.getScriptProperties();
  if (b.name != null) p.setProperty('BRAND_NAME', String(b.name).slice(0, 60));
  if (b.tagline != null) p.setProperty('BRAND_TAGLINE', String(b.tagline).slice(0, 200));
  if (b.logo != null) p.setProperty('BRAND_LOGO', String(b.logo).slice(0, 8000));
  return true;
}

function setKeyStatus(key, status) {
  const keys = sheet(SHEET_KEYS);
  const row = findRow(keys, 'key', key.toUpperCase());
  if (!row) return false;
  setCell(keys, row.rowIndex, 'status', status);
  logEvent('admin', key, '', 'status=' + status);
  return true;
}

function removeDevices(key) {
  const s = sheet(SHEET_DEVICES);
  const rows = devicesForKey(s, key.toUpperCase());
  // delete bottom-up to keep indices valid
  rows.sort((a, b) => b.rowIndex - a.rowIndex).forEach(r => s.deleteRow(r.rowIndex));
  logEvent('admin', key, '', 'reset ' + rows.length + ' device(s)');
  return rows.length;
}

function extendKey(key, days) {
  const keys = sheet(SHEET_KEYS);
  const row = findRow(keys, 'key', key.toUpperCase());
  if (!row || !days) return false;
  const nowSec = Math.floor(Date.now() / 1000);
  const base = Math.max(Number(row.data.expires) || 0, nowSec);
  setCell(keys, row.rowIndex, 'expires', base + days * 86400);
  logEvent('admin', key, '', 'extend +' + days + 'd');
  return true;
}

function savePlan(plan) {
  if (!plan || !plan.plan_id) return false;
  const s = sheet(SHEET_PLANS);
  const row = findRow(s, 'plan_id', plan.plan_id);
  const values = {
    plan_id: plan.plan_id,
    display_name: plan.display_name || plan.plan_id,
    duration_days: Number(plan.duration_days) || 0,
    max_devices: Number(plan.max_devices) || 1,
    price: plan.price || '',
    payment_link: plan.payment_link || '',
    features: plan.features || '',
    active: plan.active === false ? 'FALSE' : 'TRUE'
  };
  if (row) {
    Object.keys(values).forEach(k => setCell(s, row.rowIndex, k, values[k]));
  } else {
    const headers = headerRow(s);
    s.appendRow(headers.map(h => values[h] !== undefined ? values[h] : ''));
  }
  return true;
}

/* ------------------------------------------------------------------ *
 *  In-sheet admin menu
 * ------------------------------------------------------------------ */

function onOpen() {
  SpreadsheetApp.getUi()
    .createMenu('Adatech')
    .addItem('Generate keys…', 'menuGenerate')
    .addItem('Revoke a key…', 'menuRevoke')
    .addItem('Reset a key\'s devices…', 'menuResetDevices')
    .addSeparator()
    .addItem('Show admin page URL', 'menuAdminUrl')
    .addItem('First-time setup check', 'menuSetupCheck')
    .addToMenu();
}

function menuGenerate() {
  const ui = SpreadsheetApp.getUi();
  const plan = ui.prompt('Generate keys', 'Plan id (see Plans tab):', ui.ButtonSet.OK_CANCEL);
  if (plan.getSelectedButton() !== ui.Button.OK) return;
  const count = ui.prompt('Generate keys', 'How many?', ui.ButtonSet.OK_CANCEL);
  if (count.getSelectedButton() !== ui.Button.OK) return;
  const n = Math.min(Number(count.getResponseText()) || 1, 200);
  const out = [];
  for (let i = 0; i < n; i++) out.push(createKey(plan.getResponseText().trim(), '', 'admin'));
  ui.alert('Generated ' + n + ' key(s):\n\n' + out.join('\n'));
}

function menuRevoke() {
  const ui = SpreadsheetApp.getUi();
  const r = ui.prompt('Revoke key', 'Key to revoke:', ui.ButtonSet.OK_CANCEL);
  if (r.getSelectedButton() === ui.Button.OK) ui.alert(setKeyStatus(r.getResponseText().trim(), 'revoked') ? 'Revoked.' : 'Key not found.');
}

function menuResetDevices() {
  const ui = SpreadsheetApp.getUi();
  const r = ui.prompt('Reset devices', 'Key to clear devices for:', ui.ButtonSet.OK_CANCEL);
  if (r.getSelectedButton() === ui.Button.OK) ui.alert('Removed ' + removeDevices(r.getResponseText().trim()) + ' device(s).');
}

function menuAdminUrl() {
  const token = PropertiesService.getScriptProperties().getProperty('ADMIN_TOKEN') || '(set ADMIN_TOKEN first)';
  SpreadsheetApp.getUi().alert('Admin page:\n\n' + ScriptApp.getService().getUrl() + '?page=admin\n\nAdmin token:\n' + token);
}

function menuSetupCheck() {
  const p = PropertiesService.getScriptProperties();
  const msg = [
    'PRIVATE_KEY: ' + (p.getProperty('PRIVATE_KEY') ? 'set' : 'MISSING'),
    'ADMIN_TOKEN: ' + (p.getProperty('ADMIN_TOKEN') ? 'set' : 'MISSING'),
    'ISSUE_SECRET: ' + (p.getProperty('ISSUE_SECRET') ? 'set' : 'MISSING'),
    'Tabs: ' + [SHEET_PLANS, SHEET_KEYS, SHEET_DEVICES, SHEET_LOG].map(n =>
      SpreadsheetApp.getActive().getSheetByName(n) ? n + ' ✓' : n + ' ✗').join(', ')
  ].join('\n');
  SpreadsheetApp.getUi().alert('Setup check\n\n' + msg);
}

/** Run once to create the tabs, headers and starter plans. */
function setup() {
  const ss = SpreadsheetApp.getActive();
  ensureSheet(ss, SHEET_PLANS, ['plan_id', 'display_name', 'duration_days', 'max_devices', 'price', 'payment_link', 'features', 'active']);
  ensureSheet(ss, SHEET_KEYS, ['key', 'plan_id', 'status', 'device', 'device_name', 'created', 'activated', 'expires', 'note', 'buyer_email']);
  ensureSheet(ss, SHEET_DEVICES, ['key', 'device', 'device_name', 'first_seen', 'last_seen']);
  ensureSheet(ss, SHEET_LOG, ['time', 'event', 'key', 'device', 'detail']);
  const plans = sheet(SHEET_PLANS);
  if (plans.getLastRow() < 2) {
    plans.appendRow(['monthly', 'Monthly', 30, 1, '$3', '', '', 'TRUE']);
    plans.appendRow(['yearly', 'Yearly', 365, 1, '$20', '', '', 'TRUE']);
    plans.appendRow(['lifetime', 'Lifetime (1 device)', 0, 1, '$49', '', '', 'TRUE']);
    plans.appendRow(['trial', '14-day trial', 14, 1, 'Free', '', '', 'TRUE']);
  }
  SpreadsheetApp.getUi().alert('Setup complete. Now set Script Properties (see SETUP.md) and deploy as a Web app.');
}

/* ------------------------------------------------------------------ *
 *  Sheet helpers
 * ------------------------------------------------------------------ */

function sheet(name) {
  const s = SpreadsheetApp.getActive().getSheetByName(name);
  if (!s) throw new Error('Missing tab "' + name + '" — run setup() first.');
  return s;
}

function ensureSheet(ss, name, headers) {
  let s = ss.getSheetByName(name);
  if (!s) s = ss.insertSheet(name);
  if (s.getLastRow() === 0) s.appendRow(headers);
  return s;
}

function headerRow(s) {
  return s.getRange(1, 1, 1, s.getLastColumn()).getValues()[0].map(String);
}

function findRow(s, col, value) {
  const data = s.getDataRange().getValues();
  const headers = data[0].map(String);
  const ci = headers.indexOf(col);
  if (ci < 0) return null;
  for (let i = 1; i < data.length; i++) {
    if (String(data[i][ci]).trim().toUpperCase() === String(value).trim().toUpperCase()) {
      const rec = {};
      headers.forEach((h, j) => rec[h] = data[i][j]);
      return { rowIndex: i + 1, data: rec };
    }
  }
  return null;
}

function setCell(s, rowIndex, col, value) {
  const headers = headerRow(s);
  const ci = headers.indexOf(col);
  if (ci >= 0) s.getRange(rowIndex, ci + 1).setValue(value);
}

function planById(id) {
  const row = findRow(sheet(SHEET_PLANS), 'plan_id', id);
  return row ? row.data : null;
}

function allPlans() {
  const data = sheet(SHEET_PLANS).getDataRange().getValues();
  const headers = data[0].map(String);
  return data.slice(1).filter(r => r[0]).map(r => { const o = {}; headers.forEach((h, j) => o[h] = r[j]); return o; });
}

function publicPlans() {
  return allPlans().filter(p => String(p.active).toUpperCase() !== 'FALSE').map(p => ({
    plan_id: p.plan_id, display_name: p.display_name, duration_days: p.duration_days,
    max_devices: p.max_devices, price: p.price, payment_link: p.payment_link, features: p.features
  }));
}

function devicesForKey(s, key) {
  const data = s.getDataRange().getValues();
  const headers = data[0].map(String);
  const out = [];
  for (let i = 1; i < data.length; i++) {
    if (String(data[i][0]).trim().toUpperCase() === key.toUpperCase()) {
      const o = { rowIndex: i + 1 };
      headers.forEach((h, j) => o[h] = data[i][j]);
      out.push(o);
    }
  }
  return out;
}

function recentKeys(limit) {
  const data = sheet(SHEET_KEYS).getDataRange().getValues();
  const headers = data[0].map(String);
  const rows = data.slice(1).filter(r => r[0]);
  return rows.slice(-limit).reverse().map(r => { const o = {}; headers.forEach((h, j) => o[h] = r[j]); return o; });
}

function deviceCount() {
  return Math.max(0, sheet(SHEET_DEVICES).getLastRow() - 1);
}

function logEvent(event, key, device, detail) {
  try { sheet(SHEET_LOG).appendRow([new Date(), event, key, device, detail]); } catch (e) {}
}
