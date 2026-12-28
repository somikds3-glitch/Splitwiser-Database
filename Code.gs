// =====================================================================
//  HISAB — Apps Script backend (Supabase storage version)
//  Same API actions/response shapes as the Sheets version, so
//  index4.html works unchanged. Storage via Supabase REST.
//
//  REQUIRED Script Properties (Project Settings > Script Properties):
//    SUPABASE_URL         e.g. https://YOURPROJECT.supabase.co
//    SUPABASE_SERVICE_KEY service-role key (server-side only, secret)
//    GEMINI_API_KEY       optional, bill scan only (server-side only, secret)
//    WHATSAPP_TOKEN / WHATSAPP_PHONE_NUMBER_ID / WHATSAPP_TEMPLATE_NAME
//      optional, WhatsApp utility reminder (~Rs0.115/msg India) for
//      people with phone but no email. Optional WHATSAPP_TEMPLATE_LANG.
//      Until set, reminders fall back to a one-tap wa.me link (free).
//  Bill images: private Supabase Storage bucket "bill-images" (see
//  migration-bill-images.sql). Compressed image kept 3 days, then deleted
//  by cleanupBillImages() (daily time trigger; run
//  installBillImageCleanupTrigger() once in the editor) plus throttled
//  opportunistic cleanup on data/upload calls. Signed URLs (10 min) are
//  issued only after checking the caller is payer/beneficiary of the row.
//  At end of day 2 (24h before expiry) notifyBillImageExpiry() runs hourly
//  and notifies every bill participant once (email primary, WhatsApp
//  fallback) that tomorrow is the last day. Dedupe claims live in
//  public.bill_image_notifications (migration-bill-image-notifications.sql).
//  Phone-only WhatsApp needs optional WHATSAPP_EXPIRY_TEMPLATE_NAME (see
//  sendWhatsAppExpiryTemplate_); email users need no extra setup.
//  No secrets are hard-coded in this file.
// =====================================================================

var SESSION_DAYS = 30;
var MAX_LOGIN_FAILS = 5;
var LOCKOUT_MS = 15 * 60 * 1000;
var HASH_ITERATIONS = 1000;
var MAX_RECORDS_PER_ADD = 100;
var ADMIN_NAME = "Somik Das"; // admin-lite: may reset PINs only
var BILL_IMAGE_BUCKET = "bill-images";
var BILL_IMAGE_TTL_MS = 3 * 24 * 3600 * 1000; // keep bill photo 3 days
var BILL_IMAGE_MAX_BYTES = 1500000; // frontend compresses to ~<700KB JPEG
var BILL_IMAGE_SIGN_SECONDS = 600; // signed URL lifetime: 10 minutes
var BILL_IMAGE_NOTIFY_BEFORE_MS = 24 * 3600 * 1000; // end of day 2

function doGet(e) {
  return jsonOut({ ok: true, app: "Hisab", auth: "pin", store: "supabase" });
}

function doPost(e) {
  var data;
  try { data = JSON.parse(e.postData.contents); }
  catch (err) { return jsonOut({ error: "bad_request" }); }
  if (!data || !data.action) return jsonOut({ error: "bad_request" });
  try {
    switch (data.action) {
      case "list_users": return jsonOut(listUsers_());
      case "set_pin": return jsonOut(setPin_(data));
      case "login": return jsonOut(login_(data));
      case "logout": return jsonOut(logout_(data));
      case "change_pin": return jsonOut(changePin_(data));
      case "admin_reset_pin": return jsonOut(adminResetPin_(data));
      case "data": return jsonOut(getData_(data));
      case "add_expense": return jsonOut(addExpense_(data));
      case "delete_expense": return jsonOut(deleteExpense_(data));
      case "edit_expense": return jsonOut(editExpense_(data));
      case "edit_bill": return jsonOut(editBill_(data));
      case "add_user": return jsonOut(addUser_(data));
      case "register": return jsonOut(register_(data));
      case "scan_bill": return jsonOut(scanBill_(data));
      case "upload_bill_image": return jsonOut(uploadBillImage_(data));
      case "get_bill_image": return jsonOut(getBillImage_(data));
      case "set_base_currency": return jsonOut(setBaseCurrency_(data));
      case "get_base_currency": return jsonOut(getBaseCurrency_(data));
      case "send_reminder": return jsonOut(sendReminder_(data));
      default: return jsonOut({ error: "unknown_action" });
    }
  } catch (err) {
    return jsonOut({ error: "server_error", message: String(err && err.message || err) });
  }
}

// ---------------- Supabase REST helpers ----------------
function sbConfig_() {
  var p = PropertiesService.getScriptProperties();
  var url = p.getProperty("SUPABASE_URL");
  var key = p.getProperty("SUPABASE_SERVICE_KEY");
  if (!url || !key) throw new Error("Missing SUPABASE_URL / SUPABASE_SERVICE_KEY Script Properties");
  return { url: url.replace(/\/+$/, ""), key: key };
}
function sb_(method, path, body, extraHeaders) {
  var c = sbConfig_();
  var headers = {
    apikey: c.key,
    Authorization: "Bearer " + c.key,
    "Content-Type": "application/json",
    Prefer: "return=representation"
  };
  if (extraHeaders) for (var k in extraHeaders) headers[k] = extraHeaders[k];
  var res = UrlFetchApp.fetch(c.url + "/rest/v1/" + path, {
    method: method,
    headers: headers,
    payload: body == null ? undefined : JSON.stringify(body),
    muteHttpExceptions: true
  });
  var code = res.getResponseCode();
  var text = res.getContentText();
  if (code >= 400) throw new Error("Supabase " + code + ": " + text.slice(0, 300));
  return text ? JSON.parse(text) : null;
}
function enc_(v) { return encodeURIComponent(String(v)); }
function sbSelect_(table, query) { return sb_("get", table + "?" + query, null); }
function sbInsert_(table, rows) { return sb_("post", table, rows); }
function sbPatch_(table, query, patch) { return sb_("patch", table + "?" + query, patch); }
function sbDelete_(table, query) { return sb_("delete", table + "?" + query, null); }
function sbRpc_(fn, args) { return sb_("post", "rpc/" + fn, args); }

// ---------------- Supabase Storage helpers (bill images) ----------------
// Service key stays server-side; bucket is private, no public/anon policies.
function sbStorage_(method, path, payload, contentType) {
  var c = sbConfig_();
  var headers = { apikey: c.key, Authorization: "Bearer " + c.key };
  var opts = { method: method, headers: headers, muteHttpExceptions: true };
  if (payload != null) opts.payload = payload;
  if (contentType) opts.contentType = contentType;
  var res = UrlFetchApp.fetch(c.url + "/storage/v1/" + path, opts);
  var code = res.getResponseCode();
  var text = res.getContentText();
  if (code >= 400) throw new Error("Storage " + code + ": " + text.slice(0, 300));
  return text ? JSON.parse(text) : null;
}
function sbStorageJson_(method, path, body) {
  return sbStorage_(method, path, body == null ? null : JSON.stringify(body),
    body == null ? null : "application/json");
}

// ---------------- Auth primitives (identical hashing) ----------------
function sha256Hex_(text) {
  var bytes = Utilities.computeDigest(Utilities.DigestAlgorithm.SHA_256, text, Utilities.Charset.UTF_8);
  var hex = "";
  for (var i = 0; i < bytes.length; i++) {
    var b = bytes[i] < 0 ? bytes[i] + 256 : bytes[i];
    hex += (b < 16 ? "0" : "") + b.toString(16);
  }
  return hex;
}
function hashPin_(salt, pin) {
  var h = sha256Hex_(salt + ":" + pin);
  for (var i = 1; i < HASH_ITERATIONS; i++) h = sha256Hex_(h + ":" + salt);
  return h;
}
function validPin_(pin) { return typeof pin === "string" && /^[0-9]{4,8}$/.test(pin); }
function withLock_(fn) {
  var lock = LockService.getScriptLock();
  lock.waitLock(30000);
  try { return fn(); } finally { lock.releaseLock(); }
}
function cleanStr_(v, max) { return String(v == null ? "" : v).slice(0, max); }

// Currency codes are ISO-style 3 letters, stored upper-case.
function normCurrency_(v) {
  var c = String(v == null ? "" : v).trim().toUpperCase();
  return /^[A-Z]{3}$/.test(c) ? c : null;
}
function userBaseCurrency_(u) {
  return (u && normCurrency_(u.base_currency)) || "INR";
}
// Optional per-record FX fields. Returns an error string or null.
function validateCurrencyFields_(r) {
  if (r.currency != null && r.currency !== "" && !normCurrency_(r.currency)) return "invalid_currency";
  if (r.origAmount != null && r.origAmount !== "" &&
      (!isFinite(Number(r.origAmount)) || Math.abs(Number(r.origAmount)) > 100000000)) return "invalid_orig_amount";
  if (r.fxRate != null && r.fxRate !== "" &&
      (!isFinite(Number(r.fxRate)) || Number(r.fxRate) <= 0)) return "invalid_fx_rate";
  return null;
}
function currencyInsertFields_(r) {
  return {
    currency: normCurrency_(r.currency) || "INR",
    orig_amount: (r.origAmount == null || r.origAmount === "") ? null
      : Math.round(Number(r.origAmount) * 100) / 100,
    fx_rate: (r.fxRate == null || r.fxRate === "") ? null : Number(r.fxRate),
    fx_source: r.fxSource ? cleanStr_(r.fxSource, 40) : null,
    fx_date: r.fxDate ? cleanStr_(r.fxDate, 20) : null
  };
}

function getUser_(name) {
  var rows = sbSelect_("users", "name=eq." + enc_(name) + "&select=*");
  return rows && rows.length ? rows[0] : null;
}
function allUsers_() {
  // Tolerant pre-migration: phone column may not exist yet.
  try { return sbSelect_("users", "select=name,email,phone,upi,pin_hash,base_currency&order=name.asc"); }
  catch (e) { return sbSelect_("users", "select=name,email,upi,pin_hash,base_currency&order=name.asc"); }
}
function normPhone_(v) {
  var d = String(v == null ? "" : v).replace(/[^0-9]/g, "");
  if (/^[6-9][0-9]{9}$/.test(d)) d = "91" + d;
  return /^[0-9]{10,15}$/.test(d) ? d : null;
}
function validEmail_(v) { return /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(v || ""); }

function createSession_(name) {
  var token = Utilities.getUuid() + "." + Utilities.getUuid();
  sbDelete_("sessions", "exp=lt." + Date.now());
  sbInsert_("sessions", [{
    token_hash: sha256Hex_(token), name: name,
    exp: Date.now() + SESSION_DAYS * 24 * 3600 * 1000
  }]);
  return token;
}
function requireSession_(token) {
  if (!token || typeof token !== "string") return null;
  var rows = sbSelect_("sessions", "token_hash=eq." + enc_(sha256Hex_(token)) + "&select=name,exp");
  if (!rows || !rows.length || Number(rows[0].exp) < Date.now()) return null;
  return rows[0].name;
}
function clearSessions_(name) { sbDelete_("sessions", "name=eq." + enc_(name)); }
function setPinFields_(name, pin) {
  var salt = Utilities.getUuid();
  sbPatch_("users", "name=eq." + enc_(name),
    { pin_salt: salt, pin_hash: hashPin_(salt, pin), fails: 0, lock_until: 0 });
}

// ---------------- Actions ----------------
function listUsers_() {
  return { ok: true, users: allUsers_().map(function (u) {
    return { name: u.name, hasPin: !!u.pin_hash };
  }) };
}

function setPin_(data) {
  var name = String(data.name || "").trim();
  if (!validPin_(data.pin)) return { error: "invalid_pin" };
  return withLock_(function () {
    var u = getUser_(name);
    if (!u) return { error: "user_not_found" };
    if (u.pin_hash) return { error: "pin_already_set" };
    setPinFields_(name, data.pin);
    return { ok: true, name: name, token: createSession_(name), baseCurrency: userBaseCurrency_(u) };
  });
}

function login_(data) {
  var name = String(data.name || "").trim();
  if (!validPin_(data.pin)) return { error: "invalid_pin" };
  return withLock_(function () {
    var u = getUser_(name);
    if (!u || !u.pin_hash) return { error: "no_pin_set" };
    var now = Date.now();
    if (Number(u.lock_until) > now) {
      return { error: "locked", retryAfterMinutes: Math.ceil((Number(u.lock_until) - now) / 60000) };
    }
    if (hashPin_(u.pin_salt, data.pin) !== u.pin_hash) {
      var fails = (Number(u.fails) || 0) + 1;
      var lockUntil = 0;
      if (fails >= MAX_LOGIN_FAILS) { lockUntil = now + LOCKOUT_MS; fails = 0; }
      sbPatch_("users", "name=eq." + enc_(name), { fails: fails, lock_until: lockUntil });
      return lockUntil > now
        ? { error: "locked", retryAfterMinutes: Math.ceil(LOCKOUT_MS / 60000) }
        : { error: "wrong_pin" };
    }
    sbPatch_("users", "name=eq." + enc_(name), { fails: 0, lock_until: 0 });
    return { ok: true, name: name, token: createSession_(name), baseCurrency: userBaseCurrency_(u) };
  });
}

function setBaseCurrency_(data) {
  var me = requireSession_(data.token);
  if (!me) return { error: "unauthorized" };
  var currency = normCurrency_(data.currency);
  if (!currency) return { error: "invalid_currency" };
  sbPatch_("users", "name=eq." + enc_(me), { base_currency: currency });
  return { ok: true, name: me, baseCurrency: currency };
}

function getBaseCurrency_(data) {
  var me = requireSession_(data.token);
  if (!me) return { error: "unauthorized" };
  return { ok: true, name: me, baseCurrency: userBaseCurrency_(getUser_(me)) };
}

function logout_(data) {
  if (data.token) sbDelete_("sessions", "token_hash=eq." + enc_(sha256Hex_(String(data.token))));
  return { ok: true };
}

function changePin_(data) {
  var me = requireSession_(data.token);
  if (!me) return { error: "unauthorized" };
  if (!validPin_(data.currentPin) || !validPin_(data.newPin)) return { error: "invalid_pin" };
  return withLock_(function () {
    var u = getUser_(me);
    if (!u || !u.pin_hash) return { error: "no_pin_set" };
    if (hashPin_(u.pin_salt, data.currentPin) !== u.pin_hash) return { error: "wrong_pin" };
    setPinFields_(me, data.newPin);
    clearSessions_(me);
    return { ok: true, name: me, token: createSession_(me) };
  });
}

function adminResetPin_(data) {
  var me = requireSession_(data.token);
  if (me !== ADMIN_NAME) return { error: "forbidden" };
  var target = String(data.name || "").trim();
  if (!target) return { error: "user_not_found" };
  return withLock_(function () {
    if (!getUser_(target)) return { error: "user_not_found" };
    sbPatch_("users", "name=eq." + enc_(target),
      { pin_salt: null, pin_hash: null, fails: 0, lock_until: 0 });
    clearSessions_(target);
    return { ok: true, name: target };
  });
}

// Editor-only helper: resetUserPin("Exact Name")
function resetUserPin(name) {
  sbPatch_("users", "name=eq." + enc_(name),
    { pin_salt: null, pin_hash: null, fails: 0, lock_until: 0 });
  clearSessions_(name);
  return "PIN reset for " + name;
}

function publicExpense_(e) {
  return {
    date: e.date, desc: e.description, amount: Number(e.amount), payer: e.payer,
    beneficiary: e.beneficiary, id: Number(e.id), category: e.category,
    group: e.grp, type: e.type, ts: e.ts,
    currency: normCurrency_(e.currency) || "INR",
    origAmount: e.orig_amount == null ? null : Number(e.orig_amount),
    fxRate: e.fx_rate == null ? null : Number(e.fx_rate),
    fxSource: e.fx_source || null, fxDate: e.fx_date || null,
    meta: parseMeta_(e.meta)
  };
}

function parseMeta_(m) {
  if (!m) return null;
  if (typeof m === "object") return m;
  try { return JSON.parse(m); } catch (e) { return null; }
}
var BILL_IMAGE_PATH_RE = /^b_(\d{13})_(\d{13})_([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\.(jpg|png|webp)$/;
function billImageSig_(path) {
  // Binds an uploaded image to its bill stamp/expiry (both in the path), so
  // a copied meta.image cannot be attached to a different transaction.
  return sha256Hex_(sbConfig_().key + ":bill-image:" + path).slice(0, 24);
}
function cleanBillImage_(img) {
  if (!img || typeof img !== "object" || Array.isArray(img)) return undefined;
  var path = String(img.path || "");
  var match = BILL_IMAGE_PATH_RE.exec(path);
  if (!match) return undefined;
  var expiresMs = Number(match[2]);
  if (Date.parse(img.expiresAt) !== expiresMs) return undefined;
  if (!/^[0-9a-f]{24}$/.test(String(img.sig || ""))) return undefined;
  var mime = { jpg: "image/jpeg", png: "image/png", webp: "image/webp" }[match[4]];
  return {
    path: path, sig: String(img.sig), mimeType: mime,
    size: Math.max(0, Math.min(BILL_IMAGE_MAX_BYTES, Number(img.size) || 0)),
    uploadedAt: new Date(expiresMs - BILL_IMAGE_TTL_MS).toISOString(),
    expiresAt: new Date(expiresMs).toISOString()
  };
}
function validBillImageForStamp_(img, stamp) {
  var clean = cleanBillImage_(img);
  if (!clean) return false;
  var match = BILL_IMAGE_PATH_RE.exec(clean.path);
  return Number(match[1]) === Math.floor(Number(stamp)) &&
    clean.sig === billImageSig_(clean.path);
}
function cleanMeta_(m) {
  if (m == null) return null;
  if (typeof m !== "object" || Array.isArray(m)) return undefined;
  var out = {};
  for (var k in m) out[k] = m[k];
  if (out.image != null) {
    var img = cleanBillImage_(out.image);
    if (!img) return undefined;
    out.image = img;
  }
  if (JSON.stringify(out).length > 20000) return undefined;
  return out;
}

// ---------------- Bill image upload / signed URL / cleanup ----------------
function uploadBillImage_(data) {
  var me = requireSession_(data.token);
  if (!me) return { error: "unauthorized" };
  var stamp = Math.floor(Number(data.stamp));
  if (!isFinite(stamp) || stamp < 1e12 || Math.abs(Date.now() - stamp) > 7 * 24 * 3600 * 1000)
    return { error: "invalid_stamp" };
  var mime = String(data.mimeType || "image/jpeg").toLowerCase();
  var ext = { "image/jpeg": "jpg", "image/png": "png", "image/webp": "webp" }[mime];
  if (!ext) return { error: "invalid_image_type" };
  var b64 = String(data.imageBase64 || "").replace(/^data:[^,]+,/, "");
  if (!b64 || b64.length > Math.ceil(BILL_IMAGE_MAX_BYTES * 4 / 3) + 100)
    return { error: "image_too_large" };
  var bytes;
  try { bytes = Utilities.base64Decode(b64); } catch (e) { return { error: "invalid_image" }; }
  if (!bytes.length || bytes.length > BILL_IMAGE_MAX_BYTES) return { error: "image_too_large" };
  var b = function (i) { return bytes[i] < 0 ? bytes[i] + 256 : bytes[i]; };
  var magicOk = ext === "jpg" ? (b(0) === 0xFF && b(1) === 0xD8 && b(2) === 0xFF)
    : ext === "png" ? (b(0) === 0x89 && b(1) === 0x50 && b(2) === 0x4E && b(3) === 0x47)
    : (bytes.length > 12 && b(0) === 0x52 && b(1) === 0x49 && b(2) === 0x46 && b(3) === 0x46 &&
       b(8) === 0x57 && b(9) === 0x45 && b(10) === 0x42 && b(11) === 0x50);
  if (!magicOk) return { error: "invalid_image" };
  var now = Date.now();
  var expiresMs = now + BILL_IMAGE_TTL_MS;
  var path = "b_" + stamp + "_" + expiresMs + "_" + Utilities.getUuid() + "." + ext;
  sbStorage_("post", "object/" + BILL_IMAGE_BUCKET + "/" + path, bytes, mime);
  maybeCleanupBillImages_();
  return { ok: true, image: {
    path: path, sig: billImageSig_(path), mimeType: mime, size: bytes.length,
    uploadedAt: new Date(now).toISOString(),
    expiresAt: new Date(expiresMs).toISOString()
  }};
}

function deleteBillImageObject_(path) {
  if (!BILL_IMAGE_PATH_RE.test(String(path || ""))) return false;
  try {
    sbStorageJson_("delete", "object/" + BILL_IMAGE_BUCKET, { prefixes: [path] });
    return true;
  } catch (e) { return false; }
}

function getBillImage_(data) {
  var me = requireSession_(data.token);
  if (!me) return { error: "unauthorized" };
  var id = Number(data.expenseId);
  if (!isFinite(id)) return { error: "invalid_id" };
  var rows = sbSelect_("expenses", "id=eq." + enc_(id) + "&select=id,payer,beneficiary,meta");
  if (!rows || !rows.length) return { error: "not_found" };
  var rec = rows[0];
  // Only people involved in this split row may view the bill photo.
  if (rec.payer !== me && rec.beneficiary !== me) return { error: "forbidden" };
  var meta = parseMeta_(rec.meta);
  if (!meta || !meta.image) return { error: "no_image" };
  if (!validBillImageForStamp_(meta.image, Math.floor(id))) return { error: "invalid_bill_image" };
  var img = cleanBillImage_(meta.image);
  if (Date.parse(img.expiresAt) <= Date.now()) {
    deleteBillImageObject_(img.path);
    return { error: "image_expired", imageExpiresAt: img.expiresAt };
  }
  var signed = sbStorageJson_("post",
    "object/sign/" + BILL_IMAGE_BUCKET + "/" + img.path,
    { expiresIn: BILL_IMAGE_SIGN_SECONDS });
  var signedUrl = signed && (signed.signedURL || signed.signedUrl || signed.url);
  if (!signedUrl) return { error: "sign_failed" };
  var url = /^https?:\/\//.test(signedUrl) ? signedUrl
    : sbConfig_().url + "/storage/v1" + (signedUrl.charAt(0) === "/" ? "" : "/") + signedUrl;
  return { ok: true, url: url, imageExpiresAt: img.expiresAt,
    urlExpiresInSeconds: BILL_IMAGE_SIGN_SECONDS };
}

// Deletes every bill image past its 3-day expiry. Safe to run any time;
// also the handler for the daily time trigger. Not routed via doPost.
function cleanupBillImages() {
  var now = Date.now();
  var objects = sbStorageJson_("post", "object/list/" + BILL_IMAGE_BUCKET, {
    prefix: "", limit: 1000, offset: 0,
    sortBy: { column: "created_at", order: "asc" }
  }) || [];
  var expired = [];
  objects.forEach(function (o) {
    if (!o || !o.name || !o.id) return; // skip folder placeholders
    var match = BILL_IMAGE_PATH_RE.exec(o.name);
    var expiry = match ? Number(match[2])
      : (o.created_at ? Date.parse(o.created_at) + BILL_IMAGE_TTL_MS : 0);
    if (expiry && expiry <= now) expired.push(o.name);
  });
  for (var i = 0; i < expired.length; i += 100) {
    sbStorageJson_("delete", "object/" + BILL_IMAGE_BUCKET,
      { prefixes: expired.slice(i, i + 100) });
  }
  return { ok: true, scanned: objects.length, deleted: expired.length };
}
function maybeCleanupBillImages_() {
  // Opportunistic cleanup, throttled to once per 6 hours, never fatal.
  try {
    var cache = CacheService.getScriptCache();
    if (cache.get("bill_img_cleanup")) return;
    cache.put("bill_img_cleanup", "1", 6 * 3600);
    cleanupBillImages();
  } catch (e) { /* daily trigger is the backstop */ }
}
// Run ONCE from the Apps Script editor after deploying this version.
// Installs BOTH the daily cleanup and the hourly day-2 expiry notifier
// (idempotent: existing triggers for these handlers are replaced).
function installBillImageCleanupTrigger() {
  ScriptApp.getProjectTriggers().forEach(function (t) {
    var h = t.getHandlerFunction();
    if (h === "cleanupBillImages" || h === "notifyBillImageExpiry")
      ScriptApp.deleteTrigger(t);
  });
  ScriptApp.newTrigger("cleanupBillImages").timeBased()
    .everyDays(1).atHour(3).create();
  ScriptApp.newTrigger("notifyBillImageExpiry").timeBased()
    .everyHours(1).create();
  return "Bill-image triggers installed: daily cleanup (~3am) + hourly day-2 expiry notifications.";
}
function installBillImageNotificationTrigger() {
  return installBillImageCleanupTrigger();
}

// ---------------- Bill photo day-2 expiry notification ----------------
// At end of day 2 (uploaded + 48h = expiry - 24h) every participant in
// the bill (payer + beneficiaries of its split rows) is notified ONCE:
// "2 days are over, tomorrow is the last day, photo deletes after day 3."
// Email primary; WhatsApp utility template fallback for phone-only users.
// Dedupe: a claim row (bill_stamp, person_name) is inserted in
// public.bill_image_notifications BEFORE sending, so overlapping trigger
// runs cannot double-send. Failed/unavailable sends release the claim so
// the next hourly run retries while the photo still exists; a claim left
// by a crashed run is reclaimed after 2 hours. If the dedupe table is
// missing, nothing is sent (run migration-bill-image-notifications.sql).
function billImageExpiryText_(expiresMs) {
  return Utilities.formatDate(new Date(expiresMs), "Asia/Kolkata",
    "dd MMM yyyy, h:mm a") + " IST";
}
function billImageExpiryMessage_(name, bill, expiresMs) {
  var label = bill.desc || bill.grp || "your bill";
  return "Hi " + name + ",\n\n2 days are over for the bill photo of \"" +
    label + "\" on Hisab. Tomorrow is the last day to view it — the " +
    "photo will be deleted after 3 days, on " +
    billImageExpiryText_(expiresMs) + ".\n\nIf you want to see it, open " +
    "the bill in Hisab before then:\n" + APP_LINK_;
}
// WhatsApp fallback (phone-only users). Needs its own approved utility
// template in WHATSAPP_EXPIRY_TEMPLATE_NAME; body must be exactly:
// "Hi {{1}}, 2 days are over for the bill photo of {{2}} on Hisab. " +
// "Tomorrow is the last day to view it — it will be deleted after 3 " +
// "days, on {{3}}. Open Hisab before then: {{4}}"
// Reuses WHATSAPP_TOKEN / WHATSAPP_PHONE_NUMBER_ID / WHATSAPP_TEMPLATE_LANG.
function sendWhatsAppExpiryTemplate_(phone, name, bill, expiresMs) {
  var p = PropertiesService.getScriptProperties();
  var token = p.getProperty("WHATSAPP_TOKEN");
  var phoneId = p.getProperty("WHATSAPP_PHONE_NUMBER_ID");
  var template = p.getProperty("WHATSAPP_EXPIRY_TEMPLATE_NAME");
  if (!token || !phoneId || !template || !phone) return false;
  var params = [name, bill.desc || bill.grp || "your bill",
    billImageExpiryText_(expiresMs), APP_LINK_].map(function (t) {
      return { type: "text", text: String(t).slice(0, 200) }; });
  var res = UrlFetchApp.fetch("https://graph.facebook.com/v21.0/" + phoneId + "/messages", {
    method: "post", contentType: "application/json", muteHttpExceptions: true,
    headers: { Authorization: "Bearer " + token },
    payload: JSON.stringify({ messaging_product: "whatsapp", to: phone, type: "template",
      template: { name: template,
        language: { code: p.getProperty("WHATSAPP_TEMPLATE_LANG") || "en" },
        components: [{ type: "body", parameters: params }] } })
  });
  return res.getResponseCode() >= 200 && res.getResponseCode() < 300;
}
function notifyBillParticipant_(user, bill, expiresMs) {
  // Returns "email" | "whatsapp_api" | "unavailable" | "failed".
  if (user.email && validEmail_(user.email)) {
    try {
      MailApp.sendEmail({ to: user.email,
        subject: "HISAB: Bill photo deletes tomorrow — last day to view",
        body: billImageExpiryMessage_(user.name, bill, expiresMs) });
      return "email";
    } catch (e) {
      Logger.log("bill_image_notify email failed for bill " + bill.stamp + ": " + e);
      // fall through to WhatsApp fallback
    }
  }
  var phone = normPhone_(user.phone);
  if (phone) {
    try {
      if (sendWhatsAppExpiryTemplate_(phone, user.name, bill, expiresMs))
        return "whatsapp_api";
    } catch (e) {
      Logger.log("bill_image_notify whatsapp failed for bill " + bill.stamp + ": " + e);
      return "failed";
    }
    // Phone present but WhatsApp template not configured/approved yet:
    // not sent, claim released so a later run can retry once configured.
    return (user.email && validEmail_(user.email)) ? "failed" : "unavailable";
  }
  return (user.email && validEmail_(user.email)) ? "failed" : "unavailable";
}
// Hourly time-trigger handler (installBillImageCleanupTrigger). Also safe
// to run manually from the editor. Not routed via doPost.
function notifyBillImageExpiry() {
  return withLock_(function () {
    var now = Date.now();
    var rows = sbSelect_("expenses",
      "id=gte." + (now - 4 * 24 * 3600 * 1000) +
      "&select=id,payer,beneficiary,description,grp,date,meta&order=id.asc") || [];
    var bills = {}, stamps = [];
    rows.forEach(function (r) {
      var stamp = Math.floor(Number(r.id));
      var meta = parseMeta_(r.meta);
      if (!meta || !meta.image || !validBillImageForStamp_(meta.image, stamp)) return;
      var img = cleanBillImage_(meta.image);
      var expiresMs = Date.parse(img.expiresAt);
      // Due at end of day 2, only while the photo still exists.
      if (!(expiresMs > now && expiresMs <= now + BILL_IMAGE_NOTIFY_BEFORE_MS)) return;
      var key = stamp + "|" + img.path;
      if (!bills[key]) {
        bills[key] = { stamp: stamp, path: img.path, expiresMs: expiresMs,
          desc: r.description || "", grp: r.grp || "", people: {} };
        stamps.push(stamp);
      }
      if (r.payer) bills[key].people[r.payer] = true;
      if (r.beneficiary) bills[key].people[r.beneficiary] = true;
      if (!bills[key].desc && r.description) bills[key].desc = r.description;
    });
    var result = { ok: true, billsDue: Object.keys(bills).length,
      sentEmail: 0, sentWhatsApp: 0, skippedDedupe: 0,
      unavailable: 0, failed: 0, cleanupDeleted: 0 };
    if (stamps.length) {
      var existing;
      try {
        existing = sbSelect_("bill_image_notifications",
          "bill_stamp=in.(" + stamps.join(",") +
          ")&select=bill_stamp,person_name,status,claimed_at") || [];
      } catch (e) {
        // No dedupe table -> send nothing rather than risk duplicates.
        Logger.log("bill_image_notify: dedupe table unavailable: " + e);
        result.ok = false; result.error = "notifications_table_missing";
        return result;
      }
      var claims = {};
      existing.forEach(function (c) {
        claims[c.bill_stamp + "|" + c.person_name] = c;
      });
      var usersByName = {};
      allUsers_().forEach(function (u) { usersByName[u.name] = u; });
      Object.keys(bills).forEach(function (key) {
        var bill = bills[key];
        Object.keys(bill.people).forEach(function (name) {
          var claimKey = bill.stamp + "|" + name;
          var prior = claims[claimKey];
          if (prior) {
            var age = now - Date.parse(prior.claimed_at || 0);
            if (prior.status === "sent" || age < 2 * 3600 * 1000) {
              result.skippedDedupe++; return; // once per bill/person
            }
            // Stale claim from a crashed/failed run: reclaim it.
            try {
              sbDelete_("bill_image_notifications",
                "bill_stamp=eq." + bill.stamp + "&person_name=eq." + enc_(name));
            } catch (e) { result.skippedDedupe++; return; }
          }
          try {
            sbInsert_("bill_image_notifications", [{
              bill_stamp: bill.stamp, person_name: name,
              image_path: bill.path, status: "claimed"
            }]);
          } catch (e) { result.skippedDedupe++; return; } // lost the race
          var user = usersByName[name] || { name: name };
          var channel = notifyBillParticipant_(user, bill, bill.expiresMs);
          if (channel === "email" || channel === "whatsapp_api") {
            if (channel === "email") result.sentEmail++; else result.sentWhatsApp++;
            try {
              sbPatch_("bill_image_notifications",
                "bill_stamp=eq." + bill.stamp + "&person_name=eq." + enc_(name),
                { status: "sent", channel: channel,
                  sent_at: new Date().toISOString() });
            } catch (e) { /* claim row still blocks any duplicate */ }
          } else {
            if (channel === "unavailable") result.unavailable++;
            else result.failed++;
            // Release the claim: retry next hourly run while photo lives.
            try {
              sbDelete_("bill_image_notifications",
                "bill_stamp=eq." + bill.stamp + "&person_name=eq." + enc_(name));
            } catch (e) { /* stale-claim reclaim covers this */ }
          }
        });
      });
    }
    // Hourly expiry enforcement too (daily trigger remains the backstop).
    try { result.cleanupDeleted = cleanupBillImages().deleted; }
    catch (e) { Logger.log("bill_image_notify cleanup failed: " + e); }
    Logger.log("bill_image_notify " + JSON.stringify(result));
    return result;
  });
}
function getData_(data) {
  var me = requireSession_(data.token);
  if (!me) return { error: "unauthorized" };
  maybeCleanupBillImages_();
  var users = allUsers_();
  // Server-side filter: only transactions involving me.
  var rows = sbSelect_("expenses",
    "or=(payer.eq." + enc_(me) + ",beneficiary.eq." + enc_(me) + ")&select=*&order=id.asc");
  var meUser = users.filter(function (u) { return u.name === me; })[0];
  return {
    ok: true, me: me, baseCurrency: userBaseCurrency_(meUser),
    users: users.map(function (u) { return { name: u.name, upi: u.upi || null, hasEmail: !!u.email, hasPhone: !!u.phone }; }),
    expenses: rows.map(publicExpense_)
  };
}

function validateRecord_(r, me, userNames) {
  if (!r || typeof r !== "object") return "invalid_record";
  if (!userNames[r.payer]) return "unknown_payer";
  if (!userNames[r.beneficiary]) return "unknown_beneficiary";
  if (!cleanStr_(r.desc, 200).trim()) return "invalid_desc";
  var amt = Number(r.amount);
  if (!isFinite(amt) || amt === 0 || Math.abs(amt) > 10000000) return "invalid_amount";
  if (!isFinite(Number(r.id))) return "invalid_id";
  if (r.meta != null && cleanMeta_(r.meta) === undefined) return "invalid_meta";
  if (r.meta && r.meta.image != null &&
      !validBillImageForStamp_(r.meta.image, Math.floor(Number(r.id))))
    return "invalid_bill_image";
  return validateCurrencyFields_(r);
}

function addExpense_(data) {
  var me = requireSession_(data.token);
  if (!me) return { error: "unauthorized" };
  var records = data.records;
  if (!Array.isArray(records) || !records.length || records.length > MAX_RECORDS_PER_ADD) {
    return { error: "invalid_records" };
  }
  return withLock_(function () {
    var users = allUsers_();
    var userNames = {};
    users.forEach(function (u) { userNames[u.name] = true; });
    for (var i = 0; i < records.length; i++) {
      var err = validateRecord_(records[i], me, userNames);
      if (err) return { error: err };
    }
    var involved = records.some(function (r) { return r.payer === me || r.beneficiary === me; });
    if (!involved) return { error: "payer_mismatch" };
    var ids = records.map(function (r) { return Number(r.id); });
    var existing = sbSelect_("expenses", "id=in.(" + ids.join(",") + ")&select=id");
    var existingIds = {};
    existing.forEach(function (e) { existingIds[String(e.id)] = true; });
    var fresh = records.filter(function (r) { return !existingIds[String(r.id)]; })
      .map(function (r) {
        var rec = {
          id: Number(r.id), date: cleanStr_(r.date, 40),
          description: cleanStr_(r.desc, 200),
          amount: Math.round(Number(r.amount) * 100) / 100,
          payer: r.payer, beneficiary: r.beneficiary,
          category: cleanStr_(r.category || "Other", 60),
          grp: cleanStr_(r.group || "General", 80),
          type: r.type === "settlement" ? "settlement" : "expense",
          ts: cleanStr_(r.ts, 40)
        };
        var fx = currencyInsertFields_(r);
        for (var k in fx) rec[k] = fx[k];
        var meta = cleanMeta_(r.meta);
        // Undo/re-add after expiry: keep the split, drop the dead image ref.
        if (meta && meta.image && Date.parse(meta.image.expiresAt) <= Date.now())
          delete meta.image;
        if (meta) rec.meta = meta;
        return rec;
      });
    if (fresh.length) {
      sbInsert_("expenses", fresh);
      fresh.forEach(function (ex) {
        if (ex.type === "expense" && ex.payer !== ex.beneficiary) {
          try {
            sendReceiptEmail(
              { desc: ex.description, amount: ex.amount, payer: ex.payer,
                beneficiary: ex.beneficiary, date: ex.date }, users);
          } catch (e) { /* non-fatal */ }
        }
      });
    }
    return { ok: true, added: fresh.length };
  });
}

function deleteExpense_(data) {
  var me = requireSession_(data.token);
  if (!me) return { error: "unauthorized" };
  var stamp = Math.floor(Number(data.stamp));
  if (!isFinite(stamp)) return { error: "invalid_stamp" };
  return withLock_(function () {
    // Split rows share floor(id) == stamp; id in [stamp, stamp+1).
    var rows = sbSelect_("expenses",
      "id=gte." + stamp + "&id=lt." + (stamp + 1) + "&select=id,payer,meta");
    if (!rows.length) return { error: "not_found" };
    if (!rows.every(function (e) { return e.payer === me; })) return { error: "forbidden" };
    sbDelete_("expenses", "id=gte." + stamp + "&id=lt." + (stamp + 1));
    // Bill photo goes with the transaction (undo restores rows, not photo).
    rows.forEach(function (e) {
      var meta = parseMeta_(e.meta);
      if (meta && meta.image && validBillImageForStamp_(meta.image, stamp))
        deleteBillImageObject_(meta.image.path);
    });
    return { ok: true, deleted: rows.length };
  });
}

function editExpense_(data) {
  var me = requireSession_(data.token);
  if (!me) return { error: "unauthorized" };
  return withLock_(function () {
    var rows = sbSelect_("expenses", "id=eq." + enc_(Number(data.id)) + "&select=*");
    if (!rows.length) return { error: "not_found" };
    var rec = rows[0];
    if (rec.payer !== me) return { error: "forbidden" };
    var userNames = {};
    allUsers_().forEach(function (u) { userNames[u.name] = true; });
    var beneficiary = data.beneficiary || rec.beneficiary;
    if (!userNames[beneficiary]) return { error: "unknown_beneficiary" };
    var amount = Number(data.amount);
    if (!isFinite(amount) || amount === 0 || Math.abs(amount) > 10000000) return { error: "invalid_amount" };
    var desc = cleanStr_(data.desc, 200).trim();
    if (!desc) return { error: "invalid_desc" };
    var fxErr = validateCurrencyFields_(data);
    if (fxErr) return { error: fxErr };
    var patch = {
      description: desc, amount: Math.round(amount * 100) / 100,
      beneficiary: beneficiary,
      category: cleanStr_(data.category || rec.category, 60),
      grp: cleanStr_(data.group || rec.grp || "General", 80)
    };
    // Only touch FX columns the caller actually sent.
    if (data.currency != null && data.currency !== "") patch.currency = normCurrency_(data.currency);
    if ("origAmount" in data) patch.orig_amount = (data.origAmount == null || data.origAmount === "")
      ? null : Math.round(Number(data.origAmount) * 100) / 100;
    if ("fxRate" in data) patch.fx_rate = (data.fxRate == null || data.fxRate === "")
      ? null : Number(data.fxRate);
    if ("fxSource" in data) patch.fx_source = data.fxSource ? cleanStr_(data.fxSource, 40) : null;
    if ("fxDate" in data) patch.fx_date = data.fxDate ? cleanStr_(data.fxDate, 20) : null;
    sbPatch_("expenses", "id=eq." + enc_(Number(data.id)), patch);
    return { ok: true };
  });
}

// Full line-item bill edit: replace every split row sharing the stamp in
// ONE Postgres transaction (replace_bill_rows RPC, see
// migration-edit-bill.sql). Payer-only; old no-meta rows keep umbrella edit.
function editBill_(data) {
  var me = requireSession_(data.token);
  if (!me) return { error: "unauthorized" };
  var stamp = Math.floor(Number(data.stamp));
  var records = data.records;
  if (!isFinite(stamp) || !Array.isArray(records) || !records.length ||
      records.length > MAX_RECORDS_PER_ADD) return { error: "invalid_records" };
  return withLock_(function () {
    var existing = sbSelect_("expenses",
      "id=gte." + stamp + "&id=lt." + (stamp + 1) + "&select=*");
    if (!existing.length) return { error: "not_found" };
    if (!existing.every(function (e) { return e.payer === me; }))
      return { error: "forbidden" };
    var oldMeta = null;
    existing.forEach(function (e) {
      var m = parseMeta_(e.meta);
      if (!oldMeta && m && m.kind === "bill") oldMeta = m;
    });
    if (!oldMeta) return { error: "no_bill_detail" };
    var userNames = {};
    allUsers_().forEach(function (u) { userNames[u.name] = true; });
    var seen = {}, payer = records[0].payer;
    for (var i = 0; i < records.length; i++) {
      var r = records[i];
      if (Math.floor(Number(r.id)) !== stamp) return { error: "invalid_stamp" };
      if (r.payer !== payer) return { error: "payer_mismatch" };
      if (seen[r.beneficiary]) return { error: "duplicate_beneficiary" };
      seen[r.beneficiary] = true;
      if (!r.meta || r.meta.kind !== "bill" || !Array.isArray(r.meta.items) ||
          !r.meta.items.length) return { error: "invalid_meta" };
      delete r.meta.image; // server-preserved below, never client-supplied
      var err = validateRecord_(r, me, userNames);
      if (err) return { error: err };
    }
    // Photo is server-preserved from the original bill, never client-swapped.
    var keepImage = (oldMeta.image && validBillImageForStamp_(oldMeta.image, stamp) &&
      Date.parse(oldMeta.image.expiresAt) > Date.now()) ? cleanBillImage_(oldMeta.image) : null;
    var rows = records.map(function (r) {
      var meta = cleanMeta_(r.meta);
      if (keepImage) meta.image = keepImage; else delete meta.image;
      var rec = {
        id: Number(r.id), date: cleanStr_(r.date, 40),
        description: cleanStr_(r.desc, 200),
        amount: Math.round(Number(r.amount) * 100) / 100,
        payer: r.payer, beneficiary: r.beneficiary,
        category: cleanStr_(r.category || "Other", 60),
        grp: cleanStr_(r.group || "General", 80),
        type: "expense", ts: cleanStr_(r.ts, 40), meta: meta
      };
      var fx = currencyInsertFields_(r);
      for (var k in fx) rec[k] = fx[k];
      return rec;
    });
    var out = sbRpc_("replace_bill_rows",
      { p_stamp: stamp, p_payer: me, p_rows: rows });
    return { ok: true, replaced: rows.length, rpc: out };
  });
}

function addUser_(data) {
  var me = requireSession_(data.token);
  if (!me) return { error: "unauthorized" };
  var name = cleanStr_(data.name, 80).trim();
  var email = cleanStr_(data.email, 120).trim().toLowerCase();
  var phone = data.phone ? normPhone_(data.phone) : null;
  var upi = cleanStr_(data.upi, 80).trim();
  if (!name || (email && !validEmail_(email)) || (data.phone && !phone) || (!email && !phone))
    return { error: "invalid_user" };
  return withLock_(function () {
    var users = allUsers_();
    var emailOwner = null, phoneOwner = null, existing = null;
    users.forEach(function (u) {
      if (email && u.email && u.email.toLowerCase() === email) emailOwner = u;
      if (phone && u.phone && normPhone_(u.phone) === phone) phoneOwner = u;
      if (u.name.toLowerCase() === name.toLowerCase()) existing = u;
    });
    if (emailOwner && emailOwner.name.toLowerCase() !== name.toLowerCase()) return { error: "email_in_use" };
    if (phoneOwner && phoneOwner.name.toLowerCase() !== name.toLowerCase()) return { error: "phone_in_use" };
    if (existing && existing.name !== me) return { error: "forbidden" };
    var row = { email: email || (existing && existing.email) || null, upi: upi || (existing && existing.upi) || "" };
    if (phone) row.phone = phone;
    try {
      if (existing) { sbPatch_("users", "name=eq." + enc_(existing.name), row); return { ok: true, created: false, phoneStored: !!phone }; }
      row.name = name; sbInsert_("users", [row]); return { ok: true, created: true, phoneStored: !!phone };
    } catch (e) {
      // Pre-migration DB (phone column / email NOT NULL): retry without phone.
      delete row.phone; if (!row.email) throw e;
      if (existing) { sbPatch_("users", "name=eq." + enc_(existing.name), row); return { ok: true, created: false, phoneStored: false }; }
      row.name = name; sbInsert_("users", [row]); return { ok: true, created: true, phoneStored: false };
    }
  });
}

function register_(data) {
  var name = cleanStr_(data.name, 80).trim();
  var email = cleanStr_(data.email, 120).trim().toLowerCase();
  var phone = data.phone ? normPhone_(data.phone) : null;
  var upi = cleanStr_(data.upi, 80).trim();
  var baseCurrency = data.baseCurrency ? normCurrency_(data.baseCurrency) : "INR";
  if (!baseCurrency) return { error: "invalid_currency" };
  if (!name || (email && !validEmail_(email)) || (data.phone && !phone) || (!email && !phone))
    return { error: "invalid_user" };
  if (!validPin_(data.pin)) return { error: "invalid_pin" };
  return withLock_(function () {
    var dup = false;
    allUsers_().forEach(function (u) {
      if (u.name.toLowerCase() === name.toLowerCase() ||
          (email && u.email && u.email.toLowerCase() === email) ||
          (phone && u.phone && normPhone_(u.phone) === phone)) dup = true;
    });
    if (dup) return { error: "already_registered" };
    var salt = Utilities.getUuid();
    var row = { name: name, email: email || null, upi: upi, base_currency: baseCurrency,
      pin_salt: salt, pin_hash: hashPin_(salt, data.pin), fails: 0, lock_until: 0 };
    if (phone) row.phone = phone;
    var phoneStored = !!phone;
    try { sbInsert_("users", [row]); }
    catch (e) { delete row.phone; phoneStored = false; if (!row.email) throw e; sbInsert_("users", [row]); }
    return { ok: true, name: name, token: createSession_(name), baseCurrency: baseCurrency, phoneStored: phoneStored };
  });
}

function jsonOut(o) {
  return ContentService.createTextOutput(JSON.stringify(o)).setMimeType(ContentService.MimeType.JSON);
}

var APP_LINK_ = "https://somikds3-glitch.github.io/Splitwiser-Database/index3.html";
function reminderText_(expense, debtorName) {
  var amt = Math.abs(Number(expense.amount));
  return "Hi " + debtorName + ", friendly reminder: you owe " + expense.payer +
    " ₹" + amt + " on Hisab" + (expense.desc ? " (" + expense.desc + ")" : "") +
    ".\n" + APP_LINK_;
}
// WhatsApp Cloud API utility template. Returns true only on Meta 2xx.
// Approved template body must be exactly:
// "Hi {{1}}, friendly reminder: you owe {{2}} ₹{{3}} on Hisab ({{4}}). {{5}}"
function sendWhatsAppTemplate_(phone, expense, debtorName) {
  var p = PropertiesService.getScriptProperties();
  var token = p.getProperty("WHATSAPP_TOKEN");
  var phoneId = p.getProperty("WHATSAPP_PHONE_NUMBER_ID");
  var template = p.getProperty("WHATSAPP_TEMPLATE_NAME");
  if (!token || !phoneId || !template || !phone) return false;
  var params = [debtorName, expense.payer, String(Math.abs(Number(expense.amount))),
    expense.desc || "expense", APP_LINK_].map(function (t) {
      return { type: "text", text: String(t).slice(0, 200) }; });
  var res = UrlFetchApp.fetch("https://graph.facebook.com/v21.0/" + phoneId + "/messages", {
    method: "post", contentType: "application/json", muteHttpExceptions: true,
    headers: { Authorization: "Bearer " + token },
    payload: JSON.stringify({ messaging_product: "whatsapp", to: phone, type: "template",
      template: { name: template,
        language: { code: p.getProperty("WHATSAPP_TEMPLATE_LANG") || "en" },
        components: [{ type: "body", parameters: params }] } })
  });
  return res.getResponseCode() >= 200 && res.getResponseCode() < 300;
}
function notifyDebtor_(expense, debtor) {
  if (!debtor) return "none";
  if (debtor.email && validEmail_(debtor.email)) {
    var amt = Math.abs(Number(expense.amount)), credit = Number(expense.amount) < 0;
    MailApp.sendEmail({ to: debtor.email,
      subject: credit ? "HISAB: Credit/Refund from " + expense.payer + " (₹" + amt + ")"
                      : "HISAB: You owe " + expense.payer + " ₹" + amt,
      body: "Hi " + debtor.name + ",\n\n" + expense.payer +
        (credit ? " just logged a credit/refund for you." : " just added a new expense.") +
        "\n\n📝 Item: " + expense.desc + "\n💸 Amount: ₹" + amt +
        "\n📅 Date: " + (expense.date || "Today") +
        "\n\nPlease check the app to view details:\n" + APP_LINK_ });
    return "email";
  }
  var phone = normPhone_(debtor.phone);
  if (phone && sendWhatsAppTemplate_(phone, expense, debtor.name)) return "whatsapp_api";
  return phone ? "wa_me_available" : "none"; // no fake send; UI offers one-tap wa.me
}
function sendReceiptEmail(expense, users) { // name kept; now email-or-WhatsApp
  var debtor = users.filter(function (u) { return u && u.name === expense.beneficiary; })[0];
  return notifyDebtor_(expense, debtor);
}
// Dashboard Remind: email if enrolled, else WhatsApp API if configured,
// else return a wa.me link for the creditor to tap-send free from own number.
function sendReminder_(data) {
  var me = requireSession_(data.token);
  if (!me) return { error: "unauthorized" };
  var target = cleanStr_(data.name, 80).trim();
  var users = allUsers_();
  var debtor = users.filter(function (u) { return u.name === target; })[0];
  if (!debtor || target === me) return { error: "user_not_found" };
  var rows = sbSelect_("expenses", "or=(and(payer.eq." + enc_(me) + ",beneficiary.eq." + enc_(target) +
    "),and(payer.eq." + enc_(target) + ",beneficiary.eq." + enc_(me) + "))&select=amount,payer,beneficiary");
  var owed = 0;
  rows.forEach(function (r) { owed += (r.payer === me ? Number(r.amount) : -Number(r.amount)); });
  if (!(owed > 0.004)) return { error: "nothing_owed" };
  var expense = { desc: "balance reminder", amount: Math.round(owed * 100) / 100, payer: me, beneficiary: target, date: "" };
  var channel = notifyDebtor_(expense, debtor);
  if (channel === "email" || channel === "whatsapp_api") return { ok: true, channel: channel, amount: expense.amount };
  var phone = normPhone_(debtor.phone);
  return { ok: true, channel: "wa_me", amount: expense.amount,
    url: "https://wa.me/" + (phone || "") + "?text=" + encodeURIComponent(reminderText_(expense, target)) };
}

function testEmailAuth() {
  MailApp.sendEmail(Session.getActiveUser().getEmail(), "Hisab Email Test", "If you got this, emails are unlocked!");
}

// ---------------- Bill scan (Gemini OCR, index4) ----------------
// Requires Script Property GEMINI_API_KEY (server-side only).
function scanBill_(data) {
  var me = requireSession_(data.token);
  if (!me) return { error: "unauthorized" };
  var key = PropertiesService.getScriptProperties().getProperty("GEMINI_API_KEY");
  if (!key) { Logger.log("scan_bill: GEMINI_API_KEY not configured"); return { error: "scan_failed", attempts: 0 }; }
  var imageBase64 = String(data.imageBase64 || "");
  var mimeType = String(data.mimeType || "image/jpeg");
  if (!imageBase64) return { error: "no_image" };
  if (imageBase64.length > 14000000) return { error: "image_too_large" };
  var prompt = "Extract this restaurant bill as JSON only, no markdown: " +
    "{\"restaurant\":\"\",\"items\":[{\"name\":\"\",\"qty\":1,\"price\":0}],\"discount\":0,\"tax\":0,\"service\":0,\"total\":0}. " +
    "price is the unit price in INR (line total divided by qty). discount = total discount amount as a POSITIVE number (if shown as -174 or (174), return 174; 0 if none). tax = GST/VAT total, service = service charge. " +
    "Use numbers only. If unsure, best effort; never invent items not on the bill.";
  var payload = {
    contents: [{ parts: [
      { text: prompt },
      { inline_data: { mime_type: mimeType, data: imageBase64 } }
    ]}],
    generationConfig: { response_mime_type: "application/json", temperature: 0 }
  };
  var url = "https://generativelanguage.googleapis.com/v1beta/models/gemini-3.5-flash-lite:generateContent";
  // Auto-retry transient Gemini/API/parse failures: up to 3 attempts total,
  // at least 4 seconds between retries (Somik, 2026-12-28). Raw upstream
  // errors are logged server-side only, never returned to the user.
  var parsed = null, lastCode = 0;
  for (var attempt = 1; attempt <= 3; attempt++) {
    if (attempt > 1) Utilities.sleep(4000);
    try {
      var res = UrlFetchApp.fetch(url, {
        method: "post",
        headers: { "Content-Type": "application/json", "x-goog-api-key": key },
        payload: JSON.stringify(payload),
        muteHttpExceptions: true
      });
      lastCode = res.getResponseCode();
      var text = res.getContentText();
      if (lastCode >= 400) {
        Logger.log("scan_bill attempt " + attempt + "/3 HTTP " + lastCode + ": " + text.slice(0, 300));
        continue;
      }
      var body = JSON.parse(text);
      var outText = body.candidates[0].content.parts.map(function (p) { return p.text || ""; }).join("");
      parsed = JSON.parse(outText.replace(/```json|```/g, "").trim());
      break;
    } catch (e) {
      Logger.log("scan_bill attempt " + attempt + "/3 failed: " + e);
      parsed = null;
    }
  }
  if (!parsed) return { error: "scan_failed", attempts: 3 };
  var items = (parsed.items || []).slice(0, 100).map(function (it) {
    return {
      name: cleanStr_(it.name || "Item", 120),
      qty: Math.max(1, Number(it.qty) || 1),
      price: Math.max(0, Number(it.price) || 0)
    };
  }).filter(function (it) { return it.price > 0; });
  return { ok: true, attempts: attempt, bill: {
    restaurant: cleanStr_(parsed.restaurant || "", 120),
    items: items,
    discount: Math.abs(Number(parsed.discount) || 0),
    tax: Math.max(0, Number(parsed.tax) || 0),
    service: Math.max(0, Number(parsed.service) || 0),
    total: Math.max(0, Number(parsed.total) || 0)
  }};
}
