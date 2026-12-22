// =====================================================================
//  SPLITWISER — Google Apps Script backend (PIN-login privacy version)
//  Server-side filtered data: a logged-in person only ever receives
//  transactions where they are payer or beneficiary.
// =====================================================================

var SHEET_ID = "11VkdqLLOMBkdY92dL07zcTLqIhO6CEC9JgcND_ar3Rg";

var SESSION_DAYS = 30;
var MAX_LOGIN_FAILS = 5;
var LOCKOUT_MS = 15 * 60 * 1000;
var HASH_ITERATIONS = 1000;
var MAX_RECORDS_PER_ADD = 100;
var ADMIN_NAME = "Somik Das"; // admin-lite: may reset PINs only; no extra data access

// Harmless status only — no data without a session token.
function doGet(e) {
  return jsonOut({ ok: true, app: "Splitwiser", auth: "pin" });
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
      case "add_user": return jsonOut(addUser_(data));
      case "register": return jsonOut(register_(data));
      default: return jsonOut({ error: "unknown_action" });
    }
  } catch (err) {
    return jsonOut({ error: "server_error", message: String(err && err.message || err) });
  }
}

// =====================================================================
//  AUTH (Script Properties: salted iterated SHA-256 PIN hashes,
//  hashed session tokens with expiry, per-name login lockout)
// =====================================================================
function props_() { return PropertiesService.getScriptProperties(); }
function loadJsonProp_(key, fallback) {
  var raw = props_().getProperty(key);
  if (!raw) return fallback;
  try { return JSON.parse(raw); } catch (e) { return fallback; }
}
function saveJsonProp_(key, obj) { props_().setProperty(key, JSON.stringify(obj)); }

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

function createSession_(name) {
  var token = Utilities.getUuid() + "." + Utilities.getUuid();
  var sessions = loadJsonProp_("AUTH_SESSIONS", {});
  var now = Date.now();
  Object.keys(sessions).forEach(function (k) {
    if (!sessions[k] || sessions[k].exp < now) delete sessions[k];
  });
  sessions[sha256Hex_(token)] = { name: name, exp: now + SESSION_DAYS * 24 * 3600 * 1000 };
  saveJsonProp_("AUTH_SESSIONS", sessions);
  return token;
}
function requireSession_(token) {
  if (!token || typeof token !== "string") return null;
  var sessions = loadJsonProp_("AUTH_SESSIONS", {});
  var s = sessions[sha256Hex_(token)];
  if (!s || s.exp < Date.now()) return null;
  return s.name;
}

function listUsers_() {
  var auth = loadJsonProp_("AUTH_USERS", {});
  var users = readAll_().users.map(function (u) {
    return { name: u.name, hasPin: !!auth[u.name] };
  });
  return { ok: true, users: users };
}

function setPin_(data) {
  var name = String(data.name || "").trim();
  if (!validPin_(data.pin)) return { error: "invalid_pin" };
  return withLock_(function () {
    var exists = readAll_().users.some(function (u) { return u.name === name; });
    if (!exists) return { error: "user_not_found" };
    var auth = loadJsonProp_("AUTH_USERS", {});
    if (auth[name]) return { error: "pin_already_set" };
    var salt = Utilities.getUuid();
    auth[name] = { salt: salt, hash: hashPin_(salt, data.pin), fails: 0, lockUntil: 0 };
    saveJsonProp_("AUTH_USERS", auth);
    return { ok: true, name: name, token: createSession_(name) };
  });
}

function login_(data) {
  var name = String(data.name || "").trim();
  if (!validPin_(data.pin)) return { error: "invalid_pin" };
  return withLock_(function () {
    var auth = loadJsonProp_("AUTH_USERS", {});
    var rec = auth[name];
    if (!rec) return { error: "no_pin_set" };
    var now = Date.now();
    if (rec.lockUntil && rec.lockUntil > now) {
      return { error: "locked", retryAfterMinutes: Math.ceil((rec.lockUntil - now) / 60000) };
    }
    if (hashPin_(rec.salt, data.pin) !== rec.hash) {
      rec.fails = (rec.fails || 0) + 1;
      if (rec.fails >= MAX_LOGIN_FAILS) { rec.lockUntil = now + LOCKOUT_MS; rec.fails = 0; }
      auth[name] = rec;
      saveJsonProp_("AUTH_USERS", auth);
      return rec.lockUntil && rec.lockUntil > now
        ? { error: "locked", retryAfterMinutes: Math.ceil(LOCKOUT_MS / 60000) }
        : { error: "wrong_pin" };
    }
    rec.fails = 0; rec.lockUntil = 0; auth[name] = rec;
    saveJsonProp_("AUTH_USERS", auth);
    return { ok: true, name: name, token: createSession_(name) };
  });
}

function logout_(data) {
  if (data.token) {
    withLock_(function () {
      var sessions = loadJsonProp_("AUTH_SESSIONS", {});
      delete sessions[sha256Hex_(String(data.token))];
      saveJsonProp_("AUTH_SESSIONS", sessions);
    });
  }
  return { ok: true };
}

function changePin_(data) {
  var me = requireSession_(data.token);
  if (!me) return { error: "unauthorized" };
  if (!validPin_(data.currentPin) || !validPin_(data.newPin)) return { error: "invalid_pin" };
  return withLock_(function () {
    var auth = loadJsonProp_("AUTH_USERS", {});
    var rec = auth[me];
    if (!rec) return { error: "no_pin_set" };
    if (hashPin_(rec.salt, data.currentPin) !== rec.hash) return { error: "wrong_pin" };
    var salt = Utilities.getUuid();
    auth[me] = { salt: salt, hash: hashPin_(salt, data.newPin), fails: 0, lockUntil: 0 };
    saveJsonProp_("AUTH_USERS", auth);
    var sessions = loadJsonProp_("AUTH_SESSIONS", {});
    Object.keys(sessions).forEach(function (k) {
      if (sessions[k] && sessions[k].name === me) delete sessions[k];
    });
    saveJsonProp_("AUTH_SESSIONS", sessions);
    return { ok: true, name: me, token: createSession_(me) };
  });
}

function adminResetPin_(data) {
  var me = requireSession_(data.token);
  if (me !== ADMIN_NAME) return { error: "forbidden" };
  var target = String(data.name || "").trim();
  if (!target) return { error: "user_not_found" };
  return withLock_(function () {
    var exists = readAll_().users.some(function (u) { return u.name === target; });
    if (!exists) return { error: "user_not_found" };
    var auth = loadJsonProp_("AUTH_USERS", {});
    delete auth[target];
    saveJsonProp_("AUTH_USERS", auth);
    var sessions = loadJsonProp_("AUTH_SESSIONS", {});
    Object.keys(sessions).forEach(function (k) {
      if (sessions[k] && sessions[k].name === target) delete sessions[k];
    });
    saveJsonProp_("AUTH_SESSIONS", sessions);
    return { ok: true, name: target };
  });
}

// Admin helper: run from the Apps Script editor only (not exposed via
// doPost). Clears that user's PIN and sessions so they can set a new
// PIN on next login. Usage: resetUserPin("Exact Name")
function resetUserPin(name) {
  withLock_(function () {
    var auth = loadJsonProp_("AUTH_USERS", {});
    delete auth[name];
    saveJsonProp_("AUTH_USERS", auth);
    var sessions = loadJsonProp_("AUTH_SESSIONS", {});
    Object.keys(sessions).forEach(function (k) {
      if (sessions[k] && sessions[k].name === name) delete sessions[k];
    });
    saveJsonProp_("AUTH_SESSIONS", sessions);
  });
  return "PIN reset for " + name;
}

// =====================================================================
//  SHEET ACCESS
//  Expenses A:G (Date, Description, Amount, Payer, Beneficiary, ID,
//  Meta JSON). Users J:L (Name, Email, UPI). Writes never clear the
//  sheet except one-time legacy-blob materialization (below).
// =====================================================================
function sheet_() { return SpreadsheetApp.openById(SHEET_ID).getSheets()[0]; }

function normalizeUser_(u) {
  if (typeof u === "string") return { name: u, email: "", upi: "" };
  return { name: String(u.name || ""), email: String(u.email || ""), upi: String(u.upi || "") };
}

function readAll_() {
  var sheet = sheet_();
  var a1 = sheet.getRange("A1").getValue();
  if (typeof a1 === "string" && a1.trim().charAt(0) === "{") {
    try {
      var blob = JSON.parse(a1);
      return {
        legacy: true,
        users: dedupeUsers_((blob.users || []).map(normalizeUser_)),
        expenses: (blob.expenses || []).map(function (e) {
          return {
            date: e.date || "", desc: e.desc || "", amount: Number(e.amount),
            payer: e.payer || "", beneficiary: e.beneficiary || "", id: e.id,
            category: e.category || "Other", group: e.group || "General",
            type: e.type || "expense", ts: e.ts || ""
          };
        })
      };
    } catch (err) { /* fall through to row format */ }
  }

  var lastRow = sheet.getLastRow();
  var users = [], expenses = [];
  if (lastRow > 1) {
    var expData = sheet.getRange(2, 1, lastRow - 1, 7).getValues();
    for (var i = 0; i < expData.length; i++) {
      var row = expData[i];
      if (!row[5] && row[5] !== 0) continue;
      if (row[5] === "") continue;
      var meta = {};
      if (row[6]) { try { meta = JSON.parse(row[6]); } catch (e2) { meta = {}; } }
      expenses.push({
        date: row[0], desc: row[1], amount: Number(row[2]),
        payer: row[3], beneficiary: row[4], id: row[5],
        category: meta.category || "Other", group: meta.group || "General",
        type: meta.type || "expense", ts: meta.ts || "", _row: i + 2
      });
    }
    var userData = sheet.getRange(2, 10, lastRow - 1, 3).getValues();
    for (var j = 0; j < userData.length; j++) {
      if (userData[j][0]) {
        users.push({ name: String(userData[j][0]), email: String(userData[j][1] || ""), upi: String(userData[j][2] || "") });
      }
    }
  }
  return { legacy: false, users: dedupeUsers_(users), expenses: expenses };
}

function dedupeUsers_(users) {
  var seen = {}, out = [];
  users.forEach(function (u) {
    if (u.name && !seen[u.name]) { seen[u.name] = true; out.push(u); }
  });
  return out;
}

function expenseRow_(ex) {
  return [
    ex.date || new Date().toLocaleDateString(),
    ex.desc, ex.amount, ex.payer, ex.beneficiary, ex.id,
    JSON.stringify({ category: ex.category || "", group: ex.group || "", type: ex.type || "", ts: ex.ts || "" })
  ];
}

// One-time: turn legacy A1 JSON blob into rows so appends/edits work
// and nothing is lost. Only called inside a write lock.
function materializeLegacyIfNeeded_() {
  var data = readAll_();
  if (!data.legacy) return data;
  var sheet = sheet_();
  sheet.clear();
  sheet.getRange("A1:G1").setValues([["Date", "Description", "Amount", "Payer", "Beneficiary", "ID", "Meta"]]);
  sheet.getRange("J1:L1").setValues([["User Name", "User Email", "UPI ID"]]);
  if (data.expenses.length) {
    sheet.getRange(2, 1, data.expenses.length, 7).setValues(data.expenses.map(expenseRow_));
  }
  if (data.users.length) {
    sheet.getRange(2, 10, data.users.length, 3).setValues(
      data.users.map(function (u) { return [u.name, u.email || "", u.upi || ""]; }));
  }
  return readAll_();
}

function ensureHeaders_() {
  var sheet = sheet_();
  if (!sheet.getRange("A1").getValue()) {
    sheet.getRange("A1:G1").setValues([["Date", "Description", "Amount", "Payer", "Beneficiary", "ID", "Meta"]]);
  }
  if (!sheet.getRange("J1").getValue()) sheet.getRange("J1").setValue("User Name");
  if (!sheet.getRange("K1").getValue()) sheet.getRange("K1").setValue("User Email");
  if (!sheet.getRange("L1").getValue()) sheet.getRange("L1").setValue("UPI ID");
}

function publicExpense_(e) {
  return {
    date: e.date, desc: e.desc, amount: e.amount, payer: e.payer,
    beneficiary: e.beneficiary, id: e.id, category: e.category,
    group: e.group, type: e.type, ts: e.ts
  };
}

function getData_(data) {
  var me = requireSession_(data.token);
  if (!me) return { error: "unauthorized" };
  var all = readAll_();
  return {
    ok: true,
    me: me,
    // Names + UPI only; emails never leave the server.
    users: all.users.map(function (u) { return { name: u.name, upi: u.upi || null }; }),
    expenses: all.expenses
      .filter(function (e) { return e.payer === me || e.beneficiary === me; })
      .map(publicExpense_)
  };
}

function cleanStr_(v, max) { return String(v == null ? "" : v).slice(0, max); }

function validateRecord_(r, me, userNames) {
  if (!r || typeof r !== "object") return "invalid_record";
  if (r.payer !== me) return "payer_mismatch";
  if (!userNames[r.beneficiary]) return "unknown_beneficiary";
  if (!cleanStr_(r.desc, 200).trim()) return "invalid_desc";
  var amt = Number(r.amount);
  if (!isFinite(amt) || amt === 0 || Math.abs(amt) > 10000000) return "invalid_amount";
  if (!isFinite(Number(r.id))) return "invalid_id";
  return null;
}

function addExpense_(data) {
  var me = requireSession_(data.token);
  if (!me) return { error: "unauthorized" };
  var records = data.records;
  if (!Array.isArray(records) || !records.length || records.length > MAX_RECORDS_PER_ADD) {
    return { error: "invalid_records" };
  }
  return withLock_(function () {
    var all = materializeLegacyIfNeeded_();
    ensureHeaders_();
    var userNames = {};
    all.users.forEach(function (u) { userNames[u.name] = true; });
    for (var i = 0; i < records.length; i++) {
      var err = validateRecord_(records[i], me, userNames);
      if (err) return { error: err };
    }
    var existingIds = {};
    all.expenses.forEach(function (e) { existingIds[String(e.id)] = true; });
    var fresh = records.filter(function (r) { return !existingIds[String(r.id)]; })
      .map(function (r) {
        return {
          date: cleanStr_(r.date, 40), desc: cleanStr_(r.desc, 200),
          amount: Math.round(Number(r.amount) * 100) / 100,
          payer: me, beneficiary: r.beneficiary, id: Number(r.id),
          category: cleanStr_(r.category || "Other", 60),
          group: cleanStr_(r.group || "General", 80),
          type: r.type === "settlement" ? "settlement" : "expense",
          ts: cleanStr_(r.ts, 40)
        };
      });
    if (fresh.length) {
      var sheet = sheet_();
      var start = Math.max(sheet.getLastRow(), 1) + 1;
      sheet.getRange(start, 1, fresh.length, 7).setValues(fresh.map(expenseRow_));
      // Email only genuinely new expense IDs (settlements excluded).
      fresh.forEach(function (ex) {
        if (ex.type === "expense" && ex.payer !== ex.beneficiary) {
          try { sendReceiptEmail(ex, all.users); } catch (e) { /* non-fatal */ }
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
    var all = materializeLegacyIfNeeded_();
    var mine = all.expenses.filter(function (e) { return Math.floor(Number(e.id)) === stamp; });
    if (!mine.length) return { error: "not_found" };
    if (!mine.every(function (e) { return e.payer === me; })) return { error: "forbidden" };
    // Rewrite A:G without those rows (never deleteRows: that would
    // also delete user cells in J:L on the same rows).
    var remaining = all.expenses.filter(function (e) { return Math.floor(Number(e.id)) !== stamp; });
    var sheet = sheet_();
    var lastRow = Math.max(sheet.getLastRow(), 2);
    sheet.getRange(2, 1, lastRow - 1, 7).clearContent();
    if (remaining.length) {
      sheet.getRange(2, 1, remaining.length, 7).setValues(remaining.map(expenseRow_));
    }
    return { ok: true, deleted: mine.length };
  });
}

function editExpense_(data) {
  var me = requireSession_(data.token);
  if (!me) return { error: "unauthorized" };
  return withLock_(function () {
    var all = materializeLegacyIfNeeded_();
    var rec = null;
    all.expenses.forEach(function (e) { if (Number(e.id) === Number(data.id)) rec = e; });
    if (!rec) return { error: "not_found" };
    if (rec.payer !== me) return { error: "forbidden" };
    var userNames = {};
    all.users.forEach(function (u) { userNames[u.name] = true; });
    var beneficiary = data.beneficiary || rec.beneficiary;
    if (!userNames[beneficiary]) return { error: "unknown_beneficiary" };
    var amount = Number(data.amount);
    if (!isFinite(amount) || amount === 0 || Math.abs(amount) > 10000000) return { error: "invalid_amount" };
    var desc = cleanStr_(data.desc, 200).trim();
    if (!desc) return { error: "invalid_desc" };
    var updated = {
      date: rec.date, desc: desc, amount: Math.round(amount * 100) / 100,
      payer: me, beneficiary: beneficiary, id: rec.id,
      category: cleanStr_(data.category || rec.category, 60),
      group: rec.group, type: rec.type, ts: rec.ts
    };
    sheet_().getRange(rec._row, 1, 1, 7).setValues([expenseRow_(updated)]);
    return { ok: true };
  });
}

function addUser_(data) {
  var me = requireSession_(data.token);
  if (!me) return { error: "unauthorized" };
  var name = cleanStr_(data.name, 80).trim();
  var email = cleanStr_(data.email, 120).trim().toLowerCase();
  var upi = cleanStr_(data.upi, 80).trim();
  if (!name || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return { error: "invalid_user" };
  return withLock_(function () {
    var all = materializeLegacyIfNeeded_();
    ensureHeaders_();
    var emailOwner = null, existing = null;
    all.users.forEach(function (u) {
      if (u.email && u.email.toLowerCase() === email) emailOwner = u;
      if (u.name.toLowerCase() === name.toLowerCase()) existing = u;
    });
    if (emailOwner && emailOwner.name.toLowerCase() !== name.toLowerCase()) {
      return { error: "email_in_use" };
    }
    // Updating an existing person's email/UPI: only themselves.
    if (existing && existing.name !== me) return { error: "forbidden" };
    var sheet = sheet_();
    var lastRow = Math.max(sheet.getLastRow(), 1);
    var rows = lastRow > 1 ? sheet.getRange(2, 10, lastRow - 1, 3).getValues() : [];
    var targetRow = -1, firstEmpty = -1;
    for (var i = 0; i < rows.length; i++) {
      if (String(rows[i][0]).toLowerCase() === name.toLowerCase()) targetRow = i + 2;
      if (!rows[i][0] && firstEmpty === -1) firstEmpty = i + 2;
    }
    var rowNum = targetRow !== -1 ? targetRow : (firstEmpty !== -1 ? firstEmpty : lastRow + 1);
    var finalUpi = upi || (existing ? existing.upi : "");
    sheet.getRange(rowNum, 10, 1, 3).setValues([[existing ? existing.name : name, email, finalUpi]]);
    return { ok: true, created: !existing };
  });
}

function register_(data) {
  var name = cleanStr_(data.name, 80).trim();
  var email = cleanStr_(data.email, 120).trim().toLowerCase();
  var upi = cleanStr_(data.upi, 80).trim();
  if (!name || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return { error: "invalid_user" };
  if (!validPin_(data.pin)) return { error: "invalid_pin" };
  return withLock_(function () {
    var all = materializeLegacyIfNeeded_(); ensureHeaders_();
    var dup=false;
    all.users.forEach(function(u){ if(u.name.toLowerCase()===name.toLowerCase() || (u.email && u.email.toLowerCase()===email)) dup=true; });
    if (dup) return { error: "already_registered" };
    var sheet=sheet_(); var lastRow=Math.max(sheet.getLastRow(),1);
    var rows=lastRow>1?sheet.getRange(2,10,lastRow-1,3).getValues():[];
    var rowNum=lastRow+1;
    for(var i=0;i<rows.length;i++){ if(!rows[i][0]){rowNum=i+2;break;} }
    sheet.getRange(rowNum,10,1,3).setValues([[name,email,upi]]);
    var auth=loadJsonProp_("AUTH_USERS",{}); var salt=Utilities.getUuid();
    auth[name]={salt:salt,hash:hashPin_(salt,data.pin),fails:0,lockUntil:0};
    saveJsonProp_("AUTH_USERS",auth);
    return { ok:true, name:name, token:createSession_(name) };
  });
}

function jsonOut(o) {
  return ContentService.createTextOutput(JSON.stringify(o)).setMimeType(ContentService.MimeType.JSON);
}

// =====================================================================
//  EMAIL helper (unchanged behaviour, link -> index3.html)
// =====================================================================
function sendReceiptEmail(expense, users) {
  var debtor = users.find(function (u) {
    var name = (typeof u === 'object') ? u.name : u;
    return name === expense.beneficiary;
  });

  if (debtor && typeof debtor === 'object' && debtor.email && debtor.email.indexOf("@") !== -1) {
    var amount = Number(expense.amount);
    var isCredit = amount < 0;
    var displayAmount = Math.abs(amount);

    var subject = isCredit
      ? "SPLITWISER: Credit/Refund from " + expense.payer + " (₹" + displayAmount + ")"
      : "SPLITWISER: You owe " + expense.payer + " ₹" + displayAmount;

    var actionText = isCredit
      ? expense.payer + " just logged a credit/refund for you."
      : expense.payer + " just added a new expense.";

    var body =
      "Hi " + debtor.name + ",\n\n" +
      actionText + "\n\n" +
      "📝 Item: " + expense.desc + "\n" +
      "💸 Amount: ₹" + displayAmount + "\n" +
      "📅 Date: " + (expense.date || "Today") + "\n\n" +
      "Please check the app to view details:\n" +
      "https://somikds3-glitch.github.io/Splitwiser-Database/index3.html";

    MailApp.sendEmail({ to: debtor.email, subject: subject, body: body });
  }
}

// --- Run this once to let Google grant email permission ---
function testEmailAuth() {
  MailApp.sendEmail(Session.getActiveUser().getEmail(), "Splitwiser Email Test", "If you got this, emails are unlocked!");
}
