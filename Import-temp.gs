// =====================================================================
//  ONE-TIME IMPORT: Google Sheet -> Supabase (fully self-contained)
//  Paste into the SAME Apps Script project as Code.gs (so Script
//  Properties AUTH_USERS / SUPABASE_* are visible), then run
//  imp_importSheetToSupabase() once from the editor.
//
//  Prerequisites: schema.sql already run in Supabase, and Script
//  Properties SUPABASE_URL + SUPABASE_SERVICE_KEY set. Existing PIN
//  hashes in AUTH_USERS are carried over — nobody resets their PIN.
//
//  Source layout (actual Sheet): Sheet1 = first sheet.
//    Expenses A:G = Date, Description, Amount, Payer, Beneficiary,
//                   ID, Meta (JSON: category/group/type/ts)
//    Users    J:L = Name, Email, UPI
//  The Sheet is only read, never modified.
//
//  Idempotent guard: refuses to run if Supabase already has users or
//  expenses, unless Script Property IMPORT_FORCE = "yes" (then it
//  upserts by primary key). All helpers are imp_-prefixed so this
//  file can coexist with Code-supabase.gs without collisions.
// =====================================================================

var IMP_SHEET_ID = "11VkdqLLOMBkdY92dL07zcTLqIhO6CEC9JgcND_ar3Rg";

// ---------------- Supabase REST helpers (self-contained) ----------------

function imp_sbConfig_() {
  var p = PropertiesService.getScriptProperties();
  var url = p.getProperty("SUPABASE_URL");
  var key = p.getProperty("SUPABASE_SERVICE_KEY");
  if (!url || !key) {
    throw new Error("Missing SUPABASE_URL / SUPABASE_SERVICE_KEY Script Properties");
  }
  return { url: String(url).replace(/\/+$/, ""), key: key };
}

function imp_sb_(method, path, body, extraHeaders) {
  var cfg = imp_sbConfig_();
  var headers = {
    apikey: cfg.key,
    Authorization: "Bearer " + cfg.key,
    "Content-Type": "application/json"
  };
  if (extraHeaders) {
    for (var k in extraHeaders) headers[k] = extraHeaders[k];
  }
  var opts = {
    method: method,
    headers: headers,
    muteHttpExceptions: true
  };
  if (body != null) opts.payload = JSON.stringify(body);
  var res = UrlFetchApp.fetch(cfg.url + "/rest/v1/" + path, opts);
  var code = res.getResponseCode();
  var text = res.getContentText();
  if (code < 200 || code >= 300) {
    throw new Error("Supabase " + method.toUpperCase() + " " + path +
                    " -> HTTP " + code + ": " + text.slice(0, 500));
  }
  if (!text) return null;
  try { return JSON.parse(text); } catch (e) { return text; }
}

function imp_sbSelect_(table, query) {
  return imp_sb_("get", table + "?" + query, null) || [];
}

// Batched upsert (merge on primary key), 200 rows per request.
function imp_sbUpsert_(table, rows) {
  var headers = { Prefer: "resolution=merge-duplicates,return=minimal" };
  var done = 0;
  for (var i = 0; i < rows.length; i += 200) {
    var batch = rows.slice(i, i + 200);
    imp_sb_("post", table, batch, headers);
    done += batch.length;
    Logger.log("imp: upserted " + table + " " + done + "/" + rows.length);
  }
  return done;
}

// Exact row count via PostgREST count header (no 1000-row select cap).
function imp_sbCount_(table) {
  var cfg = imp_sbConfig_();
  var res = UrlFetchApp.fetch(cfg.url + "/rest/v1/" + table + "?select=*&limit=1", {
    method: "get",
    headers: {
      apikey: cfg.key,
      Authorization: "Bearer " + cfg.key,
      Prefer: "count=exact"
    },
    muteHttpExceptions: true
  });
  var code = res.getResponseCode();
  if (code < 200 || code >= 300) {
    throw new Error("Supabase count " + table + " -> HTTP " + code +
                    ": " + res.getContentText().slice(0, 500));
  }
  var range = res.getHeaders()["Content-Range"] || "";
  var total = Number(String(range).split("/")[1]);
  if (isNaN(total)) throw new Error("No Content-Range count for " + table);
  return total;
}

// ---------------- Import ----------------

function imp_importSheetToSupabase() {
  var props = PropertiesService.getScriptProperties();
  var force = props.getProperty("IMPORT_FORCE") === "yes";

  var beforeUsers = imp_sbCount_("users");
  var beforeExpenses = imp_sbCount_("expenses");
  Logger.log("imp: Supabase before import: " + beforeUsers + " users, " +
             beforeExpenses + " expenses (IMPORT_FORCE=" + force + ")");
  if ((beforeUsers > 0 || beforeExpenses > 0) && !force) {
    throw new Error(
      "Supabase already has " + beforeUsers + " users / " + beforeExpenses +
      " expenses. Aborting (idempotent guard). " +
      "Set Script Property IMPORT_FORCE=yes to upsert anyway.");
  }

  var sheet = SpreadsheetApp.openById(IMP_SHEET_ID).getSheets()[0]; // Sheet1
  var lastRow = sheet.getLastRow();

  // PIN hashes from the live backend, if present: {name:{salt,hash,...}}
  var auth = {};
  try { auth = JSON.parse(props.getProperty("AUTH_USERS") || "{}"); }
  catch (e) { auth = {}; }

  // ---- Users J:L (Name, Email, UPI), deduped by name and by email ----
  var users = [], seenName = {}, seenEmail = {};
  if (lastRow > 1) {
    var userData = sheet.getRange(2, 10, lastRow - 1, 3).getValues(); // J:L
    userData.forEach(function (r) {
      var name = String(r[0] || "").trim();
      if (!name || seenName[name]) return;
      var email = String(r[1] || "").trim().toLowerCase();
      if (!email || seenEmail[email]) {
        email = imp_placeholderEmail_(name, seenEmail);
      }
      seenName[name] = true;
      seenEmail[email] = true;
      var a = auth[name] || {};
      users.push({
        name: name,
        email: email,
        upi: String(r[2] || ""),
        pin_salt: a.salt || null,
        pin_hash: a.hash || null,
        fails: 0,
        lock_until: 0
      });
    });
  }

  // ---- Expenses A:G (Date,Description,Amount,Payer,Beneficiary,ID,Meta) ----
  var expenses = [], seenId = {}, skipped = 0;
  if (lastRow > 1) {
    var expData = sheet.getRange(2, 1, lastRow - 1, 7).getValues(); // A:G
    expData.forEach(function (row) {
      if (row[5] === "" || row[5] == null) { skipped++; return; }
      var id = Number(row[5]);
      var amount = Number(row[2]);
      var payer = String(row[3] || "").trim();
      var beneficiary = String(row[4] || "").trim();
      if (isNaN(id) || isNaN(amount) || !payer || !beneficiary || seenId[id]) {
        skipped++;
        return;
      }
      seenId[id] = true;
      var meta = {};
      if (row[6]) { try { meta = JSON.parse(row[6]); } catch (e) { meta = {}; } }
      expenses.push({
        id: id,
        date: imp_dateStr_(row[0]),
        description: String(row[1] || ""),
        amount: amount,
        payer: payer,
        beneficiary: beneficiary,
        category: meta.category || "Other",
        grp: meta.group || "General",
        type: meta.type || "expense",
        ts: String(meta.ts || "")
      });
    });
  }

  // ---- Placeholder users so expenses FK (payer/beneficiary) holds ----
  var placeholders = 0;
  expenses.forEach(function (e) {
    [e.payer, e.beneficiary].forEach(function (n) {
      if (n && !seenName[n]) {
        seenName[n] = true;
        var email = imp_placeholderEmail_(n, seenEmail);
        seenEmail[email] = true;
        var a = auth[n] || {};
        users.push({
          name: n, email: email, upi: "",
          pin_salt: a.salt || null, pin_hash: a.hash || null,
          fails: 0, lock_until: 0
        });
        placeholders++;
      }
    });
  });

  var pins = users.filter(function (u) { return !!u.pin_hash; }).length;
  Logger.log("imp: sheet read: " + users.length + " users (" + placeholders +
             " placeholders, " + pins + " PIN hashes carried), " +
             expenses.length + " expenses, " + skipped + " rows skipped");

  // Users first (FK target), then expenses, both batched upserts.
  imp_sbUpsert_("users", users);
  imp_sbUpsert_("expenses", expenses);

  // ---- Count verification ----
  var afterUsers = imp_sbCount_("users");
  var afterExpenses = imp_sbCount_("expenses");
  var report = {
    sheetUsers: users.length,
    supabaseUsers: afterUsers,
    sheetExpenses: expenses.length,
    supabaseExpenses: afterExpenses,
    placeholders: placeholders,
    pinsCarriedOver: pins,
    skippedRows: skipped
  };
  Logger.log("imp: import report " + JSON.stringify(report));
  if (afterUsers < users.length || afterExpenses < expenses.length) {
    throw new Error("Count mismatch after import: " + JSON.stringify(report));
  }
  Logger.log("imp: OK — counts verified.");
  return report;
}

function imp_placeholderEmail_(name, seenEmail) {
  var base = name.toLowerCase().replace(/[^a-z0-9]+/g, ".").replace(/^\.+|\.+$/g, "") || "user";
  var email = base + "@import.local";
  var n = 2;
  while (seenEmail[email]) { email = base + n + "@import.local"; n++; }
  return email;
}

function imp_dateStr_(v) {
  if (v instanceof Date) {
    return Utilities.formatDate(v, Session.getScriptTimeZone(), "yyyy-MM-dd");
  }
  return String(v || "");
}
