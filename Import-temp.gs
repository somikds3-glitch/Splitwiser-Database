// =====================================================================
//  ONE-TIME IMPORT: Google Sheet -> Supabase
//  Run importSheetToSupabase() once from the Apps Script editor AFTER
//  schema.sql has run and Script Properties SUPABASE_URL /
//  SUPABASE_SERVICE_KEY are set (same project as Code-supabase.gs,
//  so existing PIN hashes in AUTH_USERS are carried over and nobody
//  has to reset their PIN).
//
//  Idempotent guard: refuses to run if Supabase already has users or
//  expenses, unless you first set Script Property
//  IMPORT_FORCE = "yes" (then it upserts by primary key).
//  The Sheet is only read, never modified.
// =====================================================================

var IMPORT_SHEET_ID = "11VkdqLLOMBkdY92dL07zcTLqIhO6CEC9JgcND_ar3Rg";

function importSheetToSupabase() {
  var props = PropertiesService.getScriptProperties();
  var force = props.getProperty("IMPORT_FORCE") === "yes";

  var existingUsers = sbSelect_("users", "select=name");
  var existingExpenses = sbSelect_("expenses", "select=id");
  if ((existingUsers.length || existingExpenses.length) && !force) {
    throw new Error(
      "Supabase already has " + existingUsers.length + " users / " +
      existingExpenses.length + " expenses. Aborting (idempotent guard). " +
      "Set Script Property IMPORT_FORCE=yes to upsert anyway.");
  }

  var sheet = SpreadsheetApp.openById(IMPORT_SHEET_ID).getSheets()[0];
  var lastRow = sheet.getLastRow();
  var auth = {};
  try { auth = JSON.parse(props.getProperty("AUTH_USERS") || "{}"); } catch (e) { auth = {}; }

  var users = [], seen = {};
  if (lastRow > 1) {
    var userData = sheet.getRange(2, 10, lastRow - 1, 3).getValues();
    userData.forEach(function (r) {
      var name = String(r[0] || "").trim();
      if (!name || seen[name]) return;
      seen[name] = true;
      var a = auth[name] || {};
      users.push({
        name: name,
        email: String(r[1] || "").trim().toLowerCase(),
        upi: String(r[2] || ""),
        pin_salt: a.salt || null,
        pin_hash: a.hash || null,
        fails: 0, lock_until: 0
      });
    });
  }

  var expenses = [];
  if (lastRow > 1) {
    var expData = sheet.getRange(2, 1, lastRow - 1, 7).getValues();
    expData.forEach(function (row) {
      if (row[5] === "" || row[5] == null) return;
      var meta = {};
      if (row[6]) { try { meta = JSON.parse(row[6]); } catch (e) { meta = {}; } }
      expenses.push({
        id: Number(row[5]),
        date: String(row[0] || ""),
        description: String(row[1] || ""),
        amount: Number(row[2]),
        payer: String(row[3] || ""),
        beneficiary: String(row[4] || ""),
        category: meta.category || "Other",
        grp: meta.group || "General",
        type: meta.type || "expense",
        ts: String(meta.ts || "")
      });
    });
  }

  // Expenses reference users(name): ensure every payer/beneficiary exists.
  expenses.forEach(function (e) {
    [e.payer, e.beneficiary].forEach(function (n) {
      if (n && !seen[n]) {
        seen[n] = true;
        users.push({ name: n, email: n.toLowerCase().replace(/[^a-z0-9]+/g, ".") + "@import.local",
                     upi: "", pin_salt: null, pin_hash: null, fails: 0, lock_until: 0 });
      }
    });
  });

  var upsertHeaders = { Prefer: "resolution=merge-duplicates,return=representation" };
  if (users.length) sb_("post", "users", users, upsertHeaders);
  // Insert expenses in batches of 200.
  for (var i = 0; i < expenses.length; i += 200) {
    sb_("post", "expenses", expenses.slice(i, i + 200), upsertHeaders);
  }

  var afterUsers = sbSelect_("users", "select=name");
  var afterExpenses = sbSelect_("expenses", "select=id");
  var report = {
    sheetUsers: users.length, supabaseUsers: afterUsers.length,
    sheetExpenses: expenses.length, supabaseExpenses: afterExpenses.length,
    pinsCarriedOver: users.filter(function (u) { return !!u.pin_hash; }).length
  };
  Logger.log(JSON.stringify(report));
  if (afterUsers.length < users.length || afterExpenses.length < expenses.length) {
    throw new Error("Count mismatch after import: " + JSON.stringify(report));
  }
  return report;
}
