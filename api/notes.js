// ACE facilitator notes.
//
// GET  /api/notes -> every note the signed-in person may read:  { me, notes:[...] }
// POST /api/notes -> { op:"add",    group, company, text }
//                    { op:"edit",   id, text }
//                    { op:"delete", id }
//
// Who may do what (checked HERE, not only in the page):
//   - admins (the same passwords as api/data.js): read everything, add on any group, edit
//     their own notes, delete any note.
//   - facilitators (FACILITATORS below, one password each): read everything, add notes only
//     on the groups listed for them, edit/delete only their own notes.
//   - the shared view-only password: read only.
//   - a note can be marked vis:"company" (a message). Companies never read the staff list; they
//     can only ask for the messages addressed to them, by sending their own sign-in hash in the
//     x-ace-co header (messages carry the hashes of that company's sign-ins). Nothing else is exposed.
//
// Sign-in is the person's password, sent in header x-ace-user and checked against hashes,
// the same way api/data.js checks admins. Authors are named from the hash list, never
// from anything the browser sends.
//
// Storage: Vercel Blob, ONE FILE PER AUTHOR (so two people saving at the same moment can
// never overwrite each other). Admin deletions of someone else's note are written as a
// "deleted" list in the admin's own file. The file names are derived with a secret (set the
// NOTES_SECRET environment variable in Vercel; without it the store id is used) so the notes
// can't be found by guessing the web address of the Blob store.

const crypto = require("crypto");

const ADMIN_HASHES = [
  "c5bbed28d6406d0efba843a1765910f781da12c52a53d021af0701dc44c7fa89",
  "ce0b8f1c30cba7cc7550b611759f263d5554fb648a9660822d75e60ea55d737a",
  "2f6296a7ea7e3b53ce09b489573aa3507d3ad1e4697ef216e302d3c23be5a195",
  "77153b369c20273a9f7c02d09cd2cc17149c5d8303c1f3343d69d2497739d111",
];
// Whose password each admin hash is, so a note always carries the real person's name.
const ADMIN_NAMES = { admin1: "Finn Wallingford", admin2: "Ian Hanemann", admin3: "Vince Torchia" };
const VIEWER_HASHES = ["0d10d6dff671fb0cdb94cdf1b6deec74fe3b214da1712853b131470dd9235875"];
// Added by "Add Facilitator.command" (add_facilitator.py): [{name, h, groups:[...]}]
const FACILITATORS = [/*FAC*/
  {"name":"Barrett Chow","h":"5da0193ac0e3d54c5e7d28403dcf529a72e0c12bb8ddff0f9ebf7fa8815f30a6","groups":["Base","Perseverance","Premier","Prime"]},
  {"name":"Chris Psenick","h":"27867454bf3b8ceeee9d55caa4826a3fe96cba2f99c29653cd634c9becbd956c","groups":["Accelerate","Executive","Mow-tivators","Prime","Tortolita"]},
  {"name":"Finn Wallingford","h":"01d1de1681eb75725d5f70fa55f26417e5953943c7ecb3fb6bc270b976d0205c","groups":["*"]},
  {"name":"Ian Hanemann","h":"2f6296a7ea7e3b53ce09b489573aa3507d3ad1e4697ef216e302d3c23be5a195","groups":["*"]},
  {"name":"Jason New","h":"2f54886d0e0e028e2145ef20a19f222a62e26255d3c7f798b48cc741e09fe182","groups":["Elevate","Executive","Fusion","Ventures"]},
  {"name":"Jennifer Murray","h":"393320a806b70583fe54c45e428859ba22de0da829a4847a0012fe41e134d1ca","groups":["Elevate"]},
  {"name":"Jim Cali","h":"44310f2004a3e9a7e9cb06e63cb286633829359f039a7f62411b5caea2c75372","groups":["Collective","Excel","Premier","TBDs"]},
  {"name":"Kevin Keim","h":"2f4d26b81e95e18d0c207df1ebc909ea2a43aec4b524ab88ac9cc3a21505fa2c","groups":["Accelerate","Collective","Perseverance"]},
  {"name":"Logan Rofe","h":"3fff84811f241b68ab75d6a4ef5abe7db0474b990cd8de8edf13932efcf71f94","groups":[]},
  {"name":"Michael Bosco","h":"39b681d4e2a7bdc84d3e0dba97547cedbcb308aa74e40c6b21711cd862e12c07","groups":["Base","MaVentura","PACE 48"]},
  {"name":"Paul Myers","h":"0a4809843e0c5c9274bc087f07f01e9521c8a0d623576a72c7c157def00924f9","groups":["Mow-tivators"]},
  {"name":"Steve Allie","h":"2f4d26b81e95e18d0c207df1ebc909ea2a43aec4b524ab88ac9cc3a21505fa2c","groups":[]},
  {"name":"Tracy Wallingford","h":"e5236303ab6d2bc7784123a0a337fdb6bf5951460171dfb299f40b78a37213a9","groups":["Fusion"]},
  {"name":"Vince Torchia","h":"4d978ede853477974cb9240f6d86053ff25bde44f95235b1547d4bc3d59c7132","groups":["*"]}
];
// Facilitators who were removed: they can't sign in, but their notes stay visible. ["Name", ...]
const RETIRED = [/*RET*/];

const MAX_TEXT = 4000;
const MAX_NOTES_PER_AUTHOR = 3000;
const MAX_BODY = 60000;

function sha(pw) {
  return crypto.createHash("sha256").update("ace-admin|" + String(pw || "").trim(), "utf8").digest("hex");
}
function slug(s) { return String(s || "").toLowerCase().replace(/[^a-z0-9]+/g, ""); }

// -> {id, name, role:"admin"|"fac"|"viewer", groups} or null
// Facilitator username = first.last of their name ("Kevin Keim" -> kevin.keim); two people may share a code.
const USER_ALIASES = { "chris.psencik": "chris.psenick" };
function facUser(n) { return String(n || "").toLowerCase().replace(/[^a-z ]/g, "").trim().split(/\s+/).join("."); }
function identify(pw, uname) {
  pw = String(pw || "").trim();
  if (!pw) return null;
  const h = sha(pw);
  const ai = ADMIN_HASHES.indexOf(h);
  if (ai !== -1) return { id: "admin" + ai, name: ADMIN_NAMES["admin" + ai] || "ACE admin", role: "admin", groups: null };
  const fm = FACILITATORS.filter((x) => x.h === h);
  let u = String(uname || "").toLowerCase().replace(/\s+/g, ""); u = USER_ALIASES[u] || u;
  const f = fm.find((x) => facUser(x.name) === u); // the username must match the person, always
  if (f) return { id: "fac-" + slug(f.name), name: f.name, role: "fac", groups: f.groups || [] };
  if (VIEWER_HASHES.indexOf(h) !== -1) return { id: "viewer", name: "Viewer", role: "viewer", groups: [] };
  return null;
}
function authorIds() {
  return ADMIN_HASHES.map((_, i) => "admin" + i).concat(FACILITATORS.map((f) => "fac-" + slug(f.name))).concat(RETIRED.map((n) => "fac-" + slug(n)).filter((id, i, a) => a.indexOf(id) === i && !FACILITATORS.some((f) => "fac-" + slug(f.name) === id)));
}
function canComment(who, group) {
  if (who.role === "admin") return true;
  if (who.role !== "fac") return false;
  if (who.groups.indexOf("*") !== -1) return true; // an all-groups facilitator
  const g = slug(group);
  return who.groups.some((x) => slug(x) === g);
}
function cleanText(t) { return String(t == null ? "" : t).replace(/\r\n?/g, "\n").trim().slice(0, MAX_TEXT); }

// ── the notes logic, independent of where files are kept ─────────────────────────────────
// store = { read(authorId) -> {notes:[], deleted:[]} , write(authorId, obj) }
async function listNotes(store, who) {
  const all = [];
  const gone = new Set();
  for (const id of authorIds()) {
    const f = (await store.read(id)) || {};
    (f.deleted || []).forEach((d) => gone.add(d));
    (f.notes || []).forEach((n) => all.push(n));
  }
  const notes = all.filter((n) => !gone.has(n.id));
  notes.sort((a, b) => String(b.at).localeCompare(String(a.at)));
  return notes.map((n) => Object.assign({}, n, { cohs: undefined }, ADMIN_NAMES[n.by] ? { author: ADMIN_NAMES[n.by] } : {}, {
    mine: n.by === who.id,
    canEdit: n.by === who.id && who.role !== "viewer",
    canDelete: who.role === "admin" || (n.by === who.id && who.role !== "viewer"),
  }));
}

// What a company may read: only the messages marked for it (matched by its own sign-in hash).
async function listCompanyMessages(store, coHash) {
  const h = String(coHash || "").toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(h)) return [];
  const all = [];
  const gone = new Set();
  for (const id of authorIds()) {
    const f = (await store.read(id)) || {};
    (f.deleted || []).forEach((d) => gone.add(d));
    (f.notes || []).forEach((n) => all.push(n));
  }
  return all
    .filter((n) => n.vis === "company" && !gone.has(n.id) && Array.isArray(n.cohs) && n.cohs.indexOf(h) !== -1)
    .sort((a, b) => String(b.at).localeCompare(String(a.at)))
    .map((n) => ({ id: n.id, author: ADMIN_NAMES[n.by] || n.author, text: n.text, at: n.at, edited: n.edited || null }));
}

async function applyOp(store, who, body, now) {
  if (who.role === "viewer") return { code: 403, error: "this sign-in can read notes but not change them" };
  const op = body && body.op;
  const mine = (await store.read(who.id)) || {};
  mine.notes = mine.notes || [];
  mine.deleted = mine.deleted || [];

  if (op === "add") {
    const group = String(body.group || "").trim(), company = String(body.company || "").trim(), text = cleanText(body.text);
    if (!group || !company) return { code: 400, error: "group and company are required" };
    if (!text) return { code: 400, error: "the note is empty" };
    if (!canComment(who, group)) return { code: 403, error: "you can only add notes on your own groups" };
    if (mine.notes.length >= MAX_NOTES_PER_AUTHOR) return { code: 400, error: "too many notes" };
    let vis = "", cohs = [];
    if (body.vis === "company") {
      cohs = (Array.isArray(body.cohs) ? body.cohs : []).map((x) => String(x || "").toLowerCase()).filter((x) => /^[0-9a-f]{64}$/.test(x)).slice(0, 12);
      if (company === "*" || !cohs.length) return { code: 400, error: "a message to a company needs one company and its sign-in" };
      vis = "company";
    }
    const note = {
      id: now.toString(36) + "-" + crypto.randomBytes(5).toString("hex"),
      group, company: company.slice(0, 200), text, by: who.id, author: who.name,
      at: new Date(now).toISOString(),
    };
    const ref = String(body.ref || "").trim().slice(0, 200);   // a comment on a flag / tracker card, not a note
    if (ref) note.ref = ref;
    if (vis) { note.vis = vis; note.cohs = cohs; }
    mine.notes.push(note);
    await store.write(who.id, mine);
    return { code: 200, note: Object.assign({}, note, { mine: true, canEdit: true, canDelete: true }) };
  }

  const id = String(body.id || "");
  if (!id) return { code: 400, error: "note id is required" };

  if (op === "edit") {
    const text = cleanText(body.text);
    if (!text) return { code: 400, error: "the note is empty" };
    const n = mine.notes.find((x) => x.id === id);
    if (!n) return { code: 403, error: "you can only edit your own notes" };
    if (!canComment(who, n.group)) return { code: 403, error: "you can only add notes on your own groups" };
    n.text = text;
    n.edited = new Date(now).toISOString();
    await store.write(who.id, mine);
    return { code: 200, note: Object.assign({}, n, { mine: true, canEdit: true, canDelete: true }) };
  }

  if (op === "delete") {
    const idx = mine.notes.findIndex((x) => x.id === id);
    if (idx !== -1) {                       // my own note: remove it
      mine.notes.splice(idx, 1);
      await store.write(who.id, mine);
      return { code: 200, ok: true };
    }
    if (who.role !== "admin") return { code: 403, error: "you can only delete your own notes" };
    // An admin removing someone else's note: only if it exists.
    const exists = (await listNotes(store, who)).some((n) => n.id === id);
    if (!exists) return { code: 404, error: "note not found" };
    if (mine.deleted.indexOf(id) === -1) mine.deleted.push(id);
    await store.write(who.id, mine);
    return { code: 200, ok: true };
  }
  return { code: 400, error: "unknown operation" };
}


// ── Usage analytics (who used what) ───────────────────────────────────────────────────────
// Every signed-in staff / facilitator / viewer browser reports small events ("opened the Owner Economics tab").
// Counts only: sign-in name, action, tab / group / company name, time. Never financial numbers or passwords.
// Stored ONE FILE PER PERSON (like notes), as per-day counters, so two people never overwrite each other.
// Only these sign-ins may READ the summary (checked here, not in the page): Finn's and Ian's admin and facilitator logins.
const ANALYTICS_IDS = ["admin1", "admin2", "fac-finnwallingford", "fac-ianhanemann"];
const AN_ACTIONS = ["signin", "tab", "group", "company", "download", "export", "error"];
const AN_KEEP_DAYS = 400;
function anClean(x, n) { return String(x == null ? "" : x).replace(/[\u0000-\u001f]/g, " ").trim().slice(0, n || 60); }
function anBump(o, k) { if (!k) return; if (!(k in o) && Object.keys(o).length >= 400) return; o[k] = (o[k] || 0) + 1; }
async function anTrack(store, who, events, now) {
  const list = (Array.isArray(events) ? events : []).slice(0, 40);
  if (!list.length) return { code: 200, ok: true, n: 0 };
  const f = (await store.read("an|" + who.id)) || {};
  f.name = who.name; f.role = who.role;
  f.days = f.days || {}; f.recent = f.recent || [];
  const iso = new Date(now).toISOString(), day = iso.slice(0, 10);
  const b = (f.days[day] = f.days[day] || { n: 0, a: {}, t: {}, g: {}, c: {}, e: 0 });
  b.cv = b.cv || {};
  let n = 0;
  for (const ev of list) {
    const a = anClean(ev && ev.a, 20);
    if (AN_ACTIONS.indexOf(a) === -1) continue;
    const d = anClean(ev.d, 80), g = anClean(ev.g, 80), c = anClean(ev.c, 120);
    b.n++; n++; anBump(b.a, a);
    if (a === "tab") anBump(b.t, d);
    if (a === "group") anBump(b.g, d);
    if (a === "company") { anBump(b.c, d); if (g) anBump(b.g, g); anBump(b.cv, g + "|" + d); }
    if (a === "error") b.e++;
    f.recent.push({ at: iso, a, d, g, c });
  }
  if (!n) return { code: 200, ok: true, n: 0 };
  f.last = iso;
  { const rc = new Date(Date.now() - 7 * 864e5).toISOString(); f.recent = f.recent.filter((r) => r && String(r.at) >= rc).slice(-80); }
  const cut = new Date(now - AN_KEEP_DAYS * 864e5).toISOString().slice(0, 10);
  Object.keys(f.days).forEach((k) => { if (k < cut) delete f.days[k]; });
  await store.write("an|" + who.id, f);
  return { code: 200, ok: true, n };
}

// ── Company sign-ins and 404 hits (no staff password involved) ─────────────────────────────
// A company's own browser reports "signed in" / "opened <tab>" with its sign-in hash in x-ace-co; the 404 page
// reports a broken link. Nobody can read these back except Finn and Ian (the summary above). All of it lives in one
// small file with hard caps, so a stranger posting junk can't grow it without limit.
const AN_PATH_MAX = 100, AN_SHARDS = 64, AN_SHARD_CAP = 12;   // up to 64 x 12 = 768 company names
function coShard(name) { let h = 0; for (let i = 0; i < name.length; i++) h = (h * 31 + name.charCodeAt(i)) >>> 0; return h % AN_SHARDS; }
// Each company has its OWN file (so two companies signing in at the same moment can never overwrite each other), plus a
// small name directory split into 64 pieces so the summary can find them all. A name missing from the directory
// (a rare simultaneous write) is put back the next time that company reports.
async function anPublic(store, op, body, coHash, now) {
  const iso = new Date(now).toISOString(), day = iso.slice(0, 10);
  const cut = new Date(now - AN_KEEP_DAYS * 864e5).toISOString().slice(0, 10);
  if (op === "hit404") {
    const f = (await store.read("an|public")) || {};
    f.p404 = f.p404 || { days: {}, pd: {} }; f.p404.pd = f.p404.pd || {};
    const p = anClean(String(body && body.path || "/").split(/[?#]/)[0], 80) || "/";
    f.p404.days[day] = (f.p404.days[day] || 0) + 1;
    const pdd = (f.p404.pd[day] = f.p404.pd[day] || {});
    if (pdd[p] || Object.keys(pdd).length < AN_PATH_MAX) pdd[p] = (pdd[p] || 0) + 1;
    f.p404.last = iso;
    Object.keys(f.p404.days).forEach((k) => { if (k < cut) delete f.p404.days[k]; });
    Object.keys(f.p404.pd).forEach((k) => { if (k < cut) delete f.p404.pd[k]; });
    await store.write("an|public", f);
    return { code: 200, ok: true };
  }
  if (!/^[0-9a-f]{64}$/i.test(String(coHash || ""))) return { code: 401, error: "not a company sign-in" };
  const name = anClean(body && body.co, 120);
  if (!name) return { code: 400, error: "no company" };
  const dirKey = "andir|" + coShard(name);
  const dir = (await store.read(dirKey)) || { names: [] };
  const known = dir.names.indexOf(name) !== -1;
  if (!known && dir.names.length >= AN_SHARD_CAP) return { code: 200, ok: true, n: 0 };
  const c = (await store.read("anco|" + name)) || { days: {} };
  c.days = c.days || {};
  c.g = anClean(body && body.g, 80) || c.g || "";
  const b = (c.days[day] = c.days[day] || { s: 0, n: 0, t: {} });
  let n = 0;
  for (const ev of (Array.isArray(body && body.events) ? body.events : []).slice(0, 40)) {
    const a = anClean(ev && ev.a, 20);
    if (a === "signin") { b.s++; b.n++; n++; c.lastIn = iso; }
    else if (a === "tab") { b.n++; n++; anBump(b.t, anClean(ev.d, 80)); }
  }
  if (!n) return { code: 200, ok: true, n: 0 };
  c.last = iso;
  Object.keys(c.days).forEach((k) => { if (k < cut) delete c.days[k]; });
  await store.write("anco|" + name, c);
  if (!known) { dir.names.push(name); await store.write(dirKey, dir); }
  return { code: 200, ok: true, n };
}
// Everything company-related and 404-related, gathered from the per-company files (plus the older single file, if it holds anything).
async function anLoadPub(store) {
  const legacy = (await store.read("an|public").catch(() => null)) || {};
  const dirs = await Promise.all(Array.from({ length: AN_SHARDS }, (_, i) => store.read("andir|" + i).catch(() => null)));
  const names = [];
  dirs.forEach((d) => (d && d.names || []).forEach((nm) => { if (names.indexOf(nm) === -1) names.push(nm); }));
  const cos = {};
  for (let i = 0; i < names.length; i += 40) {
    const part = await Promise.all(names.slice(i, i + 40).map((nm) => store.read("anco|" + nm).catch(() => null)));
    part.forEach((f, j) => { if (f) cos[names[i + j]] = f; });
  }
  Object.keys(legacy.cos || {}).forEach((nm) => {
    if (!cos[nm]) { cos[nm] = legacy.cos[nm]; return; }
    const a = cos[nm], l = legacy.cos[nm];
    Object.keys(l.days || {}).forEach((d) => {
      const x = (a.days[d] = a.days[d] || { s: 0, n: 0, t: {} }), y = l.days[d];
      x.s += y.s || 0; x.n += y.n || 0; Object.keys(y.t || {}).forEach((k) => (x.t[k] = (x.t[k] || 0) + y.t[k]));
    });
    if (String(l.last || "") > String(a.last || "")) a.last = l.last;
    if (String(l.lastIn || "") > String(a.lastIn || "")) a.lastIn = l.lastIn;
  });
  return { cos, p404: legacy.p404 || { days: {}, pd: {} } };
}
function anPeople() {
  const people = [];
  ADMIN_HASHES.forEach((_, i) => people.push({ id: "admin" + i, name: ADMIN_NAMES["admin" + i] || "ACE admin (shared login)", role: "admin" }));
  FACILITATORS.forEach((x) => people.push({ id: "fac-" + slug(x.name), name: x.name, role: "facilitator" }));
  people.push({ id: "viewer", name: "Viewer (shared view-only login)", role: "viewer" });
  return people;
}
// Every company that has ever reported (any date range): when it last signed in. Used by the search box.
function anCoLast(pub, groupOK) {
  return Object.keys(pub.cos || {}).filter((nm) => !groupOK || groupOK(pub.cos[nm].g || "")).map((nm) => {
    const c = pub.cos[nm]; let sign = 0;
    Object.keys(c.days || {}).forEach((d) => { sign += (c.days[d].s || 0); });
    return { co: nm, g: c.g || "", lastIn: c.lastIn || null, last: c.last || null, signins: sign };
  }).sort((a, b) => String(b.lastIn || b.last || "").localeCompare(String(a.lastIn || a.last || "")));
}
// Company use inside a group filter (null = every group). Used by the full summary and by each facilitator's own view.
function anCompanyPart(pub, set, dayKeys, groupOK) {
  const add = (o, k, v) => { o[k] = (o[k] || 0) + v; };
  const coUse = [], coTabs = {}, per = {};
  dayKeys.forEach((d) => (per[d] = { actions: 0, signins: 0, cos: 0 }));
  Object.keys(pub.cos || {}).forEach((name) => {
    const c = pub.cos[name], mt = {};
    if (groupOK && !groupOK(c.g || "")) return;
    let logins = 0, acts2 = 0, daysActive = 0;
    Object.keys(c.days || {}).forEach((d) => {
      if (!set.has(d)) return;
      const b = c.days[d]; daysActive++; logins += b.s || 0; acts2 += b.n || 0;
      per[d].actions += b.n || 0; per[d].signins += b.s || 0; per[d].cos++;
      Object.keys(b.t || {}).forEach((k) => { add(mt, k, b.t[k]); add(coTabs, k, b.t[k]); });
    });
    if (logins || acts2) coUse.push({ co: name, g: c.g || "", logins, actions: acts2, daysActive, last: c.last || null, topTab: Object.keys(mt).sort((a, b) => mt[b] - mt[a])[0] || "" });
  });
  coUse.sort((a, b) => b.logins - a.logins || b.actions - a.actions);
  return { coUse, coTabs: Object.keys(coTabs).sort((a, b) => coTabs[b] - coTabs[a]).slice(0, 12).map((k) => [k, coTabs[k]]), per };
}
// A facilitator's summary: only companies in their own groups, and nothing about other staff.
async function anSummaryScoped(store, days, who) {
  days = Math.max(7, Math.min(365, parseInt(days, 10) || 30));
  const now = Date.now();
  const all = (who.groups || []).indexOf("*") !== -1;
  const mine = new Set((who.groups || []).map((g) => slug(g)));
  const groupOK = (g) => all || mine.has(slug(g));
  const dayKeys = [];
  for (let i = days - 1; i >= 0; i--) dayKeys.push(new Date(now - i * 864e5).toISOString().slice(0, 10));
  const set = new Set(dayKeys);
  const pub = await anLoadPub(store);
  const part = anCompanyPart(pub, set, dayKeys, groupOK);
  // what ACE staff looked at, limited to these groups
  const coViews = {};
  const files = await Promise.all(anPeople().map((p) => store.read("an|" + p.id).catch(() => null)));
  files.forEach((f) => { if (f && f.days) Object.keys(f.days).forEach((d) => { if (!set.has(d)) return; const cv = f.days[d].cv || {}; Object.keys(cv).forEach((k) => { if (groupOK(k.slice(0, k.indexOf("|")))) coViews[k] = (coViews[k] || 0) + cv[k]; }); }); });
  const daily = dayKeys.map((d) => ({ d, actions: part.per[d].actions, signins: part.per[d].signins, users: part.per[d].cos }));
  return {
    scoped: true, groups: all ? ["*"] : (who.groups || []), days, since: dayKeys[0], daily,
    totals: { signins: part.coUse.reduce((a, u) => a + u.logins, 0), actions: part.coUse.reduce((a, u) => a + u.actions, 0), activeUsers: part.coUse.length, errors: 0 },
    tabs: [], groups: [], companies: [], actions: {},
    coUse: part.coUse, coLast: anCoLast(pub, groupOK), coViews, coTabs: part.coTabs, p404: { total: 0, daily: [], paths: [] }, users: [], quiet: [], recent: [], errorsRecent: [],
  };
}
async function anSummary(store, days) {
  days = Math.max(7, Math.min(365, parseInt(days, 10) || 30));
  const now = Date.now();
  const people = anPeople();
  const files = await Promise.all(people.map((p) => store.read("an|" + p.id).catch(() => null)));
  const pub = await anLoadPub(store);
  const dayKeys = [];
  for (let i = days - 1; i >= 0; i--) dayKeys.push(new Date(now - i * 864e5).toISOString().slice(0, 10));
  const set = new Set(dayKeys);
  const daily = dayKeys.map((d) => ({ d, actions: 0, signins: 0, users: 0 }));
  const di = {}; daily.forEach((x, i) => (di[x.d] = i));
  const tabs = {}, groups = {}, companies = {}, acts = {}, coViews = {};
  const users = [], quiet = [], recent = [];
  let errors = 0, signins = 0, actions = 0;
  const add = (o, k, v) => { o[k] = (o[k] || 0) + v; };
  people.forEach((p, i) => {
    const f = files[i];
    const u = { name: p.name, role: p.role, last: f && f.last || null, daysActive: 0, sessions: 0, actions: 0, topTab: "" };
    const mytabs = {};
    if (f && f.days) {
      Object.keys(f.days).forEach((d) => {
        if (!set.has(d)) return;
        const b = f.days[d];
        u.daysActive++; u.actions += b.n || 0; u.sessions += (b.a && b.a.signin) || 0;
        const row = daily[di[d]]; row.actions += b.n || 0; row.signins += (b.a && b.a.signin) || 0; row.users++;
        Object.keys(b.t || {}).forEach((k) => { add(tabs, k, b.t[k]); add(mytabs, k, b.t[k]); });
        Object.keys(b.g || {}).forEach((k) => add(groups, k, b.g[k]));
        Object.keys(b.c || {}).forEach((k) => add(companies, k, b.c[k]));
        Object.keys(b.cv || {}).forEach((k) => add(coViews, k, b.cv[k]));
        Object.keys(b.a || {}).forEach((k) => add(acts, k, b.a[k]));
        errors += b.e || 0;
      });
      (f.recent || []).forEach((r) => { if (r && String(r.at) >= new Date(Date.now() - 7 * 864e5).toISOString()) recent.push(Object.assign({ who: p.name }, r)); });
    }
    signins += u.sessions; actions += u.actions;
    u.topTab = Object.keys(mytabs).sort((a, b) => mytabs[b] - mytabs[a])[0] || "";
    if (u.actions) users.push(u); else if (p.role !== "viewer" || f) quiet.push({ name: p.name, role: p.role, last: u.last });
  });
  // Companies that signed in themselves
  const coUse = [], coTabs = {};
  Object.keys(pub.cos || {}).forEach((name) => {
    const c = pub.cos[name], mt = {};
    let logins = 0, acts2 = 0, daysActive = 0;
    Object.keys(c.days || {}).forEach((d) => {
      if (!set.has(d)) return;
      const b = c.days[d]; daysActive++; logins += b.s || 0; acts2 += b.n || 0;
      Object.keys(b.t || {}).forEach((k) => { add(mt, k, b.t[k]); add(coTabs, k, b.t[k]); });
    });
    if (logins || acts2) coUse.push({ co: name, g: c.g || "", logins, actions: acts2, daysActive, last: c.last || null, topTab: Object.keys(mt).sort((a, b) => mt[b] - mt[a])[0] || "" });
  });
  coUse.sort((a, b) => b.logins - a.logins || b.actions - a.actions);
  const p4 = pub.p404 || { days: {}, paths: {} };
  const p4paths = {};
  Object.keys(p4.pd || {}).forEach((d) => { if (!set.has(d)) return; Object.keys(p4.pd[d]).forEach((k) => add(p4paths, k, p4.pd[d][k])); });
  let p4total = 0; const p4daily = dayKeys.map((d) => { const v = p4.days[d] || 0; p4total += v; return { d, n: v }; });
  const top = (o, n) => Object.keys(o).sort((a, b) => o[b] - o[a]).slice(0, n).map((k) => [k, o[k]]);
  users.sort((a, b) => b.actions - a.actions);
  recent.sort((a, b) => String(b.at).localeCompare(String(a.at)));
  return {
    days, since: dayKeys[0], daily,
    totals: { signins, actions, activeUsers: users.length, errors },
    tabs: top(tabs, 20), groups: top(groups, 20), companies: top(companies, 20), actions: acts,
    coUse, coLast: anCoLast(pub, null), coViews, coTabs: Object.keys(coTabs).sort((a, b) => coTabs[b] - coTabs[a]).slice(0, 12).map((k) => [k, coTabs[k]]),
    p404: { total: p4total, daily: p4daily, paths: Object.keys(p4paths).sort((a, b) => p4paths[b] - p4paths[a]).slice(0, 12).map((k) => [k, p4paths[k]]), last: p4.last || null },
    users, quiet, recent: recent.slice(0, 60), errorsRecent: recent.filter((r) => r.a === "error").slice(0, 15),
  };
}

// ── Vercel Blob storage ──────────────────────────────────────────────────────────────────
let blobHost = "";
function blobAuth(req) {
  let rw = process.env.BLOB_READ_WRITE_TOKEN || "";
  if (!rw) {
    for (const [k, v] of Object.entries(process.env)) {
      if (typeof v === "string" && (v.startsWith("vercel_blob_rw_") || (/READ_WRITE_TOKEN$/.test(k) && v))) { rw = v; break; }
    }
  }
  const storeId = String(process.env.BLOB_STORE_ID || "").trim().replace(/^store_/, "");
  const oidc = String((req && req.headers && req.headers["x-vercel-oidc-token"]) || process.env.VERCEL_OIDC_TOKEN || "").trim();
  if (storeId && oidc) return { base: "https://vercel.com/api/blob", version: "13", headers: { authorization: "Bearer " + oidc, "x-vercel-blob-store-id": storeId }, storeId };
  if (rw) return { base: "https://blob.vercel-storage.com", version: "9", headers: { authorization: "Bearer " + rw }, storeId };
  return null;
}
async function blobApi(auth, path, init) {
  const r = await fetch(auth.base + path, {
    ...init,
    headers: { ...auth.headers, "x-api-version": auth.version, "x-api-blob-request-id": Date.now() + ":" + Math.random().toString(16).slice(2), ...(init && init.headers) },
    signal: AbortSignal.timeout(25000),
  });
  const text = await r.text();
  let data = {};
  try { data = text ? JSON.parse(text) : {}; } catch (e) { data = { raw: text.slice(0, 300) }; }
  if (!r.ok) {
    const msg = (data && data.error && (data.error.message || data.error.code)) || data.raw || ("status " + r.status);
    throw new Error("storage said: " + msg + " (" + r.status + ")");
  }
  return data;
}
function guessHost(auth) {
  if (blobHost) return blobHost;
  let id = auth.storeId || "";
  if (!id) { const m = /^vercel_blob_rw_([a-z0-9]+)_/i.exec(String(auth.headers.authorization || "").replace(/^Bearer /, "")); if (m) id = m[1]; }
  return id ? id.toLowerCase() + ".public.blob.vercel-storage.com" : "";
}
function secretFor(auth) {
  return process.env.NOTES_SECRET || auth.storeId || String(auth.headers.authorization || "");
}
function pathFor(auth, authorId) {
  return "ace-notes/" + crypto.createHmac("sha256", secretFor(auth)).update("notes|" + authorId).digest("hex").slice(0, 40) + ".json";
}
function blobStore(auth) {
  return {
    async read(authorId) {
      const host = guessHost(auth);
      if (!host) throw new Error("can't work out the storage address");
      const r = await fetch("https://" + host + "/" + pathFor(auth, authorId) + "?t=" + Date.now(), { signal: AbortSignal.timeout(15000), cache: "no-store" });
      if (r.status === 404) return null;
      const t = await r.text();
      if (!r.ok) throw new Error("storage said: " + t.slice(0, 200) + " (" + r.status + ")");
      try { return JSON.parse(t); } catch (e) { return null; }
    },
    async write(authorId, obj) {
      const put = await blobApi(auth, "/?" + new URLSearchParams({ pathname: pathFor(auth, authorId) }).toString(), {
        method: "PUT",
        body: JSON.stringify(obj),
        headers: { "x-vercel-blob-access": "public", "x-content-type": "application/json", "x-add-random-suffix": "0", "x-allow-overwrite": "1", "x-cache-control-max-age": "60" },
      });
      try { blobHost = new URL(put.url).host; } catch (e) {}
    },
  };
}

// ── HTTP ─────────────────────────────────────────────────────────────────────────────────
function cors(res) {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "content-type, x-ace-user, x-ace-name, x-ace-co");
  res.setHeader("Cache-Control", "no-store");
}
function send(res, code, obj) {
  res.statusCode = code;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.end(JSON.stringify(obj));
}
async function readJson(req) {
  if (req.body && typeof req.body === "object" && !Buffer.isBuffer(req.body)) return req.body;
  let raw;
  if (Buffer.isBuffer(req.body)) raw = req.body;
  else if (typeof req.body === "string") raw = Buffer.from(req.body);
  else {
    const chunks = []; let size = 0;
    for await (const c of req) { size += c.length; if (size > MAX_BODY) throw Object.assign(new Error("too large"), { code: 413 }); chunks.push(Buffer.from(c)); }
    raw = Buffer.concat(chunks);
  }
  if (raw.length > MAX_BODY) throw Object.assign(new Error("too large"), { code: 413 });
  return JSON.parse(raw.toString("utf8") || "{}");
}
function meOf(who) { return { id: who.id, name: who.name, role: who.role, groups: who.groups }; }

async function handle(req, res, store) {
  cors(res);
  if (req.method === "OPTIONS") { res.statusCode = 204; return res.end(); }
  // Numbers an admin has hidden from the averages: readable by every sign-in (so everyone sees the same averages).
  if (req.method === "GET" && String(req.url || "").indexOf("cfg=1") !== -1) {
    const c = (await store.read("config")) || {};
    return send(res, 200, { excl: c.excl || {}, at: c.at || null });
  }
  if (req.method === "GET" && !req.headers["x-ace-user"] && req.headers["x-ace-co"]) {
    return send(res, 200, { messages: await listCompanyMessages(store, req.headers["x-ace-co"]) });
  }
  if (req.method === "POST" && !req.headers["x-ace-user"]) {
    let pb;
    try { pb = await readJson(req); } catch (e) { return send(res, e.code || 400, { error: e.message }); }
    if (pb && pb.op === "hit404") { const o = await anPublic(store, "hit404", pb, "", Date.now()); return send(res, o.code, o); }
    if (pb && pb.op === "cotrack") { const o = await anPublic(store, "cotrack", pb, req.headers["x-ace-co"], Date.now()); return send(res, o.code, o); }
    return send(res, 401, { error: "sign in as an ACE admin or facilitator" });
  }
  const who = identify(req.headers["x-ace-user"], req.headers["x-ace-name"]);
  if (!who) return send(res, 401, { error: "sign in as an ACE admin or facilitator" });
  if (req.method === "GET" && String(req.url || "").indexOf("an=1") !== -1) {
    const m = /[?&]days=(\d+)/.exec(String(req.url || ""));
    if (ANALYTICS_IDS.indexOf(who.id) !== -1) return send(res, 200, Object.assign({ me: meOf(who) }, await anSummary(store, m && m[1])));
    if (who.role === "fac") return send(res, 200, Object.assign({ me: meOf(who) }, await anSummaryScoped(store, m && m[1], who)));
    return send(res, 403, { error: "usage analytics are only available to ACE facilitators" });
  }
  if (req.method === "GET") return send(res, 200, { me: meOf(who), notes: await listNotes(store, who) });
  if (req.method === "POST") {
    let body;
    try { body = await readJson(req); } catch (e) { return send(res, e.code || 400, { error: e.message }); }
    if (body && body.op === "setExcl") {
      if (who.role !== "admin") return send(res, 403, { error: "only an ACE admin can change which numbers are left out of the averages" });
      const clean = {};
      let n = 0;
      const src = body.excl && typeof body.excl === "object" ? body.excl : {};
      for (const g of Object.keys(src).slice(0, 60)) {
        const mm = src[g]; if (!mm || typeof mm !== "object") continue;
        for (const mk of Object.keys(mm).slice(0, 60)) {
          const list = (Array.isArray(mm[mk]) ? mm[mk] : []).map((x) => String(x).slice(0, 240)).slice(0, 2000);
          n += list.length; if (n > 20000) return send(res, 400, { error: "too many entries" });
          if (list.length) { (clean[String(g).slice(0, 100)] = clean[String(g).slice(0, 100)] || {})[String(mk).slice(0, 100)] = list; }
        }
      }
      const at = new Date().toISOString();
      await store.write("config", { excl: clean, at, by: who.name });
      return send(res, 200, { ok: true, at });
    }
    if (body && body.op === "track") {
      const o = await anTrack(store, who, body.events, Date.now());
      return send(res, o.code, o);
    }
    const out = await applyOp(store, who, body, Date.now());
    return send(res, out.code, out.error ? { error: out.error } : out);
  }
  return send(res, 405, { error: "method not allowed" });
}

module.exports = async function (req, res) {
  try {
    const auth = blobAuth(req);
    if (!auth) { cors(res); return send(res, 500, { error: "storage not connected to this deployment (see api/data.js setup)" }); }
    await handle(req, res, blobStore(auth));
  } catch (e) {
    try { cors(res); } catch (x) {}
    if (!res.headersSent) send(res, 500, { error: String((e && e.message) || e) });
  }
};
module.exports._test = { anSummaryScoped, anPublic, anTrack, anSummary, listCompanyMessages, ADMIN_HASHES, RETIRED, identify, listNotes, applyOp, handle, canComment, FACILITATORS, authorIds };
