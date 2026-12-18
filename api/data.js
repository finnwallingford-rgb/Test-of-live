// ACE shared live data.
//
// GET  /api/data  -> { url, at } for the newest data an admin saved (or { url: null }).
// POST /api/data  -> an admin's Live Sync / upload saves the gzipped dashboard data here.
//                    Only admin sign-ins are accepted (header x-ace-admin = the admin
//                    password that signed in; checked against the same hashes as the page).
//
// Every page that opens the site loads the newest copy, so an upload on one computer
// reaches everyone who signs in on any computer.
//
// Vercel setup (once): Storage -> create a Blob store (Public) -> connect it to this
// project. Nothing else to set.
//
// Talks to Vercel Blob with plain HTTPS requests (no npm packages to install or break),
// the same way Vercel's own @vercel/blob does. Two kinds of store connection exist:
//   - newer: BLOB_STORE_ID + a short-lived OIDC sign-in Vercel attaches to each request
//            (header x-vercel-oidc-token) -> https://vercel.com/api/blob, API version 13
//   - older: BLOB_READ_WRITE_TOKEN -> https://blob.vercel-storage.com, API version 9

const crypto = require("crypto");

const PREFIX = "ace-shared/data-";
// A small fixed-name file that always says which data file is newest. Reading it is a plain
// (CDN-cached) download, so checking for new data no longer "lists" the store — listing is
// the expensive operation that used up the free plan and got the store blocked.
const POINTER = "ace-shared/latest.json";
let memo = null;     // {url, at, until} — this server instance's last answer
let blobHost = "";   // e.g. abcd1234.public.blob.vercel-storage.com
const MAX_BYTES = 4400000; // Vercel request body limit is 4.5 MB (the gzipped data is far smaller)

// sha256("ace-admin|" + admin password, exact capitalisation) — the same list as in the dashboard page.
const ADMIN_HASHES = [
  "c5bbed28d6406d0efba843a1765910f781da12c52a53d021af0701dc44c7fa89",
  "ce0b8f1c30cba7cc7550b611759f263d5554fb648a9660822d75e60ea55d737a",
  "9ad8a9ed06a37d5315a5a589f9348c0afdad2836ac7515fb92918e03be3ff8d5",
  "77153b369c20273a9f7c02d09cd2cc17149c5d8303c1f3343d69d2497739d111",
];
function isAdmin(pw) {
  pw = String(pw || "").trim();
  if (!pw) return false;
  const h = crypto.createHash("sha256").update("ace-admin|" + pw, "utf8").digest("hex");
  return ADMIN_HASHES.includes(h);
}

function cors(res) {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "content-type, x-ace-admin");
  res.setHeader("Cache-Control", "no-store");
}

function send(res, code, obj) {
  res.statusCode = code;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.end(JSON.stringify(obj));
}

// How this deployment signs in to its Blob store (see the top of the file).
function blobAuth(req) {
  let rw = process.env.BLOB_READ_WRITE_TOKEN || "";
  if (!rw) {
    for (const [k, v] of Object.entries(process.env)) {
      if (typeof v === "string" && (v.startsWith("vercel_blob_rw_") || (/READ_WRITE_TOKEN$/.test(k) && v))) { rw = v; break; }
    }
  }
  const storeId = String(process.env.BLOB_STORE_ID || "").trim().replace(/^store_/, "");
  const oidc = String((req && req.headers && req.headers["x-vercel-oidc-token"]) || process.env.VERCEL_OIDC_TOKEN || "").trim();
  if (storeId && oidc) {
    return { base: "https://vercel.com/api/blob", version: "13", headers: { authorization: "Bearer " + oidc, "x-vercel-blob-store-id": storeId } };
  }
  if (rw) {
    return { base: "https://blob.vercel-storage.com", version: "9", headers: { authorization: "Bearer " + rw } };
  }
  if (storeId && !oidc) {
    return { error: "the Blob store is connected (BLOB_STORE_ID found) but Vercel didn't attach its sign-in (OIDC) to this request: in Vercel open the project -> Settings -> Security -> Secure Backend Access with OIDC Federation -> Enabled, Save, then Redeploy" };
  }
  return null;
}

async function blobApi(auth, path, init) {
  const r = await fetch(auth.base + path, {
    ...init,
    headers: {
      ...auth.headers,
      "x-api-version": auth.version,
      "x-api-blob-request-id": Date.now() + ":" + Math.random().toString(16).slice(2),
      ...(init && init.headers),
    },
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

async function listAll(auth) {
  let cursor = "", all = [];
  for (let i = 0; i < 20; i++) {
    const q = new URLSearchParams({ prefix: PREFIX, limit: "1000" });
    if (cursor) q.set("cursor", cursor);
    const page = await blobApi(auth, "?" + q.toString(), { method: "GET" });
    all = all.concat(page.blobs || []);
    if (!page.hasMore || !page.cursor) break;
    cursor = page.cursor;
  }
  all.sort((a, b) => new Date(b.uploadedAt) - new Date(a.uploadedAt));
  return all;
}

// The store's public web address: remembered from a save/list, else worked out from its id.
function guessHost(auth) {
  if (blobHost) return blobHost;
  let id = String(process.env.BLOB_STORE_ID || "").trim().replace(/^store_/, "");
  if (!id) { const m = /^vercel_blob_rw_([a-z0-9]+)_/i.exec((auth && auth.headers && String(auth.headers.authorization || "").replace(/^Bearer /, "")) || ""); if (m) id = m[1]; }
  return id ? id.toLowerCase() + ".public.blob.vercel-storage.com" : "";
}
async function readPointer(auth) {
  const host = guessHost(auth);
  if (!host) return null;
  const r = await fetch("https://" + host + "/" + POINTER, { signal: AbortSignal.timeout(15000) });
  if (r.status === 404) return null;
  const text = await r.text();
  if (!r.ok) throw new Error("storage said: " + text.slice(0, 200) + " (" + r.status + ")");
  let p; try { p = JSON.parse(text); } catch (e) { return null; }
  if (!p || !p.url) return null;
  blobHost = host;
  return p;
}

async function readBody(req) {
  if (Buffer.isBuffer(req.body)) return req.body;          // already read by the platform
  const chunks = [];
  let size = 0;
  for await (const c of req) {
    size += c.length;
    if (size > MAX_BYTES) throw Object.assign(new Error("data too large"), { code: 413 });
    chunks.push(Buffer.from(c));
  }
  return Buffer.concat(chunks);
}

async function handler(req, res) {
  cors(res);
  if (req.method === "OPTIONS") { res.statusCode = 204; return res.end(); }

  const auth = blobAuth(req);
  if (!auth || auth.error) {
    const seen = Object.keys(process.env).filter((k) => /BLOB|STORAGE|READ_WRITE|OIDC/i.test(k));
    const noStore = (auth && auth.error) || ("storage not connected to this deployment: in Vercel open Storage -> your Blob store -> Projects -> connect it to this project (Production ticked), then Deployments -> newest -> Redeploy"
      + (seen.length ? " (storage-related settings found: " + seen.join(", ") + ")" : " (no storage settings found at all)"));
    return send(res, req.method === "GET" ? 200 : 500, { url: null, error: noStore });
  }

  if (req.method === "GET") {
    // Let Vercel's CDN answer repeat checks for a minute (most checks never reach this code).
    res.setHeader("Cache-Control", "public, max-age=0, s-maxage=60, stale-while-revalidate=600");
    if (memo && memo.until > Date.now()) return send(res, 200, { url: memo.url, at: memo.at });
    let out = await readPointer(auth);
    if (!out) {
      // No pointer yet (data saved before this version): list once, then remember it.
      const all = await listAll(auth);
      if (all.length) {
        try { blobHost = new URL(all[0].url).host; } catch (e) {}
        out = { url: all[0].url, at: new Date(all[0].uploadedAt).toISOString() };
      } else out = { url: null };
    }
    memo = { url: out.url, at: out.at, until: Date.now() + 60000 };
    return send(res, 200, out.url ? { url: out.url, at: out.at } : { url: null });
  }

  if (req.method === "POST") {
    if (!isAdmin(req.headers["x-ace-admin"])) return send(res, 401, { error: "admin sign-in required" });
    let body;
    try { body = await readBody(req); } catch (e) { return send(res, e.code || 400, { error: e.message }); }
    if (body.length > MAX_BYTES) return send(res, 413, { error: "data too large" });
    if (body.length < 20 || body[0] !== 0x1f || body[1] !== 0x8b) return send(res, 400, { error: "expected gzipped data" });
    const at = new Date().toISOString();
    const pathname = PREFIX + at.replace(/[:.]/g, "-") + ".json.gz";
    const put = await blobApi(auth, "/?" + new URLSearchParams({ pathname }).toString(), {
      method: "PUT",
      body,
      headers: { "x-vercel-blob-access": "public", "x-content-type": "application/octet-stream", "x-add-random-suffix": "1" },
    });
    try { blobHost = new URL(put.url).host; } catch (e) {}
    // Point "latest" at the new copy; keep the four before it as a safety net, delete older ones.
    const prev = (await readPointer(auth).catch(() => null)) || {};
    const keep = [prev.url].concat(prev.older || []).filter(Boolean);
    const older = keep.slice(0, 4), drop = keep.slice(4);
    // The pointer only speeds up reads. If writing it fails the save still succeeded: remove any old
    // pointer (so readers fall back to listing and still find the newest copy) and carry on.
    let pointerOk = true;
    try {
      await blobApi(auth, "/?" + new URLSearchParams({ pathname: POINTER }).toString(), {
        method: "PUT",
        body: JSON.stringify({ url: put.url, at, older }),
        headers: { "x-vercel-blob-access": "public", "x-content-type": "application/json",
                   "x-add-random-suffix": "0", "x-allow-overwrite": "1", "x-cache-control-max-age": "60" },
      });
    } catch (e) {
      pointerOk = false;
      try {
        if (blobHost) await blobApi(auth, "/delete", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ urls: ["https://" + blobHost + "/" + POINTER] }) });
      } catch (x) {}
    }
    memo = pointerOk ? { url: put.url, at, until: Date.now() + 60000 } : null;
    if (pointerOk && drop.length) {
      try { await blobApi(auth, "/delete", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ urls: drop }) }); } catch (e) {}
    }
    return send(res, 200, { ok: true, url: put.url, at });
  }

  return send(res, 405, { error: "method not allowed" });
}

// Never crash without saying why (Vercel only shows FUNCTION_INVOCATION_FAILED).
module.exports = async function (req, res) {
  try {
    await handler(req, res);
  } catch (e) {
    try { cors(res); } catch (x) {}
    if (!res.headersSent) send(res, 500, { url: null, error: String((e && e.message) || e) });
  }
};
