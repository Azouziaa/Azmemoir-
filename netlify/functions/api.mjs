import { getStore } from "@netlify/blobs";
import crypto from "node:crypto";

export const config = { path: "/api/*" };

const db = () => getStore({ name: "db", consistency: "strong" });
const files = () => getStore({ name: "files", consistency: "strong" });

const json = (obj, status = 200) =>
  new Response(JSON.stringify(obj), { status, headers: { "content-type": "application/json" } });
const err = (message, status = 400, code) => json({ error: { message, code } }, status);

/* ---------- helpers ---------- */
async function getSecret() {
  const s = db();
  let sec = await s.get("_secret");
  if (!sec) { sec = crypto.randomBytes(32).toString("hex"); await s.set("_secret", sec); }
  return sec;
}
async function readTable(name) { return (await db().get("t_" + name, { type: "json" })) || []; }
async function writeTable(name, rows) { await db().setJSON("t_" + name, rows); }

function b64u(buf) { return Buffer.from(buf).toString("base64url"); }
async function signToken(payload) {
  const sec = await getSecret();
  const body = b64u(JSON.stringify({ ...payload, exp: Date.now() + 30 * 24 * 3600 * 1000 }));
  const sig = crypto.createHmac("sha256", sec).update(body).digest("base64url");
  return body + "." + sig;
}
async function verifyToken(tok) {
  if (!tok) return null;
  const [body, sig] = tok.split(".");
  if (!body || !sig) return null;
  const sec = await getSecret();
  const good = crypto.createHmac("sha256", sec).update(body).digest("base64url");
  if (sig.length !== good.length || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(good))) return null;
  const p = JSON.parse(Buffer.from(body, "base64url").toString());
  return p.exp > Date.now() ? p : null;
}
function hashPw(pw, salt = crypto.randomBytes(16).toString("hex")) {
  return salt + ":" + crypto.scryptSync(pw, salt, 64).toString("hex");
}
function checkPw(pw, stored) {
  const [salt, h] = stored.split(":");
  const test = crypto.scryptSync(pw, salt, 64).toString("hex");
  return crypto.timingSafeEqual(Buffer.from(h), Buffer.from(test));
}
const uuid = () => crypto.randomUUID();

async function getAuth(req) {
  const h = req.headers.get("authorization") || "";
  const p = await verifyToken(h.replace(/^Bearer\s+/i, ""));
  if (!p) return null;
  const users = await readTable("_users");
  const u = users.find((x) => x.id === p.id);
  if (!u) return null;
  const profiles = await readTable("profiles");
  const prof = profiles.find((x) => x.id === u.id);
  return { id: u.id, email: u.email, is_admin: !!(prof && prof.is_admin) };
}
const sessionFor = async (u, full_name) => ({
  access_token: await signToken({ id: u.id }),
  user: { id: u.id, email: u.email, user_metadata: { full_name: full_name || "" } },
});

/* ---------- access rules (replace Supabase RLS) ---------- */
const PUBLIC_READ = {
  site_settings: null,
  important_links: null,
  portfolio_projects: (r) => r.published === true,
  ads: (r) => r.active === true,
  websites: (r) => r.visible === true,
  reviews: (r) => r.approved === true,
};
const TABLES = new Set([...Object.keys(PUBLIC_READ), "orders", "profiles"]);

const SEED = {
  site_settings: [{ id: 1, key: "logo_url", value: "/logo.png" }],
};

async function loadRows(table) {
  let rows = await readTable(table);
  if (!rows.length && SEED[table] && !(await db().get("seeded_" + table))) {
    rows = SEED[table];
    await writeTable(table, rows);
    await db().set("seeded_" + table, "1");
  }
  return rows;
}

const match = (row, filters) =>
  (filters || []).every((f) => (f.op === "in" ? f.value.includes(row[f.col]) : row[f.col] === f.value));

/* ---------- handler ---------- */
export default async (req) => {
  const url = new URL(req.url);
  const route = url.pathname.replace(/^\/api\//, "");

  try {
    /* serve stored files */
    if (req.method === "GET" && route.startsWith("file/")) {
      const key = decodeURIComponent(route.slice(5));
      const r = await files().getWithMetadata(key, { type: "arrayBuffer" });
      if (!r) return new Response("Not found", { status: 404 });
      return new Response(r.data, {
        headers: {
          "content-type": (r.metadata && r.metadata.type) || "application/octet-stream",
          "cache-control": "public, max-age=86400",
        },
      });
    }

    /* upload */
    if (req.method === "POST" && route === "upload") {
      const auth = await getAuth(req);
      const path = (url.searchParams.get("path") || "").replace(/\.\./g, "");
      if (!path) return err("Missing path");
      if (!auth || !auth.is_admin) {
        if (!path.startsWith("orders/")) return err("Not allowed", 403);
      }
      const buf = await req.arrayBuffer();
      if (buf.byteLength > 5.5 * 1024 * 1024) return err("الملف كبير جداً (الحد الأقصى 5 ميغابايت)", 413);
      await files().set(path, buf, { metadata: { type: req.headers.get("content-type") || "application/octet-stream" } });
      return json({ path });
    }

    if (req.method !== "POST") return err("Not found", 404);
    const body = await req.json();

    /* auth routes */
    if (route === "auth") {
      const { action } = body;
      if (action === "signup") {
        const email = String(body.email || "").trim().toLowerCase();
        const password = String(body.password || "");
        if (!/^\S+@\S+\.\S+$/.test(email)) return err("البريد الإلكتروني غير صالح");
        if (password.length < 6) return err("كلمة المرور ضعيفة");
        const users = await readTable("_users");
        if (users.find((u) => u.email === email)) return err("هذا البريد مسجّل مسبقاً");
        const user = { id: uuid(), email, pw: hashPw(password) };
        users.push(user);
        await writeTable("_users", users);
        const profiles = await readTable("profiles");
        const adminEnv = (process.env.ADMIN_EMAIL || "").trim().toLowerCase();
        const isAdmin = adminEnv ? adminEnv === email : users.length === 1; // first account = admin
        const full_name = (body.full_name || "").slice(0, 120);
        profiles.push({ id: user.id, full_name, phone: "", is_admin: isAdmin, created_at: new Date().toISOString() });
        await writeTable("profiles", profiles);
        return json({ session: await sessionFor(user, full_name) });
      }
      if (action === "login") {
        const email = String(body.email || "").trim().toLowerCase();
        const users = await readTable("_users");
        const u = users.find((x) => x.email === email);
        if (!u || !checkPw(String(body.password || ""), u.pw)) return err("Invalid login", 400);
        const profiles = await readTable("profiles");
        const prof = profiles.find((p) => p.id === u.id);
        return json({ session: await sessionFor(u, prof && prof.full_name) });
      }
      if (action === "session") {
        const a = await getAuth(req);
        if (!a) return json({ session: null });
        const profiles = await readTable("profiles");
        const prof = profiles.find((p) => p.id === a.id);
        return json({ session: await sessionFor(a, prof && prof.full_name) });
      }
      if (action === "change_password") {
        const a = await getAuth(req);
        if (!a) return err("Not signed in", 401);
        if (String(body.password || "").length < 6) return err("كلمة المرور ضعيفة");
        const users = await readTable("_users");
        const u = users.find((x) => x.id === a.id);
        u.pw = hashPw(body.password);
        await writeTable("_users", users);
        return json({ ok: true });
      }
      return err("Unknown action");
    }

    /* database route */
    if (route === "db") {
      const { table, op, filters, data, order, limit } = body;
      if (!TABLES.has(table)) return err("Unknown table", 404);
      const auth = await getAuth(req);
      const admin = !!(auth && auth.is_admin);
      let rows = await loadRows(table);

      if (op === "select") {
        let out = rows.filter((r) => match(r, filters));
        if (!admin) {
          if (table === "orders") {
            if (!auth) return json({ data: [] });
            out = out.filter((r) => r.email === auth.email);
          } else if (table === "profiles") {
            out = auth ? out.filter((r) => r.id === auth.id) : [];
          } else if (PUBLIC_READ[table]) {
            out = out.filter(PUBLIC_READ[table]);
          }
        }
        if (order) {
          out = [...out].sort((a, b) => {
            const x = a[order.col], y = b[order.col];
            if (x === y) return 0;
            if (x == null) return 1;
            if (y == null) return -1;
            return (x > y ? 1 : -1) * (order.ascending ? 1 : -1);
          });
        }
        if (limit) out = out.slice(0, limit);
        if (table === "profiles") out = out.map(({ ...r }) => r);
        return json({ data: out });
      }

      if (op === "insert") {
        const items = Array.isArray(data) ? data : [data];
        const now = new Date().toISOString();
        if (!admin) {
          if (table === "reviews") items.forEach((i) => { i.approved = false; });
          else if (table === "orders") items.forEach((i) => { i.status = "new"; });
          else return err("Not allowed", 403);
        }
        if (table === "orders") {
          for (const i of items)
            if (rows.some((r) => r.order_number === i.order_number))
              return err("duplicate order number", 409, "23505");
        }
        const created = items.map((i) => ({
          id: i.id || uuid(),
          created_at: now,
          ...(table === "important_links" ? { sort_order: rows.length + 1 } : {}),
          ...i,
        }));
        if (table === "profiles" || table === "site_settings") return err("Not allowed", 403);
        rows.push(...created);
        await writeTable(table, rows);
        return json({ data: created });
      }

      if (op === "update") {
        let allowedCols = null;
        if (!admin) {
          if (table === "profiles" && auth) {
            allowedCols = ["full_name", "phone"];
            if (!(filters || []).some((f) => f.col === "id" && f.value === auth.id)) return err("Not allowed", 403);
          } else return err("Not allowed", 403);
        }
        let n = 0;
        rows = rows.map((r) => {
          if (!match(r, filters)) return r;
          n++;
          const patch = allowedCols ? Object.fromEntries(allowedCols.filter((c) => c in data).map((c) => [c, data[c]])) : data;
          return { ...r, ...patch };
        });
        await writeTable(table, rows);
        return json({ data: [], count: n });
      }

      if (op === "upsert") {
        if (!admin) return err("Not allowed", 403);
        const items = Array.isArray(data) ? data : [data];
        for (const i of items) {
          const idx = rows.findIndex((r) => (table === "site_settings" ? r.key === i.key : r.id === i.id));
          if (idx >= 0) rows[idx] = { ...rows[idx], ...i };
          else rows.push({ id: i.id || uuid(), created_at: new Date().toISOString(), ...i });
        }
        await writeTable(table, rows);
        return json({ data: items });
      }

      if (op === "delete") {
        if (!admin) return err("Not allowed", 403);
        rows = rows.filter((r) => !match(r, filters));
        await writeTable(table, rows);
        return json({ data: [] });
      }
    }
    return err("Not found", 404);
  } catch (e) {
    return err("Server error: " + (e && e.message), 500);
  }
};
