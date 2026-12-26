import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import dotenv from "dotenv";
import { decryptEnv } from "./envcrypt.js";
import net from "node:net";
import crypto from "node:crypto";
import express from "express";
import { Bot, InlineKeyboard, InputFile, webhookCallback } from "grammy";
import { MongoClient, ObjectId } from "mongodb";
import { installStack, uninstallStack, themeStack, themeRemoveStack, STEPS as PT_STEPS, UN_STEPS, THEME_STEPS, THEME_RM_STEPS, THEMES, randPass } from "./ptero.js";
import { createGemini } from "./gemini.js";

// ---------- Muat konfigurasi ----------
// Jika ada .env.enc -> didekripsi memakai ENV_KEY (variable startup panel / argumen pertama).
// Jika tidak ada -> pakai .env biasa dan/atau environment variable panel.
const here = path.dirname(fileURLToPath(import.meta.url));
const encPath = [path.join(here, ".env.enc"), path.join(process.cwd(), ".env.enc")].find((p) => fs.existsSync(p));
const fillEnv = (obj) => {
  let n = 0;
  for (const [k, v] of Object.entries(obj)) {
    if (!process.env[k]) { process.env[k] = v; n++; } // variable kosong dari panel tidak menimpa
  }
  return n;
};
if (encPath) {
  const key = (process.env.ENV_KEY || process.argv[2] || "").trim().replace(/^["']|["']$/g, "");
  if (!key) {
    console.error("[env] .env.enc ditemukan tapi ENV_KEY kosong. Tambahkan variable ENV_KEY di tab Startup, atau pakai startup command: node bot.js <kunci>");
    process.exit(1);
  }
  let text;
  try {
    text = decryptEnv(fs.readFileSync(encPath), key);
  } catch (e) {
    console.error("[env] " + e.message);
    process.exit(1);
  }
  console.log(`[env] .env.enc dimuat dari ${encPath} (${fillEnv(dotenv.parse(text))} variabel)`);
  delete process.env.ENV_KEY;
} else {
  const r = dotenv.config({ path: path.join(here, ".env") });
  console.log(r.error ? "[env] tidak ada .env / .env.enc, hanya memakai environment panel" : "[env] .env dimuat");
}

const {
  BOT_TOKEN,
  MONGODB_URI,
  CF_API_TOKEN,
  DOMAINS: DOMAINS_ENV, // "domain1.com:ZONEID1,domain2.my.id:ZONEID2"
  WEBHOOK_URL,
  WEBHOOK_SECRET: WEBHOOK_SECRET_ENV,
  PORT = 3000,
  ADMIN_IDS = "",
} = process.env;
const MAX_PER_USER = Number(process.env.MAX_PER_USER || 3);
const LIMIT_TXT = MAX_PER_USER >= 1000 ? "∞" : String(MAX_PER_USER);

{
  const missing = Object.entries({ BOT_TOKEN, MONGODB_URI, CF_API_TOKEN, DOMAINS: DOMAINS_ENV }).filter(([, v]) => !v).map(([k]) => k);
  if (missing.length) {
    console.error(`[env] Variable belum terisi: ${missing.join(", ")}`);
    process.exit(1);
  }
}

const DOMAINS = DOMAINS_ENV.split(",")
  .map((s) => s.trim().split(":"))
  .map(([domain, zone]) => ({ domain: domain?.toLowerCase(), zone, src: "env" }))
  .filter((d) => d.domain && d.zone);
if (!DOMAINS.length) throw new Error("DOMAINS kosong / format salah");

const admins = ADMIN_IDS.split(",").map((s) => s.trim()).filter(Boolean).map(Number);
const isAdmin = (id) => admins.includes(id);

const RESERVED = ["www", "mail", "admin", "api", "ftp", "ns", "ns1", "ns2", "bot", "root", "smtp", "login", "secure", "support", "webmail", "cpanel", "autodiscover"];
const NAME_RE = /^[a-z0-9][a-z0-9-]{1,28}[a-z0-9]$/;
const HOST_RE = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

// Hanya record DNS biasa. NS / SOA / dll TIDAK diizinkan.
const TYPES = {
  A: { label: "A (IPv4)", proxy: true, ask: "Kirim alamat <b>IPv4</b> tujuan.\nContoh: <code>203.0.113.10</code>" },
  AAAA: { label: "AAAA (IPv6)", proxy: true, ask: "Kirim alamat <b>IPv6</b> tujuan.\nContoh: <code>2001:db8::1</code>" },
  CNAME: { label: "CNAME (alias domain)", proxy: true, ask: "Kirim <b>domain tujuan</b>.\nContoh: <code>user.github.io</code>" },
  TXT: { label: "TXT (teks)", proxy: false, ask: "Kirim <b>teks</b> record (maks 255 karakter)." },
  MX: { label: "MX (mail server)", proxy: false, ask: "Kirim <b>hostname mail server</b>.\nContoh: <code>mx.example.com</code>" },
};

const TYPE_DESC = { A: "Ke alamat IPv4", AAAA: "Ke alamat IPv6", CNAME: "Alias ke domain lain", TXT: "Teks (verifikasi, dll)", MX: "Mail server" };

// ---------- MongoDB Atlas ----------
const mongo = new MongoClient(MONGODB_URI);
await mongo.connect();
const db = mongo.db("subdomainbot");
const subs = db.collection("subdomains");
const bans = db.collection("bans");
const sessions = db.collection("sessions");
await subs.createIndex({ name: 1, domain: 1 }, { unique: true });
await subs.createIndex({ userId: 1 });
await sessions.createIndex({ updatedAt: 1 }, { expireAfterSeconds: 3600 });
console.log("MongoDB connected");

const getSess = (id) => sessions.findOne({ _id: id });
const setSess = (id, patch) =>
  sessions.updateOne({ _id: id }, { $set: { ...patch, updatedAt: new Date() } }, { upsert: true });
const FLOW_KEYS = ["step", "domain", "domainIdx", "type", "name", "target", "proxied", "editId", "pt"];
const resetFlow = (id) =>
  sessions.updateOne(
    { _id: id },
    { $unset: Object.fromEntries(FLOW_KEYS.map((k) => [k, ""])), $set: { updatedAt: new Date() } },
    { upsert: true }
  );

// ---------- Konfigurasi dinamis (token & domain dari Panel Admin, disimpan di MongoDB) ----------
// Token disimpan terenkripsi (AES-256-GCM, kunci dari BOT_TOKEN). Domain dari .env tetap ada,
// kecuali dihapus lewat panel; domain/zone dari panel menimpa .env.
const settings = db.collection("settings");
const domCol = db.collection("domains");
let cfToken = CF_API_TOKEN;
let tokenSrc = ".env";

function seal(text) {
  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv("aes-256-gcm", crypto.scryptSync(BOT_TOKEN, salt, 32), iv);
  const data = Buffer.concat([c.update(text, "utf8"), c.final()]);
  return Buffer.concat([salt, iv, c.getAuthTag(), data]).toString("base64");
}
function unseal(b64) {
  const b = Buffer.from(b64, "base64");
  const d = crypto.createDecipheriv("aes-256-gcm", crypto.scryptSync(BOT_TOKEN, b.subarray(0, 16), 32), b.subarray(16, 28));
  d.setAuthTag(b.subarray(28, 44));
  return Buffer.concat([d.update(b.subarray(44)), d.final()]).toString("utf8");
}
const maskToken = (t) => `${t.slice(0, 5)}…${t.slice(-4)} (${t.length} karakter)`;

async function verifyToken(t) {
  try {
    const r = await fetch("https://api.cloudflare.com/client/v4/user/tokens/verify", { headers: { Authorization: `Bearer ${t}` } });
    const j = await r.json();
    if (j.success && j.result?.status === "active") return { ok: true, status: "active" };
    return { ok: false, status: j.errors?.[0]?.message || j.result?.status || "tidak aktif" };
  } catch (e) {
    return { ok: false, status: e.message };
  }
}
// Token diterima jika bisa membaca DNS minimal satu zone (token akun/cfat_ tidak lolos verify user)
async function checkToken(t) {
  const v = await verifyToken(t);
  const zones = await Promise.all(
    DOMAINS.map(async (d) => {
      try {
        await cf(d.zone, "GET", "/dns_records?per_page=1", undefined, t);
        return { domain: d.domain, ok: true };
      } catch (e) {
        return { domain: d.domain, ok: false, err: e.message };
      }
    })
  );
  return { ok: zones.some((z) => z.ok), status: v.ok ? "active" : v.status, zones, error: zones[0]?.err || v.status };
}

{
  const t = await settings.findOne({ _id: "cf_token" });
  if (t?.value) {
    try {
      cfToken = unseal(t.value);
      tokenSrc = "panel (database)";
    } catch {
      console.error("[cfg] token di database tidak bisa didekripsi (BOT_TOKEN berubah?), memakai token dari .env");
    }
  }
  const removed = (await settings.findOne({ _id: "removed_domains" }))?.list || [];
  for (const r of removed) {
    const i = DOMAINS.findIndex((x) => x.domain === r && x.src === "env");
    if (i >= 0) DOMAINS.splice(i, 1);
  }
  for (const d of await domCol.find().toArray()) {
    const entry = { domain: d._id, zone: d.zone, src: "db" };
    const i = DOMAINS.findIndex((x) => x.domain === d._id);
    if (i >= 0) DOMAINS[i] = entry;
    else DOMAINS.push(entry);
  }
  console.log(`[cfg] token: ${tokenSrc} | domain: ${DOMAINS.map((d) => d.domain).join(", ")}`);
}
// ---------- /Konfigurasi dinamis ----------

// ---------- Gemini AI (analisis error Install Panel) ----------
// Kunci dari GEMINI_API_KEY (.env) atau dari Panel Admin (disimpan terenkripsi di MongoDB, menimpa .env).
let geminiKey = process.env.GEMINI_API_KEY || "";
let geminiSrc = geminiKey ? ".env" : "-";
{
  const g = await settings.findOne({ _id: "gemini_key" });
  if (g?.value) {
    try {
      geminiKey = unseal(g.value);
      geminiSrc = "panel (database)";
    } catch {
      console.error("[gemini] kunci di database tidak bisa didekripsi (BOT_TOKEN berubah?), memakai GEMINI_API_KEY dari .env");
    }
  }
}
const gemini = createGemini({ getKey: () => geminiKey });
// Install Panel untuk semua user (admin bisa matikan lewat menu). Default ikut PTERO_PUBLIC (on).
let ptPublic = process.env.PTERO_PUBLIC !== "off";
{
  const g = await settings.findOne({ _id: "pt_public" });
  if (g) ptPublic = !!g.value;
}
// ---------- /Gemini ----------

// ---------- Emoji premium (custom emoji) ----------
// Syarat Telegram: pemilik bot punya Telegram Premium (atau bot punya username Fragment).
// ID dikumpulkan lewat Panel Admin -> ✨ Emoji Premium (kirim emoji premium atau link pack).
const emojis = db.collection("emojis");
const aliasCol = db.collection("emoji_alias");
const emojiMap = new Map(); // emoji pack (tanpa VS16) -> custom_emoji_id
const aliasMap = new Map(); // pemetaan manual/otomatis: ikon UI -> custom_emoji_id
let premiumEnabled = true;
let lastEmojiError = null;
const EMOJI_ERR = /emoji|entit|icon/i;
const EMOJI_RE = /\p{Extended_Pictographic}(?:\uFE0F|\u200D\p{Extended_Pictographic}\uFE0F?)*/gu;
const LEAD_EMOJI = /^(\p{Extended_Pictographic}(?:\uFE0F|\u200D\p{Extended_Pictographic}\uFE0F?)*)\s*/u;
function norm(e) {
  return String(e).replace(/\uFE0F/g, "");
}
const premiumOn = () => premiumEnabled && (emojiMap.size > 0 || aliasMap.size > 0);

// Emoji yang dipakai di UI bot (untuk cakupan emoji premium)
const UI_ICONS = ["✅", "❌", "⚠️", "➕", "📋", "🌐", "🏠", "⬅️", "✖️", "🗑️", "🛠️", "⚙️", "🔑", "📊", "🔎", "🚫", "🩺", "🧪", "✨", "👋", "🎲", "🔁", "☁️", "✏️", "📝", "⏳", "↩️", "❓", "👇", "📛", "🔖"];
// Jika emoji persisnya tidak ada di pack, pakai emoji pack yang mirip (urut prioritas)
const ALIASES = {
  "✅": ["✔", "☑", "🟢", "👍", "🆗"], "❌": ["✖", "🚫", "⛔", "🔴", "👎"], "⚠": ["❗", "❕", "🚨", "⚡"],
  "➕": ["🆕", "✨", "⭐", "🔥"], "📋": ["📰", "🗞", "📄", "📑", "🗒"], "🌐": ["🌍", "🌎", "🌏", "📡", "🗺"],
  "🏠": ["🏡", "📍", "🔙"], "⬅": ["◀", "↩", "🔙", "👈"], "✖": ["❌", "🚫", "⛔"], "🗑": ["🚮", "❌", "🚫"],
  "🛠": ["🔧", "⚙", "🔨"], "⚙": ["🛠", "🔧"], "🔑": ["🔐", "🗝", "🔒"], "📊": ["📈", "📉", "🗞", "📰"],
  "🔎": ["🔍"], "🚫": ["⛔", "🔴", "❌"], "🩺": ["🔬", "🔍", "💉"], "🧪": ["🔬", "⚗"],
  "✨": ["⭐", "🌟", "💫", "🔥"], "👋": ["🙌", "🤝", "👏"], "🎲": ["🔄", "🔀", "🎯"], "🔁": ["🔄", "♻"],
  "☁": ["🌥", "🌐"], "✏": ["📝", "🖊"], "📝": ["✏", "🗒", "📰"], "⏳": ["⌛", "🕐"], "↩": ["◀", "🔙"],
  "❓": ["❔", "ℹ", "💡"], "👇": ["⬇", "👉", "🔽"], "📛": ["🏷", "📌", "🔖"], "🔖": ["📌", "🏷"],
};
function iconVia(ch) {
  const k = norm(ch);
  if (aliasMap.has(k)) return { id: aliasMap.get(k), via: "manual" };
  if (emojiMap.has(k)) return { id: emojiMap.get(k), via: "pack" };
  for (const a of ALIASES[k] || []) if (emojiMap.has(norm(a))) return { id: emojiMap.get(norm(a)), via: `mirip ${a}` };
  return null;
}
const idFor = (ch) => iconVia(ch)?.id || null;

// Warna tombol: hijau = pilih/buat, biru = navigasi, merah = hapus/batal
function styleFor(cd, text) {
  if (cd === "noop") return "link";
  if (/^✖/.test(text)) return "danger";
  if (/^(x:|xy:|a:dry:|a:dr:|a:dom:del$|a:ban$|a:emoji:reset$|a:pt:stop$|a:pt:keydel$|a:pt:wipe$|a:pt:ungo$|a:pt:trgo$)/.test(cd)) return "danger";
  if (/^(c:start$|c:ok$|c:rand$|c:d:|c:t:|s:|e:|a:dom:add$|a:emoji:add$|a:emoji:on$|a:emoji:auto$|a:tok$|a:unban$|a:rich$|a:diag$|a:stats$|a:find$|a:pt:go$|a:pt:new$|a:pt:key$|a:pt:d:|a:pt:em:|a:pt:th:|a:pt:tp:)/.test(cd)) return "success";
  return "primary";
}

// Pesan admin: "ikon UI + emoji premium" = pemetaan; emoji premium sendiri = emoji pack
function parseEmojiMessage(raw, ents) {
  const cust = (ents || []).filter((e) => e.type === "custom_emoji");
  const toks = cust.map((e) => ({ start: e.offset, end: e.offset + e.length, char: raw.slice(e.offset, e.offset + e.length), id: e.custom_emoji_id }));
  for (const m of raw.matchAll(EMOJI_RE)) {
    const start = m.index;
    const end = start + m[0].length;
    if (!cust.some((e) => start < e.offset + e.length && end > e.offset)) toks.push({ start, end, char: m[0] });
  }
  toks.sort((a, b) => a.start - b.start);
  const aliases = new Map();
  const bases = new Map();
  toks.forEach((t, i) => {
    if (!t.id) return;
    const prev = toks[i - 1];
    if (prev && !prev.id && !prev.used && /^[\s=:>→\-–—+]*$/.test(raw.slice(prev.end, t.start))) {
      prev.used = true;
      aliases.set(norm(prev.char), t.id);
    } else if (norm(t.char)) bases.set(norm(t.char), t.id);
  });
  return { aliases, bases };
}

// Petakan ikon UI yang belum tercakup ke emoji pack secara berurutan
async function autoFill() {
  const pool = [...new Set(emojiMap.values())];
  if (!pool.length) return 0;
  const ops = [];
  let i = 0;
  for (const icon of UI_ICONS) {
    if (iconVia(icon)) continue;
    const id = pool[i++ % pool.length];
    const k = norm(icon);
    aliasMap.set(k, id);
    ops.push({ updateOne: { filter: { _id: k }, update: { $set: { id } }, upsert: true } });
  }
  if (ops.length) await aliasCol.bulkWrite(ops);
  return ops.length;
}
function disablePremium(e) {
  premiumEnabled = false;
  lastEmojiError = e.description || e.message;
  console.error("[emoji] ditolak Telegram, emoji premium dimatikan:", lastEmojiError);
}

// Ganti emoji biasa di teks HTML dengan <tg-emoji> (kecuali di dalam <pre>, <code>, dan tag)
function premiumize(html) {
  if (!emojiMap.size && !aliasMap.size) return html;
  return html
    .split(/(<pre>[\s\S]*?<\/pre>|<code>[\s\S]*?<\/code>|<[^>]+>)/)
    .map((part, i) =>
      i % 2
        ? part
        : part.replace(EMOJI_RE, (m) => {
            const id = idFor(m);
            return id ? `<tg-emoji emoji-id="${id}">${m}</tg-emoji>` : m;
          })
    )
    .join("");
}

// Salinan keyboard: warna tombol + ikon emoji premium (emoji di awal teks tombol)
function prepKb(kb, premium, rich = false) {
  if (!kb?.inline_keyboard) return kb;
  return {
    inline_keyboard: kb.inline_keyboard.filter((row) => row.length).map((row) =>
      row.map((b) => {
        const nb = { ...b };
        const cd = b.callback_data || "";
        if (!nb.style) {
          const st = styleFor(cd, b.text);
          if (st !== "link" || rich) nb.style = st; // "link" hanya untuk tombol di dalam pesan
        }
        if (premium && !nb.icon_custom_emoji_id) {
          const m = nb.text.match(LEAD_EMOJI);
          const id = m && idFor(m[1]);
          if (id) {
            nb.icon_custom_emoji_id = id;
            nb.text = nb.text.slice(m[0].length) || nb.text;
          }
        }
        return nb;
      })
    ),
  };
}

async function loadPack(name) {
  const set = await tg("getStickerSet", { name });
  const ops = [];
  let added = 0;
  for (const st of set.stickers || []) {
    if (!st.custom_emoji_id || !st.emoji) continue;
    const k = norm(st.emoji);
    if (emojiMap.has(k)) continue; // yang pertama menang
    emojiMap.set(k, st.custom_emoji_id);
    ops.push({ updateOne: { filter: { _id: k }, update: { $set: { id: st.custom_emoji_id } }, upsert: true } });
    added++;
  }
  if (ops.length) await emojis.bulkWrite(ops);
  return { title: set.title, total: (set.stickers || []).length, added };
}

for (const d of await emojis.find().toArray()) emojiMap.set(d._id, d.id);
for (const d of await aliasCol.find().toArray()) aliasMap.set(d._id, d.id);
for (const n of (process.env.EMOJI_PACKS || "NewsEmoji").split(",").map((x) => x.trim()).filter(Boolean)) {
  try {
    const r = await loadPack(n);
    console.log(`[emoji] pack ${n}: +${r.added} emoji`);
  } catch (e) {
    console.error(`[emoji] pack ${n} gagal:`, e.description || e.message);
  }
}
console.log(`[emoji] terdaftar: ${emojiMap.size} dari pack, ${aliasMap.size} pemetaan`);
// ---------- /Emoji premium ----------

// ---------- Cloudflare ----------
async function cf(zone, method, path, body, token = cfToken) {
  const res = await fetch(`https://api.cloudflare.com/client/v4/zones/${zone}${path}`, {
    method,
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: body ? JSON.stringify(body) : undefined,
  });
  const json = await res.json();
  if (!json.success) throw new Error(json.errors?.[0]?.message || "Cloudflare error");
  return json.result;
}

const cfBody = (type, full, content, proxied) => ({
  type,
  name: full,
  content,
  ttl: 1,
  proxied: TYPES[type].proxy ? !!proxied : false,
  ...(type === "MX" ? { priority: 10 } : {}),
});

// ---------- Helpers ----------
const esc = (s) => String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
const withFull = (r) => ({ ...r, full: `${r.name}.${r.domain}` });
const date = (d) => new Date(d).toISOString().slice(0, 10);

function table(rows) {
  const head = ["SUBDOMAIN", "TYPE", "TARGET"];
  const data = rows.map((r) => [r.full, r.type, r.target]);
  const w = head.map((h, i) => Math.max(h.length, ...data.map((d) => d[i].length)));
  const line = (c) => c.map((x, i) => x.padEnd(w[i])).join(" | ");
  return [line(head), w.map((x) => "-".repeat(x)).join("-+-"), ...data.map(line)].join("\n");
}

function publicV4(ip) {
  const [a, b] = ip.split(".").map(Number);
  if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
  if (a === 100 && b >= 64 && b <= 127) return false;
  if (a === 169 && b === 254) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && b === 168) return false;
  return true;
}

function validateTarget(type, raw) {
  const v = raw.trim();
  if (type === "A") {
    if (!net.isIPv4(v)) return { error: "Bukan IPv4 yang valid." };
    if (!publicV4(v)) return { error: "IP private/reserved tidak diperbolehkan." };
    return { value: v };
  }
  if (type === "AAAA") {
    if (!net.isIPv6(v)) return { error: "Bukan IPv6 yang valid." };
    if (/^(::1?$|f[cd]|fe[89ab])/i.test(v)) return { error: "IPv6 private/reserved tidak diperbolehkan." };
    return { value: v.toLowerCase() };
  }
  if (type === "CNAME" || type === "MX") {
    const h = v.toLowerCase().replace(/\.$/, "");
    if (!HOST_RE.test(h)) return { error: "Domain tidak valid." };
    if (type === "CNAME" && DOMAINS.some((d) => h === d.domain || h.endsWith("." + d.domain)))
      return { error: "Tujuan CNAME tidak boleh domain milik bot ini." };
    return { value: h };
  }
  if (type === "TXT") {
    if (!v || v.length > 255) return { error: "Teks harus 1-255 karakter." };
    return { value: v };
  }
  return { error: "Tipe tidak dikenal." };
}

async function checkName(name, domain) {
  if (!NAME_RE.test(name)) return "Nama hanya boleh huruf kecil, angka, dan tanda minus (3-30 karakter).";
  if (RESERVED.includes(name)) return "Nama itu dicadangkan, pilih nama lain.";
  if (await subs.findOne({ name, domain })) return "Nama itu sudah dipakai di domain ini.";
  return null;
}

async function removeDoc(doc) {
  const d = DOMAINS.find((x) => x.domain === doc.domain);
  if (d) await cf(d.zone, "DELETE", `/dns_records/${doc.recordId}`).catch(() => {});
  await subs.deleteOne({ _id: doc._id });
}

// ---------- Tabel (rich message Bot API 10.1+, fallback <pre>) ----------
// RICH_TABLES=off untuk mematikan tabel native dan selalu memakai <pre>.
let lastRichError = null;
let richOn = !["off", "0", "false"].includes(String(process.env.RICH_TABLES || "on").toLowerCase());
const cell = (c) => String(c ?? "") || "-";
const textTable = (head, data) => {
  const w = head.map((h, i) => Math.max(h.length, ...data.map((r) => cell(r[i]).length)));
  const line = (c) => c.map((x, i) => cell(x).padEnd(w[i])).join(" | ");
  return [line(head), w.map((x) => "-".repeat(x)).join("-+-"), ...data.map(line)].join("\n");
};
// Tabel dua kolom berlabel (Info/Nilai dst.) tampil tanpa baris judul; selain itu tabel daftar dengan header.
const KV_HEADS = new Set(["Info", "Pilihan", "Status", "Mode", "Cara", "Langkah", "Fitur"]);
const MONO_LABELS = new Set(["Target", "Subdomain", "Token", "Zone ID", "Owner", "Contoh", "Target sekarang"]);
const MONO_COLS = new Set(["Target", "Zone ID", "Target sekarang"]);
const isNum = (c) => /^\d+$/.test(cell(c));

function richTable(head, data, title = "") {
  const cap = title ? `<caption>${title}</caption>` : "";
  if (head.length === 2 && KV_HEADS.has(head[0])) {
    const rows = data
      .map((r) => {
        const v = esc(cell(r[1]));
        return `<tr><td><b>${esc(cell(r[0]))}</b></td><td>${MONO_LABELS.has(String(r[0])) ? `<code>${v}</code>` : v}</td></tr>`;
      })
      .join("");
    return `<table bordered>${cap}${rows}</table>`;
  }
  const right = head.map((_, i) => data.length > 0 && data.every((r) => isNum(r[i])));
  const th = head.map((h) => `<th>${esc(h)}</th>`).join("");
  const rows = data
    .map(
      (r) =>
        "<tr>" +
        head
          .map((h, i) => {
            const v = esc(cell(r[i]));
            return `<td${right[i] ? ' align="right"' : ""}>${MONO_COLS.has(h) ? `<code>${v}</code>` : v}</td>`;
          })
          .join("") +
        "</tr>"
    )
    .join("");
  return `<table bordered striped${head.length >= 4 ? " compact" : ""}>${cap}<tr>${th}</tr>${rows}</table>`;
}

// Pisahkan baris judul ("ikon <b>Judul</b>") dari baris lain di intro: judul -> <caption> tabel
function splitIntro(intro) {
  const lines = String(intro || "").split("\n").map((l) => l.trim()).filter(Boolean);
  const i = lines.findIndex((l) => /^(?:[^<\s]+\s+)?<b>.+<\/b>/.test(l));
  if (i < 0) return { before: lines, title: "", after: [] };
  return { before: lines.slice(0, i), title: lines[i].replace(/<\/?b>/g, ""), after: lines.slice(i + 1) };
}
const paras = (html) =>
  html.split("\n").map((l) => l.trim()).filter(Boolean).map((l) => `<p>${l}</p>`).join("");

async function tg(method, body) {
  const res = await fetch(`https://api.telegram.org/bot${BOT_TOKEN}/${method}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const j = await res.json().catch(() => ({}));
  if (!j.ok) {
    const e = new Error(j.description || `HTTP ${res.status}`);
    e.description = j.description || "";
    e.code = res.status;
    throw e;
  }
  return j.result;
}

// Tombol di dalam pesan (bentuk pil, Bot API 10.3): <tg-button-row> berisi <tg-button>.
// Maks 8 tombol per baris dan 10 baris per pesan; lebih dari itu memakai keyboard biasa.
const attr = (v) => esc(v).replace(/"/g, "&quot;");
function richButtons(kb, premium) {
  const rows = (kb?.inline_keyboard || []).filter((r) => r.length);
  if (!rows.length) return { html: "", rows: 0 };
  const styled = prepKb({ inline_keyboard: rows }, false, true).inline_keyboard; // hanya untuk warna (style)
  const html = styled
    .map((row) => {
      const items = row
        .map((b) => {
          const label = premium ? premiumize(esc(b.text)) : esc(b.text);
          const st = b.style ? ` style="${b.style}"` : "";
          if (b.callback_data) return `<tg-button type="callback_data"${st} data="${attr(b.callback_data)}">${label}</tg-button>`;
          if (b.url) return `<tg-button type="url"${st} url="${attr(b.url)}">${label}</tg-button>`;
          return "";
        })
        .join("");
      return `<tg-button-row align="center">${items}</tg-button-row>`;
    })
    .join("");
  return { html, rows: rows.length };
}

// intro/outro = HTML sederhana (<b>, <code>); head/data = teks polos (di-escape otomatis)
async function screen(ctx, { intro = "", head, data, outro = "" }, kb) {
  const classic = `${intro}\n\n<pre>${esc(textTable(head, data))}</pre>` + (outro ? `\n${outro}` : "");
  if (!richOn) return render(ctx, classic, kb);

  const uid = ctx.from.id;
  const chat_id = ctx.chat.id;
  const mid = ctx.callbackQuery?.message?.message_id || (await getSess(uid))?.mid;
  const sp = splitIntro(intro);
  const after = [...sp.after, ...String(outro || "").split("\n").map((l) => l.trim()).filter(Boolean)];
  let lastErr;
  for (const premium of premiumOn() ? [true, false] : [false]) {
    const fx = premium ? premiumize : (x) => x;
    const rb = richButtons(kb, premium);
    const pill = rb.rows > 0 && rb.rows <= 10;
    const html = fx(paras(sp.before.join("\n"))) + fx(richTable(head, data, sp.title)) + fx(paras(after.join("\n"))) + (pill ? rb.html : "");
    const reply_markup = pill ? undefined : prepKb(kb, premium);
    try {
      if (mid) {
        try {
          await tg("editMessageText", { chat_id, message_id: mid, rich_message: { html }, reply_markup });
          await setSess(uid, { mid });
          return;
        } catch (e) {
          if (/not modified/i.test(e.description)) return;
          if (e.code === 404) throw e; // metode belum didukung server Bot API
          if (premium && EMOJI_ERR.test(e.description)) throw e;
        }
      }
      const m = await tg("sendRichMessage", { chat_id, rich_message: { html }, reply_markup });
      await setSess(uid, { mid: m.message_id });
      if (mid) ctx.api.deleteMessage(chat_id, mid).catch(() => {});
      return;
    } catch (e) {
      lastErr = e;
      if (premium && EMOJI_ERR.test(e.description || e.message || "")) {
        disablePremium(e);
        continue; // coba lagi tanpa emoji premium
      }
      break;
    }
  }
  lastRichError = lastErr?.description || lastErr?.message || "unknown";
  console.error("[rich] gagal, pakai tampilan <pre>:", lastRichError);
  if (lastErr?.code === 404) richOn = false;
  return render(ctx, classic, kb);
}
// Satu baris status/pesan dalam bentuk tabel
const note = (ctx, status, detail, kb, intro = "") =>
  screen(ctx, { intro, head: ["Status", "Detail"], data: [[status, String(detail)]] }, kb);
// Ringkasan pilihan wizard
const selRows = (s) => [["Domain", s.domain], ["Tipe", s.type], ["Nama", s.name], ["Target", s.target]].filter(([, v]) => v);
// ---------- /Tabel ----------

// ---------- Bot & render ----------
const bot = new Bot(BOT_TOKEN);

async function renderOnce(ctx, text, kb, { fresh = false } = {}, premium = false) {
  const body = premium ? premiumize(text) : text;
  const opts = { parse_mode: "HTML", reply_markup: prepKb(kb, premium), link_preview_options: { is_disabled: true } };
  const uid = ctx.from.id;
  const notModified = (e) => /not modified/i.test(e.description || e.message || "");
  let oldMid = null;
  if (!fresh && ctx.callbackQuery?.message) {
    oldMid = ctx.callbackQuery.message.message_id;
    await setSess(uid, { mid: oldMid });
    try {
      await ctx.editMessageText(body, opts);
      return;
    } catch (e) {
      if (notModified(e)) return; // else: mis. pesan rich tidak bisa diedit jadi teks -> kirim baru
    }
  } else if (!fresh) {
    const s = await getSess(uid);
    if (s?.mid) {
      oldMid = s.mid;
      try {
        await ctx.api.editMessageText(ctx.chat.id, s.mid, body, opts);
        return;
      } catch (e) {
        if (notModified(e)) return;
      }
    }
  }
  const m = await ctx.reply(body, opts);
  await setSess(uid, { mid: m.message_id });
  if (oldMid) ctx.api.deleteMessage(ctx.chat.id, oldMid).catch(() => {});
}

async function render(ctx, text, kb, o = {}) {
  const premium = premiumOn();
  try {
    return await renderOnce(ctx, text, kb, o, premium);
  } catch (e) {
    if (premium && EMOJI_ERR.test(e.description || e.message || "")) {
      disablePremium(e);
      return renderOnce(ctx, text, kb, o, false);
    }
    throw e;
  }
}

// hanya chat pribadi
bot.use(async (ctx, next) => {
  if (ctx.chat && ctx.chat.type !== "private") return;
  await next();
});
// blokir user yang di-ban
bot.use(async (ctx, next) => {
  if (ctx.from && !isAdmin(ctx.from.id) && (await bans.findOne({ _id: ctx.from.id }))) return;
  await next();
});
// selalu jawab callback (hilangkan loading di tombol)
bot.use(async (ctx, next) => {
  await next();
  if (ctx.callbackQuery) await ctx.answerCallbackQuery().catch(() => {});
});

// ---------- Menu utama ----------
const SCRIPT_URL = process.env.SCRIPT_URL || "https://github.com/ditt12/subdomain";
function homeKb(uid) {
  const kb = new InlineKeyboard()
    .text("➕ Buat Subdomain", "c:start").row()
    .text("📋 Subdomain Saya", "l:0").row()
    .text("🌐 Domain", "dm").text("❓ Bantuan", "hp");
  if (ptPublic || isAdmin(uid)) kb.row().text("🦅 Install Panel", "a:pt");
  kb.row().url("📦 Script GitHub", SCRIPT_URL);
  if (isAdmin(uid)) kb.row().text("🛠 Admin", "a:menu");
  return kb;
}

async function showHome(ctx, opts) {
  await resetFlow(ctx.from.id);
  const count = await subs.countDocuments({ userId: ctx.from.id });
  await screen(
    ctx,
    {
      intro: `👋 <b>Halo, ${esc(ctx.from.first_name)}!</b>\nBuat subdomain <b>gratis</b> lewat tombol di bawah.`,
      head: ["Info", "Nilai"],
      data: [
        ["Subdomain kamu", `${count}/${LIMIT_TXT}`],
        ["Domain tersedia", String(DOMAINS.length)],
        ["Tipe record", Object.keys(TYPES).join(", ")],
      ],
      outro: "Pilih menu 👇",
    },
    homeKb(ctx.from.id)
  );
}

bot.command(["start", "menu"], async (ctx) => {
  await setSess(ctx.from.id, { mid: null });
  await showHome(ctx, { fresh: true });
});
bot.command("myid", (ctx) => ctx.reply(`ID kamu: <code>${ctx.from.id}</code>`, { parse_mode: "HTML" }));
bot.callbackQuery("m:home", (ctx) => showHome(ctx));
bot.callbackQuery("noop", () => {});

bot.callbackQuery("dm", async (ctx) => {
  const data = [];
  for (const d of DOMAINS) data.push([d.domain, String(await subs.countDocuments({ domain: d.domain }))]);
  await screen(
    ctx,
    { intro: "🌐 <b>Domain tersedia</b>", head: ["Domain", "Subdomain terdaftar"], data },
    new InlineKeyboard().text("➕ Buat Subdomain", "c:start").row().text("🏠 Menu", "m:home")
  );
});

bot.callbackQuery("hp", (ctx) =>
  screen(
    ctx,
    {
      intro: "❓ <b>Bantuan</b>",
      head: ["Tipe", "Fungsi", "Contoh target"],
      data: [
        ["A", TYPE_DESC.A, "203.0.113.10"],
        ["AAAA", TYPE_DESC.AAAA, "2001:db8::1"],
        ["CNAME", TYPE_DESC.CNAME, "user.github.io"],
        ["TXT", TYPE_DESC.TXT, "v=spf1 -all"],
        ["MX", TYPE_DESC.MX, "mx.example.com"],
      ],
      outro: "Record NS (nameserver) tidak tersedia.\n⚠️ Dilarang untuk phishing, scam, malware, dan spam. Pelanggar di-ban dan subdomainnya dihapus.",
    },
    new InlineKeyboard().text("🏠 Menu", "m:home")
  )
);

// ---------- Wizard: buat subdomain ----------
const PREV = { type: "domain", name: "type", target: "name", confirm: "target" };

async function showStep(ctx, s, err) {
  const e = err ? `❌ ${esc(err)}\n\n` : "";
  const head = [
    s.domain && `🌐 Domain: <b>${esc(s.domain)}</b>`,
    s.type && `🔖 Tipe: <b>${s.type}</b>`,
    s.name && `📛 Nama: <b>${esc(s.name)}</b>`,
  ].filter(Boolean).join("\n");
  const nav = (kb) => kb.text("⬅️ Kembali", "c:back").text("✖ Batal", "m:home");

  if (s.step === "domain") {
    const kb = new InlineKeyboard();
    DOMAINS.forEach((d, i) => {
      kb.text(d.domain, `c:d:${i}`);
      if (i % 2) kb.row();
    });
    if (DOMAINS.length % 2) kb.row();
    return screen(
      ctx,
      {
        intro: `${e}➕ <b>Buat Subdomain</b>\nPilih domain lewat tombol 👇`,
        head: ["No", "Domain"],
        data: DOMAINS.map((d, i) => [String(i + 1), d.domain]),
      },
      kb.text("✖ Batal", "m:home")
    );
  }
  if (s.step === "type") {
    const kb = new InlineKeyboard();
    Object.entries(TYPES).forEach(([k, t]) => kb.text(t.label, `c:t:${k}`).row());
    return screen(
      ctx,
      { intro: `${e}Pilih <b>tipe record</b> 👇`, head: ["Tipe", "Fungsi"], data: Object.keys(TYPES).map((k) => [k, TYPE_DESC[k]]) },
      nav(kb)
    );
  }
  if (s.step === "name") {
    const kb = new InlineKeyboard().text("🎲 Acak", "c:rand").row();
    return screen(
      ctx,
      {
        intro: `${e}Ketik <b>nama subdomain</b> (huruf kecil, angka, -; 3-30 karakter) atau tekan 🎲 Acak.`,
        head: ["Pilihan", "Nilai"],
        data: selRows(s),
      },
      nav(kb)
    );
  }
  if (s.step === "target") {
    return screen(
      ctx,
      { intro: `${e}${TYPES[s.type].ask}`, head: ["Pilihan", "Nilai"], data: selRows(s) },
      nav(new InlineKeyboard())
    );
  }
  if (s.step === "confirm") {
    const kb = new InlineKeyboard();
    if (TYPES[s.type].proxy) kb.text(`☁️ Proxy Cloudflare: ${s.proxied ? "ON ✅" : "OFF"}`, "c:px").row();
    kb.text("✅ Buat Sekarang", "c:ok").row();
    return screen(
      ctx,
      {
        intro: "📝 <b>Konfirmasi</b>",
        head: ["Subdomain", "Tipe", "Target", "Proxy"],
        data: [[`${s.name}.${s.domain}`, s.type, s.target, TYPES[s.type].proxy ? (s.proxied ? "ON" : "OFF") : "-"]],
      },
      nav(kb)
    );
  }
}

const flow = async (ctx) => {
  const s = await getSess(ctx.from.id);
  if (!s?.step) {
    await showHome(ctx);
    return null;
  }
  return s;
};

bot.callbackQuery("c:start", async (ctx) => {
  const count = await subs.countDocuments({ userId: ctx.from.id });
  if (count >= MAX_PER_USER && !isAdmin(ctx.from.id))
    return screen(
      ctx,
      {
        intro: "❌ <b>Batas subdomain tercapai</b>",
        head: ["Info", "Nilai"],
        data: [["Batas", LIMIT_TXT], ["Terpakai", String(count)]],
        outro: "Hapus salah satu dulu lewat 📋 Subdomain Saya.",
      },
      new InlineKeyboard().text("📋 Subdomain Saya", "l:0").row().text("🏠 Menu", "m:home")
    );
  await resetFlow(ctx.from.id);
  await setSess(ctx.from.id, { step: "domain" });
  await showStep(ctx, await getSess(ctx.from.id));
});

bot.callbackQuery(/^c:d:(\d+)$/, async (ctx) => {
  if (!(await flow(ctx))) return;
  const i = Number(ctx.match[1]);
  if (!DOMAINS[i]) return;
  await setSess(ctx.from.id, { domain: DOMAINS[i].domain, domainIdx: i, step: "type" });
  await showStep(ctx, await getSess(ctx.from.id));
});

bot.callbackQuery(/^c:t:(\w+)$/, async (ctx) => {
  if (!(await flow(ctx))) return;
  if (!TYPES[ctx.match[1]]) return;
  await setSess(ctx.from.id, { type: ctx.match[1], step: "name" });
  await showStep(ctx, await getSess(ctx.from.id));
});

bot.callbackQuery("c:rand", async (ctx) => {
  const s = await flow(ctx);
  if (!s) return;
  for (let i = 0; i < 5; i++) {
    const n = "s" + crypto.randomBytes(4).toString("hex");
    if (!(await subs.findOne({ name: n, domain: s.domain }))) {
      await setSess(ctx.from.id, { name: n, step: "target" });
      break;
    }
  }
  await showStep(ctx, await getSess(ctx.from.id));
});

bot.callbackQuery("c:back", async (ctx) => {
  const s = await flow(ctx);
  if (!s) return;
  const prev = PREV[s.step];
  if (!prev) return showHome(ctx);
  await setSess(ctx.from.id, { step: prev });
  await showStep(ctx, await getSess(ctx.from.id));
});

bot.callbackQuery("c:px", async (ctx) => {
  const s = await flow(ctx);
  if (!s || s.step !== "confirm") return;
  await setSess(ctx.from.id, { proxied: !s.proxied });
  await showStep(ctx, await getSess(ctx.from.id));
});

bot.callbackQuery("c:ok", async (ctx) => {
  const s = await flow(ctx);
  if (!s || s.step !== "confirm") return;
  const d = DOMAINS.find((x) => x.domain === s.domain);
  if (!d)
    return note(ctx, "❌ Gagal", "Domain sudah tidak tersedia. Ulangi dari awal.", new InlineKeyboard().text("🔁 Coba Lagi", "c:start").row().text("🏠 Menu", "m:home"));
  const uid = ctx.from.id;
  const snap = { ...s }; // salinan, karena sesi direset setelah selesai
  const full = `${s.name}.${d.domain}`;
  await render(ctx, "⏳ Membuat subdomain...", new InlineKeyboard());

  let record;
  try {
    if ((await subs.countDocuments({ userId: uid })) >= MAX_PER_USER && !isAdmin(uid))
      throw new Error(`Batas ${MAX_PER_USER} subdomain tercapai.`);
    if (await subs.findOne({ name: s.name, domain: d.domain })) throw new Error("Nama itu sudah dipakai.");
    // jangan menimpa/menambah record yang sudah ada di zone (mencegah pembajakan)
    const existing = await cf(d.zone, "GET", `/dns_records?name=${encodeURIComponent(full)}`);
    if (existing.length) throw new Error("Nama itu sudah dipakai di DNS.");

    record = await cf(d.zone, "POST", "/dns_records", cfBody(s.type, full, s.target, s.proxied));
    await subs.insertOne({
      name: s.name, domain: d.domain, type: s.type, target: s.target,
      proxied: TYPES[s.type].proxy ? !!s.proxied : false,
      recordId: record.id, userId: uid, username: ctx.from.username || null, createdAt: new Date(),
    });
  } catch (e) {
    if (record) await cf(d.zone, "DELETE", `/dns_records/${record.id}`).catch(() => {});
    await resetFlow(uid);
    return note(ctx, "❌ Gagal", e.message, new InlineKeyboard().text("🔁 Coba Lagi", "c:start").row().text("🏠 Menu", "m:home"));
  }

  await resetFlow(uid);
  await screen(
    ctx,
    {
      intro: "✅ <b>Subdomain dibuat</b>",
      head: ["Subdomain", "Tipe", "Target", "Proxy"],
      data: [[`${snap.name}.${d.domain}`, snap.type, snap.target, TYPES[snap.type].proxy ? (snap.proxied ? "ON" : "OFF") : "-"]],
      outro: "DNS butuh beberapa menit untuk aktif.",
    },
    new InlineKeyboard()
      .text("📋 Subdomain Saya", "l:0").row()
      .text("➕ Buat Lagi", "c:start").text("🏠 Menu", "m:home")
  );
});

// ---------- Daftar & detail ----------
const PER_PAGE = 5;

bot.callbackQuery(/^l:(\d+)$/, async (ctx) => {
  await resetFlow(ctx.from.id);
  const uid = ctx.from.id;
  const total = await subs.countDocuments({ userId: uid });
  if (!total)
    return note(
      ctx,
      "📋 Kosong",
      "Kamu belum punya subdomain.",
      new InlineKeyboard().text("➕ Buat Subdomain", "c:start").row().text("🏠 Menu", "m:home")
    );
  const pages = Math.ceil(total / PER_PAGE);
  const p = Math.min(Number(ctx.match[1]), pages - 1);
  const rows = (await subs.find({ userId: uid }).sort({ createdAt: 1 }).skip(p * PER_PAGE).limit(PER_PAGE).toArray()).map(withFull);

  const kb = new InlineKeyboard();
  rows.forEach((r) => kb.text(`🌐 ${r.full}`, `s:${r._id}`).row());
  if (pages > 1) {
    if (p > 0) kb.text("◀️", `l:${p - 1}`);
    kb.text(`${p + 1}/${pages}`, "noop");
    if (p < pages - 1) kb.text("▶️", `l:${p + 1}`);
    kb.row();
  }
  kb.text("➕ Buat", "c:start").text("🏠 Menu", "m:home");
  await screen(
    ctx,
    {
      intro: `📋 <b>Subdomain kamu</b> (${total}/${LIMIT_TXT})`,
      head: ["Subdomain", "Tipe", "Target", "Dibuat"],
      data: rows.map((r) => [r.full, r.type, r.target, date(r.createdAt)]),
      outro: "Tekan salah satu untuk kelola 👇",
    },
    kb
  );
});

async function loadOwned(ctx, id) {
  const doc = await subs.findOne({ _id: new ObjectId(id) });
  if (!doc) {
    await note(ctx, "❌ Gagal", "Subdomain tidak ditemukan.", new InlineKeyboard().text("🏠 Menu", "m:home"));
    return null;
  }
  if (doc.userId !== ctx.from.id && !isAdmin(ctx.from.id)) {
    await note(ctx, "❌ Gagal", "Itu bukan subdomain kamu.", new InlineKeyboard().text("🏠 Menu", "m:home"));
    return null;
  }
  return doc;
}

async function showDetail(ctx, id) {
  const doc = await loadOwned(ctx, id);
  if (!doc) return;
  const own = doc.userId === ctx.from.id;
  const kb = new InlineKeyboard()
    .text("✏️ Ubah Target", `e:${doc._id}`).text("🗑 Hapus", `x:${doc._id}`).row()
    .text("⬅️ Kembali", own ? "l:0" : "a:menu");
  const info = [
    ["Subdomain", `${doc.name}.${doc.domain}`],
    ["Tipe", doc.type],
    ["Target", doc.target],
  ];
  if (TYPES[doc.type]?.proxy) info.push(["Proxy", doc.proxied ? "ON" : "OFF"]);
  info.push(["Dibuat", date(doc.createdAt)]);
  if (!own) info.push(["Owner", `${doc.userId}${doc.username ? " @" + doc.username : ""}`]);
  await screen(ctx, { intro: "🌐 <b>Detail Subdomain</b>", head: ["Info", "Nilai"], data: info }, kb);
}

bot.callbackQuery(/^s:([a-f0-9]{24})$/, async (ctx) => {
  await resetFlow(ctx.from.id);
  await showDetail(ctx, ctx.match[1]);
});

bot.callbackQuery(/^x:([a-f0-9]{24})$/, async (ctx) => {
  const doc = await loadOwned(ctx, ctx.match[1]);
  if (!doc) return;
  await screen(
    ctx,
    {
      intro: "⚠️ <b>Yakin hapus subdomain ini?</b>",
      head: ["Subdomain", "Tipe", "Target"],
      data: [[`${doc.name}.${doc.domain}`, doc.type, doc.target]],
    },
    new InlineKeyboard().text("✅ Ya, hapus", `xy:${doc._id}`).text("✖ Batal", `s:${doc._id}`)
  );
});

bot.callbackQuery(/^xy:([a-f0-9]{24})$/, async (ctx) => {
  const doc = await loadOwned(ctx, ctx.match[1]);
  if (!doc) return;
  await removeDoc(doc);
  const own = doc.userId === ctx.from.id;
  await screen(
    ctx,
    {
      intro: "🗑 <b>Subdomain dihapus</b>",
      head: ["Subdomain", "Tipe", "Target"],
      data: [[`${doc.name}.${doc.domain}`, doc.type, doc.target]],
    },
    new InlineKeyboard().text(own ? "📋 Subdomain Saya" : "🛠 Admin", own ? "l:0" : "a:menu").row().text("🏠 Menu", "m:home")
  );
});

bot.callbackQuery(/^e:([a-f0-9]{24})$/, async (ctx) => {
  const doc = await loadOwned(ctx, ctx.match[1]);
  if (!doc) return;
  await resetFlow(ctx.from.id);
  await setSess(ctx.from.id, { step: "edit", editId: String(doc._id) });
  await screen(
    ctx,
    {
      intro: `✏️ <b>Ubah target</b>\n${TYPES[doc.type].ask}`,
      head: ["Subdomain", "Tipe", "Target sekarang"],
      data: [[`${doc.name}.${doc.domain}`, doc.type, doc.target]],
    },
    new InlineKeyboard().text("✖ Batal", `s:${doc._id}`)
  );
});

// ---------- Input teks (nama, target, admin) ----------
bot.on("message:text", async (ctx) => {
  if (ctx.message.text.startsWith("/")) return;
  const uid = ctx.from.id;
  const s = await getSess(uid);
  if (!s?.step) return;
  ctx.deleteMessage().catch(() => {});
  const text = ctx.message.text.trim();

  if (s.step === "name") {
    const name = text.toLowerCase();
    const err = await checkName(name, s.domain);
    if (err) return showStep(ctx, s, err);
    await setSess(uid, { name, step: "target" });
    return showStep(ctx, await getSess(uid));
  }

  if (s.step === "target") {
    const r = validateTarget(s.type, text);
    if (r.error) return showStep(ctx, s, r.error);
    await setSess(uid, { target: r.value, proxied: false, step: "confirm" });
    return showStep(ctx, await getSess(uid));
  }

  if (s.step === "edit") {
    const doc = await loadOwned(ctx, s.editId);
    if (!doc) return;
    const r = validateTarget(doc.type, text);
    if (r.error)
      return screen(
        ctx,
        {
          intro: `❌ ${esc(r.error)}\n${TYPES[doc.type].ask}`,
          head: ["Subdomain", "Tipe", "Target sekarang"],
          data: [[`${doc.name}.${doc.domain}`, doc.type, doc.target]],
        },
        new InlineKeyboard().text("✖ Batal", `s:${doc._id}`)
      );
    const d = DOMAINS.find((x) => x.domain === doc.domain);
    try {
      await cf(d.zone, "PATCH", `/dns_records/${doc.recordId}`, { content: r.value });
    } catch (e) {
      return note(ctx, "❌ Gagal", e.message, new InlineKeyboard().text("⬅️ Kembali", `s:${doc._id}`));
    }
    await subs.updateOne({ _id: doc._id }, { $set: { target: r.value } });
    await resetFlow(uid);
    return showDetail(ctx, s.editId);
  }

  if (s.step.startsWith("pt_")) return ptText(ctx, s, text);

  // --- admin ---
  if (!isAdmin(uid)) return;
  const back = new InlineKeyboard().text("⬅️ Panel Admin", "a:menu");

  if (s.step === "tok") {
    const t = text.replace(/^Bearer\s+/i, "").replace(/^["']|["']$/g, "").trim();
    const kbBack = new InlineKeyboard().text("✖ Batal", "a:cfg");
    if (!/^[A-Za-z0-9_-]{20,200}$/.test(t))
      return note(ctx, "❌ Gagal", "Format token tidak valid. Kirim token saja (tanpa spasi), atau tekan Batal.", kbBack);
    const chk = await checkToken(t);
    const rows = chk.zones.map((z) => [z.domain, z.ok ? "✅" : "❌ " + z.err]);
    if (!chk.ok)
      return screen(
        ctx,
        {
          intro: "❌ <b>Token ditolak, tidak disimpan</b>",
          head: ["Domain", "Akses DNS"],
          data: rows.length ? rows : [["-", chk.error]],
          outro: `Verifikasi Cloudflare: ${esc(chk.status)}\nKirim token lain, atau tekan Batal.`,
        },
        kbBack
      );
    cfToken = t;
    tokenSrc = "panel (database)";
    await settings.updateOne({ _id: "cf_token" }, { $set: { value: seal(t), at: new Date() } }, { upsert: true });
    await resetFlow(uid);
    return screen(
      ctx,
      {
        intro: "✅ <b>Token Cloudflare diganti</b>",
        head: ["Domain", "Akses DNS"],
        data: rows,
        outro: `Token: <code>${esc(maskToken(t))}</code>\nStatus: ${esc(chk.status)}`,
      },
      new InlineKeyboard().text("⚙️ Cloudflare", "a:cfg").row().text("🛠 Panel Admin", "a:menu")
    );
  }

  if (s.step === "domadd") {
    const items = text.toLowerCase().split(/[\s,;]+/).filter(Boolean);
    if (!items.length)
      return note(ctx, "❌ Gagal", "Tidak ada input. Kirim dengan format domain:zoneid.", new InlineKeyboard().text("✖ Batal", "a:dom"));
    const rows = [];
    for (const it of items) {
      const m = it.match(/^([a-z0-9][a-z0-9.-]*\.[a-z]{2,}):([a-f0-9]{32})$/);
      if (!m) {
        rows.push([it.slice(0, 40), "❌ format salah (domain:zoneid)"]);
        continue;
      }
      const [, domain, zone] = m;
      try {
        await cf(zone, "GET", "/dns_records?per_page=1");
      } catch (e) {
        rows.push([domain, "❌ " + e.message]);
        continue;
      }
      const i = DOMAINS.findIndex((x) => x.domain === domain);
      const entry = { domain, zone, src: "db" };
      if (i >= 0) DOMAINS[i] = entry;
      else DOMAINS.push(entry);
      await domCol.updateOne({ _id: domain }, { $set: { zone, at: new Date() } }, { upsert: true });
      const rem = await settings.findOne({ _id: "removed_domains" });
      if (rem?.list?.includes(domain))
        await settings.updateOne({ _id: "removed_domains" }, { $set: { list: rem.list.filter((x) => x !== domain) } });
      rows.push([domain, i >= 0 ? "✅ zone diperbarui" : "✅ ditambahkan"]);
    }
    await resetFlow(uid);
    return screen(
      ctx,
      { intro: "🌐 <b>Hasil tambah domain</b>", head: ["Domain", "Hasil"], data: rows },
      new InlineKeyboard()
        .text("➕ Tambah Lagi", "a:dom:add").text("🌐 Kelola Domain", "a:dom").row()
        .text("⬅️ Panel Admin", "a:menu")
    );
  }

  if (s.step === "emoji") {
    const raw = ctx.message.text;
    const { aliases, bases } = parseEmojiMessage(raw, ctx.message.entities);
    const link = raw.match(/addemoji\/([A-Za-z0-9_]+)/);
    const opsE = [...bases].map(([k, id]) => {
      emojiMap.set(k, id);
      return { updateOne: { filter: { _id: k }, update: { $set: { id } }, upsert: true } };
    });
    const opsA = [...aliases].map(([k, id]) => {
      aliasMap.set(k, id);
      return { updateOne: { filter: { _id: k }, update: { $set: { id } }, upsert: true } };
    });
    if (opsE.length) await emojis.bulkWrite(opsE);
    if (opsA.length) await aliasCol.bulkWrite(opsA);
    let packInfo = "-";
    if (link) {
      try {
        const r = await loadPack(link[1]);
        packInfo = `${r.title}: +${r.added} baru dari ${r.total}`;
      } catch (e) {
        packInfo = `gagal: ${e.description || e.message}`;
      }
    }
    if (!opsE.length && !opsA.length && !link)
      return note(ctx, "❌ Gagal", "Tidak ada emoji premium atau link pack di pesanmu. Kirim lagi.", new InlineKeyboard().text("✖ Batal", "a:emoji"));
    premiumEnabled = true;
    await resetFlow(uid);
    return screen(
      ctx,
      {
        intro: "✅ <b>Emoji tersimpan</b>",
        head: ["Info", "Nilai"],
        data: [
          ["Emoji dari pesanmu", String(opsE.length)],
          ["Ikon dipetakan", String(opsA.length)],
          ["Pack", packInfo],
          ["Total emoji pack", String(emojiMap.size)],
        ],
      },
      new InlineKeyboard().text("➕ Tambah Lagi", "a:emoji:add").row().text("⬅️ Emoji Premium", "a:emoji")
    );
  }

  if (s.step === "find") {
    const [name, ...rest] = text.toLowerCase().split(".");
    const doc = await subs.findOne({ name, domain: rest.join(".") });
    await resetFlow(uid);
    if (!doc) return note(ctx, "❌ Gagal", "Subdomain tidak ditemukan.", back);
    return showDetail(ctx, String(doc._id));
  }

  if (s.step === "ban" || s.step === "unban") {
    const id = Number(text);
    if (!Number.isInteger(id) || id <= 0) return note(ctx, "❌ Gagal", "ID harus berupa angka. Kirim lagi.", back);
    await resetFlow(uid);
    if (s.step === "ban") {
      if (isAdmin(id)) return note(ctx, "❌ Gagal", "Tidak bisa ban admin.", back);
      await bans.updateOne({ _id: id }, { $set: { at: new Date() } }, { upsert: true });
      const list = await subs.find({ userId: id }).toArray();
      for (const x of list) await removeDoc(x);
      return note(ctx, "🚫 Di-ban", `User ${id}, ${list.length} subdomain dihapus.`, back);
    }
    await bans.deleteOne({ _id: id });
    return note(ctx, "✅ Unban", `User ${id}`, back);
  }
});

// ---------- Panel admin ----------
const adminOnly = async (ctx) => {
  if (isAdmin(ctx.from.id)) return true;
  await ctx.answerCallbackQuery({ text: "Khusus admin", show_alert: true }).catch(() => {});
  return false;
};

bot.callbackQuery("a:menu", async (ctx) => {
  if (!(await adminOnly(ctx))) return;
  await resetFlow(ctx.from.id);
  await screen(
    ctx,
    {
      intro: "🛠 <b>Panel Admin</b>",
      head: ["Fitur", "Fungsi"],
      data: [
        ["📊 Statistik", "Total subdomain dan user"],
        ["🔎 Cari Subdomain", "Cari, lihat, dan hapus"],
        ["🚫 Ban / ✅ Unban", "Blokir user (subdomain ikut dihapus)"],
        ["🩺 Cek Koneksi", "Uji token dan zone Cloudflare"],
        ["🧪 Tes Tabel", "Uji tabel native Telegram"],
        ["✨ Emoji Premium", "Atur emoji premium"],
        ["⚙️ Cloudflare", "Ganti token, kelola domain"],
        ["🦅 Install Panel", "Pterodactyl + Wings + node hijau di VPS"],
      ],
    },
    new InlineKeyboard()
      .text("📊 Statistik", "a:stats").text("🔎 Cari Subdomain", "a:find").row()
      .text("🚫 Ban User", "a:ban").text("✅ Unban User", "a:unban").row()
      .text("🩺 Cek Koneksi", "a:diag").text("🧪 Tes Tabel", "a:rich").row()
      .text("✨ Emoji Premium", "a:emoji").text("⚙️ Cloudflare", "a:cfg").row()
      .text("🦅 Install Panel", "a:pt").row()
      .text("🏠 Menu", "m:home")
  );
});

bot.callbackQuery("a:stats", async (ctx) => {
  if (!(await adminOnly(ctx))) return;
  const total = await subs.countDocuments();
  const users = (await subs.distinct("userId")).length;
  const banned = await bans.countDocuments();
  const data = [];
  for (const d of DOMAINS) data.push([d.domain, String(await subs.countDocuments({ domain: d.domain }))]);
  data.push(["TOTAL", String(total)], ["User aktif", String(users)], ["User di-ban", String(banned)]);
  await screen(
    ctx,
    {
      intro: "📊 <b>Statistik</b>",
      head: ["Domain", "Subdomain"],
      data,
    },
    new InlineKeyboard().text("⬅️ Panel Admin", "a:menu")
  );
});

// Uji tiap zone: baca DNS + tulis (buat & hapus record TXT sementara)
async function diagZone(d) {
  const out = { domain: d.domain, read: "OK", write: "OK" };
  try { await cf(d.zone, "GET", "/dns_records?per_page=1"); } catch (e) { out.read = e.message; }
  let id;
  try {
    const r = await cf(d.zone, "POST", "/dns_records", {
      type: "TXT", name: `_cfcheck${crypto.randomBytes(3).toString("hex")}.${d.domain}`, content: "bot-check", ttl: 120,
    });
    id = r.id;
  } catch (e) { out.write = e.message; }
  if (id) await cf(d.zone, "DELETE", `/dns_records/${id}`).catch(() => {});
  return out;
}

// ---------- Pengaturan Cloudflare: token & domain ----------
async function cfgPanel(ctx) {
  const v = await verifyToken(cfToken);
  await screen(
    ctx,
    {
      intro: "⚙️ <b>Pengaturan Cloudflare</b>",
      head: ["Info", "Nilai"],
      data: [
        ["Token", maskToken(cfToken)],
        ["Sumber", tokenSrc],
        ["Status", v.ok ? "active" : v.status],
        ["Domain", String(DOMAINS.length)],
      ],
      outro: "Perubahan langsung berlaku tanpa restart dan tersimpan di database.",
    },
    new InlineKeyboard()
      .text("🔑 Ganti Token", "a:tok").text("🌐 Kelola Domain", "a:dom").row()
      .text("⬅️ Panel Admin", "a:menu")
  );
}
async function domPanel(ctx) {
  const data = [];
  for (const d of DOMAINS)
    data.push([d.domain, `${d.zone.slice(0, 6)}…${d.zone.slice(-4)}`, d.src === "db" ? "panel" : ".env", String(await subs.countDocuments({ domain: d.domain }))]);
  await screen(
    ctx,
    { intro: "🌐 <b>Domain</b>", head: ["Domain", "Zone ID", "Sumber", "Subdomain"], data },
    new InlineKeyboard()
      .text("➕ Tambah Domain", "a:dom:add").text("🗑 Hapus Domain", "a:dom:del").row()
      .text("⬅️ Cloudflare", "a:cfg")
  );
}

bot.callbackQuery("a:cfg", async (ctx) => {
  if (!(await adminOnly(ctx))) return;
  await resetFlow(ctx.from.id);
  await cfgPanel(ctx);
});
bot.callbackQuery("a:dom", async (ctx) => {
  if (!(await adminOnly(ctx))) return;
  await resetFlow(ctx.from.id);
  await domPanel(ctx);
});

bot.callbackQuery("a:tok", async (ctx) => {
  if (!(await adminOnly(ctx))) return;
  await resetFlow(ctx.from.id);
  await setSess(ctx.from.id, { step: "tok" });
  await screen(
    ctx,
    {
      intro: "🔑 <b>Ganti token Cloudflare</b>\nKirim token baru ke chat ini 👇",
      head: ["Info", "Keterangan"],
      data: [
        ["Izin token", "Zone → DNS → Edit"],
        ["Keamanan", "Pesanmu dihapus otomatis; token disimpan terenkripsi"],
        ["Pengujian", "Diuji ke semua domain sebelum disimpan"],
      ],
    },
    new InlineKeyboard().text("↩️ Pakai Token .env", "a:tok:reset").row().text("✖ Batal", "a:cfg")
  );
});
bot.callbackQuery("a:tok:reset", async (ctx) => {
  if (!(await adminOnly(ctx))) return;
  await settings.deleteOne({ _id: "cf_token" });
  cfToken = CF_API_TOKEN;
  tokenSrc = ".env";
  await resetFlow(ctx.from.id);
  await cfgPanel(ctx);
});

bot.callbackQuery("a:dom:add", async (ctx) => {
  if (!(await adminOnly(ctx))) return;
  await resetFlow(ctx.from.id);
  await setSess(ctx.from.id, { step: "domadd" });
  await screen(
    ctx,
    {
      intro: "➕ <b>Tambah domain</b>\nKirim ke chat ini 👇",
      head: ["Info", "Keterangan"],
      data: [
        ["Format", "domain:zoneid"],
        ["Contoh", "contoh.my.id:0123456789abcdef0123456789abcdef"],
        ["Banyak", "Satu per baris atau pisah dengan koma"],
        ["Pengujian", "Zone diuji dengan token aktif sebelum disimpan"],
      ],
    },
    new InlineKeyboard().text("✖ Batal", "a:dom")
  );
});

bot.callbackQuery("a:dom:del", async (ctx) => {
  if (!(await adminOnly(ctx))) return;
  const kb = new InlineKeyboard();
  const data = [];
  for (const d of DOMAINS) {
    const n = await subs.countDocuments({ domain: d.domain });
    data.push([d.domain, String(n)]);
    kb.text(`🗑 ${d.domain}`, `a:dr:${d.domain}`).row();
  }
  await screen(
    ctx,
    { intro: "🗑 <b>Hapus domain</b>\nPilih domain 👇", head: ["Domain", "Subdomain"], data, outro: "Domain yang masih punya subdomain tidak bisa dihapus." },
    kb.text("⬅️ Kembali", "a:dom")
  );
});
bot.callbackQuery(/^a:dr:(.+)$/, async (ctx) => {
  if (!(await adminOnly(ctx))) return;
  const back = new InlineKeyboard().text("⬅️ Kembali", "a:dom:del");
  const d = DOMAINS.find((x) => x.domain === ctx.match[1]);
  if (!d) return note(ctx, "❌ Gagal", "Domain tidak ditemukan.", back);
  const n = await subs.countDocuments({ domain: d.domain });
  if (n > 0) return note(ctx, "❌ Gagal", `Masih ada ${n} subdomain di ${d.domain}. Hapus dulu (atau ban pemiliknya).`, back);
  if (DOMAINS.length <= 1) return note(ctx, "❌ Gagal", "Tidak bisa menghapus domain terakhir.", back);
  await screen(
    ctx,
    {
      intro: "⚠️ <b>Hapus domain ini dari bot?</b>",
      head: ["Domain", "Zone ID", "Subdomain"],
      data: [[d.domain, d.zone, "0"]],
      outro: "Record DNS di Cloudflare tidak ikut terhapus.",
    },
    new InlineKeyboard().text("🗑 Ya, hapus", `a:dry:${d.domain}`).text("✖ Batal", "a:dom:del")
  );
});
bot.callbackQuery(/^a:dry:(.+)$/, async (ctx) => {
  if (!(await adminOnly(ctx))) return;
  const back = new InlineKeyboard().text("⬅️ Kembali", "a:dom");
  const domain = ctx.match[1];
  const i = DOMAINS.findIndex((x) => x.domain === domain);
  if (i < 0) return note(ctx, "❌ Gagal", "Domain tidak ditemukan.", back);
  if (DOMAINS.length <= 1) return note(ctx, "❌ Gagal", "Tidak bisa menghapus domain terakhir.", back);
  const n = await subs.countDocuments({ domain });
  if (n > 0) return note(ctx, "❌ Gagal", `Masih ada ${n} subdomain di ${domain}.`, back);
  DOMAINS.splice(i, 1);
  await domCol.deleteOne({ _id: domain });
  const rem = await settings.findOne({ _id: "removed_domains" });
  await settings.updateOne({ _id: "removed_domains" }, { $set: { list: [...new Set([...(rem?.list || []), domain])] } }, { upsert: true });
  await note(ctx, "🗑 Dihapus", domain, back);
});

// Panel emoji premium
const packList = () => (process.env.EMOJI_PACKS || "NewsEmoji").split(",").map((x) => x.trim()).filter(Boolean);
async function emojiPanel(ctx) {
  const st = premiumOn() ? "ON" : emojiMap.size || aliasMap.size ? "OFF (ditolak Telegram)" : "OFF (belum ada emoji)";
  const cov = UI_ICONS.filter((i) => iconVia(i)).length;
  const kb = new InlineKeyboard()
    .text("➕ Tambah Emoji / Pack", "a:emoji:add").row()
    .text("📋 Cek Ikon", "a:emoji:cov").text("🔡 Daftar Emoji", "a:emoji:list").row()
    .text("🪄 Isi Otomatis", "a:emoji:auto").text("🔄 Muat Ulang Pack", "a:emoji:reload").row()
    .text("🔁 Nyalakan Lagi", "a:emoji:on").text("🗑 Reset", "a:emoji:reset").row()
    .text("⬅️ Panel Admin", "a:menu");
  await screen(
    ctx,
    {
      intro: "✨ <b>Emoji Premium</b>",
      head: ["Info", "Nilai"],
      data: [
        ["Status", st],
        ["Pack", packList().join(", ")],
        ["Emoji dari pack", String(emojiMap.size)],
        ["Pemetaan manual", String(aliasMap.size)],
        ["Ikon UI tercakup", `${cov}/${UI_ICONS.length}`],
        ["Error terakhir", lastEmojiError || "-"],
      ],
      outro: "Syarat: pemilik bot punya Telegram Premium.\nIkon yang belum tercakup: tekan 🪄 Isi Otomatis, atau petakan manual lewat ➕ Tambah.",
    },
    kb
  );
}
const emojiBack = () => new InlineKeyboard().text("⬅️ Emoji Premium", "a:emoji");
bot.callbackQuery("a:emoji", async (ctx) => {
  if (!(await adminOnly(ctx))) return;
  await resetFlow(ctx.from.id);
  await emojiPanel(ctx);
});
bot.callbackQuery("a:emoji:add", async (ctx) => {
  if (!(await adminOnly(ctx))) return;
  await resetFlow(ctx.from.id);
  await setSess(ctx.from.id, { step: "emoji" });
  await screen(
    ctx,
    {
      intro: "✨ <b>Tambah emoji premium</b>\nKirim salah satu ke chat ini 👇",
      head: ["Cara", "Keterangan"],
      data: [
        ["Emoji premium", "Kirim langsung, boleh banyak (butuh akun Premium)"],
        ["Link pack", "https://t.me/addemoji/NamaPack"],
        ["Petakan ikon", "Ketik ikon UI lalu emoji premium, contoh: ✅ lalu emoji premiumnya"],
      ],
    },
    new InlineKeyboard().text("✖ Batal", "a:emoji")
  );
});
bot.callbackQuery("a:emoji:on", async (ctx) => {
  if (!(await adminOnly(ctx))) return;
  premiumEnabled = true;
  lastEmojiError = null;
  await emojiPanel(ctx);
});
bot.callbackQuery("a:emoji:reset", async (ctx) => {
  if (!(await adminOnly(ctx))) return;
  emojiMap.clear();
  aliasMap.clear();
  await emojis.deleteMany({});
  await aliasCol.deleteMany({});
  await emojiPanel(ctx);
});
bot.callbackQuery("a:emoji:reload", async (ctx) => {
  if (!(await adminOnly(ctx))) return;
  const rows = [];
  for (const n of packList()) {
    try {
      const r = await loadPack(n);
      rows.push([n, `+${r.added} baru dari ${r.total}`]);
    } catch (e) {
      rows.push([n, "❌ " + (e.description || e.message)]);
    }
  }
  premiumEnabled = true;
  await screen(ctx, { intro: "🔄 <b>Muat ulang pack</b>", head: ["Pack", "Hasil"], data: rows }, emojiBack());
});
bot.callbackQuery("a:emoji:cov", async (ctx) => {
  if (!(await adminOnly(ctx))) return;
  const rows = UI_ICONS.map((i) => {
    const v = iconVia(i);
    return [i, v ? (v.via === "pack" ? "premium" : v.via === "manual" ? "premium (manual)" : `premium (${v.via})`) : "biasa"];
  });
  await screen(
    ctx,
    { intro: "📋 <b>Cakupan ikon UI</b>", head: ["Ikon", "Status"], data: rows, outro: "Status biasa = belum punya emoji premium." },
    emojiBack()
  );
});
bot.callbackQuery("a:emoji:list", async (ctx) => {
  if (!(await adminOnly(ctx))) return;
  const chars = [...emojiMap.keys()].slice(0, 160);
  const lines = [];
  for (let i = 0; i < chars.length; i += 16) lines.push(chars.slice(i, i + 16).join(" "));
  await screen(
    ctx,
    {
      intro: "🔡 <b>Emoji dari pack</b>",
      head: ["Info", "Nilai"],
      data: [["Jumlah", String(emojiMap.size)], ["Ditampilkan", String(chars.length)]],
      outro: lines.join("\n") || "Belum ada emoji.",
    },
    emojiBack()
  );
});
bot.callbackQuery("a:emoji:auto", async (ctx) => {
  if (!(await adminOnly(ctx))) return;
  const n = await autoFill();
  premiumEnabled = true;
  await screen(
    ctx,
    {
      intro: "🪄 <b>Isi otomatis ikon</b>",
      head: ["Info", "Nilai"],
      data: [["Ikon diisi", String(n)], ["Tercakup", `${UI_ICONS.filter((i) => iconVia(i)).length}/${UI_ICONS.length}`]],
      outro: n ? "Ikon yang belum ada di pack dipetakan ke emoji pack secara berurutan." : "Semua ikon sudah tercakup, atau pack masih kosong.",
    },
    emojiBack()
  );
});

// Kirim tabel uji langsung ke Telegram dan tampilkan jawaban aslinya
bot.callbackQuery("a:rich", async (ctx) => {
  if (!(await adminOnly(ctx))) return;
  let status;
  try {
    await tg("sendRichMessage", {
      chat_id: ctx.chat.id,
      rich_message: {
        html: "<p><b>Tes tabel</b></p><table bordered striped><tr><th>Kolom 1</th><th>Kolom 2</th></tr><tr><td>A</td><td>B</td></tr></table>",
      },
    });
    richOn = true;
    status = "✅ Diterima (tabel uji ada di pesan bawah). Jika bukan tabel, perbarui aplikasi Telegram di HP kamu.";
  } catch (e) {
    status = `❌ Ditolak Telegram: ${e.description || e.message}`;
  }
  await screen(
    ctx,
    {
      intro: "🧪 <b>Tes Tabel</b>",
      head: ["Info", "Nilai"],
      data: [["Tabel native", richOn ? "ON" : "OFF"], ["Error terakhir", lastRichError || "-"], ["Hasil tes", status]],
    },
    new InlineKeyboard().text("🔁 Tes Lagi", "a:rich").row().text("⬅️ Panel Admin", "a:menu")
  );
});

// Info token (disamarkan) + status verifikasi dari Cloudflare
async function tokenInfo() {
  const t = cfToken;
  const mask = `${t.slice(0, 5)}…${t.slice(-2)} (${t.length} karakter)`;
  try {
    const r = await fetch("https://api.cloudflare.com/client/v4/user/tokens/verify", {
      headers: { Authorization: `Bearer ${t}` },
    });
    const j = await r.json();
    if (j.success)
      return `${mask}\n    status: ${j.result.status}${j.result.expires_on ? `, kedaluwarsa ${j.result.expires_on.slice(0, 10)}` : ""}`;
    return `${mask}\n    verifikasi: ${j.errors?.[0]?.message || "gagal"}`;
  } catch (e) {
    return `${mask}\n    verifikasi: ${e.message}`;
  }
}

// Zone yang bisa dilihat token (butuh izin Zone → Read; kalau tidak ada, hanya info)
async function visibleZones() {
  try {
    const r = await fetch("https://api.cloudflare.com/client/v4/zones?per_page=50", {
      headers: { Authorization: `Bearer ${cfToken}` },
    });
    const j = await r.json();
    if (!j.success) return { error: j.errors?.[0]?.message || "gagal" };
    return { zones: j.result.map((z) => ({ id: z.id, name: z.name })) };
  } catch (e) {
    return { error: e.message };
  }
}

bot.callbackQuery("a:diag", async (ctx) => {
  if (!(await adminOnly(ctx))) return;
  await render(ctx, "⏳ Menguji koneksi Cloudflare...", new InlineKeyboard());
  const [res, tk, vz] = await Promise.all([Promise.all(DOMAINS.map(diagZone)), tokenInfo(), visibleZones()]);

  const hint = (d) => {
    if (!vz.zones) return null;
    if (!vz.zones.length) return "token tidak melihat zone apa pun";
    const z = vz.zones.find((x) => x.name === d.domain);
    if (!z) return "zone tidak terlihat oleh token (cek Zone Resources / akun Cloudflare)";
    if (z.id !== d.zone) return `Zone ID salah, seharusnya ${z.id}`;
    return "Zone ID cocok, cek izin Zone → DNS → Edit pada token";
  };
  const data = res.map((r, i) => {
    const ok = r.read === "OK" && r.write === "OK";
    return [
      r.domain,
      r.read === "OK" ? "✅" : "❌ " + r.read,
      r.write === "OK" ? "✅" : "❌ " + r.write,
      ok ? "-" : hint(DOMAINS[i]) || "-",
    ];
  });
  const seen = vz.zones
    ? `Zone yang terlihat token: ${vz.zones.length}` + (vz.zones.length ? ` (${vz.zones.map((z) => esc(z.name)).join(", ")})` : "")
    : `Daftar zone: ${esc(vz.error)} (token tanpa izin Zone → Read, tidak masalah)`;
  const allBad = res.every((r) => r.read !== "OK" || r.write !== "OK");
  await screen(
    ctx,
    {
      intro: `🩺 <b>Cek Koneksi Cloudflare</b>\n🔑 Token: ${esc(tk)}\n${seen}`,
      head: ["Domain", "Baca", "Tulis", "Catatan"],
      data,
      outro: allBad ? "⚠️ Semua zone gagal: izin Zone → DNS → Edit belum ada, atau zone tidak termasuk di token." : "",
    },
    new InlineKeyboard().text("🔁 Uji Lagi", "a:diag").row().text("⬅️ Panel Admin", "a:menu")
  );
});

for (const [key, prompt] of [
  ["find", "🔎 Kirim nama lengkap subdomain.\nContoh: <code>toko.domain.com</code>"],
  ["ban", "🚫 Kirim <b>ID Telegram</b> user yang mau di-ban (semua subdomain-nya ikut dihapus)."],
  ["unban", "✅ Kirim <b>ID Telegram</b> user yang mau di-unban."],
]) {
  bot.callbackQuery(`a:${key}`, async (ctx) => {
    if (!(await adminOnly(ctx))) return;
    await resetFlow(ctx.from.id);
    await setSess(ctx.from.id, { step: key });
    await screen(
      ctx,
      { intro: prompt, head: ["Mode", "Status"], data: [[{ find: "Cari subdomain", ban: "Ban user", unban: "Unban user" }[key], "Menunggu input kamu..."]] },
      new InlineKeyboard().text("✖ Batal", "a:menu")
    );
  });
}

// ---------- Install Panel Pterodactyl (VPS lewat SSH, dengan Gemini) ----------
const ptJobs = new Map(); // adminId -> job yang sedang berjalan
const ptLast = new Map(); // adminId -> { transcript, ok, fqdn, at }
const PT_TZ = process.env.PTERO_TZ || "Asia/Jakarta";
const ptInstalls = db.collection("ptero_installs");
const PT_MAX_JOBS = Number(process.env.PTERO_MAX_JOBS || 2);
const PT_COOLDOWN_H = Number(process.env.PTERO_COOLDOWN_HOURS || 24);
const ptLastStart = new Map(); // uid -> waktu klik mulai terakhir (anti-spam)
const ptAccess = async (ctx) => {
  if (isAdmin(ctx.from.id) || ptPublic) return true;
  await ctx.answerCallbackQuery({ text: "Fitur Install Panel sedang dinonaktifkan", show_alert: true }).catch(() => {});
  return false;
};
const PT_PREV = { pt_pass: "pt_host", pt_domain: "pt_pass", pt_name: "pt_domain", pt_node: "pt_name", pt_email: "pt_node", pt_theme: "pt_email", pt_confirm: "pt_theme", pt_unconfirm: "pt_pass", pt_thpick: "pt_pass", pt_trconfirm: "pt_pass" };
const EMAIL_RE = /^[^\s@]{1,64}@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$/;
const ptKbBack = (extra) => { const kb = new InlineKeyboard(); extra?.(kb); return kb.text("⬅️ Kembali", "a:pt:back").text("✖ Batal", "a:pt"); };
const fmtDur = (ms) => { const s = Math.floor(ms / 1000); return `${String(Math.floor(s / 60)).padStart(2, "0")}:${String(s % 60).padStart(2, "0")}`; };

async function ptPanel(ctx) {
  const uid = ctx.from.id;
  const last = ptLast.get(uid);
  const kb = new InlineKeyboard();
  if (ptJobs.has(uid)) kb.text("⛔ Hentikan Install", "a:pt:stop").row();
  else kb.text("🚀 Mulai Install", "a:pt:new").text("🧹 Uninstall", "a:pt:un").row().text("🎨 Pasang Tema", "a:pt:tm").text("🧽 Hapus Tema", "a:pt:tr").row();
  kb.url("📦 Script GitHub", SCRIPT_URL).row();
  if (isAdmin(uid)) kb.text("🔑 Gemini API Key", "a:pt:key").text("🧾 Log Terakhir", "a:pt:log").row().text(`🌍 Publik: ${ptPublic ? "ON" : "OFF"}`, "a:pt:pub").row().text("⬅️ Panel Admin", "a:menu");
  else kb.text("🧾 Log Terakhir", "a:pt:log").row().text("🏠 Menu", "m:home");
  await screen(
    ctx,
    {
      intro: "🦅 <b>Install Panel Pterodactyl</b>",
      head: ["Info", "Nilai"],
      data: [
        ["Gemini AI", geminiKey ? (isAdmin(uid) ? `aktif (${geminiSrc})` : "aktif") : "belum diisi (error tidak dianalisis)"],
        ...(isAdmin(uid) ? [["Model", gemini.model() || "otomatis"]] : [["Batas", `1 install per ${PT_COOLDOWN_H} jam`]]),
        ["Install berjalan", ptJobs.has(uid) ? "ya" : "tidak"],
        ["Hasil terakhir", last ? `${last.ok ? "berhasil" : "gagal"} • ${last.fqdn}` : "-"],
      ],
      outro: "Satu kali install: Panel + Wings + Node hijau + Egg Node.js (start: npm start) + HTTPS, lewat installer pterodactyl-installer.se. Pakai VPS baru. Tombol Uninstall menghapus Pterodactyl sampai bersih.",
    },
    kb
  );
}

async function showPtStep(ctx, s, err) {
  const e = err ? `❌ ${esc(err)}\n\n` : "";
  const pt = s.pt || {};
  const un = pt.mode === "un";
  if (s.step === "pt_host" && pt.mode === "tr")
    return screen(ctx, {
      intro: `${e}🧽 <b>Hapus Tema</b>\nKirim <b>IP VPS</b> yang berisi panel Pterodactyl (port SSH bukan 22: <code>IP:port</code>)`,
      head: ["Info", "Keterangan"],
      data: [["Dilepas", "Tema dari daftar bot: " + THEMES.map((t) => t.name).join(", ")], ["Tetap", "Panel, data, dan Blueprint tidak dihapus"]],
    }, new InlineKeyboard().text("✖ Batal", "a:pt"));
  if (s.step === "pt_host" && pt.mode === "th")
    return screen(ctx, {
      intro: `${e}🎨 <b>Pasang Tema</b>\nKirim <b>IP VPS</b> yang sudah berisi panel Pterodactyl (port SSH bukan 22: <code>IP:port</code>)`,
      head: ["Info", "Keterangan"],
      data: [["Syarat", "Panel dari installer resmi di /var/www/pterodactyl, login root"], ["Dipasang", "Blueprint (Node 22 + yarn) lalu tema pilihanmu"]],
    }, new InlineKeyboard().text("✖ Batal", "a:pt"));
  if (s.step === "pt_host" && un)
    return screen(ctx, {
      intro: `${e}🧹 <b>Uninstall Panel</b>\nKirim <b>IP VPS</b> yang berisi Pterodactyl (port SSH bukan 22: <code>IP:port</code>)`,
      head: ["Info", "Keterangan"],
      data: [["Akan dihapus", "Panel, Wings, database, container & data server game, sertifikat"], ["Dibantu", "Gemini AI jika ada sisa yang membandel"]],
    }, new InlineKeyboard().text("✖ Batal", "a:pt"));
  if (s.step === "pt_host")
    return screen(ctx, {
      intro: `${e}🦅 <b>Install Panel</b>\nKirim <b>IP VPS</b> (IPv4). Port SSH bukan 22: <code>IP:port</code>`,
      head: ["Info", "Keterangan"],
      data: [["Syarat", "VPS baru (KVM), login root, Ubuntu 22/24, Debian 11/12, Rocky/Alma"], ["Hasil", "Panel + Wings + Node hijau + HTTPS Let's Encrypt"], ["Domain", "Dibuat otomatis lewat Cloudflare bot ini"]],
    }, new InlineKeyboard().text("✖ Batal", "a:pt"));
  if (s.step === "pt_pass")
    return screen(ctx, {
      intro: `${e}🔑 Kirim <b>password root</b> VPS (atau private key OpenSSH).${pt.mode === "un" ? "\n🧹 Mode: <b>Uninstall</b>" : ""}`,
      head: ["Info", "Keterangan"],
      data: [["VPS", `${pt.host}:${pt.port}`], ["Keamanan", "Pesanmu dihapus otomatis; disimpan terenkripsi sementara"]],
    }, ptKbBack());
  if (s.step === "pt_domain") {
    const kb = new InlineKeyboard();
    DOMAINS.forEach((d, i) => { kb.text(d.domain, `a:pt:d:${i}`); if (i % 2) kb.row(); });
    if (DOMAINS.length % 2) kb.row();
    return screen(ctx, { intro: `${e}🌐 Pilih <b>domain</b> untuk panel 👇`, head: ["No", "Domain"], data: DOMAINS.map((d, i) => [String(i + 1), d.domain]) }, kb.text("⬅️ Kembali", "a:pt:back").text("✖ Batal", "a:pt"));
  }
  if (s.step === "pt_name")
    return screen(ctx, {
      intro: `${e}Ketik <b>nama subdomain</b> panel (huruf kecil, angka, -). Contoh <code>panel</code> → <code>panel.${esc(pt.domain)}</code>`,
      head: ["Pilihan", "Nilai"], data: [["Domain", pt.domain]],
    }, ptKbBack((kb) => kb.text("panel", "a:pt:nm:panel").row()));
  if (s.step === "pt_node")
    return screen(ctx, {
      intro: `${e}Ketik <b>nama subdomain node</b> (harus beda dari panel). Contoh <code>node</code> → <code>node.${esc(pt.domain)}</code>`,
      head: ["Pilihan", "Nilai"], data: [["Panel", `${pt.name}.${pt.domain}`]],
    }, ptKbBack((kb) => kb.text("node", "a:pt:nn:node").row()));
  if (s.step === "pt_email") {
    const saved = (await settings.findOne({ _id: `pt_email:${s._id}` }))?.value;
    return screen(ctx, {
      intro: `${e}📧 Kirim <b>email</b> (akun admin panel + notifikasi Let's Encrypt). Harus email asli.`,
      head: ["Pilihan", "Nilai"], data: [["Panel", `${pt.name}.${pt.domain}`], ["Node", `${pt.node}.${pt.domain}`]],
    }, ptKbBack((kb) => saved && kb.text(`✅ ${saved}`, "a:pt:em:last").row()));
  }
  if (s.step === "pt_trconfirm")
    return screen(ctx, {
      intro: "🧽 <b>Konfirmasi Hapus Tema</b>",
      head: ["Info", "Nilai"],
      data: [["VPS", `${pt.host}:${pt.port} (root)`], ["Dilepas", THEMES.map((t) => t.name).join(", ") + " (yang terpasang)"], ["Gemini AI", geminiKey ? "aktif" : "tidak aktif"]],
      outro: "Panel kembali ke tampilan bawaan. Blueprint tetap terpasang. Bisa dipasang lagi kapan saja.",
    }, new InlineKeyboard().text("🧽 Hapus Tema", "a:pt:trgo").row().text("⬅️ Kembali", "a:pt:back").text("✖ Batal", "a:pt"));
  if (s.step === "pt_thpick") {
    const kb = new InlineKeyboard();
    THEMES.forEach((t) => kb.text(`${t.name} • ${t.note}`, `a:pt:tp:${t.id}`).row());
    return screen(ctx, {
      intro: `${e}🎨 Pilih <b>tema</b> untuk panel di <code>${esc(pt.host)}</code>. Memilih langsung memulai pemasangan.`,
      head: ["Tema", "Keterangan"],
      data: THEMES.map((t) => [t.name, t.note]),
      outro: "Tema lama dari daftar ini otomatis dilepas. Butuh RAM ±2 GB dan ±5-15 menit. Gagal = panel tetap jalan dengan tampilan sebelumnya.",
    }, kb.text("⬅️ Kembali", "a:pt:back").text("✖ Batal", "a:pt"));
  }
  if (s.step === "pt_theme") {
    const kb = new InlineKeyboard();
    THEMES.forEach((t) => kb.text(t.name, `a:pt:th:${t.id}`).row());
    return screen(ctx, {
      intro: `${e}🎨 Pilih <b>tema panel</b> (opsional, dipasang lewat Blueprint)`,
      head: ["Tema", "Keterangan"],
      data: [["Tanpa tema", "tema bawaan Pterodactyl, paling cepat"], ...THEMES.map((t) => [t.name, t.note])],
      outro: "Semua tema gratis (MIT), hanya CSS/tampilan, dipasang dari commit yang dikunci. Hanya satu tema aktif sekaligus. Blueprint menambah ±5-15 menit dan butuh RAM ±2 GB. Kalau gagal, panel tetap jalan dengan tema bawaan.",
    }, kb.text("⏭ Tanpa tema", "a:pt:th:none").row().text("⬅️ Kembali", "a:pt:back").text("✖ Batal", "a:pt"));
  }
  if (s.step === "pt_unconfirm") {
    const recs = await ptUnRecords(pt.host, s._id);
    return screen(ctx, {
      intro: "🧹 <b>Konfirmasi Uninstall</b>",
      head: ["Info", "Nilai"],
      data: [
        ["VPS", `${pt.host}:${pt.port} (root)`],
        ["Dihapus", "Panel, Wings, DB panel, SEMUA container & data server game, sertifikat SSL"],
        ["Record DNS bot", recs.length ? recs.map((r) => `${r.name}.${r.domain}`).join(", ") : "tidak ada"],
        ["Hapus paket", pt.purge ? "YA (nginx, php, mariadb, redis, docker, certbot)" : "tidak"],
        ["Gemini AI", geminiKey ? "aktif" : "tidak aktif"],
      ],
      outro: "⚠️ <b>Tidak bisa dibatalkan.</b> Semua data server game ikut hilang. Cadangkan dulu bila perlu.",
    }, new InlineKeyboard().text(`📦 Hapus paket: ${pt.purge ? "YA" : "tidak"}`, "a:pt:unpk").row().text("🧨 Hapus Sampai Bersih", "a:pt:ungo").row().text("⬅️ Kembali", "a:pt:back").text("✖ Batal", "a:pt"));
  }
  if (s.step === "pt_confirm")
    return screen(ctx, {
      intro: "📝 <b>Konfirmasi Install</b>",
      head: ["Info", "Nilai"],
      data: [
        ["VPS", `${pt.host}:${pt.port} (root, ${pt.key ? "private key" : "password"})`],
        ["Panel", `https://${pt.name}.${pt.domain}`],
        ["Node (Wings)", `${pt.node}.${pt.domain}:8080`],
        ["Admin panel", `admin / ${pt.email} (password acak, ditampilkan di akhir)`],
        ["Tema", THEMES.find((t) => t.id === pt.theme)?.name || "tanpa tema"],
        ["Egg", "Node.js (npm start) + Python generic"],
        ["Zona waktu", PT_TZ],
        ["Gemini AI", geminiKey ? "aktif" : "tidak aktif"],
      ],
      outro: "⚠️ Hanya untuk VPS baru. Proses ±10-20 menit. Kamu mengirim akses root ke bot ini: ganti password root VPS setelah selesai.",
    }, new InlineKeyboard().text("🚀 Mulai Install", "a:pt:go").row().text("⬅️ Kembali", "a:pt:back").text("✖ Batal", "a:pt"));
}

async function ptCheckName(name, domain, uid) {
  if (!NAME_RE.test(name)) return "Nama hanya boleh huruf kecil, angka, dan minus (3-30 karakter).";
  if (RESERVED.includes(name)) return "Nama itu dicadangkan, pilih nama lain.";
  const ex = await subs.findOne({ name, domain });
  if (ex) return ex.ptero && ex.userId === uid ? null : "Nama itu sudah dipakai di domain ini.";
  const d = DOMAINS.find((x) => x.domain === domain);
  try {
    if ((await cf(d.zone, "GET", `/dns_records?name=${encodeURIComponent(`${name}.${domain}`)}`)).length) return "Nama itu sudah ada di DNS Cloudflare, pilih nama lain.";
  } catch (e) { return `Cek DNS gagal: ${e.message}`; }
  return null;
}

// Input teks untuk wizard Install Panel (hanya admin)
async function ptText(ctx, s, text) {
  const uid = ctx.from.id;
  const pt = s.pt || {};
  if (!isAdmin(uid) && !ptPublic) return;
  if (s.step === "pt_key") {
    if (!isAdmin(uid)) return;
    const t = text.replace(/^["']|["']$/g, "").trim();
    const kb = new InlineKeyboard().text("✖ Batal", "a:pt");
    if (!/^[A-Za-z0-9_.-]{20,200}$/.test(t)) return note(ctx, "❌ Gagal", "Format API key tidak valid. Kirim key saja, atau Batal.", kb);
    try {
      if (!(await createGemini({ getKey: () => t }).test())) throw new Error("balasan tidak sesuai");
    } catch (e) {
      return note(ctx, "❌ Key ditolak", e.message, kb);
    }
    geminiKey = t; geminiSrc = "panel (database)";
    await settings.updateOne({ _id: "gemini_key" }, { $set: { value: seal(t), at: new Date() } }, { upsert: true });
    await resetFlow(uid);
    return note(ctx, "✅ Tersimpan", `Gemini key ${maskToken(t)} lolos uji.`, new InlineKeyboard().text("🦅 Install Panel", "a:pt"));
  }
  if (s.step === "pt_host") {
    const m = text.match(/^(\d{1,3}(?:\.\d{1,3}){3})(?::(\d{1,5}))?$/);
    const port = m?.[2] ? Number(m[2]) : 22;
    if (!m || !net.isIPv4(m[1]) || !publicV4(m[1]) || port < 1 || port > 65535) return showPtStep(ctx, s, "IP harus IPv4 publik, contoh 203.0.113.10 atau 203.0.113.10:2222.");
    await setSess(uid, { pt: { ...pt, host: m[1], port }, step: "pt_pass" });
    return showPtStep(ctx, await getSess(uid));
  }
  if (s.step === "pt_pass") {
    const raw = ctx.message.text.trim();
    const key = /BEGIN [A-Z ]*PRIVATE KEY/.test(raw);
    if (!key && (raw.length < 4 || raw.length > 200)) return showPtStep(ctx, s, "Password tidak valid.");
    await setSess(uid, { pt: { ...pt, sec: seal(JSON.stringify(key ? { privateKey: raw } : { password: raw })), key }, step: pt.mode === "un" ? "pt_unconfirm" : pt.mode === "th" ? "pt_thpick" : pt.mode === "tr" ? "pt_trconfirm" : "pt_domain" });
    return showPtStep(ctx, await getSess(uid));
  }
  if (s.step === "pt_name") {
    const name = text.toLowerCase();
    const err = await ptCheckName(name, pt.domain, uid);
    if (err) return showPtStep(ctx, s, err);
    await setSess(uid, { pt: { ...pt, name }, step: "pt_node" });
    return showPtStep(ctx, await getSess(uid));
  }
  if (s.step === "pt_node") {
    const node = text.toLowerCase();
    if (node === pt.name) return showPtStep(ctx, s, "Nama node harus beda dari nama panel.");
    const err = await ptCheckName(node, pt.domain, uid);
    if (err) return showPtStep(ctx, s, err);
    await setSess(uid, { pt: { ...pt, node }, step: "pt_email" });
    return showPtStep(ctx, await getSess(uid));
  }
  if (s.step === "pt_email") {
    if (!EMAIL_RE.test(text) || text.length > 191) return showPtStep(ctx, s, "Email tidak valid.");
    await settings.updateOne({ _id: `pt_email:${uid}` }, { $set: { value: text } }, { upsert: true });
    await setSess(uid, { pt: { ...pt, email: text }, step: "pt_theme" });
    return showPtStep(ctx, await getSess(uid));
  }
}

// ----- tampilan progres -----
function ptRender(job) {
  const ico = { wait: "⬜", run: "⏳", ai: "🤖", ok: "✅", fail: "❌" };
  const rows = (job.stepNames || PT_STEPS).map((n, i) => `${ico[job.steps[i].s]} <b>${i + 1}. ${esc(n)}</b>${job.steps[i].note ? ` — ${esc(job.steps[i].note)}` : ""}`);
  const ai = job.ai.slice(-4).map((x) => `• ${esc(x)}`).join("\n");
  const logs = job.lines.slice(-6).map((l) => esc(l.slice(0, 110))).join("\n");
  let t = `${job.title || "🦅 <b>Install Pterodactyl</b>"}\n<code>${esc(job.fqdn)}</code> • VPS <code>${esc(job.ip)}</code> • ⏱ ${fmtDur(Date.now() - job.t0)}\n\n${rows.join("\n")}`;
  if (ai) t += `\n\n🤖 <b>AI</b>\n${ai}`;
  if (logs && !job.done) t += `\n\n<pre>${logs}</pre>`;
  return t;
}
async function ptFlush(job) {
  job.timer = null;
  try {
    await job.api.editMessageText(job.chat, job.mid, ptRender(job), {
      parse_mode: "HTML", link_preview_options: { is_disabled: true },
      reply_markup: job.done ? undefined : new InlineKeyboard().text("⛔ Hentikan", "a:pt:stop"),
    });
  } catch (e) {
    if (!/not modified|retry after|too many/i.test(e.description || e.message || "")) console.error("[ptero] edit progres:", e.description || e.message);
  }
}
const ptTouch = (job) => { if (!job.timer) job.timer = setTimeout(() => ptFlush(job), 3500); };

async function ptStart(ctx) {
  const uid = ctx.from.id;
  const back = new InlineKeyboard().text("🦅 Install Panel", "a:pt");
  const s = await getSess(uid);
  const pt = s?.pt;
  if (s?.step !== "pt_confirm" || !pt?.sec) return ptPanel(ctx);
  if (ptJobs.has(uid)) return note(ctx, "❌ Gagal", "Install kamu masih berjalan.", back);
  if ([...ptJobs.values()].some((j) => j.ip === pt.host)) return note(ctx, "❌ Gagal", "VPS itu sedang diinstall.", back);
  if (!isAdmin(uid)) {
    if (ptJobs.size >= PT_MAX_JOBS) return note(ctx, "⏳ Penuh", "Server sedang memproses install lain. Coba lagi beberapa menit lagi.", back);
    if (Date.now() - (ptLastStart.get(uid) || 0) < 60_000) return note(ctx, "⏳ Pelan-pelan", "Tunggu 1 menit sebelum mencoba lagi.", back);
    const since = new Date(Date.now() - PT_COOLDOWN_H * 3600_000);
    const used = await ptInstalls.findOne({ userId: uid, counted: true, at: { $gte: since } });
    if (used) return note(ctx, "⏳ Batas harian", `1 install per ${PT_COOLDOWN_H} jam. Install terakhir: ${used.fqdn}.`, back);
    const owned = await subs.countDocuments({ domain: pt.domain, userId: uid, ptero: true, name: { $in: [pt.name, pt.node] } });
    if ((await subs.countDocuments({ userId: uid })) + (2 - owned) > MAX_PER_USER) return note(ctx, "❌ Gagal", `Butuh 2 slot subdomain (panel + node), batas ${MAX_PER_USER}. Hapus dulu di Subdomain Saya.`, back);
  }
  ptLastStart.set(uid, Date.now());
  let cred;
  try { cred = JSON.parse(unseal(pt.sec)); } catch { return note(ctx, "❌ Gagal", "Sesi kedaluwarsa, ulangi dari awal.", new InlineKeyboard().text("🦅 Install Panel", "a:pt")); }
  await resetFlow(uid); // hapus kredensial SSH dari database
  const d = DOMAINS.find((x) => x.domain === pt.domain);
  if (!d) return note(ctx, "❌ Gagal", "Domain sudah tidak tersedia.", new InlineKeyboard().text("🦅 Install Panel", "a:pt"));

  const fqdn = `${pt.name}.${pt.domain}`;
  const creds = { adminUser: "admin", adminPass: randPass(18), dbPass: randPass(24) };
  const abort = new AbortController();
  const job = {
    api: ctx.api, chat: ctx.chat.id, fqdn, ip: pt.host, t0: Date.now(), abort, done: false, timer: null, panelDone: false,
    steps: PT_STEPS.map(() => ({ s: "wait", note: "" })), lines: [], ai: [],
  };
  const first = await ctx.api.sendMessage(job.chat, ptRender(job), { parse_mode: "HTML", reply_markup: new InlineKeyboard().text("⛔ Hentikan", "a:pt:stop") });
  job.mid = first.message_id;
  ptJobs.set(uid, job);
  job.attempt = (await ptInstalls.insertOne({ fqdn, ip: pt.host, userId: uid, at: new Date(), counted: false })).insertedId;
  job.tick = setInterval(() => ptTouch(job), 15000);
  await note(ctx, "🚀 Dimulai", "Progres ada di pesan baru di bawah.", new InlineKeyboard().text("🦅 Install Panel", "a:pt").row().text("🏠 Menu", "m:home"));

  const nodeFqdn = `${pt.node}.${pt.domain}`;
  const prepareDns = async (ip) => {
    for (const name of [pt.name, pt.node]) {
      const full = `${name}.${pt.domain}`;
      const ex = await cf(d.zone, "GET", `/dns_records?name=${encodeURIComponent(full)}`);
      if (ex.length > 1 || (ex[0] && ex[0].type !== "A")) throw new Error(`Sudah ada record lain di ${full}, hapus dulu di Cloudflare.`);
      let rec = ex[0];
      if (rec) { if (rec.content !== ip || rec.proxied) await cf(d.zone, "PATCH", `/dns_records/${rec.id}`, { content: ip, proxied: false }); }
      else rec = await cf(d.zone, "POST", "/dns_records", cfBody("A", full, ip, false)); // DNS only: wajib untuk Let's Encrypt dan port Wings
      await subs.updateOne({ name, domain: pt.domain }, { $set: { type: "A", target: ip, proxied: false, recordId: rec.id, userId: uid, username: ctx.from.username || null, ptero: true, createdAt: new Date() } }, { upsert: true });
    }
    return `A ${fqdn} + ${nodeFqdn} → ${ip} (DNS only)`;
  };

  (async () => {
    const res = await installStack(
      { host: pt.host, port: pt.port, username: "root", ...cred, ...creds, fqdn, nodeFqdn, email: pt.email, theme: pt.theme, tz: PT_TZ, gemini, prepareDns, signal: abort.signal },
      {
        step: (i, st, n) => {
          const x = job.steps[i];
          x.s = st;
          if (n !== undefined) x.note = String(n).slice(0, 120);
          if (i === 2 && st === "run" && !job.counted) { job.counted = true; ptInstalls.updateOne({ _id: job.attempt }, { $set: { counted: true } }).catch(() => {}); } // baru dihitung kuota setelah installer mulai
          if (i === 2 && st === "ok") job.panelDone = true;
          ptTouch(job);
        },
        fail: (m) => {
          job.steps.forEach((x) => { if (x.s === "run" || x.s === "ai") { x.s = "fail"; x.note = m.split("\n")[0].slice(0, 120); } });
        },
        log: (l) => { job.lines.push(l); if (job.lines.length > 20) job.lines.shift(); ptTouch(job); },
        ai: (t) => { job.ai.push(t.slice(0, 200)); if (job.ai.length > 12) job.ai.shift(); ptTouch(job); },
      }
    );
    job.done = true;
    clearInterval(job.tick); clearTimeout(job.timer);
    ptJobs.delete(uid);
    ptLast.set(uid, { transcript: res.transcript, ok: res.ok, fqdn, at: new Date() });
    await ptFlush(job);
    const credTxt = `🌐 Panel: https://${esc(fqdn)}\n👤 Username: <code>${creds.adminUser}</code>\n📧 Email: <code>${esc(pt.email)}</code>\n🔑 Password: <tg-spoiler>${creds.adminPass}</tg-spoiler>`;
    const kbEnd = new InlineKeyboard().text("🧾 Log", "a:pt:log").text("🏠 Menu", "m:home");
    if (res.ok) {
      await ptInstalls.updateOne({ _id: job.attempt }, { $set: { ok: true, nodeId: res.nodeId, endedAt: new Date() } }).catch(() => {});
      await ctx.api.sendMessage(job.chat, `✅ <b>Panel siap dipakai</b>\n\n${credTxt}\n🟢 Node: <code>${esc(nodeFqdn)}</code> (id ${esc(res.nodeId || "?")}) terhubung, Wings berjalan\n🗄 DB: <code>panel</code> / <code>pterodactyl</code> / <tg-spoiler>${creds.dbPass}</tg-spoiler>\n📦 Alokasi port 25565-25664 sudah ada\n${res.eggId ? "🥚 Egg sudah diimpor: <b>Node.js</b> (startup <code>npm start</code>) dan <b>Python generic</b>" : "⚠️ Egg belum diimpor, impor manual di Admin → Nests → Import Egg"}${res.theme ? `\n🎨 Tema <b>${esc(res.theme)}</b> terpasang (Blueprint)` : ""}${res.warn ? `\n⚠️ ${esc(res.warn)}` : ""}\n\nSimpan password, lalu hapus pesan ini.`, {
        parse_mode: "HTML", reply_markup: new InlineKeyboard().url("🌐 Buka Panel", `https://${fqdn}`).row().text("🗑 Hapus pesan ini", "a:pt:wipe").row().text("🧾 Log", "a:pt:log").text("🏠 Menu", "m:home"),
      });
    } else {
      const hint = res.cancelled ? "Dihentikan. Proses di VPS mungkin masih berjalan; reinstall OS sebelum mencoba lagi."
        : job.steps[2].s !== "wait" ? "VPS sudah terisi sebagian: reinstall OS dulu sebelum mencoba lagi." : "Perbaiki penyebabnya lalu coba lagi.";
      await ctx.api.sendMessage(job.chat, `❌ <b>Install gagal</b>\n${esc(res.error.slice(0, 900))}\n\n${hint}${job.panelDone ? `\n\nPanel sudah terpasang:\n${credTxt}` : ""}`, {
        parse_mode: "HTML", reply_markup: kbEnd.row().text("🦅 Install Panel", "a:pt"),
      });
    }
  })().catch((e) => { ptJobs.delete(uid); console.error("[ptero] job error:", e); });
}

// record DNS buatan bot untuk VPS ini (milik sendiri; admin: semua)
async function ptUnRecords(host, uid) {
  const q = { ptero: true, target: host };
  if (!isAdmin(uid)) q.userId = uid;
  return subs.find(q).toArray();
}

async function ptUnStart(ctx) {
  const uid = ctx.from.id;
  const back = new InlineKeyboard().text("🦅 Install Panel", "a:pt");
  const s = await getSess(uid);
  const pt = s?.pt;
  if (s?.step !== "pt_unconfirm" || !pt?.sec) return ptPanel(ctx);
  if (ptJobs.has(uid)) return note(ctx, "❌ Gagal", "Prosesmu masih berjalan.", back);
  if ([...ptJobs.values()].some((j) => j.ip === pt.host)) return note(ctx, "❌ Gagal", "VPS itu sedang diproses.", back);
  if (!isAdmin(uid)) {
    if (ptJobs.size >= PT_MAX_JOBS) return note(ctx, "⏳ Penuh", "Server sedang memproses proses lain. Coba lagi beberapa menit lagi.", back);
    if (Date.now() - (ptLastStart.get(uid) || 0) < 60_000) return note(ctx, "⏳ Pelan-pelan", "Tunggu 1 menit sebelum mencoba lagi.", back);
  }
  ptLastStart.set(uid, Date.now());
  let cred;
  try { cred = JSON.parse(unseal(pt.sec)); } catch { return note(ctx, "❌ Gagal", "Sesi kedaluwarsa, ulangi dari awal.", back); }
  const recs = await ptUnRecords(pt.host, uid);
  await resetFlow(uid); // hapus kredensial SSH dari database
  const abort = new AbortController();
  const job = {
    api: ctx.api, chat: ctx.chat.id, fqdn: pt.host, ip: pt.host, t0: Date.now(), abort, done: false, timer: null,
    title: "🧹 <b>Uninstall Pterodactyl</b>", stepNames: UN_STEPS,
    steps: UN_STEPS.map(() => ({ s: "wait", note: "" })), lines: [], ai: [],
  };
  const first = await ctx.api.sendMessage(job.chat, ptRender(job), { parse_mode: "HTML", reply_markup: new InlineKeyboard().text("⛔ Hentikan", "a:pt:stop") });
  job.mid = first.message_id;
  ptJobs.set(uid, job);
  job.tick = setInterval(() => ptTouch(job), 15000);
  await note(ctx, "🧹 Dimulai", "Progres ada di pesan baru di bawah.", new InlineKeyboard().text("🦅 Install Panel", "a:pt").row().text("🏠 Menu", "m:home"));

  (async () => {
    const res = await uninstallStack(
      { host: pt.host, port: pt.port, username: "root", ...cred, purge: !!pt.purge, gemini, signal: abort.signal },
      {
        step: (i, st, n) => { const x = job.steps[i]; x.s = st; if (n !== undefined) x.note = String(n).slice(0, 120); ptTouch(job); },
        fail: (m) => { job.steps.forEach((x) => { if (x.s === "run" || x.s === "ai") { x.s = "fail"; x.note = m.split("\n")[0].slice(0, 120); } }); },
        log: (l) => { job.lines.push(l); if (job.lines.length > 20) job.lines.shift(); ptTouch(job); },
        ai: (t) => { job.ai.push(t.slice(0, 200)); if (job.ai.length > 12) job.ai.shift(); ptTouch(job); },
      }
    );
    job.done = true;
    clearInterval(job.tick); clearTimeout(job.timer);
    ptJobs.delete(uid);
    ptLast.set(uid, { transcript: res.transcript, ok: res.ok, fqdn: `uninstall-${pt.host}`, at: new Date() });
    await ptFlush(job);
    const kbEnd = new InlineKeyboard().text("🧾 Log", "a:pt:log").text("🏠 Menu", "m:home");
    if (res.ok) {
      const gone = [];
      for (const r of recs) {
        const d = DOMAINS.find((x) => x.domain === r.domain);
        try { if (d && r.recordId) await cf(d.zone, "DELETE", `/dns_records/${r.recordId}`); } catch (e) { if (!/404|not found|81044/i.test(e.message)) { console.error("[ptero] hapus DNS:", e.message); continue; } }
        await subs.deleteOne({ _id: r._id }).catch(() => {});
        gone.push(`${r.name}.${r.domain}`);
      }
      await ptInstalls.updateMany({ ip: pt.host, userId: uid }, { $set: { counted: false } }).catch(() => {}); // VPS bersih: kuota install dikembalikan
      await ctx.api.sendMessage(job.chat, `${res.nothing ? "✅ <b>VPS sudah bersih</b>\nTidak ada Pterodactyl di sana." : "✅ <b>Pterodactyl terhapus sampai bersih</b>\nPanel, Wings, DB, container, data, dan sertifikat sudah dihapus dan diverifikasi."}${gone.length ? `\n\n🌐 Record DNS dihapus: ${gone.map((x) => `<code>${esc(x)}</code>`).join(", ")}` : ""}\n\nUntuk menginstall ulang yang paling rapi, reinstall OS VPS dulu.`, {
        parse_mode: "HTML", reply_markup: kbEnd.row().text("🦅 Install Panel", "a:pt"),
      });
    } else {
      await ctx.api.sendMessage(job.chat, `❌ <b>Uninstall belum tuntas</b>\n${esc(res.error.slice(0, 900))}\n\n${res.cancelled ? "Dihentikan; sebagian sudah terhapus. Jalankan Uninstall lagi (aman diulang)." : "Aman diulang: jalankan Uninstall lagi, atau reinstall OS VPS."}`, {
        parse_mode: "HTML", reply_markup: kbEnd.row().text("🦅 Install Panel", "a:pt"),
      });
    }
  })().catch((e) => { ptJobs.delete(uid); console.error("[ptero] job uninstall error:", e); });
}

async function ptThemeRemoveStart(ctx) {
  const uid = ctx.from.id;
  const back = new InlineKeyboard().text("🦅 Install Panel", "a:pt");
  const s = await getSess(uid);
  const pt = s?.pt;
  if (s?.step !== "pt_trconfirm" || !pt?.sec) return ptPanel(ctx);
  if (ptJobs.has(uid)) return note(ctx, "❌ Gagal", "Prosesmu masih berjalan.", back);
  if ([...ptJobs.values()].some((j) => j.ip === pt.host)) return note(ctx, "❌ Gagal", "VPS itu sedang diproses.", back);
  if (!isAdmin(uid)) {
    if (ptJobs.size >= PT_MAX_JOBS) return note(ctx, "⏳ Penuh", "Server sedang memproses proses lain. Coba lagi beberapa menit lagi.", back);
    if (Date.now() - (ptLastStart.get(uid) || 0) < 60_000) return note(ctx, "⏳ Pelan-pelan", "Tunggu 1 menit sebelum mencoba lagi.", back);
  }
  ptLastStart.set(uid, Date.now());
  let cred;
  try { cred = JSON.parse(unseal(pt.sec)); } catch { return note(ctx, "❌ Gagal", "Sesi kedaluwarsa, ulangi dari awal.", back); }
  await resetFlow(uid);
  const abort = new AbortController();
  const job = {
    api: ctx.api, chat: ctx.chat.id, fqdn: pt.host, ip: pt.host, t0: Date.now(), abort, done: false, timer: null,
    title: "🧽 <b>Hapus Tema</b>", stepNames: THEME_RM_STEPS,
    steps: THEME_RM_STEPS.map(() => ({ s: "wait", note: "" })), lines: [], ai: [],
  };
  const first = await ctx.api.sendMessage(job.chat, ptRender(job), { parse_mode: "HTML", reply_markup: new InlineKeyboard().text("⛔ Hentikan", "a:pt:stop") });
  job.mid = first.message_id;
  ptJobs.set(uid, job);
  job.tick = setInterval(() => ptTouch(job), 15000);
  await note(ctx, "🧽 Dimulai", "Progres ada di pesan baru di bawah.", new InlineKeyboard().text("🦅 Install Panel", "a:pt").row().text("🏠 Menu", "m:home"));
  (async () => {
    const res = await themeRemoveStack(
      { host: pt.host, port: pt.port, username: "root", ...cred, gemini, signal: abort.signal },
      {
        step: (i, st, n) => { const x = job.steps[i]; x.s = st; if (n !== undefined) x.note = String(n).slice(0, 120); ptTouch(job); },
        fail: (m) => { job.steps.forEach((x) => { if (x.s === "run" || x.s === "ai") { x.s = "fail"; x.note = m.split("\n")[0].slice(0, 120); } }); },
        log: (l) => { job.lines.push(l); if (job.lines.length > 20) job.lines.shift(); ptTouch(job); },
        ai: (t) => { job.ai.push(t.slice(0, 200)); if (job.ai.length > 12) job.ai.shift(); ptTouch(job); },
      }
    );
    job.done = true;
    clearInterval(job.tick); clearTimeout(job.timer);
    ptJobs.delete(uid);
    ptLast.set(uid, { transcript: res.transcript, ok: res.ok, fqdn: `hapus-tema-${pt.host}`, at: new Date() });
    await ptFlush(job);
    const kbEnd = new InlineKeyboard().text("🧾 Log", "a:pt:log").text("🏠 Menu", "m:home");
    await ctx.api.sendMessage(job.chat, res.ok
      ? (res.nothing ? "✅ <b>Tidak ada tema yang terpasang</b>\nPanel sudah memakai tampilan bawaan." : `✅ <b>Tema dilepas</b>: ${res.removed.map((x) => esc(x)).join(", ")}\nMuat ulang panel dengan Ctrl+F5.`)
      : `❌ <b>Hapus tema gagal</b>\n${esc(res.error.slice(0, 900))}\n\nAman diulang.`, {
      parse_mode: "HTML", reply_markup: kbEnd.row().text("🦅 Install Panel", "a:pt"),
    });
  })().catch((e) => { ptJobs.delete(uid); console.error("[ptero] job hapus tema error:", e); });
}

async function ptThemeStart(ctx, themeId) {
  const uid = ctx.from.id;
  const back = new InlineKeyboard().text("🦅 Install Panel", "a:pt");
  const s = await getSess(uid);
  const pt = s?.pt;
  const th = THEMES.find((t) => t.id === themeId);
  if (s?.step !== "pt_thpick" || !pt?.sec || !th) return ptPanel(ctx);
  if (ptJobs.has(uid)) return note(ctx, "❌ Gagal", "Prosesmu masih berjalan.", back);
  if ([...ptJobs.values()].some((j) => j.ip === pt.host)) return note(ctx, "❌ Gagal", "VPS itu sedang diproses.", back);
  if (!isAdmin(uid)) {
    if (ptJobs.size >= PT_MAX_JOBS) return note(ctx, "⏳ Penuh", "Server sedang memproses proses lain. Coba lagi beberapa menit lagi.", back);
    if (Date.now() - (ptLastStart.get(uid) || 0) < 60_000) return note(ctx, "⏳ Pelan-pelan", "Tunggu 1 menit sebelum mencoba lagi.", back);
  }
  ptLastStart.set(uid, Date.now());
  let cred;
  try { cred = JSON.parse(unseal(pt.sec)); } catch { return note(ctx, "❌ Gagal", "Sesi kedaluwarsa, ulangi dari awal.", back); }
  await resetFlow(uid); // hapus kredensial SSH dari database
  const abort = new AbortController();
  const job = {
    api: ctx.api, chat: ctx.chat.id, fqdn: pt.host, ip: pt.host, t0: Date.now(), abort, done: false, timer: null,
    title: `🎨 <b>Pasang Tema ${esc(th.name)}</b>`, stepNames: THEME_STEPS,
    steps: THEME_STEPS.map(() => ({ s: "wait", note: "" })), lines: [], ai: [],
  };
  const first = await ctx.api.sendMessage(job.chat, ptRender(job), { parse_mode: "HTML", reply_markup: new InlineKeyboard().text("⛔ Hentikan", "a:pt:stop") });
  job.mid = first.message_id;
  ptJobs.set(uid, job);
  job.tick = setInterval(() => ptTouch(job), 15000);
  await note(ctx, "🎨 Dimulai", "Progres ada di pesan baru di bawah.", new InlineKeyboard().text("🦅 Install Panel", "a:pt").row().text("🏠 Menu", "m:home"));
  (async () => {
    const res = await themeStack(
      { host: pt.host, port: pt.port, username: "root", ...cred, theme: th.id, gemini, signal: abort.signal },
      {
        step: (i, st, n) => { const x = job.steps[i]; x.s = st; if (n !== undefined) x.note = String(n).slice(0, 120); ptTouch(job); },
        fail: (m) => { job.steps.forEach((x) => { if (x.s === "run" || x.s === "ai") { x.s = "fail"; x.note = m.split("\n")[0].slice(0, 120); } }); },
        log: (l) => { job.lines.push(l); if (job.lines.length > 20) job.lines.shift(); ptTouch(job); },
        ai: (t) => { job.ai.push(t.slice(0, 200)); if (job.ai.length > 12) job.ai.shift(); ptTouch(job); },
      }
    );
    job.done = true;
    clearInterval(job.tick); clearTimeout(job.timer);
    ptJobs.delete(uid);
    ptLast.set(uid, { transcript: res.transcript, ok: res.ok, fqdn: `tema-${pt.host}`, at: new Date() });
    await ptFlush(job);
    const kbEnd = new InlineKeyboard().text("🧾 Log", "a:pt:log").text("🏠 Menu", "m:home");
    await ctx.api.sendMessage(job.chat, res.ok
      ? `✅ <b>Tema ${esc(th.name)} terpasang</b>\nMuat ulang panel dengan Ctrl+F5 bila tampilan belum berubah.`
      : `❌ <b>Pasang tema gagal</b>\n${esc(res.error.slice(0, 900))}\n\n${res.cancelled ? "Dihentikan; Blueprint mungkin terpasang setengah. Jalankan lagi (aman diulang)." : "Aman diulang: jalankan Pasang Tema lagi."}`, {
      parse_mode: "HTML", reply_markup: kbEnd.row().text("🦅 Install Panel", "a:pt"),
    });
  })().catch((e) => { ptJobs.delete(uid); console.error("[ptero] job tema error:", e); });
}

const ptOnly = (re, fn, admin = false) => bot.callbackQuery(re, async (ctx) => { if (await (admin ? adminOnly(ctx) : ptAccess(ctx))) await fn(ctx); });
ptOnly("a:pt", async (ctx) => { await resetFlow(ctx.from.id); await ptPanel(ctx); });
ptOnly("a:pt:new", async (ctx) => {
  if (ptJobs.size) return ptPanel(ctx);
  await resetFlow(ctx.from.id);
  await setSess(ctx.from.id, { step: "pt_host", pt: {} });
  await showPtStep(ctx, await getSess(ctx.from.id));
});
ptOnly("a:pt:back", async (ctx) => {
  const s = await getSess(ctx.from.id);
  const prev = PT_PREV[s?.step];
  if (!prev) return ptPanel(ctx);
  await setSess(ctx.from.id, { step: prev });
  await showPtStep(ctx, await getSess(ctx.from.id));
});
ptOnly(/^a:pt:d:(\d+)$/, async (ctx) => {
  const s = await getSess(ctx.from.id);
  const d = DOMAINS[Number(ctx.match[1])];
  if (s?.step !== "pt_domain" || !d) return;
  await setSess(ctx.from.id, { pt: { ...s.pt, domain: d.domain }, step: "pt_name" });
  await showPtStep(ctx, await getSess(ctx.from.id));
});
ptOnly(/^a:pt:nm:(\w+)$/, async (ctx) => {
  const s = await getSess(ctx.from.id);
  if (s?.step !== "pt_name") return;
  const err = await ptCheckName(ctx.match[1], s.pt.domain, ctx.from.id);
  if (err) return showPtStep(ctx, s, err);
  await setSess(ctx.from.id, { pt: { ...s.pt, name: ctx.match[1] }, step: "pt_node" });
  await showPtStep(ctx, await getSess(ctx.from.id));
});
ptOnly(/^a:pt:nn:(\w+)$/, async (ctx) => {
  const s = await getSess(ctx.from.id);
  if (s?.step !== "pt_node" || ctx.match[1] === s.pt.name) return;
  const err = await ptCheckName(ctx.match[1], s.pt.domain, ctx.from.id);
  if (err) return showPtStep(ctx, s, err);
  await setSess(ctx.from.id, { pt: { ...s.pt, node: ctx.match[1] }, step: "pt_email" });
  await showPtStep(ctx, await getSess(ctx.from.id));
});
ptOnly("a:pt:em:last", async (ctx) => {
  const s = await getSess(ctx.from.id);
  const email = (await settings.findOne({ _id: `pt_email:${ctx.from.id}` }))?.value;
  if (s?.step !== "pt_email" || !email) return;
  await setSess(ctx.from.id, { pt: { ...s.pt, email }, step: "pt_theme" });
  await showPtStep(ctx, await getSess(ctx.from.id));
});
ptOnly(/^a:pt:th:(\w+)$/, async (ctx) => {
  const s = await getSess(ctx.from.id);
  if (s?.step !== "pt_theme") return;
  const id = ctx.match[1];
  if (id !== "none" && !THEMES.some((t) => t.id === id)) return;
  await setSess(ctx.from.id, { pt: { ...s.pt, theme: id === "none" ? null : id }, step: "pt_confirm" });
  await showPtStep(ctx, await getSess(ctx.from.id));
});
ptOnly("a:pt:tm", async (ctx) => {
  if (ptJobs.size >= PT_MAX_JOBS && !isAdmin(ctx.from.id)) return ptPanel(ctx);
  await resetFlow(ctx.from.id);
  await setSess(ctx.from.id, { step: "pt_host", pt: { mode: "th" } });
  await showPtStep(ctx, await getSess(ctx.from.id));
});
ptOnly(/^a:pt:tp:(\w+)$/, (ctx) => ptThemeStart(ctx, ctx.match[1]));
ptOnly("a:pt:tr", async (ctx) => {
  if (ptJobs.size >= PT_MAX_JOBS && !isAdmin(ctx.from.id)) return ptPanel(ctx);
  await resetFlow(ctx.from.id);
  await setSess(ctx.from.id, { step: "pt_host", pt: { mode: "tr" } });
  await showPtStep(ctx, await getSess(ctx.from.id));
});
ptOnly("a:pt:trgo", ptThemeRemoveStart);
ptOnly("a:pt:go", ptStart);
ptOnly("a:pt:un", async (ctx) => {
  if (ptJobs.size >= PT_MAX_JOBS && !isAdmin(ctx.from.id)) return ptPanel(ctx);
  await resetFlow(ctx.from.id);
  await setSess(ctx.from.id, { step: "pt_host", pt: { mode: "un" } });
  await showPtStep(ctx, await getSess(ctx.from.id));
});
ptOnly("a:pt:unpk", async (ctx) => {
  const s = await getSess(ctx.from.id);
  if (s?.step !== "pt_unconfirm") return;
  await setSess(ctx.from.id, { pt: { ...s.pt, purge: !s.pt.purge } });
  await showPtStep(ctx, await getSess(ctx.from.id));
});
ptOnly("a:pt:ungo", ptUnStart);
ptOnly("a:pt:stop", async (ctx) => {
  const job = ptJobs.get(ctx.from.id);
  if (job) job.abort.abort();
  await ptPanel(ctx);
});
ptOnly("a:pt:log", async (ctx) => {
  const l = ptLast.get(ctx.from.id);
  if (!l) return note(ctx, "🧾 Kosong", "Belum ada log install.", new InlineKeyboard().text("🦅 Install Panel", "a:pt"));
  await ctx.api.sendDocument(ctx.chat.id, new InputFile(Buffer.from(l.transcript || "(kosong)", "utf8"), `install-${l.fqdn}.txt`), { caption: "Log install (password sudah disamarkan)" });
});
ptOnly("a:pt:wipe", async (ctx) => { await ctx.deleteMessage().catch(() => {}); });
ptOnly("a:pt:key", async (ctx) => {
  await resetFlow(ctx.from.id);
  await setSess(ctx.from.id, { step: "pt_key" });
  const kb = new InlineKeyboard();
  if (geminiSrc === "panel (database)") kb.text("🗑 Hapus Key", "a:pt:keydel").row();
  await screen(ctx, {
    intro: "🔑 <b>Gemini API key</b>\nKirim key dari Google AI Studio 👇",
    head: ["Info", "Keterangan"],
    data: [["Sekarang", geminiKey ? `${maskToken(geminiKey)} (${geminiSrc})` : "belum ada"], ["Fungsi", "Menganalisis error install dan menjalankan perbaikan"], ["Keamanan", "Pesanmu dihapus; disimpan terenkripsi; diuji sebelum disimpan"]],
  }, kb.text("✖ Batal", "a:pt"));
}, true);
ptOnly("a:pt:pub", async (ctx) => {
  ptPublic = !ptPublic;
  await settings.updateOne({ _id: "pt_public" }, { $set: { value: ptPublic } }, { upsert: true });
  await ptPanel(ctx);
}, true);
ptOnly("a:pt:keydel", async (ctx) => {
  await settings.deleteOne({ _id: "gemini_key" });
  geminiKey = process.env.GEMINI_API_KEY || ""; geminiSrc = geminiKey ? ".env" : "-";
  await resetFlow(ctx.from.id);
  await ptPanel(ctx);
}, true);
// ---------- /Install Panel ----------

bot.catch((err) => console.error("Bot error:", err.error));

// ---------- Run ----------
await bot.api.setMyCommands([
  { command: "start", description: "Buka menu utama" },
  { command: "menu", description: "Buka menu utama" },
  { command: "myid", description: "Lihat ID Telegram kamu" },
]);

const WEBHOOK_SECRET = WEBHOOK_SECRET_ENV || crypto.randomBytes(16).toString("hex");
if (WEBHOOK_URL) {
  const app = express();
  app.use(express.json());
  app.get("/", (_, res) => res.send("OK"));
  app.post("/webhook", webhookCallback(bot, "express", { secretToken: WEBHOOK_SECRET }));
  app.listen(PORT, async () => {
    await bot.api.setWebhook(`${WEBHOOK_URL}/webhook`, { secret_token: WEBHOOK_SECRET });
    console.log(`Webhook aktif: ${WEBHOOK_URL}/webhook (port ${PORT})`);
  });
} else {
  await bot.api.deleteWebhook();
  bot.start();
  console.log("Long polling aktif");
}
