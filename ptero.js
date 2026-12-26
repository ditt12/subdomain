// Install Panel Pterodactyl + Wings + Node (hijau) lewat SSH ke VPS bersih.
//
//  1. Cek VPS (root, OS, virtualisasi, belum ada panel/wings)
//  2. DNS (callback dari bot: A record Cloudflare) + tunggu propagasi
//  3. Jalankan  bash <(curl -s https://pterodactyl-installer.se)  dan jawab semua promptnya (panel + wings)
//  4. Buat Location + Node lewat artisan, tulis /etc/pterodactyl/config.yml, isi alokasi port
//  5. Start Wings dan cek heartbeat (hal yang sama dengan yang dicek panel untuk titik hijau)
//
// Tiap langkah diverifikasi dari KONDISI server (bukan hanya exit code). Jika gagal, log yang sudah disamarkan
// dikirim ke Gemini; perintah perbaikannya disaring oleh checkCommand() lalu dijalankan, dan langkah diulang.

import crypto from "node:crypto";
import fs from "node:fs";
import dns from "node:dns";
import ssh2 from "ssh2";

const { Client } = ssh2;

export const STEPS = ["Cek VPS", "DNS Cloudflare", "Install Panel + Wings", "Buat Node & config Wings", "Import Egg (Node.js, Python)", "Start Wings (node hijau)", "Tema (Blueprint)"];
export const THEME_STEPS = ["Koneksi & cek panel", "Pasang Blueprint", "Pasang tema"];
export const THEME_RM_STEPS = ["Koneksi & cek panel", "Lepas tema"];
export const UN_STEPS = ["Koneksi & deteksi", "Uninstall lewat installer", "Bersihkan sisa & verifikasi"];
const EGGS = [
  { file: new URL("./eggs/nodejs-moreno.json", import.meta.url), nest: "Node.js" },
  { file: new URL("./eggs/python-generic.json", import.meta.url), nest: "Python" },
];

// Tema gratis (semua MIT, hanya CSS + blade, tanpa PHP controller). Di-pin ke commit tertentu supaya isi yang dipasang tidak berubah diam-diam.
export const THEMES = [
  { id: "darkenate", name: "Darkenate", repo: "blueprint-community/extension-darkenate", sha: "0b552ab7a3bf7450a3bb58fe783296ffed0da557", note: "gelap, terinspirasi bloom.host" },
  { id: "recolor", name: "Recolor", repo: "sp11rum/recolor", sha: "323c7b1f742e8f69708b8905d673c931ac82f099", note: "dark mode klasik" },
  { id: "abysspurple", name: "Abyss Purple", repo: "fernsehheft/Abyss-Purple", sha: "96563790f623d5db9f3140116e2c1509b707991c", note: "redesain ungu" },
];
const BLUEPRINT_RELEASE = "https://github.com/BlueprintFramework/framework/releases/latest/download/release.zip";
const INSTALLER_CMD = "bash <(curl -s https://pterodactyl-installer.se)";

// ---------- util ----------
const ANSI = /\u001b\[[0-9;?]*[ -/]*[@-~]|\u001b\][^\u0007]*\u0007/g;
const METER = /^\s*\d{1,3}\s+[\d.]+[kMGT]?\s+\d{1,3}\s+[\d.]+[kMGT]?\s+\d+\s+\d+|^\s*%\s+Total\s+%\s+Received/; // tabel progres curl
export const stripAnsi = (s) => String(s).replace(ANSI, "");
export const shq = (s) => `'${String(s).replace(/'/g, `'\\''`)}'`;
const sleep = (ms, signal) =>
  new Promise((res, rej) => {
    const t = setTimeout(res, ms);
    signal?.addEventListener("abort", () => { clearTimeout(t); rej(new Error("Dibatalkan")); }, { once: true });
  });
const tail = (s, n) => (s.length > n ? "…" + s.slice(-n) : s);
export const randPass = (n = 20) => {
  const chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"; // tanpa karakter ambigu/spesial (aman untuk MySQL & shell)
  return Array.from(crypto.randomBytes(n), (b) => chars[b % chars.length]).join("");
};

// Samarkan rahasia yang kita ketahui + pola token umum sebelum log tampil / dikirim ke Gemini
export function makeRedactor(secrets) {
  const list = [...new Set(secrets.filter((s) => s && String(s).length >= 4).map(String))].sort((a, b) => b.length - a.length);
  return (s) => {
    let t = String(s);
    for (const x of list) t = t.split(x).join("•••");
    return t.replace(/\b(token_id|token|password|passwd|secret|api[_-]?key)(["']?\s*[:=]\s*)(\S+)/gi, "$1$2•••");
  };
}

// ---------- guardrail perintah dari AI ----------
// Daftar tolak/izin heuristik, BUKAN sandbox: perintah tetap berjalan sebagai root di VPS.
// Karena itu fitur ini hanya untuk VPS baru/bersih, dan setiap perintah ditampilkan ke admin.
const RM_OK = ["/tmp/", "/var/lib/dpkg/lock", "/var/lib/dpkg/updates/", "/var/lib/apt/lists/", "/var/cache/apt/", "/var/cache/dnf/", "/etc/apt/sources.list.d/", "/etc/apt/preferences.d/", "/var/lib/apt/lists"];
const OWN_OK = ["/var/www/pterodactyl", "/etc/pterodactyl", "/var/lib/pterodactyl", "/var/log/pterodactyl", "/tmp/"];
const KILL_OK = new Set(["apt", "apt-get", "dpkg", "unattended-upgr", "unattended-upgrade", "unattended-upgrades", "apt.systemd.daily", "packagekitd", "certbot", "nginx", "apache2", "httpd"]);
const ETC_WRITE_OK = ["/etc/resolv.conf", "/etc/php", "/etc/nginx", "/etc/pterodactyl", "/etc/systemd/system", "/etc/docker", "/etc/apt", "/etc/mysql", "/etc/my.cnf.d", "/etc/sysctl.d"];

const DENY = [
  [/\b(reboot|shutdown|poweroff|halt|kexec)\b|\binit\s+[06]\b|\btelinit\b/i, "reboot/shutdown"],
  [/\b(mkfs\S*|fdisk|parted|wipefs|sfdisk|swapoff|cryptsetup|lvremove|vgremove)\b|\bmkswap\s+\/dev\/|\bdd\b[^|;&]*\bof=\/dev\//i, "operasi disk"],
  [/\b(passwd|chpasswd|usermod|userdel|useradd|adduser|deluser|visudo|chage)\b|sudoers|authorized_keys|ssh-keygen|sshd_config|\/etc\/ssh\b|\/etc\/(passwd|shadow|group)\b/i, "akun / SSH"],
  [/\biptables\b[^|;&]*(\s-F\b|--flush|\s-P\b|\s-X\b)|\bnft\b[^|;&]*flush|\bufw\s+(disable|reset|--force\s+(disable|reset))|\bufw\s+default\s+deny|firewall-cmd[^|;&]*--(remove|panic)|systemctl\s+(stop|disable|mask)\s+(ufw|firewalld)/i, "firewall"],
  [/systemctl\s+(stop|disable|mask|kill|restart|reload)\s+\S*ssh|service\s+\S*ssh\S*\s+(stop|restart)|\bkill\s/i, "layanan SSH / kill proses"],
  [/\|\s*(sudo\s+)?(ba|z|da)?sh\b|\bbash\s+<\(|\bsh\s+<\(|\beval\b|base64\s+-d[^|;&]*\|\s*(ba)?sh|\bsource\s+<\(/i, "menjalankan skrip remote / eval"],
  [/\bdocker\s+(system\s+prune|volume\s+(rm|prune)|container\s+prune|image\s+prune|rm\b|rmi\b|kill\b)/i, "hapus data Docker"],
  [/\bDROP\s+(DATABASE|USER|TABLE|SCHEMA)\b|ALTER\s+USER|SET\s+PASSWORD|skip-grant|\bTRUNCATE\b|\bDELETE\s+FROM\b/i, "perubahan destruktif database"],
  [/\bnc(at)?\s+(-\S*\s+)*-?[el]\b|\bsocat\b|\/dev\/(tcp|udp)\/|\bbash\s+-i\b|\bnohup\b[^|;&]*\bnc\b/i, "pola reverse shell"],
  [/\bcrontab\s+-r\b|\bhistory\s+-c\b|\blogrotate\b[^|;&]*-f|\bshred\b|\bchattr\b/i, "perintah berbahaya"],
  [/(^|[\s;&|])(curl|wget)\b[^|;&]*(-o|-O|--output)\s*\S*\/(usr|bin|sbin|lib|boot)\b/i, "menimpa biner sistem"],
  [/>\s*\/(usr|bin|sbin|lib|lib64|boot|dev\/sd|dev\/nvme|root\/\.ssh)/i, "menimpa file sistem"],
];

// rm/unlink hanya untuk jalur aman; chmod/chown -R hanya untuk jalur milik panel
const UN_RM_OK = ["/var/www/pterodactyl", "/etc/pterodactyl", "/var/lib/pterodactyl", "/var/log/pterodactyl", "/run/wings", "/usr/local/bin/wings", "/usr/local/bin/blueprint", "/etc/systemd/system/wings.service", "/etc/systemd/system/pteroq.service", "/etc/logrotate.d/wings", "/etc/nginx/sites-enabled/pterodactyl.conf", "/etc/nginx/sites-available/pterodactyl.conf", "/etc/nginx/conf.d/pterodactyl.conf", "/var/log/nginx/pterodactyl", "/etc/php-fpm.d/www-pterodactyl.conf"];
const UN_FRAG = /\bdocker\s+(rm|rmi|network\s+rm|volume\s+rm|stop)\b|\bDROP\s+(DATABASE|USER)\s+(IF\s+EXISTS\s+)?[`'"]?(panel|pterodactyl\w*)[`'"]?(@[`'"]?[\w.%]+[`'"]?)?/gi;

function checkSegment(seg, extraRm = []) {
  const toks = seg.trim().split(/\s+/).filter(Boolean);
  while (toks[0] && /^(sudo|env|nice|ionice|timeout|command|exec)$|^\w+=/.test(toks[0])) toks.shift();
  const bin = (toks[0] || "").replace(/^.*\//, "");
  const args = toks.slice(1).filter((a) => !a.startsWith("-"));
  if (["rm", "rmdir", "unlink"].includes(bin)) {
    if (!args.length) return null;
    for (const a of args) {
      const p = a.replace(/^["']|["']$/g, "");
      if (p.includes("..") || /[*?]$/.test(p) && p.split("/").length < 3) return `rm ${p}`;
      if (![...RM_OK, ...extraRm].some((ok) => p.startsWith(ok))) return `rm di luar jalur aman (${p})`;
    }
  }
  if (["chmod", "chown", "chgrp"].includes(bin) && /\s-\S*R|--recursive/.test(" " + seg)) {
    for (const a of args.slice(1)) {
      const p = a.replace(/^["']|["']$/g, "");
      if (!OWN_OK.some((ok) => p.startsWith(ok))) return `${bin} -R di luar jalur panel (${p})`;
    }
  }
  if (["pkill", "killall"].includes(bin)) {
    for (const a of args) if (!KILL_OK.has(a)) return `${bin} ${a}`;
  }
  if (["mv", "cp", "ln", "install", "tee", "sed", "truncate"].includes(bin) || /(^|\s)>>?\s*\/etc\//.test(seg)) {
    const m = seg.match(/\/etc\/[^\s"';|&]*/g) || [];
    for (const p of m) if (!ETC_WRITE_OK.some((ok) => p === ok || p.startsWith(ok + "/") || p.startsWith(ok))) return `menulis ke ${p}`;
  }
  return null;
}

// opt.uninstall: izinkan hapus jalur Pterodactyl, docker rm/rmi (hanya yang berlabel Pterodactyl), DROP DATABASE panel; opt.certNames: nama sertifikat yang boleh dihapus
export function checkCommand(cmd, opt = {}) {
  const c = String(cmd || "");
  if (!c.trim()) return "kosong";
  if (c.length > 500) return "terlalu panjang";
  if (/[\u0000-\u0008\u000b-\u001f]/.test(c)) return "karakter kontrol";
  if (/<<-?\s*['"]?\w+/.test(c)) return "here-doc tidak diizinkan";
  let probe = c;
  let extraRm = [];
  if (opt.uninstall) {
    if (/\bdocker\s+ps\b/.test(c) && !/label=Service=Pterodactyl/.test(c)) return "docker ps tanpa filter label Pterodactyl";
    if (/\bdocker\s+images?\b/.test(c) && !/(reference|pterodactyl|parkervcp)/i.test(c)) return "docker images tanpa filter";
    probe = c.replace(UN_FRAG, " ");
    extraRm = [...UN_RM_OK, ...(opt.certNames || []).flatMap((n) => [`/etc/letsencrypt/live/${n}`, `/etc/letsencrypt/archive/${n}`, `/etc/letsencrypt/renewal/${n}.conf`])];
  }
  for (const [re, why] of DENY) if (re.test(probe)) return why;
  for (const seg of c.split(/&&|\|\||;|\n|\|/)) {
    const r = checkSegment(seg, extraRm);
    if (r) return r;
  }
  return null;
}

// ---------- SSH ----------
export class Remote {
  constructor({ host, port = 22, username = "root", password, privateKey }) {
    this.opt = { host, port, username, password, privateKey };
    this.conn = null;
  }

  connect() {
    return new Promise((resolve, reject) => {
      const c = new Client();
      this.conn = c;
      let settled = false;
      c.on("ready", () => { settled = true; resolve(); });
      c.on("error", (e) => {
        const msg = /authentication/i.test(e.message)
          ? "Login SSH ditolak (password/key salah, atau login root dimatikan)."
          : /ENOTFOUND|EAI_AGAIN/.test(e.message) ? "Host VPS tidak ditemukan." : /ECONNREFUSED/.test(e.message) ? "Koneksi SSH ditolak (port SSH salah atau SSH mati)." : /ETIMEDOUT|Timed out/i.test(e.message) ? "Koneksi SSH timeout (IP/port salah atau diblokir firewall)." : `SSH: ${e.message}`;
        if (!settled) { settled = true; reject(new Error(msg)); }
      });
      c.on("keyboard-interactive", (_n, _i, _l, prompts, finish) => finish(prompts.map(() => this.opt.password || "")));
      c.connect({
        host: this.opt.host,
        port: this.opt.port,
        username: this.opt.username,
        password: this.opt.password,
        privateKey: this.opt.privateKey,
        tryKeyboard: !!this.opt.password,
        readyTimeout: 30_000,
        keepaliveInterval: 15_000,
        keepaliveCountMax: 10,
      });
    });
  }

  destroy() {
    try { this.conn?.destroy(); } catch {}
  }

  // prompts: [{ re, ans: string | (tailText, fullOut) => string|undefined, secret?, name }]
  //   re dicocokkan ke ujung output (prompt belum diakhiri newline). ans undefined = tidak ditangani.
  // unknown: async ({ output, tail }) => { action: "answer"|"wait"|"abort", answer } untuk prompt yang tidak cocok aturan.
  exec(cmd, { timeoutMs = 15 * 60_000, prompts = null, unknown = null, onLine = () => {}, idleMs = 45_000, maxRepeat = 6 } = {}) {
    return new Promise((resolve, reject) => {
      this.conn.exec(cmd, (err, stream) => {
        if (err) return reject(err);
        let out = "", pending = "", lineBuf = "", unknownCount = 0, closed = false, settled = false, idle = null, killer = null, hardKill = null;
        const fired = new Map(); // nama aturan -> berapa kali dijawab (cegah loop prompt tak berujung)
        const finish = (code) => {
          if (settled) return;
          settled = true;
          closed = true;
          clearTimeout(killer); clearTimeout(idle); clearTimeout(hardKill);
          if (lineBuf.trim()) onLine(lineBuf.trim());
          resolve({ code, out });
        };
        const abort = (why) => {
          out += `\n[bot] ${why}\n`;
          onLine(`[bot] ${why}`);
          try { stream.close(); } catch {}
          hardKill = setTimeout(() => finish(null), 8000); // jika 'close' tidak pernah datang
        };
        killer = setTimeout(() => abort(`timeout ${Math.round(timeoutMs / 60000)} menit, perintah dihentikan`), timeoutMs);

        const emit = (t) => {
          lineBuf += t;
          const parts = lineBuf.split("\n");
          lineBuf = parts.pop();
          for (const l of parts) if (l.trim()) onLine(l);
        };
        const send = (text, secret, name) => {
          if (lineBuf.trim()) onLine(lineBuf.trim()); // tampilkan teks prompt sebagai satu baris
          lineBuf = "";
          onLine(`↳ ${name || "jawab"}: ${secret ? "(rahasia)" : text || "(enter)"}`);
          stream.write(text + "\n");
          pending = "";
        };
        const tryRules = () => {
          if (!prompts) return;
          const t = pending.slice(-700);
          for (const r of prompts) {
            if (!r.re.test(t)) continue;
            const a = typeof r.ans === "function" ? r.ans(t, out) : r.ans;
            if (a === undefined) continue;
            const n = (fired.get(r.name) || 0) + 1;
            fired.set(r.name, n);
            if (n > maxRepeat) return abort(`prompt "${r.name}" berulang ${maxRepeat}x (jawaban ditolak installer?), dihentikan`);
            return send(a, r.secret, r.name);
          }
        };
        const armIdle = () => {
          clearTimeout(idle);
          if (!prompts || closed) return;
          idle = setTimeout(async () => {
            const last = pending.split("\n").pop() || "";
            const looksPrompt = last.trim().length > 6 && /[?:\])]\s*$/.test(last) && /[a-z]/i.test(last);
            if (!looksPrompt) return armIdle();
            if (!unknown) return abort(`installer menunggu input yang tidak dikenal: "${last.trim().slice(-120)}"`);
            if (unknownCount >= 4) return abort(`terlalu banyak prompt tidak dikenal, terakhir: "${last.trim().slice(-120)}"`);
            unknownCount++;
            try {
              const d = await unknown({ output: out.slice(-4000), tail: last });
              if (closed) return;
              if (d.action === "answer") send(d.answer, false, `AI jawab (${d.reason || "-"})`);
              else if (d.action === "abort") return abort(`AI membatalkan: ${d.reason || "prompt tidak aman"}`);
            } catch (e) {
              onLine(`[AI] gagal menjawab prompt: ${e.message}`);
            }
            armIdle();
          }, idleMs);
        };
        const onData = (buf) => {
          // \r\n -> \n; progress bar (\r) hanya menyisakan keadaan terakhir; buang baris tabel progres curl
          const t = stripAnsi(buf.toString("utf8"))
            .replace(/\r\n/g, "\n")
            .split("\n")
            .map((l) => (l.includes("\r") ? l.slice(l.lastIndexOf("\r") + 1) : l))
            .filter((l) => !METER.test(l))
            .join("\n");
          out += t;
          if (out.length > 1_500_000) out = out.slice(-1_000_000);
          pending += t;
          if (pending.length > 6000) pending = pending.slice(-3000);
          emit(t);
          tryRules();
          armIdle();
        };
        stream.on("data", onData);
        stream.stderr.on("data", onData);
        stream.on("close", (code, signal) => finish(code ?? (signal ? 128 : null)));
        stream.on("error", (e) => { if (!settled) { settled = true; clearTimeout(killer); clearTimeout(idle); clearTimeout(hardKill); reject(e); } });
        if (!prompts) stream.end(); // perintah biasa: tutup stdin supaya tidak menunggu input
        armIdle();
      });
    });
  }

  bash(script, opts) {
    return this.exec(`bash -lc ${shq(script)}`, opts);
  }

  // Jalankan skrip panjang: tulis ke file lalu jalankan (stdin diputus)
  script(body, opts) {
    const b64 = Buffer.from(body, "utf8").toString("base64");
    const f = `/tmp/.ptero-bot-${crypto.randomBytes(4).toString("hex")}.sh`;
    return this.bash(`echo ${b64} | base64 -d > ${f} && chmod 700 ${f} && bash ${f} </dev/null; rc=$?; rm -f ${f}; exit $rc`, opts);
  }
}

// ---------- aturan jawaban prompt installer (pterodactyl-installer v1.4.x) ----------
export function promptRules(o, mode = "install") {
  const yes = "y", no = "n";
  const common = [
    { name: "menu", re: /Input 0-\d+:\s*$/, ans: mode === "install" ? "2" : "3" }, // 2 = panel + wings, 3 = uninstall
    { name: "versi panel", re: /Panel version: v1 .*\[1\]:\s*$/, ans: "1" },
    { name: "tolak v2 eksperimental", re: /Install experimental Panel v2\?\s*\(y\/N\):\s*$/, ans: no },
  ];
  if (mode === "uninstall") {
    return [
      ...common,
      { name: "hapus panel", re: /Do you want to remove panel\?\s*\(y\/N\):\s*$/, ans: yes },
      { name: "hapus wings", re: /Do you want to remove Wings.*\?\s*\(y\/N\):\s*$/, ans: yes },
      { name: "lanjut uninstall", re: /Continue with uninstallation\?\s*\(y\/N\):\s*$/, ans: yes },
      { name: "database panel", re: /Is it the pterodactyl database\?\s*\(y\/N\):\s*$/, ans: yes },
      { name: "user database", re: /Is it the pterodactyl user\?\s*\(y\/N\):\s*$/, ans: yes },
      { name: o.removeCerts ? "hapus sertifikat" : "sertifikat (dipertahankan)", re: /Remove Let's Encrypt certificate .*\?\s*\(y\/N\):\s*$/, ans: o.removeCerts ? yes : no },
      { name: "pilih db", re: /Choose the panel (database|user).*:\s*$/, ans: "" },
    ];
  }
  return [
    ...common,
    { name: "nama database", re: /Database name \(panel\):\s*$/, ans: "panel" },
    { name: "user database", re: /Database username \(pterodactyl\):\s*$/, ans: "pterodactyl" },
    { name: "password database", re: /Password \(press enter to use randomly generated password\):\s*$/, ans: o.dbPass, secret: true },
    { name: "timezone", re: /Select timezone \[.*\]:\s*$/, ans: o.tz },
    { name: "email LE", re: /Provide the email address that will be used to configure Let's Encrypt.*:\s*$/, ans: o.email },
    { name: "email admin", re: /Email address for the initial admin account.*:\s*$/, ans: o.email },
    { name: "username admin", re: /Username for the initial admin account:\s*$/, ans: o.adminUser },
    { name: "nama depan", re: /First name for the initial admin account:\s*$/, ans: "Admin" },
    { name: "nama belakang", re: /Last name for the initial admin account:\s*$/, ans: "Panel" },
    { name: "password admin", re: /Password for the initial admin account:\s*$/, ans: o.adminPass, secret: true },
    { name: "FQDN panel", re: /Set the FQDN of this panel.*:\s*$/, ans: o.fqdn },
    { name: "firewall", re: /automatically configure (UFW|firewall-cmd).*\(y\/N\):\s*$/, ans: o.firewall === false ? no : yes },
    { name: "Let's Encrypt", re: /automatically configure HTTPS using Let's Encrypt\?\s*\(y\/N\):\s*$/, ans: yes },
    { name: "setuju cek IP", re: /I agree that this HTTPS request is performed\s*\(y\/N\):\s*$/, ans: yes },
    { name: "DNS tidak cocok (batal)", re: /Proceed anyways.*\(y\/N\):\s*$/, ans: no },
    { name: "tanpa telemetri", re: /Enable sending anonymous telemetry data\?.*:\s*$/, ans: "no" },
    { name: "mulai panel", re: /Initial configuration completed\. Continue with installation\?\s*\(y\/N\):\s*$/, ans: yes },
    { name: "lanjut ke wings", re: /proceed to wings installation\?\s*\(y\/N\):\s*$/, ans: yes },
    { name: "tanpa db host user", re: /automatically configure a user for database hosts\?\s*\(y\/N\):\s*$/, ans: no },
    { name: "mulai wings", re: /Proceed with installation\?\s*\(y\/N\):\s*$/, ans: yes },
    {
      name: "yakin lanjut?",
      re: /Are you sure you want to proceed\?\s*\(y\/N\):\s*$/,
      ans: (_t, full) => {
        const ctx = full.slice(-1500);
        if (/Unsupported type of virtualization|already have Pterodactyl wings/i.test(ctx)) return no; // Docker tidak jalan / sudah ada instalasi
        if (/Detected CPU architecture/i.test(ctx)) return yes;
        return undefined; // tidak dikenal -> diserahkan ke AI
      },
    },
  ];
}

// ---------- DNS ----------
async function resolveA(fqdn) {
  try {
    const r = new dns.promises.Resolver();
    r.setServers(["8.8.8.8"]);
    return await r.resolve4(fqdn);
  } catch {}
  try {
    const j = await (await fetch(`https://dns.google/resolve?name=${encodeURIComponent(fqdn)}&type=A`, { signal: AbortSignal.timeout(10_000) })).json();
    return (j.Answer || []).filter((a) => a.type === 1).map((a) => a.data);
  } catch {
    return [];
  }
}
export async function waitDns(fqdn, ip, { timeoutMs = 180_000, signal, onTick = () => {} } = {}) {
  await sleep(8000, signal); // beri waktu Cloudflare mempublikasikan record (hindari negative cache)
  const end = Date.now() + timeoutMs;
  for (;;) {
    const ips = await resolveA(fqdn);
    if (ips.includes(ip)) return true;
    if (Date.now() > end) return false;
    onTick(ips);
    await sleep(8000, signal);
  }
}

// ---------- skrip di sisi VPS ----------
const PREFLIGHT = `export LC_ALL=C
echo "UID=$(id -u)"
[ -f /etc/os-release ] && . /etc/os-release
echo "OS=$ID"; echo "VER=$VERSION_ID"
echo "ARCH=$(uname -m)"
echo "MEM=$(awk '/MemTotal/{printf "%d",$2/1024}' /proc/meminfo)"
echo "DISK=$(df -BM --output=avail /var 2>/dev/null | tail -1 | tr -dc 0-9)"
echo "VIRT=$(systemd-detect-virt 2>/dev/null || echo none)"
[ -d /var/www/pterodactyl ] && echo "EXIST_PANEL=1"
{ [ -d /etc/pterodactyl ] || [ -x /usr/local/bin/wings ]; } && echo "EXIST_WINGS=1"
if ! command -v curl >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  (apt-get update -qq && apt-get install -y -qq curl) >/dev/null 2>&1 || dnf install -y -q curl >/dev/null 2>&1
fi
command -v curl >/dev/null 2>&1 && echo "CURL=1" || echo "CURL=0"
echo "PORTS=$(ss -ltnH 2>/dev/null | awk '{print $4}' | grep -E ':(80|443)$' | sort -u | tr '\n' ' ')"
echo "IP=$(curl -4 -fsS --max-time 10 https://checkip.pterodactyl-installer.se 2>/dev/null || curl -4 -fsS --max-time 10 https://api.ipify.org 2>/dev/null)"
`;

const verifyInstallScript = (fqdn) => `export LC_ALL=C
FQDN=${shq(fqdn)}; ok=1
chk() { if eval "$2" >/dev/null 2>&1; then echo "OK   $1"; else echo "BAD  $1"; ok=0; fi; }
chk "file panel (.env)" 'test -f /var/www/pterodactyl/.env'
chk "biner wings" 'test -x /usr/local/bin/wings'
chk "service wings terpasang" 'test -f /etc/systemd/system/wings.service'
chk "docker aktif" 'systemctl is-active --quiet docker'
chk "nginx aktif" 'systemctl is-active --quiet nginx'
chk "pteroq aktif" 'systemctl is-active --quiet pteroq'
chk "sertifikat Let's Encrypt" 'test -s /etc/letsencrypt/live/'"$FQDN"'/fullchain.pem'
code=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 20 --resolve "$FQDN:443:127.0.0.1" "https://$FQDN/auth/login" 2>&1 | tail -n1)
if [ "$code" = 200 ]; then echo "OK   halaman login panel (HTTP 200)"; else echo "BAD  halaman login panel (hasil: $code)"; ok=0; fi
if [ $ok = 1 ]; then echo VERIFY_OK; else
  echo VERIFY_FAIL
  echo "--- nginx error.log"; tail -n 15 /var/log/nginx/error.log 2>/dev/null
  echo "--- laravel log"; tail -n 15 /var/www/pterodactyl/storage/logs/laravel-*.log 2>/dev/null | cut -c1-300
  echo "--- pteroq"; journalctl -u pteroq -n 10 --no-pager 2>/dev/null
  echo "--- installer log"; tail -n 25 /var/log/pterodactyl-installer.log 2>/dev/null
  echo "--- apt/dpkg locks"; (command -v fuser >/dev/null && fuser /var/lib/dpkg/lock-frontend /var/lib/apt/lists/lock 2>&1) | head -3
fi
`;

const nodeSetupScript = ({ fqdn, publicIp, email }) => `set -euo pipefail
FQDN=${shq(fqdn)}; PUBIP=${shq(publicIp)}; EMAIL=${shq(email)}; DBN=panel
cd /var/www/pterodactyl
OWNER=$(stat -c %U /var/www/pterodactyl/artisan)
art() { runuser -u "$OWNER" -- php artisan "$@" --no-interaction; }
DBC=$(command -v mariadb || command -v mysql)
q() { "$DBC" -u root -N -B -e "$1"; }

LOC=$(q "SELECT id FROM \\\`$DBN\\\`.locations WHERE short='main' LIMIT 1")
if [ -z "$LOC" ]; then
  art p:location:make --short=main --long="Dibuat otomatis oleh bot"
  LOC=$(q "SELECT id FROM \\\`$DBN\\\`.locations WHERE short='main' LIMIT 1")
fi
[ -n "$LOC" ] || { echo "Location gagal dibuat"; exit 1; }
echo "location id=$LOC"

# Sertifikat untuk domain node (installer hanya menerbitkan untuk domain panel)
if [ ! -s "/etc/letsencrypt/live/$FQDN/fullchain.pem" ]; then
  certbot certonly --standalone --non-interactive --agree-tos --no-eff-email -m "$EMAIL" -d "$FQDN" \\
    --pre-hook "systemctl stop nginx" --post-hook "systemctl start nginx" || { systemctl start nginx || true; echo "Sertifikat node gagal diterbitkan"; exit 1; }
  systemctl start nginx || true
fi
echo "sertifikat node ok"

NODE=$(q "SELECT id FROM \\\`$DBN\\\`.nodes WHERE fqdn='$FQDN' LIMIT 1")
if [ -z "$NODE" ]; then
  MEM=$(awk '/MemTotal/{printf "%d",$2/1024}' /proc/meminfo)
  DISK=$(df -BM --output=avail /var/lib | tail -1 | tr -dc 0-9)
  DISK=$(( DISK * 9 / 10 ))
  art p:node:make --name="Node-1" --description="Dibuat otomatis oleh bot" --locationId="$LOC" --fqdn="$FQDN" \\
    --public=1 --scheme=https --proxy=0 --maintenance=0 --maxMemory="$MEM" --overallocateMemory=0 \\
    --maxDisk="$DISK" --overallocateDisk=0 --uploadSize=100 --daemonListeningPort=8080 --daemonSFTPPort=2022 \\
    --daemonBase=/var/lib/pterodactyl/volumes
  NODE=$(q "SELECT id FROM \\\`$DBN\\\`.nodes WHERE fqdn='$FQDN' LIMIT 1")
fi
[ -n "$NODE" ] || { echo "Node gagal dibuat"; exit 1; }
echo "node id=$NODE"

install -d -m 700 /etc/pterodactyl
art p:node:configuration "$NODE" > /etc/pterodactyl/config.yml
chmod 600 /etc/pterodactyl/config.yml
grep -q '^token:' /etc/pterodactyl/config.yml && grep -q '^token_id:' /etc/pterodactyl/config.yml || { echo "config.yml tidak valid"; head -c 300 /etc/pterodactyl/config.yml; exit 1; }
echo "config.yml ditulis"

VALUES=""
for p in $(seq 25565 25664); do VALUES="$VALUES,($NODE,'0.0.0.0','$PUBIP',$p,NOW(),NOW())"; done
q "INSERT IGNORE INTO \\\`$DBN\\\`.allocations (node_id, ip, ip_alias, port, created_at, updated_at) VALUES \${VALUES:1};"
echo "alokasi port: $(q "SELECT COUNT(*) FROM \\\`$DBN\\\`.allocations WHERE node_id=$NODE")"
echo NODE_OK=$NODE
`;

const verifyNodeScript = (fqdn) => `export LC_ALL=C
DBC=$(command -v mariadb || command -v mysql)
N=$("$DBC" -u root -N -B -e "SELECT id FROM \\\`panel\\\`.nodes WHERE fqdn=${shq(fqdn)} LIMIT 1" 2>&1 | tail -n1)
if [[ "$N" =~ ^[0-9]+$ ]] && [ -s /etc/pterodactyl/config.yml ] && grep -q '^token:' /etc/pterodactyl/config.yml; then echo "NODE_OK=$N"; else echo "NODE_BAD db=[$N] config=$(ls -l /etc/pterodactyl/config.yml 2>&1)"; fi
`;

const wingsHealthScript = ({ fqdn, tries, restart }) => `export LC_ALL=C
FQDN=${shq(fqdn)}
${restart ? "systemctl daemon-reload; systemctl enable wings >/dev/null 2>&1; systemctl restart wings" : ""}
val() { sed -n "s/^$1: *//p" /etc/pterodactyl/config.yml | head -1 | tr -d "\\"' "; }
TID=$(val token_id); TOK=$(val token)
code=000
for i in $(seq 1 ${tries}); do
  code=$(curl -sS -o /tmp/.wings-health -w '%{http_code}' --max-time 8 -H "Authorization: Bearer $TID.$TOK" "https://$FQDN:8080/api/system?v=2" 2>/tmp/.wings-err | tail -n1)
  [ "$code" = 200 ] && { echo "WINGS_OK $(head -c 160 /tmp/.wings-health)"; exit 0; }
  sleep 3
done
echo "WINGS_FAIL http=$code"
echo "--- curl"; cat /tmp/.wings-err 2>/dev/null | head -3
echo "--- systemctl"; systemctl status wings --no-pager 2>&1 | head -12
echo "--- journal"; journalctl -u wings -n 25 --no-pager 2>&1 | cut -c1-300
echo "--- wings.log"; tail -n 20 /var/log/pterodactyl/wings.log 2>/dev/null | cut -c1-300
echo "--- port"; ss -ltnp 2>/dev/null | grep -E ':(8080|2022)\\s' | head
echo "--- docker"; docker info --format '{{.ServerVersion}} {{.Driver}}' 2>&1 | head -2
echo "--- firewall"; (ufw status 2>/dev/null | head -12) || true
echo "--- dns"; getent hosts "$FQDN" | head -2
exit 1
`;

// ---------- orkestrasi ----------
class StepError extends Error {}

// Mesin bersama install/uninstall: SSH, log tersamarkan, perintah AI berguardrail, langkah ber-verifikasi.
function makeEngine(o, hooks, { mode = "install", guard = {} } = {}) {
  const h = { step() {}, log() {}, ai() {}, fail() {}, ...hooks };
  const red = makeRedactor([o.password, o.dbPass, o.adminPass]);
  const transcript = [];
  const log = (l) => {
    const r = red(l);
    transcript.push(r);
    if (transcript.length > 6000) transcript.splice(0, 1000);
    h.log(r);
  };
  const remote = new Remote({ host: o.host, port: o.port, username: o.username || "root", password: o.password, privateKey: o.privateKey });
  const signal = o.signal;
  signal?.addEventListener("abort", () => remote.destroy(), { once: true });
  const cancelled = () => { if (signal?.aborted) throw new Error("Dibatalkan"); };
  const gem = o.gemini?.available?.() ? o.gemini : null;
  const MAX_ROUNDS = Number(process.env.AI_MAX_ROUNDS || 3);
  const ctx = { sysinfo: "", ip: o.host };

  const run = async (script, opts = {}) => {
    cancelled();
    return remote.script(script, { onLine: log, ...opts });
  };

  // Jalankan fix dari AI dengan guardrail; kembalikan ringkasan hasil
  async function applyFixes(cmds) {
    const lines = [];
    for (const c of cmds) {
      cancelled();
      const bad = checkCommand(c, guard);
      if (bad) {
        h.ai(`✋ ditolak (${bad}): ${c}`);
        lines.push(`REJECTED by safety filter (${bad}): ${c}`);
        continue;
      }
      h.ai(`$ ${c}`);
      const r = await remote.bash(`export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a; ${c}`, { timeoutMs: 10 * 60_000, onLine: log });
      lines.push(`$ ${c}\n(exit ${r.code}) ${tail(red(r.out), 500)}`);
    }
    return lines.join("\n");
  }

  // Langkah dengan verifikasi berbasis kondisi + perbaikan oleh Gemini
  async function guarded(idx, { name, command, exec, verify, reset }) {
    h.step(idx, "run");
    let r = await exec();
    let v = await verify(r);
    const tried = [];
    for (let round = 0; !v.ok; round++) {
      cancelled();
      const output = red(`${tail(r.out || "", 5000)}\n--- verifikasi\n${v.out || ""}`);
      if (!gem) throw new StepError(`${name} gagal dan Gemini belum aktif (isi API key di menu Install Panel).\n${tail(output, 900)}`);
      if (round >= MAX_ROUNDS) throw new StepError(`${name} masih gagal setelah ${MAX_ROUNDS} percobaan perbaikan AI.\n${tail(output, 700)}`);
      h.step(idx, "ai", `AI menganalisis (percobaan ${round + 1}/${MAX_ROUNDS})`);
      let a;
      try {
        a = await gem.analyzeFailure({ mode, step: name, command, exitCode: r.code, output, sysinfo: ctx.sysinfo, tried });
      } catch (e) {
        throw new StepError(`${name} gagal; analisis Gemini juga gagal: ${e.message}\n${tail(output, 700)}`);
      }
      h.ai(`🤖 ${a.diagnosis}`);
      if (a.give_up) throw new StepError(`${name}: ${a.diagnosis}`);
      const result = a.commands.length ? await applyFixes(a.commands) : "(tanpa perintah)";
      tried.push({ diagnosis: a.diagnosis, commands: a.commands, result });
      v = await verify(r);
      if (v.ok) break;
      if (a.retry) {
        h.step(idx, "run", "mengulang langkah");
        if (reset) await reset();
        r = await exec();
        v = await verify(r);
      }
    }
    h.step(idx, "ok");
  }

  return { h, red, log, remote, signal, cancelled, gem, ctx, run, guarded, transcript };
}

export async function installStack(o, hooks = {}) {
  const { h, red, log, remote, signal, cancelled, gem, ctx, run, guarded, transcript } = makeEngine(o, hooks);
  const nodeFqdn = o.nodeFqdn || o.fqdn; // domain node boleh berbeda dari domain panel

  try {
    // ===== 1. Cek VPS =====
    h.step(0, "run");
    await remote.connect();
    log(`SSH tersambung ke ${o.host}:${o.port}`);
    const pf = {};
    for (const l of (await run(PREFLIGHT, { timeoutMs: 180_000 })).out.split("\n")) {
      const m = l.match(/^([A-Z_]+)=(.*)$/);
      if (m) pf[m[1]] = m[2].trim();
    }
    if (pf.UID !== "0") throw new StepError("Login SSH harus sebagai root (installer butuh root).");
    if (!["ubuntu", "debian", "rocky", "almalinux"].includes(pf.OS)) throw new StepError(`OS ${pf.OS} ${pf.VER} tidak didukung installer. Pakai Ubuntu 22.04/24.04, Debian 11/12, Rocky atau AlmaLinux.`);
    if (/openvz|lxc|container/i.test(pf.VIRT || "") && !/kvm|qemu|vmware|xen|microsoft/i.test(pf.VIRT)) throw new StepError(`Virtualisasi ${pf.VIRT} tidak mendukung Docker/Wings. Pakai VPS KVM.`);
    if (pf.EXIST_PANEL || pf.EXIST_WINGS) throw new StepError("VPS ini sudah berisi Panel/Wings. Pakai VPS bersih (reinstall OS) agar tidak merusak data.");
    if (pf.CURL !== "1") throw new StepError("curl tidak bisa dipasang di VPS.");
    const ip = /^\d{1,3}(\.\d{1,3}){3}$/.test(pf.IP || "") ? pf.IP : /^\d{1,3}(\.\d{1,3}){3}$/.test(o.host) ? o.host : null;
    if (!ip) throw new StepError("IPv4 publik VPS tidak terdeteksi (VPS tanpa internet keluar?).");
    ctx.ip = ip;
    ctx.sysinfo = `${pf.OS} ${pf.VER} ${pf.ARCH}, RAM ${pf.MEM} MB, disk bebas ${pf.DISK} MB, virt ${pf.VIRT}, port 80/443 terpakai: ${pf.PORTS || "tidak"}`;
    log(`VPS: ${ctx.sysinfo}, IP publik ${ip}`);
    if (Number(pf.MEM) < 900) log("⚠ RAM < 1 GB, instalasi bisa gagal karena kehabisan memori");
    h.step(0, "ok", `${pf.OS} ${pf.VER} • ${pf.MEM} MB RAM`);

    // ===== 2. DNS =====
    cancelled();
    h.step(1, "run");
    const dnsNote = await o.prepareDns(ip);
    log(`DNS: ${dnsNote}`);
    let okDns = true;
    for (const f of new Set([o.fqdn, nodeFqdn])) {
      okDns = okDns && (await (o.waitDns || waitDns)(f, ip, { signal, onTick: (ips) => h.step(1, "run", `menunggu ${f} (${ips.join(",") || "belum ada"})`) }));
    }
    if (!okDns) throw new StepError(`DNS ${o.fqdn} / ${nodeFqdn} belum mengarah ke ${ip} setelah 3 menit. Cek record di Cloudflare (harus DNS only / awan abu-abu), lalu ulangi.`);
    h.step(1, "ok", `${o.fqdn}${nodeFqdn !== o.fqdn ? " + " + nodeFqdn : ""} → ${ip}`);

    // ===== 3. Installer =====
    const unknown = gem ? ({ output }) => gem.answerPrompt({ output: red(output), fqdn: o.fqdn, os: ctx.sysinfo }) : null;
    const runInstaller = (mode) =>
      remote.bash(`export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a PANEL_MAJOR_VERSION=1; ${INSTALLER_CMD}`, {
        timeoutMs: 50 * 60_000,
        prompts: promptRules({ ...o, firewall: o.port === 22 }, mode),
        unknown,
        onLine: log,
      });
    await guarded(2, {
      name: "Install Panel + Wings",
      command: INSTALLER_CMD,
      exec: () => { cancelled(); return runInstaller("install"); },
      verify: async () => {
        const r = await run(verifyInstallScript(o.fqdn), { timeoutMs: 120_000, onLine: () => {} });
        return { ok: /VERIFY_OK/.test(r.out), out: r.out };
      },
      reset: async () => {
        const st = await remote.bash("[ -d /var/www/pterodactyl ] || [ -d /etc/pterodactyl ] && echo DIRTY || echo CLEAN", { onLine: () => {} });
        if (!st.out.includes("DIRTY")) return;
        h.ai("🧹 membersihkan instalasi setengah jalan sebelum mengulang (uninstall installer)");
        await runInstaller("uninstall").catch(() => {});
        // installer menolak jalan jika folder ini masih ada; VPS sudah terbukti bersih di awal, jadi aman dihapus
        await remote.bash("systemctl stop wings pteroq 2>/dev/null; rm -rf /var/www/pterodactyl /etc/pterodactyl", { onLine: log });
      },
    });

    // ===== 4. Location + Node + config =====
    cancelled();
    await guarded(3, {
      name: "Buat Location, Node, config Wings",
      command: "php artisan p:location:make / p:node:make / p:node:configuration",
      exec: () => run(nodeSetupScript({ fqdn: nodeFqdn, publicIp: ip, email: o.email }), { timeoutMs: 5 * 60_000 }),
      verify: async () => {
        const c = await run(verifyNodeScript(nodeFqdn), { timeoutMs: 60_000, onLine: () => {} });
        const m = c.out.match(/NODE_OK=(\d+)/);
        if (m) ctx.nodeId = m[1];
        return { ok: !!m, out: c.out };
      },
    });

    // ===== 5. Import egg (tidak fatal) =====
    cancelled();
    let eggId = null, warn = null;
    try {
      const eggNames = EGG_NAMES();
      await guarded(4, {
        name: "Import Egg Node.js + Python",
        command: "php artisan (EggImporterService) egg " + eggNames.join(", "),
        exec: () => run(eggImportScript(), { timeoutMs: 3 * 60_000 }),
        verify: async () => {
          const r = await run(verifyEggScript(eggNames), { timeoutMs: 60_000, onLine: () => {} });
          const m = r.out.match(/EGG_OK=(\d+)/);
          if (m) eggId = m[1];
          return { ok: !!m, out: r.out };
        },
      });
    } catch (e) {
      if (/Dibatalkan/.test(e.message)) throw e;
      warn = `Egg gagal diimpor otomatis: ${String(e.message).split("\n")[0]}`;
      log(warn);
      h.step(4, "fail", "bisa diimpor manual di Admin → Nests → Import Egg");
    }

    // ===== 6. Start Wings + node hijau =====
    cancelled();
    await guarded(5, {
      name: "Start Wings dan cek heartbeat node",
      command: "systemctl restart wings && GET https://FQDN:8080/api/system",
      exec: () => run(wingsHealthScript({ fqdn: nodeFqdn, tries: 25, restart: true }), { timeoutMs: 6 * 60_000 }),
      verify: async () => {
        const r = await run(wingsHealthScript({ fqdn: nodeFqdn, tries: 5, restart: false }), { timeoutMs: 120_000, onLine: () => {} });
        return { ok: /WINGS_OK/.test(r.out), out: r.out };
      },
    });

    // ===== 7. Tema via Blueprint (opsional, tidak fatal) =====
    cancelled();
    let theme = null;
    const th = THEMES.find((t) => t.id === o.theme);
    if (!th) {
      h.step(6, "ok", "dilewati");
    } else {
      try {
        await guarded(6, {
          name: `Blueprint + tema ${th.name}`,
          command: `blueprint.sh + blueprint -install ${th.id}`,
          exec: async () => {
            const b = await run(blueprintInstallScript(), { timeoutMs: 40 * 60_000 });
            if (!/BLUEPRINT_OK/.test(b.out)) return b;
            return run(themeInstallScript(th), { timeoutMs: 20 * 60_000 });
          },
          verify: async () => {
            const r = await run(verifyThemeScript(th), { timeoutMs: 60_000, onLine: () => {} });
            return { ok: /THEME_OK/.test(r.out), out: r.out };
          },
        });
        theme = th.name;
        h.step(6, "ok", th.name);
      } catch (e) {
        if (/Dibatalkan/.test(e.message)) throw e;
        warn = [warn, `Tema ${th.name} gagal dipasang: ${String(e.message).split("\n")[0]}`].filter(Boolean).join("\n");
        log(`Tema gagal: ${e.message}`);
        h.step(6, "fail", "panel tetap berfungsi dengan tema bawaan");
      }
    }

    return { ok: true, ip, nodeId: ctx.nodeId, eggId, theme, warn, transcript: transcript.join("\n") };
  } catch (e) {
    const msg = e.message || String(e);
    h.fail(msg);
    log(`GAGAL: ${msg}`);
    return { ok: false, error: msg, transcript: transcript.join("\n"), cancelled: /Dibatalkan/.test(msg) };
  } finally {
    remote.destroy();
  }
}

// ---------- Import egg Node.js ----------
const EGG_NAMES = () => EGGS.map((e) => JSON.parse(fs.readFileSync(e.file, "utf8")).name);
const EGG_PHP = String.raw`<?php
use Illuminate\Http\UploadedFile;
use Pterodactyl\Models\Nest;
use Pterodactyl\Models\Egg;
use Pterodactyl\Services\Eggs\Sharing\EggImporterService;
use Pterodactyl\Services\Nests\NestCreationService;
require '/var/www/pterodactyl/vendor/autoload.php';
$app = require '/var/www/pterodactyl/bootstrap/app.php';
$app->make(Illuminate\Contracts\Console\Kernel::class)->bootstrap();
// argumen berpasangan: <file egg> <nama nest> ...
for ($i = 1; $i + 1 < $argc; $i += 2) {
    $path = $argv[$i];
    $nestName = $argv[$i + 1];
    $eggName = json_decode(file_get_contents($path), true)['name'];
    $nest = Nest::query()->where('name', $nestName)->first();
    if (!$nest) {
        $nest = $app->make(NestCreationService::class)->handle(['name' => $nestName, 'description' => $nestName]);
    }
    $exists = Egg::query()->where('nest_id', $nest->id)->where('name', $eggName)->first();
    if ($exists) { echo "EGG_OK=" . $exists->id . "\n"; continue; }
    $file = new UploadedFile($path, 'egg.json', 'application/json', null, true);
    $egg = $app->make(EggImporterService::class)->handle($file, $nest->id);
    echo "EGG_OK=" . $egg->id . "\n";
}
`;

export function eggImportScript() {
  const php = Buffer.from(EGG_PHP).toString("base64");
  const files = EGGS.map((e, i) => `echo '${fs.readFileSync(e.file).toString("base64")}' | base64 -d > "$W/egg${i}.json"`).join("\n");
  const args = EGGS.map((e, i) => `"$W/egg${i}.json" ${shq(e.nest)}`).join(" ");
  return `set -e
W=$(mktemp -d); chmod 755 "$W"
${files}
echo '${php}' | base64 -d > "$W/imp.php"
chmod 644 "$W"/*
OWNER=$(stat -c %U /var/www/pterodactyl/artisan)
cd /var/www/pterodactyl
runuser -u "$OWNER" -- php "$W/imp.php" ${args}
rm -rf "$W"
`;
}

// semua egg harus ada; mencetak EGG_OK=<id terkecil> bila lengkap
export function verifyEggScript(names) {
  const list = (Array.isArray(names) ? names : [names]).map((n) => shq(n)).join(",");
  const n = Array.isArray(names) ? new Set(names).size : 1;
  return `DBC=$(command -v mariadb || command -v mysql)
ID=$($DBC -N -e "SELECT IF(COUNT(DISTINCT name)=${n}, MIN(id), '') FROM panel.eggs WHERE name IN (${list})" 2>/dev/null | head -1)
[ -n "$ID" ] && [ "$ID" != "NULL" ] && echo "EGG_OK=$ID" || echo "EGG_MISSING"
`;
}

// ---------- Blueprint + tema ----------
export function blueprintInstallScript() {
  return `set -euo pipefail
export LC_ALL=C DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a
. /etc/os-release
cd /var/www/pterodactyl
OWNER=$(stat -c %U artisan)
GRP=$(stat -c %G artisan)
if [ -x /usr/local/bin/blueprint ] && [ -d .blueprint ]; then echo "Blueprint sudah terpasang"; echo BLUEPRINT_OK; exit 0; fi
MEM=$(awk '/MemTotal/{printf "%d",$2/1024}' /proc/meminfo)
[ "$MEM" -lt 1800 ] && echo "PERINGATAN: RAM $MEM MB, build Blueprint butuh sekitar 2 GB (aktifkan swap bila gagal)"
case "$ID" in
  ubuntu|debian)
    apt-get update -qq
    apt-get install -y -qq ca-certificates curl gnupg unzip git wget zip
    mkdir -p /etc/apt/keyrings
    curl -fsSL https://deb.nodesource.com/gpgkey/nodesource-repo.gpg.key | gpg --dearmor --yes -o /etc/apt/keyrings/nodesource.gpg
    echo "deb [signed-by=/etc/apt/keyrings/nodesource.gpg] https://deb.nodesource.com/node_22.x nodistro main" > /etc/apt/sources.list.d/nodesource.list
    apt-get update -qq
    apt-get install -y -qq nodejs
    ;;
  rocky|almalinux)
    dnf install -y -q unzip git wget zip curl
    dnf module reset -y nodejs >/dev/null 2>&1 || true
    dnf module enable -y nodejs:22 >/dev/null 2>&1 || true
    dnf install -y -q nodejs
    ;;
  *) echo "OS $ID tidak didukung untuk Blueprint"; exit 1 ;;
esac
node -v
command -v yarn >/dev/null 2>&1 || npm i -g yarn
T=$(mktemp -d)
curl -fsSL ${shq(BLUEPRINT_RELEASE)} -o "$T/release.zip"
unzip -qo "$T/release.zip" -d /var/www/pterodactyl
rm -rf "$T"
cat > .blueprintrc <<RC
WEBUSER="$OWNER"
OWNERSHIP="$OWNER:$GRP"
USERSHELL="/bin/bash"
RC
chmod +x blueprint.sh
bash blueprint.sh </dev/null
[ -x /usr/local/bin/blueprint ] && echo BLUEPRINT_OK
`;
}

export function themeInstallScript(th) {
  if (!/^[a-z0-9]+$/.test(th.id) || !/^[\w.-]+\/[\w.-]+$/.test(th.repo) || !/^[0-9a-f]{40}$/.test(th.sha)) throw new Error("definisi tema tidak valid");
  return `set -euo pipefail
cd /var/www/pterodactyl
T=$(mktemp -d)
curl -fsSL https://codeload.github.com/${th.repo}/tar.gz/${th.sha} -o "$T/t.tgz"
mkdir "$T/src"
tar xzf "$T/t.tgz" -C "$T/src" --strip-components=1
[ -f "$T/src/conf.yml" ] || { echo "conf.yml tidak ada di repo tema"; exit 1; }
F=.blueprint/extensions/blueprint/private/db/installed_extensions
for old in ${THEMES.filter((t) => t.id !== th.id).map((t) => t.id).join(" ")}; do
  if [ -f "$F" ] && tr '|,' '\\n\\n' < "$F" | grep -qx "$old"; then echo "melepas tema lama: $old"; echo y | blueprint -remove "$old" || true; fi
done
rm -f ${th.id}.blueprint
(cd "$T/src" && zip -qr /var/www/pterodactyl/${th.id}.blueprint . -x '.git/*')
rm -rf "$T"
blueprint -install ${th.id} </dev/null
rm -f ${th.id}.blueprint
echo THEME_INSTALLED
`;
}

export function verifyThemeScript(th) {
  return `cd /var/www/pterodactyl 2>/dev/null || { echo THEME_MISSING; exit 0; }
F=.blueprint/extensions/blueprint/private/db/installed_extensions
if [ -f "$F" ] && tr '|,' '\\n\\n' < "$F" | grep -qx ${shq(th.id)}; then echo THEME_OK; else echo THEME_MISSING; fi
`;
}

// ---------- Uninstall ----------
const detectScript = () => `export LC_ALL=C
. /etc/os-release 2>/dev/null
echo "UID=$(id -u)"; echo "OS=$ID"; echo "VER=$VERSION_ID"
[ -d /var/www/pterodactyl ] && echo "PANEL=1"
{ [ -d /etc/pterodactyl ] || [ -x /usr/local/bin/wings ] || [ -f /etc/systemd/system/wings.service ]; } && echo "WINGS=1"
[ -d /var/lib/pterodactyl ] && echo "DATA=1"
command -v docker >/dev/null 2>&1 && echo "CONTAINERS=$(docker ps -aq --filter label=Service=Pterodactyl 2>/dev/null | wc -l)"
CERTS=""
for f in /etc/nginx/sites-available/pterodactyl.conf /etc/nginx/conf.d/pterodactyl.conf; do
  [ -f "$f" ] && CERTS="$CERTS $(grep -oE '/etc/letsencrypt/live/[A-Za-z0-9._-]+' "$f" | sed 's#.*/##')"
done
[ -f /etc/pterodactyl/config.yml ] && CERTS="$CERTS $(grep -oE '/etc/letsencrypt/live/[A-Za-z0-9._-]+' /etc/pterodactyl/config.yml | sed 's#.*/##')"
echo "CERTS=$(echo $CERTS | tr ' ' '\\n' | sort -u | tr '\\n' ' ')"
`;

export function cleanupScript({ purge = false, certNames = [] } = {}) {
  const certs = certNames.filter((n) => /^[A-Za-z0-9._-]+$/.test(n));
  return `export LC_ALL=C DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a
. /etc/os-release 2>/dev/null
systemctl disable --now wings pteroq 2>/dev/null || true
if command -v docker >/dev/null 2>&1; then
  docker ps -aq --filter label=Service=Pterodactyl | xargs -r docker stop 2>/dev/null || true
  docker ps -aq --filter label=Service=Pterodactyl | xargs -r docker rm -f 2>/dev/null || true
  docker network rm pterodactyl_nw 2>/dev/null || true
  docker images -q --filter "reference=ghcr.io/pterodactyl/*" --filter "reference=ghcr.io/parkervcp/*" --filter "reference=quay.io/pterodactyl/*" | sort -u | xargs -r docker rmi -f 2>/dev/null || true
fi
rm -rf /var/www/pterodactyl /etc/pterodactyl /var/lib/pterodactyl /var/log/pterodactyl /run/wings
rm -f /usr/local/bin/wings /usr/local/bin/blueprint /etc/systemd/system/wings.service /etc/systemd/system/pteroq.service /etc/logrotate.d/wings
rm -f /etc/nginx/sites-enabled/pterodactyl.conf /etc/nginx/sites-available/pterodactyl.conf /etc/nginx/conf.d/pterodactyl.conf /etc/php-fpm.d/www-pterodactyl.conf
rm -f /var/log/nginx/pterodactyl.*
crontab -l 2>/dev/null | grep -v 'pterodactyl' | crontab - 2>/dev/null || true
DBC=$(command -v mariadb || command -v mysql || true)
if [ -n "$DBC" ]; then
  $DBC -e "DROP DATABASE IF EXISTS panel; DROP USER IF EXISTS 'pterodactyl'@'127.0.0.1'; DROP USER IF EXISTS 'pterodactyluser'@'%'; FLUSH PRIVILEGES;" 2>/dev/null || true
fi
${certs.map((n) => `certbot delete --non-interactive --cert-name ${shq(n)} 2>/dev/null || true
rm -rf /etc/letsencrypt/live/${n} /etc/letsencrypt/archive/${n} /etc/letsencrypt/renewal/${n}.conf`).join("\n")}
${purge ? `case "$ID" in
  ubuntu|debian)
    systemctl disable --now nginx mariadb redis-server redis docker containerd 2>/dev/null || true
    apt-get purge -y 'nginx*' 'php*' 'mariadb*' 'redis*' nodejs docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin certbot python3-certbot-nginx 2>&1 | tail -n 5 || true
    apt-get autoremove -y --purge 2>&1 | tail -n 2 || true
    rm -f /etc/apt/sources.list.d/*mariadb* /etc/apt/sources.list.d/*sury* /etc/apt/sources.list.d/*docker* /etc/apt/sources.list.d/*redis* /etc/apt/sources.list.d/*php*
    rm -f /etc/apt/sources.list.d/nodesource.* /etc/apt/keyrings/nodesource.gpg /etc/apt/keyrings/docker.* /etc/apt/trusted.gpg.d/*sury* /usr/share/keyrings/*redis* /usr/share/keyrings/*sury*
    ;;
  rocky|almalinux)
    systemctl disable --now nginx mariadb redis docker containerd 2>/dev/null || true
    dnf remove -y nginx 'php*' 'mariadb*' redis nodejs docker-ce docker-ce-cli containerd.io certbot python3-certbot-nginx 2>&1 | tail -n 5 || true
    ;;
esac
rm -rf /usr/lib/node_modules /var/lib/mysql /etc/mysql /var/lib/docker /var/lib/containerd /var/lib/redis /etc/docker /etc/nginx` : ""}
systemctl daemon-reload
${purge ? "" : "systemctl reload nginx 2>/dev/null || true"}
echo CLEANUP_DONE
`;
}

export function verifyCleanScript({ purge = false, certNames = [] } = {}) {
  const certs = certNames.filter((n) => /^[A-Za-z0-9._-]+$/.test(n));
  return `BAD=""
for d in /var/www/pterodactyl /etc/pterodactyl /var/lib/pterodactyl /var/log/pterodactyl /usr/local/bin/wings /usr/local/bin/blueprint /etc/systemd/system/wings.service /etc/systemd/system/pteroq.service /etc/nginx/sites-enabled/pterodactyl.conf /etc/nginx/sites-available/pterodactyl.conf /etc/nginx/conf.d/pterodactyl.conf; do
  [ -e "$d" ] && BAD="$BAD $d"
done
if command -v docker >/dev/null 2>&1; then
  [ -n "$(docker ps -aq --filter label=Service=Pterodactyl 2>/dev/null)" ] && BAD="$BAD containers"
fi
DBC=$(command -v mariadb || command -v mysql || true)
if [ -n "$DBC" ] && $DBC -N -e "SHOW DATABASES LIKE 'panel'" 2>/dev/null | grep -qx panel; then BAD="$BAD db-panel"; fi
ss -tln 2>/dev/null | grep -qE ':(8080|2022)\\s' && BAD="$BAD port-8080/2022"
crontab -l 2>/dev/null | grep -q pterodactyl && BAD="$BAD cron"
${certs.map((n) => `[ -e /etc/letsencrypt/live/${n} ] && BAD="$BAD cert:${n}"`).join("\n")}
${purge ? `for b in nginx mariadb-server docker-ce redis-server nodejs; do dpkg -s $b >/dev/null 2>&1 && BAD="$BAD pkg:$b"; done
[ -d /var/lib/mysql ] && BAD="$BAD /var/lib/mysql"` : ""}
if [ -z "$BAD" ]; then echo VERIFY_CLEAN; else echo "VERIFY_DIRTY:$BAD"; systemctl list-units --all 2>/dev/null | grep -E 'wings|pteroq' | head -n 5; fi
`;
}

export async function uninstallStack(o, hooks = {}) {
  const certHolder = { names: [] };
  const eng = makeEngine(o, hooks, { mode: "uninstall", guard: { uninstall: true, get certNames() { return certHolder.names; } } });
  const { h, red, log, remote, cancelled, gem, ctx, run, guarded, transcript } = eng;
  try {
    h.step(0, "run");
    await remote.connect();
    log(`SSH tersambung ke ${o.host}:${o.port}`);
    const pf = {};
    for (const l of (await run(detectScript(), { timeoutMs: 60_000 })).out.split("\n")) {
      const m = l.match(/^([A-Z_]+)=(.*)$/);
      if (m) pf[m[1]] = m[2].trim();
    }
    if (pf.UID !== "0") throw new StepError("Login SSH harus sebagai root.");
    certHolder.names = (pf.CERTS || "").split(/\s+/).filter((n) => /^[A-Za-z0-9._-]+$/.test(n));
    ctx.sysinfo = `${pf.OS} ${pf.VER}`;
    const found = [pf.PANEL && "panel", pf.WINGS && "wings", pf.DATA && "data server", Number(pf.CONTAINERS) > 0 && `${pf.CONTAINERS} container`].filter(Boolean);
    if (!found.length) {
      h.step(0, "ok", "tidak ada Pterodactyl");
      h.step(1, "ok", "dilewati");
      h.step(2, "ok", "sudah bersih");
      return { ok: true, clean: true, nothing: true, transcript: transcript.join("\n") };
    }
    h.step(0, "ok", `ditemukan: ${found.join(", ")}`);

    // 2. installer (tidak fatal; sisa dibersihkan langkah 3)
    cancelled();
    h.step(1, "run");
    const unknown = gem ? ({ output }) => gem.answerPrompt({ output: red(output), fqdn: "", os: ctx.sysinfo, mode: "uninstall" }) : null;
    try {
      await remote.bash(`export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a PANEL_MAJOR_VERSION=1; ${INSTALLER_CMD}`, {
        timeoutMs: 20 * 60_000,
        prompts: promptRules({ removeCerts: true }, "uninstall"),
        unknown,
        onLine: log,
      });
      h.step(1, "ok");
    } catch (e) {
      if (/Dibatalkan/.test(e.message)) throw e;
      log(`installer uninstall gagal: ${e.message} (lanjut pembersihan manual)`);
      h.step(1, "fail", "dilanjutkan dengan pembersihan manual");
    }

    // 3. pembersihan menyeluruh + verifikasi, dibantu Gemini
    cancelled();
    const opt = { purge: !!o.purge, certNames: certHolder.names };
    await guarded(2, {
      name: "Bersihkan sisa Pterodactyl",
      command: "cleanup script (hapus panel, wings, DB, container, sertifikat" + (o.purge ? ", paket" : "") + ")",
      exec: () => run(cleanupScript(opt), { timeoutMs: 15 * 60_000 }),
      verify: async () => {
        const r = await run(verifyCleanScript(opt), { timeoutMs: 120_000, onLine: () => {} });
        return { ok: /VERIFY_CLEAN/.test(r.out), out: r.out };
      },
    });
    return { ok: true, clean: true, certs: certHolder.names, transcript: transcript.join("\n") };
  } catch (e) {
    const msg = e.message || String(e);
    h.fail(msg);
    log(`GAGAL: ${msg}`);
    return { ok: false, error: msg, transcript: transcript.join("\n"), cancelled: /Dibatalkan/.test(msg) };
  } finally {
    remote.destroy();
  }
}

// Lepas semua tema dari daftar THEMES (Blueprint sendiri tidak dihapus)
export function themeRemoveScript() {
  return `cd /var/www/pterodactyl 2>/dev/null || { echo "panel tidak ada"; exit 1; }
F=.blueprint/extensions/blueprint/private/db/installed_extensions
[ -x /usr/local/bin/blueprint ] && [ -f "$F" ] || { echo "Blueprint belum terpasang, tidak ada tema"; echo THEME_NONE; exit 0; }
for id in ${THEMES.map((t) => t.id).join(" ")}; do
  if tr '|,' '\\n\\n' < "$F" | grep -qx "$id"; then echo "melepas tema: $id"; echo y | blueprint -remove "$id" || true; fi
done
echo THEME_REMOVE_RAN
`;
}
export function verifyThemeRemovedScript() {
  return `cd /var/www/pterodactyl 2>/dev/null || { echo THEME_LEFT:panel; exit 0; }
F=.blueprint/extensions/blueprint/private/db/installed_extensions
LEFT=""
if [ -f "$F" ]; then for id in ${THEMES.map((t) => t.id).join(" ")}; do tr '|,' '\\n\\n' < "$F" | grep -qx "$id" && LEFT="$LEFT $id"; done; fi
if [ -z "$LEFT" ]; then echo THEME_CLEAN; else echo "THEME_LEFT:$LEFT"; fi
`;
}

export async function themeRemoveStack(o, hooks = {}) {
  const eng = makeEngine(o, hooks, { mode: "install" });
  const { h, log, remote, cancelled, ctx, run, guarded, transcript } = eng;
  try {
    h.step(0, "run");
    await remote.connect();
    log(`SSH tersambung ke ${o.host}:${o.port}`);
    const pf = {};
    for (const l of (await run(detectScript(), { timeoutMs: 60_000 })).out.split("\n")) {
      const m = l.match(/^([A-Z_]+)=(.*)$/);
      if (m) pf[m[1]] = m[2].trim();
    }
    if (pf.UID !== "0") throw new StepError("Login SSH harus sebagai root.");
    if (!pf.PANEL) throw new StepError("Panel Pterodactyl tidak ditemukan di /var/www/pterodactyl pada VPS ini.");
    ctx.sysinfo = `${pf.OS} ${pf.VER}`;
    h.step(0, "ok", "panel ditemukan");
    cancelled();
    let was = "";
    await guarded(1, {
      name: "Lepas tema Blueprint",
      command: "blueprint -remove <tema>",
      exec: async () => { const r = await run(themeRemoveScript(), { timeoutMs: 20 * 60_000 }); was = r.out; return r; },
      verify: async () => {
        const r = await run(verifyThemeRemovedScript(), { timeoutMs: 60_000, onLine: () => {} });
        return { ok: /THEME_CLEAN/.test(r.out), out: r.out };
      },
    });
    const removed = [...was.matchAll(/melepas tema: (\w+)/g)].map((m) => THEMES.find((t) => t.id === m[1])?.name || m[1]);
    return { ok: true, removed, nothing: removed.length === 0, transcript: transcript.join("\n") };
  } catch (e) {
    const msg = e.message || String(e);
    h.fail(msg);
    log(`GAGAL: ${msg}`);
    return { ok: false, error: msg, transcript: transcript.join("\n"), cancelled: /Dibatalkan/.test(msg) };
  } finally {
    remote.destroy();
  }
}

// Pasang tema di panel yang SUDAH terpasang (tanpa install ulang)
export async function themeStack(o, hooks = {}) {
  const eng = makeEngine(o, hooks, { mode: "install" });
  const { h, log, remote, cancelled, ctx, run, guarded, transcript } = eng;
  const th = THEMES.find((t) => t.id === o.theme);
  try {
    if (!th) throw new StepError("Tema tidak dikenal.");
    h.step(0, "run");
    await remote.connect();
    log(`SSH tersambung ke ${o.host}:${o.port}`);
    const pf = {};
    for (const l of (await run(detectScript(), { timeoutMs: 60_000 })).out.split("\n")) {
      const m = l.match(/^([A-Z_]+)=(.*)$/);
      if (m) pf[m[1]] = m[2].trim();
    }
    if (pf.UID !== "0") throw new StepError("Login SSH harus sebagai root.");
    if (!["ubuntu", "debian", "rocky", "almalinux"].includes(pf.OS)) throw new StepError(`OS ${pf.OS} ${pf.VER} tidak didukung.`);
    if (!pf.PANEL) throw new StepError("Panel Pterodactyl tidak ditemukan di /var/www/pterodactyl pada VPS ini.");
    ctx.sysinfo = `${pf.OS} ${pf.VER}`;
    h.step(0, "ok", `${pf.OS} ${pf.VER} • panel ditemukan`);

    cancelled();
    await guarded(1, {
      name: "Pasang Blueprint",
      command: "blueprint.sh",
      exec: () => run(blueprintInstallScript(), { timeoutMs: 40 * 60_000 }),
      verify: async (r) => {
        const c = await run("[ -x /usr/local/bin/blueprint ] && [ -d /var/www/pterodactyl/.blueprint ] && echo BLUEPRINT_OK || echo BLUEPRINT_MISSING", { timeoutMs: 30_000, onLine: () => {} });
        return { ok: /BLUEPRINT_OK/.test(c.out), out: c.out };
      },
    });

    cancelled();
    await guarded(2, {
      name: `Pasang tema ${th.name}`,
      command: `blueprint -install ${th.id}`,
      exec: () => run(themeInstallScript(th), { timeoutMs: 20 * 60_000 }),
      verify: async () => {
        const r = await run(verifyThemeScript(th), { timeoutMs: 60_000, onLine: () => {} });
        return { ok: /THEME_OK/.test(r.out), out: r.out };
      },
    });
    return { ok: true, theme: th.name, transcript: transcript.join("\n") };
  } catch (e) {
    const msg = e.message || String(e);
    h.fail(msg);
    log(`GAGAL: ${msg}`);
    return { ok: false, error: msg, transcript: transcript.join("\n"), cancelled: /Dibatalkan/.test(msg) };
  } finally {
    remote.destroy();
  }
}

// untuk pengujian
export const _scripts = { PREFLIGHT, verifyInstallScript, nodeSetupScript, verifyNodeScript, wingsHealthScript, eggImportScript, verifyEggScript, blueprintInstallScript, themeInstallScript, verifyThemeScript, themeRemoveScript, verifyThemeRemovedScript, cleanupScript, verifyCleanScript, detectScript, EGG_PHP };
