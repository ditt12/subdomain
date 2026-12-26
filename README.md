# Telegram Subdomain Bot (full button)

Bot publik untuk membuat subdomain gratis (Cloudflare DNS) dengan banyak pilihan domain. Semua navigasi lewat tombol. Data di MongoDB Atlas.

## Setup
1. `cp .env.example .env` lalu isi.
2. `npm install && npm start`

## .env terenkripsi (untuk hosting publik / Pterodactyl)
Bot membaca `.env.enc` dan mendekripsinya saat start memakai `ENV_KEY`.
Enkripsi dilakukan di komputer sendiri (file `encrypt-env-tool.js`, tidak ikut di server).

1. Upload `.env.enc` ke server. Jangan upload `.env` polos.
2. Di panel, tambahkan variable startup `ENV_KEY=<kunci>`.
   Jika panel tidak punya variable, tulis kunci di argumen startup: `node bot.js <kunci>`.
3. Gunakan Node.js 18 atau lebih baru (butuh `fetch` bawaan).

## Fitur
- Menu tombol: Buat Subdomain, Subdomain Saya (paging), Domain, Bantuan
- Wizard: pilih domain -> pilih tipe -> nama (atau 🎲 acak) -> target -> konfirmasi (+ toggle proxy Cloudflare)
- Kelola: ubah target, hapus (dengan konfirmasi)
- Tipe record: A, AAAA, CNAME, TXT, MX. NS/SOA tidak tersedia
- Cek DNS yang sudah ada sebelum membuat record (mencegah pembajakan record lama)
- Admin (`ADMIN_IDS`): statistik, cari subdomain, ban/unban (ban otomatis menghapus semua subdomain user)

## Keamanan
- API token Cloudflare gunakan template "Edit zone DNS" (izin DNS saja, tanpa akses nameserver/pengaturan zone)
- Jangan commit `.env`
- Atlas: Network Access harus mengizinkan IP server hosting

## Tabel
Semua layar (menu, domain, bantuan, wizard, daftar, detail, konfirmasi, panel admin) tampil sebagai tabel native Telegram (Bot API 10.1+, `sendRichMessage`) dengan tombol inline. Hanya pesan "⏳ memproses" yang berupa teks.
Jika Telegram menolak, bot otomatis memakai tampilan `<pre>` monospace. Set `RICH_TABLES=off` untuk selalu memakai `<pre>`.

## Emoji premium & warna tombol
- Warna tombol (tidak butuh Premium): hijau = pilih/buat/konfirmasi, biru = navigasi, merah = hapus/batal.
- Emoji premium (di teks dan sebagai ikon tombol) butuh **pemilik bot punya Telegram Premium** (atau bot punya username Fragment).
- Cara mengisi: `/start` -> 🛠 Admin -> ✨ Emoji Premium -> ➕ Tambah, lalu kirim emoji premium atau link pack (`https://t.me/addemoji/NamaPack`).
  Atau isi `EMOJI_PACKS=NamaPack1,NamaPack2` di `.env`.
- Emoji biasa di teks dan emoji di awal tombol otomatis diganti versi premium jika ada di daftar.
- Jika Telegram menolak, bot otomatis kembali ke emoji biasa. Tekan 🔁 Nyalakan Lagi untuk mencoba lagi.

## Token & domain dari Panel Admin
`/start` -> 🛠 Admin -> ⚙️ Cloudflare:
- **🔑 Ganti Token**: kirim token baru. Pesanmu dihapus otomatis, token diuji ke semua domain, dan hanya disimpan kalau bisa membaca DNS minimal satu zone. Disimpan terenkripsi (AES-256-GCM, kunci dari BOT_TOKEN) di MongoDB. Token dari panel menimpa `CF_API_TOKEN` di `.env`; **↩️ Pakai Token .env** untuk kembali.
- **🌐 Kelola Domain**: tambah `domain:zoneid` (boleh banyak sekaligus), perbarui zone, atau hapus domain. Zone diuji dulu sebelum disimpan. Domain yang masih punya subdomain tidak bisa dihapus.
- Perubahan langsung berlaku tanpa restart dan tetap ada setelah restart. Domain dari `.env` yang dihapus lewat panel tidak muncul lagi walau `.env` tidak diubah.
- Jika `BOT_TOKEN` diganti, token yang tersimpan di database tidak bisa dibaca lagi dan bot memakai token dari `.env` (set ulang lewat panel).

## Tombol
Tombol tampil sebagai tombol pil di dalam pesan (`<tg-button-row>`, Bot API 10.3) dengan warna: biru (utama), hijau (konfirmasi), merah (hapus).
Telegram membatasi maks 10 baris tombol per pesan; layar yang melebihi batas itu otomatis memakai keyboard biasa. Jika rich message ditolak, bot kembali ke teks `<pre>` dengan keyboard biasa.

## Pack NewsEmoji (default)
Saat start bot memuat pack `NewsEmoji` (https://t.me/addemoji/NewsEmoji). Ganti/tambah pack lewat `EMOJI_PACKS=Pack1,Pack2` atau Panel Admin.
- Emoji di teks/tabel/tombol otomatis diganti versi premium bila ada di pack. Jika emoji persisnya tidak ada, dipakai emoji pack yang mirip (mis. 📋 -> 📰).
- Panel Admin -> ✨ Emoji Premium: **📋 Cek Ikon** (cakupan ikon UI), **🔡 Daftar Emoji** (isi pack), **🪄 Isi Otomatis** (ikon yang belum tercakup dipetakan ke emoji pack), **🔄 Muat Ulang Pack**.
- Petakan manual: di ➕ Tambah, kirim ikon UI lalu emoji premium (contoh: `✅` lalu emoji premiumnya). Emoji premium yang dikirim sendirian menjadi emoji pack.
- Syarat Telegram: pemilik bot harus punya Telegram Premium.

## Tampilan
Judul layar jadi `<caption>` tabel; tabel Info/Nilai tampil sebagai daftar berlabel, tabel lain memakai header, kolom angka rata kanan, nilai teknis (target, zone) bermonospace.

## Install Panel Pterodactyl (menu admin)

Panel Admin > **🦅 Install Panel**. Sekali jalan memasang **Panel + Wings + Node hijau** di VPS lewat SSH, memakai
`bash <(curl -s https://pterodactyl-installer.se)` (semua prompt dijawab otomatis).

Alur wizard: IP VPS → password root (atau private key) → domain → nama panel → nama node → email → konfirmasi.

Yang dikerjakan bot:
1. Cek VPS (root, OS, KVM, belum ada Panel/Wings).
2. Buat record A di Cloudflare (DNS only) ke IP VPS, tunggu propagasi.
3. Jalankan installer (panel + wings, HTTPS Let's Encrypt, firewall).
4. Buat Location + Node lewat artisan, tulis `/etc/pterodactyl/config.yml`, tambah alokasi port 25565-25664.
5. Start Wings dan cek heartbeat yang sama dengan yang dicek panel (titik hijau).

Panel dan Node memakai subdomain berbeda di domain yang sama (mis. `panel.domain` dan `node.domain`), keduanya diarahkan ke VPS yang sama. Sertifikat Let's Encrypt node diterbitkan bot secara terpisah (certbot standalone, nginx berhenti beberapa detik). Password admin panel dan DB dibuat acak dan ditampilkan di akhir.

**Gemini AI**: jika langkah gagal, log (rahasia disamarkan) dikirim ke Gemini. Perintah perbaikannya disaring guardrail
(tolak reboot, ubah akun/SSH, matikan firewall, hapus data panel, pipe skrip remote, dst), ditampilkan di progres, lalu
langkah diulang. Atur key di menu Install Panel > Gemini API Key, atau `GEMINI_API_KEY` di `.env`.

Catatan:
- Hanya untuk **VPS baru**. Perintah AI berjalan sebagai root; guardrail adalah daftar tolak/izin, bukan sandbox.
- Kalau install gagal di tengah, VPS terisi sebagian: reinstall OS sebelum mencoba lagi.
- Butuh `npm install` ulang (dependensi baru: `ssh2`).
- Port 80, 443, 8080, 2022 harus terbuka di firewall penyedia VPS.

### Akses publik

Tombol **🦅 Install Panel** muncul di menu utama untuk semua user (matikan dengan `PTERO_PUBLIC=off` atau tombol 🌍 Publik di menu admin). Batasan untuk non-admin:
- 1 install per `PTERO_COOLDOWN_HOURS` jam (gagal sebelum installer mulai tidak dihitung), jeda 1 menit antar percobaan.
- Maks `PTERO_MAX_JOBS` install bersamaan, dan 1 install per IP VPS.
- Subdomain panel dan node (2 slot) dihitung ke kuota `MAX_PER_USER`.
- Hanya IPv4 publik. Gemini key dan pengaturannya hanya bisa diubah admin; user hanya memakai.
- Email user disimpan per akun, tidak dibagi antar user.

### Egg Node.js otomatis
Setelah node dibuat, bot mengimpor egg **Node.js** (`eggs/nodejs-moreno.json`) ke Nest **Node.js**. Startup default sudah diganti menjadi `npm start` (sebelumnya `node main.js`). Langkah ini tidak fatal: bila gagal, install tetap selesai dan bot memberi peringatan (egg bisa diimpor manual di Admin → Nests → Import Egg). Untuk mengganti egg, timpa file JSON itu.

### Uninstall Panel (sampai bersih)
Menu **Install Panel → 🧹 Uninstall**. Bot login SSH ke VPS, lalu:
1. Mendeteksi Panel/Wings/data/container/sertifikat.
2. Menjalankan opsi *uninstall* dari pterodactyl-installer (sertifikat ikut dihapus).
3. Menjalankan skrip pembersihan idempoten (container berlabel Pterodactyl, network `pterodactyl_nw`, image Pterodactyl, folder panel/wings/data, service, nginx conf, cron, database `panel` dan user DB, sertifikat Let's Encrypt panel/node) lalu **memverifikasi** hasilnya. Bila masih ada sisa, Gemini menganalisis dan menjalankan perbaikan (guardrail mode uninstall hanya mengizinkan jalur Pterodactyl).
4. Opsional **Hapus paket**: purge nginx, php, mariadb, redis, docker, certbot (ikut menghapus `/var/lib/mysql` dan `/var/lib/docker`!).
5. Record DNS yang dibuat bot untuk VPS itu ikut dihapus dari Cloudflare, dan kuota install dikembalikan.

⚠️ **Destruktif dan tidak bisa dibatalkan**: seluruh data server game hilang. Aman diulang bila gagal di tengah. User biasa hanya bisa menghapus record DNS miliknya sendiri; admin semua.

### Egg Python + tema (Blueprint)
- Egg yang diimpor otomatis: **Node.js** (Nest `Node.js`, startup `npm start`) dan **Python generic** (Nest `Python`, dari parkervcp/eggs, MIT). Sumber ada di `eggs/SOURCES.txt`.
- Tema opsional di wizard (langkah "Pilih tema"): **Darkenate**, **Recolor**, **Abyss Purple**. Semuanya MIT, hanya CSS + blade (tanpa PHP controller), dan dipasang dari **commit yang dikunci** (`THEMES` di `ptero.js`). Satu tema aktif sekaligus karena saling menimpa CSS.
- Cara kerja: bot memasang Node 22 + yarn + **Blueprint**, mengemas repo tema menjadi `.blueprint`, lalu `blueprint -install`. Butuh RAM ±2 GB dan ±5-15 menit. Langkah ini tidak fatal: bila gagal, panel tetap jalan dengan tema bawaan.
- Tema yang sengaja tidak dimasukkan: NookTheme (fork seluruh panel, GPL, bentrok dengan Blueprint), Techtyl (10 MB, ada modul OAuth/asisten AI/controller PHP, permukaan serangan besar) dan CSS/fork kecil yang tidak berbasis Blueprint. Untuk menambah tema, tambahkan entri `{ id, name, repo, sha, note }` ke `THEMES` setelah Anda memeriksa isinya.
- Tema dan Blueprint adalah kode pihak ketiga yang jalan di dalam panel; periksa dulu sebelum menambah tema baru. Uninstall ikut menghapus Blueprint (dan Node.js bila "Hapus paket" aktif).

### Pasang Tema (terpisah)
Menu **Install Panel → 🎨 Pasang Tema** memasang Blueprint + tema di VPS yang sudah punya panel (IP → password → pilih tema, langsung jalan). Tema lain dari daftar yang sudah terpasang otomatis dilepas. Aman diulang.

### Hapus Tema & tombol Script GitHub
- **Install Panel → 🧽 Hapus Tema**: melepas tema bot (Darkenate/Recolor/Abyss Purple) lewat `blueprint -remove` lalu memverifikasi. Panel, data, dan Blueprint tidak dihapus.
- Tombol **📦 Script GitHub** di menu utama dan menu Install Panel mengarah ke repo kamu; ubah lewat env `SCRIPT_URL` (default `https://github.com/ditt12/subdomain`).
- Catatan Nebula: repo `prplwtf/nebula` hanya berisi aset CDN, bukan kode tema (temanya berbayar di SourceXchange/BuiltByBit), jadi tidak ada di daftar.
