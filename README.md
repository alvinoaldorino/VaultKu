# VaultKu — Password Manager Lokal Terenkripsi

**VaultKu** adalah password manager CLI lokal yang dirancang dengan prinsip *secure by design* menggunakan derivasi kunci **Argon2id** dan enkripsi terautentikasi **AES-256-GCM**. Proyek ini dibangun sebagai portofolio rekayasa keamanan siber untuk mendemonstrasikan penerapan kriptografi modern yang benar, manajemen sesi/memori, dan pemodelan ancaman (*threat modeling*).

> **Disclaimer**: Proyek ini dibuat untuk tujuan edukasi dan portofolio keamanan siber serta belum melalui audit keamanan independen pihak ketiga. Jangan gunakan sebagai satu-satunya penyimpanan untuk kredensial produksi yang sangat kritis.

---

## Fitur Utama

### Fitur Wajib (MVP)
- **F1 — Buat Vault Terenkripsi**: Inisialisasi vault dengan master password (minimal 8 karakter + pengecekan kekuatan) dan salt acak 128-bit.
- **F2 — Buka Vault (`unlock`)**: Dekripsi di memori dengan pesan error generik saat password salah atau file rusak.
- **F3 — Tambah Entri**: Simpan situs, username, password (input tersembunyi atau *auto-generate*), dan catatan.
- **F4 — Lihat & Cari Entri**: Daftar entri dengan password tersembunyi secara *default*, serta pencarian berdasarkan situs/username.
- **F5 — Edit & Hapus Entri**: Kelola entri dengan penyimpanan atomik terenkripsi.
- **F6 — Generator Password Kriptografis**: Menggunakan modul `secrets` (CSPRNG) dengan pengaturan panjang, huruf besar/kecil, angka, simbol, dan opsi bebas karakter ambigu (`Il1O0`).
- **F7 — Auto-Lock Inaktivitas**: Vault otomatis mengunci dan membersihkan kunci dari memori setelah batas waktu tidak aktif (default 180 detik).
- **F8 — Auto-Clear Clipboard**: Password yang disalin ke clipboard dibersihkan otomatis setelah 20 detik (hanya jika isi clipboard belum diubah pengguna).

### Fitur Keamanan Tambahan
- **F9 — Indikator Kekuatan Password**: Estimasi entropi dan deteksi pola lemah (urutan, pengulangan, kata sandi umum).
- **F10 — Audit Keamanan Vault**: Mendeteksi entri berpassword lemah maupun password duplikat antar situs.
- **F12 — Ganti Master Password**: Verifikasi password lama, buat salt & kunci baru, lalu enkripsi ulang seluruh vault.

---

## Arsitektur Keamanan Singkat

1. **KDF**: `Argon2id` (`memory_cost=65536 KiB`, `time_cost=3`, `parallelism=4`, `hash_len=32`) via `argon2-cffi`.
2. **AEAD**: `AES-256-GCM` via `cryptography` dengan `nonce` acak 96-bit unik setiap penyimpanan.
3. **Header Integrity (AAD)**: Seluruh metadata header (`format`, `version`, parameter KDF, `salt`, `nonce`) diikat sebagai *Additional Authenticated Data* sehingga modifikasi header maupun *downgrade* KDF langsung terdeteksi.
4. **Atomic Write**: Perubahan disimpan melalui berkas sementara + `os.replace()` agar *crash* tidak merusak file vault.

Detail teknis lengkap tersedia pada:
- [Desain Kriptografi](docs/desain-kripto.md)
- [Threat Model & Batasan](docs/threat-model.md)

---

## Struktur Proyek

```text
vaultku/
├── README.md
├── pyproject.toml
├── requirements.txt
├── docs/
│   ├── desain-kripto.md
│   ├── threat-model.md
│   └── screenshots/
├── vaultku/
│   ├── __init__.py
│   ├── __main__.py
│   ├── crypto.py       # Argon2id KDF, AES-256-GCM, AAD, zeroing buffer
│   ├── generator.py    # CSPRNG generator & password strength evaluator
│   ├── clipboard.py    # Clipboard copy + auto-clear timer
│   ├── vault.py        # VaultSession, CRUD, atomic write, auto-lock, audit, rekey
│   └── cli.py          # Antarmuka CLI interaktif
└── tests/
    ├── test_crypto.py
    ├── test_generator.py
    ├── test_clipboard.py
    ├── test_vault.py
    └── test_cli.py
```

---

## Instalasi dan Menjalankan

### Prasyarat
- Python 3.11+ (diuji pada Python 3.12)
- (Linux) `xclip`, `xsel`, atau `wl-clipboard` untuk dukungan clipboard sistem.

### Setup Virtual Environment

**Windows (PowerShell):**
```powershell
cd d:\CYBER\vaultku
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

**Linux / macOS:**
```bash
cd vaultku
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### Menjalankan Aplikasi

```bash
# Jalankan langsung (otomatis mendeteksi vault atau menawarkan pembuatan vault baru)
python -m vaultku

# Atau tentukan lokasi file vault khusus (berguna untuk demo/pengujian)
python -m vaultku --vault ./demo.vku init
python -m vaultku --vault ./demo.vku unlock

# Kustomisasi timeout auto-lock (detik) dan auto-clear clipboard (detik)
python -m vaultku --vault ./demo.vku --lock-timeout 120 --clipboard-timeout 15
```

---

## Pengujian (`pytest`)

Jalankan seluruh unit test dan security test:

```bash
pytest -v
```

Cakupan pengujian meliputi:
- Determinisme KDF & sensitivitas salt.
- Enkripsi/dekripsi *round-trip* dengan parameter OWASP.
- Keunikan nonce pada setiap penyimpanan.
- Penolakan password salah, modifikasi ciphertext, modifikasi header (AAD), modifikasi nonce, dan *KDF downgrade* dengan pesan error generik.
- CRUD entri, pencarian, *auto-lock* inaktivitas, audit password lemah/duplikat, ganti master password, dan *auto-clear* clipboard.

---

## Panduan Demo Singkat (3–5 Menit)

1. **Buat vault baru**: `python -m vaultku --vault ./demo.vku init`
2. **Tambah 2–3 entri**: Gunakan perintah `add` (satu dengan generator otomatis `16` karakter, satu lagi sengaja pakai password lemah/duplikat untuk demo `audit`).
3. **Verifikasi file mentah**: Buka `demo.vku` di editor atau `Get-Content ./demo.vku` / `cat demo.vku` — tunjukkan bahwa hanya parameter KDF/AEAD dan ciphertext base64 yang terlihat.
4. **Uji keamanan & audit**: Jalankan `audit`, `view` (salin ke clipboard), lalu keluar dan coba `unlock` dengan password salah serta setelah mengubah 1 byte pada `ciphertext` untuk membuktikan deteksi integritas GCM.

---

## Refleksi & Rencana Pengembangan

- **Yang dipelajari**: Mengapa hash biasa tidak cocok untuk enkripsi vault, bagaimana KDF *memory-hard* (Argon2id) menahan brute-force offline, pentingnya AEAD + AAD agar header tidak bisa dimanipulasi, serta batasan manajemen memori pada bahasa *garbage-collected* seperti Python.
- **Rencana lanjutan**: Menambahkan fitur ekspor/impor backup terenkripsi (`F11`), penyimpanan kode 2FA/TOTP (`F13`), serta antarmuka desktop/web lokal opsional di atas modul `vault.py` yang sama.
