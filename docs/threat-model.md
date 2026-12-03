# Threat Model VaultKu

Dokumen ini memodelkan aset, batas kepercayaan (*trust boundary*), ancaman, mitigasi, serta batasan keamanan yang diakui pada **VaultKu**.

---

## 1. Aset yang Dilindungi

1. **Kredensial tersimpan** (nama situs, username, password, catatan) di dalam file vault (`.vku`).
2. **Master password** (input pengguna, tidak pernah disimpan ke disk).
3. **Kunci enkripsi sesi** (kunci 256-bit hasil derivasi Argon2id di memori saat vault terbuka).
4. **Secret sementara di clipboard** saat pengguna menyalin password untuk login.

---

## 2. Batas Kepercayaan (Trust Boundary)

- **Di luar batas aman (untrusted)**: Penyimpanan disk (file `.vku` bisa dicuri atau dimodifikasi penyerang), terminal/layar sekitar (*shoulder surfing*), aplikasi lain yang membaca clipboard setelah jeda pemakaian.
- **Di dalam batas aman (diasumsikan tepercaya saat sesi aktif)**: Sistem operasi lokal, kernel, dan interpreter Python yang menjalankan proses VaultKu ketika user aktif bekerja.

---

## 3. Matriks Ancaman dan Mitigasi

| ID | Ancaman | Dampak | Mitigasi di VaultKu | Status |
|---|---|---|---|---|
| T1 | **File vault dicuri** (laptop hilang, backup bocor, akses file tidak sah) | Penyerang mencoba membaca isi atau melakukan *offline brute-force* | Seluruh payload dienkripsi dengan **AES-256-GCM** dan kunci diturunkan lewat **Argon2id** (`64 MiB`, `t=3`, `p=4`) + salt acak 128-bit; permission file `0o600` pada POSIX. | Termitigasi |
| T2 | **Master password lemah / mudah ditebak** | Brute-force offline atau dictionary attack berhasil | Validasi panjang minimal (8 karakter), evaluasi kekuatan real-time (`F9`), serta peringatan interaktif jika master password terdeteksi lemah. | Termitigasi sebagian (bergantung disiplin user) |
| T3 | **Manipulasi file vault (*tampering* / *downgrade* KDF)** | Penyerang mengubah ciphertext, salt, nonce, atau menurunkan `memory_cost` KDF | **AEAD (AES-GCM)** memverifikasi tag 128-bit; seluruh header diikat sebagai **AAD**; batas minimum KDF divalidasi; error gagal dibuat generik (*no oracle*). | Termitigasi |
| T4 | **Nonce reuse** | Kebocoran plaintext & keystream reuse pada AES-GCM | Setiap penyimpanan memakai `os.urandom(12)` yang baru; penggantian master password (`F12`) membuat salt & kunci baru. | Termitigasi |
| T5 | **Shoulder surfing / perangkat ditinggal terbuka** | Orang sekitar melihat password di layar atau memakai sesi aktif | Input password disamarkan dengan `*` (`masked_input` / fallback `getpass`), password pada daftar/detail disembunyikan secara default, dan **auto-lock** mengunci vault setelah inaktivitas (default 180 detik). | Termitigasi |
| T6 | **Clipboard dibaca aplikasi lain** | Aplikasi/skrip di sistem membaca password lama dari clipboard | **Auto-clear clipboard** (default 20 detik) hanya menghapus jika isi clipboard masih sama dengan secret yang disalin, dan langsung dibersihkan saat `lock`/`exit`. | Termitigasi sebagian (selama jendela 20 detik masih bisa dibaca) |
| T7 | **Kebocoran data ke log / crash file** | Password tertulis ke file sementara atau stdout log | Tidak ada logging password ke disk/stdout; penulisan vault memakai file sementara untuk *ciphertext* saja (tidak pernah menulis plaintext ke disk). | Termitigasi |
| T8 | **Penggunaan ulang password antar layanan** | Satu kebocoran situs membahayakan akun lain (*credential stuffing*) | Generator password kriptografis (`secrets`) (`F6`) + fitur **Audit Keamanan** (`F10`) untuk mendeteksi password lemah & duplikat. | Termitigasi |

---

## 4. Batasan yang Diakui (Out-of-Scope & Known Limitations)

Mengakui batasan desain secara transparan adalah bagian penting dari rekayasa keamanan:

1. **Host yang sudah terkompromi (Keylogger / Root Malware / Memory Dump)**: Jika perangkat sudah terinfeksi keylogger atau penyerang memiliki akses `root`/Administrator saat vault terbuka, mereka dapat menyadap input keyboard atau membaca RAM proses Python.
2. **Sisa memori di Python (`bytes` / `str` & Swap)**: Python mengelola `str` dan `bytes` secara *immutable*. Walaupun `VaultSession.lock()` menimpa `bytearray` kunci dan membersihkan referensi entri, salinan sementara di heap atau *swap/pagefile* OS belum tentu nol secara instan seperti implementasi C/Rust dengan `mlock` + `explicit_bzero`.
3. **Tidak ada rate-limit hardware untuk serangan offline**: Jika penyerang sudah menyalin file `.vku` ke mesinnya sendiri, mereka tidak dibatasi oleh batas percobaan CLI (3x). Pertahanan sepenuhnya bertumpu pada kekuatan master password dan biaya memori Argon2id.
4. **Tanpa sinkronisasi cloud & recovery password**: Jika master password terlupa, data tidak bisa dipulihkan (*zero-knowledge design trade-off*).
5. **Proyek edukasi**: Belum melalui audit kriptografi independen oleh pihak ketiga; tidak disarankan menggantikan password manager produksi (seperti Bitwarden/1Password/KeePassXC) untuk aset kritis tinggi.

---

## 5. Cara Menguji Keamanan Secara Mandiri

1. **Verifikasi enkripsi mentah**: Buka file `.vku` memakai text editor / `cat` — pastikan hanya header JSON dan base64 acak yang terlihat.
2. **Uji modifikasi file (*tampering*)**: Ubah satu huruf di field `ciphertext` atau ubah `time_cost` pada header `.vku`, lalu coba `unlock`. Pastikan dekripsi ditolak dengan pesan error generik.
3. **Uji password salah**: Masukkan master password keliru dan pastikan pesan error identik dengan file rusak (tidak ada kebocoran informasi).
4. **Jalankan suite otomatis**: `pytest -v` mencakup unit & security tests untuk seluruh skenario di atas.
