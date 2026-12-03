# Desain Kriptografi VaultKu (`vaultku-v1`)

Dokumen ini menjelaskan arsitektur kriptografi, pemilihan algoritma, format berkas terenkripsi, serta alasan desain keamanan pada **VaultKu**.

---

## 1. Prinsip Dasar Desain

1. **Tidak membuat algoritma kriptografi sendiri** — Seluruh operasi kriptografi menggunakan library teruji: `argon2-cffi` (implementasi referensi Argon2) dan `cryptography` (binding OpenSSL untuk AES-GCM).
2. **Master password tidak pernah disimpan** — Baik dalam bentuk plaintext maupun hash verifikasi terpisah. Keabsahan master password dibuktikan secara kriptografis melalui keberhasilan verifikasi *authentication tag* AEAD saat dekripsi.
3. **Kerahasiaan + Integritas sekaligus (AEAD)** — Enkripsi tanpa autentikasi rentan terhadap modifikasi *ciphertext* (bit-flipping / oracle attack). Oleh karena itu, VaultKu wajib memakai skema **Authenticated Encryption with Associated Data (AEAD)**.

---

## 2. Pemilihan Algoritma

### 2.1 Key Derivation Function (KDF): Argon2id

| Parameter | Nilai Default | Alasan |
|---|---|---|
| Algoritma | **Argon2id** | Pemenang Password Hashing Competition (RFC 9106); menggabungkan ketahanan GPU/ASIC (*memory-hard*, Argon2d) dan ketahanan *side-channel* (Argon2i). |
| `memory_cost` | `65536` KiB (64 MiB) | Memaksa penyerang *offline brute-force* mengalokasikan RAM signifikan per tebakan, jauh lebih mahal dibanding SHA-256 atau PBKDF2 di GPU. |
| `time_cost` | `3` iterasi | Menyeimbangkan latensi buka vault (~100–250 ms di CPU modern) dengan biaya serangan. |
| `parallelism` | `4` thread | Memanfaatkan multi-core CPU tanpa melebihi batas wajar desktop. |
| `hash_len` | `32` byte (256-bit) | Panjang kunci pas untuk AES-256. |
| `salt` | `16` byte (`os.urandom`) | Unik per vault dan diganti baru setiap kali master password diubah (`F12`), menggagalkan *rainbow table* dan *precomputation*. |

**Anti-Downgrade Validation**: Saat membuka file vault, `KdfParams.validate()` menolak parameter di bawah batas minimum (`memory_cost < 8192` KiB, `time_cost < 1`, atau `hash_len != 32`) dan header dilindungi oleh AAD.

### 2.2 Enkripsi Terautentikasi (AEAD): AES-256-GCM

| Komponen | Spesifikasi | Alasan |
|---|---|---|
| Cipher | **AES-256-GCM** | Standar industri (NIST SP 800-38D), akselerasi hardware AES-NI pada CPU modern, menghasilkan ciphertext + 128-bit authentication tag. |
| Nonce / IV | `12` byte (`96` bit) acak via `os.urandom` | Dibuat **baru setiap kali penyimpanan** (`encrypt_with_key`). Dengan nonce acak 96-bit pada satu kunci yang sama, peluang tabrakan (*birthday bound*) sangat kecil untuk volume penyimpanan personal, namun tidak boleh dipakai ulang secara deterministik. |
| AAD (Associated Data) | Canonical JSON dari header (`format`, `version`, `kdf`, `aead`) | Mengikat metadata header secara kriptografis ke *authentication tag*. Jika penyerang mengubah parameter KDF, versi, salt, atau nonce di file vault, verifikasi GCM langsung gagal. |

---

## 3. Alur Enkripsi dan Dekripsi

### 3.1 Membuat / Menyimpan Vault

1. User memasukkan **master password** (minimal 8 karakter; disarankan passphrase panjang).
2. Sistem membangkitkan `salt` acak 16 byte (saat membuat vault atau mengganti master password).
3. Argon2id menurunkan kunci simetris 256-bit: `K = Argon2id(master_password, salt, params)`.
4. Payload JSON entri (`{"entries": [...]}`) diserialisasi menjadi UTF-8 bytes.
5. Sistem membangkitkan `nonce` acak 12 byte yang baru.
6. Header canonical JSON dibentuk sebagai `AAD`.
7. `ciphertext_and_tag = AES-256-GCM.encrypt(K, nonce, plaintext, AAD)`.
8. Envelope ditulis ke disk secara **atomik** (menulis ke file sementara lalu `os.replace`, disertai `os.chmod(..., 0o600)` di POSIX).

### 3.2 Membuka Vault

1. File envelope JSON dibaca dan divalidasi struktur & algoritma (`vaultku-v1`, `argon2id`, `aes-256-gcm`).
2. `salt`, `nonce`, `kdf_params`, dan `ciphertext_and_tag` diekstrak; header direkonstruksi sebagai `AAD`.
3. Kunci `K` diturunkan ulang dari input user dan `salt` pada header.
4. `AES-256-GCM.decrypt(K, nonce, ciphertext_and_tag, AAD)` dijalankan.
5. Jika **master password salah** ATAU **satu bit pun pada header/salt/nonce/ciphertext/tag diubah**, `InvalidTag` tertangkap dan sistem mengembalikan **satu pesan error generik yang sama** (`VaultCryptoError`), tanpa membocorkan apakah kesalahan berasal dari format, password, atau integritas tag.

---

## 4. Format Berkas Vault (`vaultku-v1`)

```json
{
  "format": "vaultku-v1",
  "version": 1,
  "kdf": {
    "algorithm": "argon2id",
    "time_cost": 3,
    "memory_cost": 65536,
    "parallelism": 4,
    "hash_len": 32,
    "salt": "<base64 16 byte>"
  },
  "aead": {
    "algorithm": "aes-256-gcm",
    "nonce": "<base64 12 byte>"
  },
  "ciphertext": "<base64 (ciphertext || 16-byte GCM tag)>"
}
```

Membuka file `.vku` dengan text editor akan memperlihatkan metadata KDF/AEAD yang transparan namun **tidak ada satu pun nama situs, username, catatan, atau password yang dapat dibaca**.

---

## 5. Manajemen Kunci di Memori & Trade-Off

- Kunci turunan disimpan sebagai `bytearray` agar dapat ditimpa dengan nol (`zero_bytearray`) saat `lock()`, timeout inaktivitas (`F7`), atau keluar dari aplikasi.
- **Batasan yang diakui**: Python memperlakukan `str` dan `bytes` sebagai objek *immutable* dan dikelola oleh *garbage collector*. Saat `AESGCM(bytes(key))` atau string input password (`masked_input` / `getpass`) dibuat, salinan sementara di heap Python belum tentu langsung terhapus dari RAM fisik sampai memori direklamasi OS, dan OS dapat menulis halaman memori ke *swap/pagefile*. Hal ini didokumentasikan secara jujur pada [threat-model.md](./threat-model.md).
