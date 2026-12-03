"""Modul kriptografi VaultKu.

Menggunakan primitif standar teruji:
- KDF: Argon2id (melalui ``argon2-cffi``) untuk menurunkan kunci 256-bit dari master password.
- AEAD: AES-256-GCM (melalui ``cryptography``) untuk kerahasiaan sekaligus integritas data dan header.
"""

from __future__ import annotations

import base64
import binascii
import json
import os
from dataclasses import dataclass
from typing import Any

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

FORMAT_ID = "vaultku-v1"
FORMAT_VERSION = 1
KDF_ALGORITHM = "argon2id"
AEAD_ALGORITHM = "aes-256-gcm"

SALT_SIZE = 16  # 128-bit random salt
NONCE_SIZE = 12  # 96-bit nonce standar AES-GCM
KEY_SIZE = 32  # 256-bit kunci AES

# Parameter minimum untuk menolak downgrade KDF pada file vault yang dimanipulasi.
MIN_TIME_COST = 1
MIN_MEMORY_COST = 8192  # 8 MiB
MIN_PARALLELISM = 1

GENERIC_AUTH_ERROR = (
    "Gagal membuka vault: master password salah atau file vault rusak/dimodifikasi."
)


class VaultCryptoError(Exception):
    """Error generik untuk kegagalan enkripsi, dekripsi, atau verifikasi integritas."""


@dataclass(frozen=True)
class KdfParams:
    """Parameter KDF Argon2id (default mengacu pada rekomendasi OWASP)."""

    time_cost: int = 3
    memory_cost: int = 65536  # 64 MiB (dalam KiB)
    parallelism: int = 4
    hash_len: int = KEY_SIZE

    def validate(self) -> None:
        """Pastikan parameter KDF berada di atas batas minimum yang aman."""
        if (
            not isinstance(self.time_cost, int)
            or not isinstance(self.memory_cost, int)
            or not isinstance(self.parallelism, int)
            or not isinstance(self.hash_len, int)
        ):
            raise VaultCryptoError(GENERIC_AUTH_ERROR)
        if (
            self.time_cost < MIN_TIME_COST
            or self.memory_cost < MIN_MEMORY_COST
            or self.parallelism < MIN_PARALLELISM
            or self.hash_len != KEY_SIZE
        ):
            raise VaultCryptoError(GENERIC_AUTH_ERROR)

    def to_dict(self) -> dict[str, int | str]:
        return {
            "algorithm": KDF_ALGORITHM,
            "time_cost": self.time_cost,
            "memory_cost": self.memory_cost,
            "parallelism": self.parallelism,
            "hash_len": self.hash_len,
        }


def zero_bytearray(buffer: bytearray | None) -> None:
    """Timpa isi ``bytearray`` dengan nol di tempat (best-effort memory clearing)."""
    if buffer is None:
        return
    for i in range(len(buffer)):
        buffer[i] = 0


def _b64encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64decode(text: Any, expected_len: int | None = None) -> bytes:
    if not isinstance(text, str):
        raise VaultCryptoError(GENERIC_AUTH_ERROR)
    try:
        raw = base64.b64decode(text.encode("ascii"), validate=True)
    except (ValueError, binascii.Error, UnicodeEncodeError) as exc:
        raise VaultCryptoError(GENERIC_AUTH_ERROR) from exc
    if expected_len is not None and len(raw) != expected_len:
        raise VaultCryptoError(GENERIC_AUTH_ERROR)
    return raw


def _build_aad(header: dict[str, Any]) -> bytes:
    """Serialisasi header secara deterministik sebagai Additional Authenticated Data (AAD)."""
    return json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")


def derive_key(
    master_password: str,
    salt: bytes,
    params: KdfParams | None = None,
) -> bytearray:
    """Turunkan kunci 256-bit dari master password dan salt memakai Argon2id."""
    if not isinstance(master_password, str) or not master_password:
        raise ValueError("Master password tidak boleh kosong.")
    if len(salt) != SALT_SIZE:
        raise ValueError(f"Panjang salt harus {SALT_SIZE} byte.")

    kdf = params or KdfParams()
    kdf.validate()

    raw_key = hash_secret_raw(
        secret=master_password.encode("utf-8"),
        salt=salt,
        time_cost=kdf.time_cost,
        memory_cost=kdf.memory_cost,
        parallelism=kdf.parallelism,
        hash_len=kdf.hash_len,
        type=Type.ID,
    )
    return bytearray(raw_key)


def encrypt_with_key(
    plaintext: bytes,
    key: bytearray | bytes,
    salt: bytes,
    kdf_params: KdfParams,
) -> dict[str, Any]:
    """Enkripsi plaintext menggunakan kunci aktif dengan nonce 96-bit baru yang unik."""
    if len(key) != KEY_SIZE:
        raise VaultCryptoError("Panjang kunci enkripsi tidak valid.")
    if len(salt) != SALT_SIZE:
        raise VaultCryptoError("Panjang salt tidak valid.")
    kdf_params.validate()

    nonce = os.urandom(NONCE_SIZE)
    kdf_header = dict(kdf_params.to_dict())
    kdf_header["salt"] = _b64encode(salt)

    header: dict[str, Any] = {
        "format": FORMAT_ID,
        "version": FORMAT_VERSION,
        "kdf": kdf_header,
        "aead": {
            "algorithm": AEAD_ALGORITHM,
            "nonce": _b64encode(nonce),
        },
    }
    aad = _build_aad(header)

    aesgcm = AESGCM(bytes(key))
    ciphertext = aesgcm.encrypt(nonce, plaintext, aad)

    envelope = dict(header)
    envelope["ciphertext"] = _b64encode(ciphertext)
    return envelope


def encrypt_vault(
    plaintext: bytes,
    master_password: str,
    kdf_params: KdfParams | None = None,
) -> tuple[dict[str, Any], bytearray, bytes]:
    """Buat salt acak baru, turunkan kunci, dan enkripsi plaintext vault."""
    params = kdf_params or KdfParams()
    params.validate()
    salt = os.urandom(SALT_SIZE)
    key = derive_key(master_password, salt, params)
    try:
        envelope = encrypt_with_key(plaintext, key, salt, params)
    except Exception:
        zero_bytearray(key)
        raise
    return envelope, key, salt


def decrypt_vault(
    envelope: dict[str, Any],
    master_password: str,
) -> tuple[bytes, bytearray, bytes, KdfParams]:
    """Verifikasi envelope dan dekripsi vault.

    Seluruh kegagalan (password salah, tag tidak cocok, header dimodifikasi,
    atau format rusak) menghasilkan pesan error generik yang sama agar tidak
    membocorkan informasi kepada penyerang.
    """
    if not isinstance(master_password, str) or not master_password:
        raise VaultCryptoError(GENERIC_AUTH_ERROR)
    if not isinstance(envelope, dict):
        raise VaultCryptoError(GENERIC_AUTH_ERROR)

    if envelope.get("format") != FORMAT_ID or envelope.get("version") != FORMAT_VERSION:
        raise VaultCryptoError(GENERIC_AUTH_ERROR)

    kdf_block = envelope.get("kdf")
    aead_block = envelope.get("aead")
    if not isinstance(kdf_block, dict) or not isinstance(aead_block, dict):
        raise VaultCryptoError(GENERIC_AUTH_ERROR)

    if (
        kdf_block.get("algorithm") != KDF_ALGORITHM
        or aead_block.get("algorithm") != AEAD_ALGORITHM
    ):
        raise VaultCryptoError(GENERIC_AUTH_ERROR)

    try:
        params = KdfParams(
            time_cost=kdf_block["time_cost"],
            memory_cost=kdf_block["memory_cost"],
            parallelism=kdf_block["parallelism"],
            hash_len=kdf_block["hash_len"],
        )
        params.validate()
    except (KeyError, TypeError, VaultCryptoError) as exc:
        raise VaultCryptoError(GENERIC_AUTH_ERROR) from exc

    salt = _b64decode(kdf_block.get("salt"), expected_len=SALT_SIZE)
    nonce = _b64decode(aead_block.get("nonce"), expected_len=NONCE_SIZE)
    ciphertext = _b64decode(envelope.get("ciphertext"))
    if len(ciphertext) < 16:  # Minimal 16-byte GCM authentication tag
        raise VaultCryptoError(GENERIC_AUTH_ERROR)

    header = {
        "format": envelope["format"],
        "version": envelope["version"],
        "kdf": kdf_block,
        "aead": aead_block,
    }
    aad = _build_aad(header)

    key = derive_key(master_password, salt, params)
    try:
        aesgcm = AESGCM(bytes(key))
        plaintext = aesgcm.decrypt(nonce, ciphertext, aad)
    except (InvalidTag, ValueError, TypeError) as exc:
        zero_bytearray(key)
        raise VaultCryptoError(GENERIC_AUTH_ERROR) from exc

    return plaintext, key, salt, params
