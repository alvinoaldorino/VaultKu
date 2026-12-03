"""Unit test dan security test untuk modul kriptografi VaultKu."""

from __future__ import annotations

import base64
import copy
import os

import pytest

from vaultku.crypto import (
    GENERIC_AUTH_ERROR,
    KdfParams,
    NONCE_SIZE,
    SALT_SIZE,
    VaultCryptoError,
    decrypt_vault,
    derive_key,
    encrypt_vault,
    encrypt_with_key,
    zero_bytearray,
)

FAST_KDF = KdfParams(time_cost=1, memory_cost=8192, parallelism=1)


def test_derive_key_deterministic_and_salt_sensitive() -> None:
    salt_a = os.urandom(SALT_SIZE)
    salt_b = os.urandom(SALT_SIZE)

    key1 = derive_key("Correct-Horse-Battery-Staple!", salt_a, FAST_KDF)
    key2 = derive_key("Correct-Horse-Battery-Staple!", salt_a, FAST_KDF)
    key3 = derive_key("Correct-Horse-Battery-Staple!", salt_b, FAST_KDF)

    assert len(key1) == 32
    assert bytes(key1) == bytes(key2)
    assert bytes(key1) != bytes(key3)


def test_encrypt_decrypt_roundtrip_default_owasp_params() -> None:
    plaintext = b'{"entries":[{"site":"github.com","password":"secret"}]}'
    envelope, key, salt = encrypt_vault(plaintext, "MyStrongPassphrase!2026")
    assert len(key) == 32
    assert len(salt) == SALT_SIZE
    assert envelope["format"] == "vaultku-v1"
    assert envelope["kdf"]["algorithm"] == "argon2id"
    assert envelope["aead"]["algorithm"] == "aes-256-gcm"
    assert b"github.com" not in envelope["ciphertext"].encode("utf-8")

    decrypted, key2, salt2, params = decrypt_vault(envelope, "MyStrongPassphrase!2026")
    assert decrypted == plaintext
    assert bytes(key2) == bytes(key)
    assert salt2 == salt
    assert params.memory_cost == 65536


def test_unique_nonce_per_encryption() -> None:
    plaintext = b"same-payload"
    envelope1, key, salt = encrypt_vault(plaintext, "StrongMasterPass!1", FAST_KDF)
    envelope2 = encrypt_with_key(plaintext, key, salt, FAST_KDF)

    assert envelope1["aead"]["nonce"] != envelope2["aead"]["nonce"]
    assert envelope1["ciphertext"] != envelope2["ciphertext"]


def test_wrong_password_fails_with_generic_error() -> None:
    envelope, _, _ = encrypt_vault(b"top-secret", "RightMasterPassword!", FAST_KDF)

    with pytest.raises(VaultCryptoError) as exc_info:
        decrypt_vault(envelope, "WrongMasterPassword!")
    assert str(exc_info.value) == GENERIC_AUTH_ERROR


def test_tampered_ciphertext_fails_with_generic_error() -> None:
    envelope, _, _ = encrypt_vault(b"top-secret", "RightMasterPassword!", FAST_KDF)
    tampered = copy.deepcopy(envelope)
    raw_ct = bytearray(base64.b64decode(tampered["ciphertext"]))
    raw_ct[0] ^= 0xFF
    tampered["ciphertext"] = base64.b64encode(bytes(raw_ct)).decode("ascii")

    with pytest.raises(VaultCryptoError) as exc_info:
        decrypt_vault(tampered, "RightMasterPassword!")
    assert str(exc_info.value) == GENERIC_AUTH_ERROR


def test_tampered_header_aad_fails_verification() -> None:
    envelope, _, _ = encrypt_vault(b"top-secret", "RightMasterPassword!", FAST_KDF)

    # Manipulasi parameter KDF pada header harus ditolak oleh GCM AAD.
    tampered = copy.deepcopy(envelope)
    tampered["kdf"]["time_cost"] = 2

    with pytest.raises(VaultCryptoError) as exc_info:
        decrypt_vault(tampered, "RightMasterPassword!")
    assert str(exc_info.value) == GENERIC_AUTH_ERROR


def test_kdf_downgrade_rejected() -> None:
    envelope, _, _ = encrypt_vault(b"top-secret", "RightMasterPassword!", FAST_KDF)
    tampered = copy.deepcopy(envelope)
    tampered["kdf"]["memory_cost"] = 64  # Di bawah minimum 8192 KiB

    with pytest.raises(VaultCryptoError):
        decrypt_vault(tampered, "RightMasterPassword!")


def test_tampered_nonce_or_salt_fails() -> None:
    envelope, _, _ = encrypt_vault(b"top-secret", "RightMasterPassword!", FAST_KDF)

    tampered_nonce = copy.deepcopy(envelope)
    raw_nonce = bytearray(base64.b64decode(tampered_nonce["aead"]["nonce"]))
    assert len(raw_nonce) == NONCE_SIZE
    raw_nonce[-1] ^= 0x01
    tampered_nonce["aead"]["nonce"] = base64.b64encode(bytes(raw_nonce)).decode("ascii")

    with pytest.raises(VaultCryptoError) as exc_info:
        decrypt_vault(tampered_nonce, "RightMasterPassword!")
    assert str(exc_info.value) == GENERIC_AUTH_ERROR


def test_zero_bytearray_wipes_key_memory() -> None:
    buf = bytearray(b"super-secret-32-byte-key-material")
    zero_bytearray(buf)
    assert all(b == 0 for b in buf)
