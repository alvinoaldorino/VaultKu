"""Logika manajemen vault terenkripsi dan entri kredensial (F1-F5, F7, F10, F12)."""

from __future__ import annotations

import json
import os
import tempfile
import time
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .crypto import (
    GENERIC_AUTH_ERROR,
    KdfParams,
    VaultCryptoError,
    decrypt_vault,
    encrypt_vault,
    encrypt_with_key,
    zero_bytearray,
)
from .generator import PasswordStrength, evaluate_password_strength

MIN_MASTER_PASSWORD_LENGTH = 8
DEFAULT_LOCK_TIMEOUT_SECONDS = 180.0


class VaultError(Exception):
    """Base exception untuk operasi vault."""


class VaultLockedError(VaultError):
    """Operasi ditolak karena vault dalam kondisi terkunci."""


class VaultExistsError(VaultError):
    """File vault sudah ada di path tujuan."""


class VaultNotFoundError(VaultError):
    """File vault tidak ditemukan."""


class EntryNotFoundError(VaultError):
    """Entri dengan ID yang diminta tidak ditemukan."""


@dataclass
class VaultEntry:
    """Satu entri kredensial di dalam vault."""

    id: str
    site: str
    username: str
    password: str
    notes: str = ""
    created_at: str = ""
    updated_at: str = ""

    def clone(self) -> VaultEntry:
        return VaultEntry(**asdict(self))


@dataclass(frozen=True)
class SecurityAuditReport:
    """Hasil pemeriksaan password lemah dan duplikat (F10)."""

    weak_entries: list[tuple[VaultEntry, PasswordStrength]]
    duplicate_groups: list[list[VaultEntry]]


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _atomic_write_json(path: Path, data: dict[str, Any]) -> None:
    """Tulis file JSON secara atomik agar crash tidak merusak file vault."""
    path.parent.mkdir(parents=True, exist_ok=True)
    serialized = json.dumps(data, indent=2)
    fd, tmp_name = tempfile.mkstemp(
        prefix=".vaultku-", suffix=".tmp", dir=str(path.parent)
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(serialized)
            handle.flush()
            os.fsync(handle.fileno())
        if os.name == "posix":
            os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, path)
    except Exception:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise


def _validate_master_password(master_password: str) -> None:
    if not isinstance(master_password, str) or len(master_password) < MIN_MASTER_PASSWORD_LENGTH:
        raise ValueError(
            f"Master password minimal {MIN_MASTER_PASSWORD_LENGTH} karakter."
        )


def _serialize_entries(entries: list[VaultEntry]) -> bytes:
    payload = {"entries": [asdict(entry) for entry in entries]}
    return json.dumps(payload, separators=(",", ":")).encode("utf-8")


def _deserialize_entries(raw: bytes) -> list[VaultEntry]:
    try:
        payload = json.loads(raw.decode("utf-8"))
        raw_entries = payload["entries"]
        if not isinstance(raw_entries, list):
            raise TypeError("Invalid entries list")
        entries: list[VaultEntry] = []
        for item in raw_entries:
            entries.append(
                VaultEntry(
                    id=str(item["id"]),
                    site=str(item["site"]),
                    username=str(item["username"]),
                    password=str(item["password"]),
                    notes=str(item.get("notes", "")),
                    created_at=str(item.get("created_at", "")),
                    updated_at=str(item.get("updated_at", "")),
                )
            )
        return entries
    except (UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError) as exc:
        raise VaultCryptoError(GENERIC_AUTH_ERROR) from exc


class VaultSession:
    """Sesi vault aktif dengan auto-lock berbasis inaktivitas."""

    def __init__(
        self,
        path: Path,
        key: bytearray,
        salt: bytes,
        kdf_params: KdfParams,
        entries: list[VaultEntry],
        lock_timeout_seconds: float = DEFAULT_LOCK_TIMEOUT_SECONDS,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.path = path
        self._key: bytearray | None = key
        self._salt: bytes | None = salt
        self._kdf_params = kdf_params
        self._entries = entries
        self.lock_timeout_seconds = lock_timeout_seconds
        self._clock = clock or time.monotonic
        self._last_activity = self._clock()
        self._locked = False

    @property
    def is_locked(self) -> bool:
        return self._locked or self._key is None

    @classmethod
    def create(
        cls,
        path: Path | str,
        master_password: str,
        kdf_params: KdfParams | None = None,
        lock_timeout_seconds: float = DEFAULT_LOCK_TIMEOUT_SECONDS,
        overwrite: bool = False,
        clock: Callable[[], float] | None = None,
    ) -> VaultSession:
        """Buat file vault baru yang terenkripsi (F1)."""
        vault_path = Path(path)
        if vault_path.exists() and not overwrite:
            raise VaultExistsError(f"File vault sudah ada: {vault_path}")
        _validate_master_password(master_password)

        params = kdf_params or KdfParams()
        entries: list[VaultEntry] = []
        plaintext = _serialize_entries(entries)
        envelope, key, salt = encrypt_vault(plaintext, master_password, params)
        try:
            _atomic_write_json(vault_path, envelope)
        except Exception:
            zero_bytearray(key)
            raise

        return cls(
            path=vault_path,
            key=key,
            salt=salt,
            kdf_params=params,
            entries=entries,
            lock_timeout_seconds=lock_timeout_seconds,
            clock=clock,
        )

    @classmethod
    def open(
        cls,
        path: Path | str,
        master_password: str,
        lock_timeout_seconds: float = DEFAULT_LOCK_TIMEOUT_SECONDS,
        clock: Callable[[], float] | None = None,
    ) -> VaultSession:
        """Buka dan dekripsi file vault yang sudah ada (F2)."""
        vault_path = Path(path)
        if not vault_path.exists():
            raise VaultNotFoundError(f"File vault tidak ditemukan: {vault_path}")

        try:
            raw_text = vault_path.read_text(encoding="utf-8")
            envelope = json.loads(raw_text)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise VaultCryptoError(GENERIC_AUTH_ERROR) from exc

        plaintext, key, salt, params = decrypt_vault(envelope, master_password)
        try:
            entries = _deserialize_entries(plaintext)
        except Exception:
            zero_bytearray(key)
            raise

        return cls(
            path=vault_path,
            key=key,
            salt=salt,
            kdf_params=params,
            entries=entries,
            lock_timeout_seconds=lock_timeout_seconds,
            clock=clock,
        )

    def check_lock_status(self) -> bool:
        """Periksa apakah sesi masih aktif; kunci otomatis jika timeout terlewati (F7)."""
        if self._locked or self._key is None:
            return False
        if (
            self.lock_timeout_seconds > 0
            and (self._clock() - self._last_activity) >= self.lock_timeout_seconds
        ):
            self.lock()
            return False
        return True

    def _require_unlocked(self) -> None:
        if self._locked or self._key is None:
            raise VaultLockedError(
                "Vault terkunci. Masukkan master password untuk membuka kembali."
            )
        if (
            self.lock_timeout_seconds > 0
            and (self._clock() - self._last_activity) >= self.lock_timeout_seconds
        ):
            self.lock()
            raise VaultLockedError(
                "Vault terkunci otomatis karena melebihi batas waktu inaktivitas."
            )
        self._last_activity = self._clock()

    def lock(self) -> None:
        """Kunci vault dan bersihkan kunci serta data entri dari memori."""
        zero_bytearray(self._key)
        self._key = None
        self._salt = None
        for entry in self._entries:
            entry.password = ""
            entry.username = ""
            entry.notes = ""
        self._entries.clear()
        self._locked = True

    def _save(self) -> None:
        if self._key is None or self._salt is None:
            raise VaultLockedError("Vault terkunci.")
        plaintext = _serialize_entries(self._entries)
        envelope = encrypt_with_key(
            plaintext, self._key, self._salt, self._kdf_params
        )
        _atomic_write_json(self.path, envelope)

    def add_entry(
        self,
        site: str,
        username: str,
        password: str,
        notes: str = "",
    ) -> VaultEntry:
        """Tambahkan entri kredensial baru dan simpan terenkripsi (F3)."""
        self._require_unlocked()
        site_clean = site.strip()
        username_clean = username.strip()
        if not site_clean:
            raise ValueError("Nama situs tidak boleh kosong.")
        if not username_clean:
            raise ValueError("Username tidak boleh kosong.")
        if not password:
            raise ValueError("Password tidak boleh kosong.")

        now = _utc_now_iso()
        entry = VaultEntry(
            id=uuid.uuid4().hex[:8],
            site=site_clean,
            username=username_clean,
            password=password,
            notes=notes.strip(),
            created_at=now,
            updated_at=now,
        )
        self._entries.append(entry)
        self._save()
        return entry.clone()

    def list_entries(self) -> list[VaultEntry]:
        """Daftar seluruh entri terurut berdasarkan nama situs (F4)."""
        self._require_unlocked()
        sorted_entries = sorted(
            self._entries, key=lambda e: (e.site.lower(), e.username.lower())
        )
        return [entry.clone() for entry in sorted_entries]

    def search_entries(self, query: str) -> list[VaultEntry]:
        """Cari entri berdasarkan nama situs atau username (F4)."""
        self._require_unlocked()
        needle = query.strip().lower()
        if not needle:
            return self.list_entries()
        matches = [
            entry.clone()
            for entry in self._entries
            if needle in entry.site.lower() or needle in entry.username.lower()
        ]
        matches.sort(key=lambda e: (e.site.lower(), e.username.lower()))
        return matches

    def _find_index(self, entry_id: str) -> int:
        for idx, entry in enumerate(self._entries):
            if entry.id == entry_id:
                return idx
        raise EntryNotFoundError(f"Entri dengan ID '{entry_id}' tidak ditemukan.")

    def get_entry(self, entry_id: str) -> VaultEntry:
        """Ambil satu entri berdasarkan ID."""
        self._require_unlocked()
        idx = self._find_index(entry_id)
        return self._entries[idx].clone()

    def update_entry(
        self,
        entry_id: str,
        site: str | None = None,
        username: str | None = None,
        password: str | None = None,
        notes: str | None = None,
    ) -> VaultEntry:
        """Perbarui entri yang ada lalu simpan ulang terenkripsi (F5)."""
        self._require_unlocked()
        idx = self._find_index(entry_id)
        entry = self._entries[idx]

        if site is not None:
            site_clean = site.strip()
            if not site_clean:
                raise ValueError("Nama situs tidak boleh kosong.")
            entry.site = site_clean
        if username is not None:
            username_clean = username.strip()
            if not username_clean:
                raise ValueError("Username tidak boleh kosong.")
            entry.username = username_clean
        if password is not None:
            if not password:
                raise ValueError("Password tidak boleh kosong.")
            entry.password = password
        if notes is not None:
            entry.notes = notes.strip()

        entry.updated_at = _utc_now_iso()
        self._save()
        return entry.clone()

    def delete_entry(self, entry_id: str) -> VaultEntry:
        """Hapus entri berdasarkan ID dan simpan perubahan (F5)."""
        self._require_unlocked()
        idx = self._find_index(entry_id)
        removed = self._entries.pop(idx)
        self._save()
        return removed

    def change_master_password(
        self, current_password: str, new_password: str
    ) -> None:
        """Ganti master password dengan salt & kunci baru lalu re-enkripsi vault (F12)."""
        self._require_unlocked()
        _validate_master_password(new_password)

        # Verifikasi password lama terhadap file vault di disk.
        try:
            envelope = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise VaultCryptoError(GENERIC_AUTH_ERROR) from exc

        _, verified_key, _, _ = decrypt_vault(envelope, current_password)
        zero_bytearray(verified_key)

        plaintext = _serialize_entries(self._entries)
        new_envelope, new_key, new_salt = encrypt_vault(
            plaintext, new_password, self._kdf_params
        )
        try:
            _atomic_write_json(self.path, new_envelope)
        except Exception:
            zero_bytearray(new_key)
            raise

        zero_bytearray(self._key)
        self._key = new_key
        self._salt = new_salt
        self._last_activity = self._clock()

    def audit_security(self) -> SecurityAuditReport:
        """Identifikasi entri dengan password lemah atau dipakai ulang (F10)."""
        self._require_unlocked()
        weak_entries: list[tuple[VaultEntry, PasswordStrength]] = []
        by_password: dict[str, list[VaultEntry]] = {}

        for entry in self._entries:
            strength = evaluate_password_strength(entry.password)
            if strength.is_weak:
                weak_entries.append((entry.clone(), strength))
            by_password.setdefault(entry.password, []).append(entry.clone())

        duplicate_groups = [
            group for group in by_password.values() if len(group) > 1
        ]
        return SecurityAuditReport(
            weak_entries=weak_entries,
            duplicate_groups=duplicate_groups,
        )
