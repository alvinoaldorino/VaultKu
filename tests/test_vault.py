"""Integration dan security test untuk VaultSession (F1-F5, F7, F10, F12)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from vaultku.crypto import KdfParams, VaultCryptoError
from vaultku.vault import (
    EntryNotFoundError,
    VaultExistsError,
    VaultLockedError,
    VaultNotFoundError,
    VaultSession,
)

FAST_KDF = KdfParams(time_cost=1, memory_cost=8192, parallelism=1)


class FakeClock:
    def __init__(self, start: float = 100.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def test_create_and_reopen_vault_and_raw_file_unreadable(tmp_path: Path) -> None:
    vault_file = tmp_path / "test.vku"
    session = VaultSession.create(
        vault_file, "MasterPass!2026", kdf_params=FAST_KDF
    )
    added = session.add_entry(
        "GitHub", "alvino", "S3cr3t!GitHub#2026", notes="Akun portofolio"
    )
    session.lock()

    raw_text = vault_file.read_text(encoding="utf-8")
    assert "S3cr3t!GitHub#2026" not in raw_text
    assert "GitHub" not in raw_text
    assert "alvino" not in raw_text
    envelope = json.loads(raw_text)
    assert envelope["format"] == "vaultku-v1"

    reopened = VaultSession.open(vault_file, "MasterPass!2026")
    entries = reopened.list_entries()
    assert len(entries) == 1
    assert entries[0].id == added.id
    assert entries[0].site == "GitHub"
    assert entries[0].password == "S3cr3t!GitHub#2026"
    reopened.lock()


def test_crud_and_search(tmp_path: Path) -> None:
    vault_file = tmp_path / "crud.vku"
    session = VaultSession.create(vault_file, "MasterPass!2026", kdf_params=FAST_KDF)

    e1 = session.add_entry("GitHub", "alvino@example.com", "Strong!Pass#111")
    e2 = session.add_entry("Gmail", "alvino@gmail.com", "Strong!Pass#222")

    assert len(session.list_entries()) == 2
    assert [e.site for e in session.search_entries("git")] == ["GitHub"]

    updated = session.update_entry(e1.id, site="GitHub Enterprise", notes="Kerja")
    assert updated.site == "GitHub Enterprise"
    assert updated.notes == "Kerja"

    session.delete_entry(e2.id)
    assert [e.id for e in session.list_entries()] == [e1.id]

    with pytest.raises(EntryNotFoundError):
        session.get_entry("tidak-ada")


def test_autolock_after_inactivity(tmp_path: Path) -> None:
    clock = FakeClock(start=0.0)
    vault_file = tmp_path / "autolock.vku"
    session = VaultSession.create(
        vault_file,
        "MasterPass!2026",
        kdf_params=FAST_KDF,
        lock_timeout_seconds=180.0,
        clock=clock,
    )
    session.add_entry("Example", "user", "Strong!Pass#333")

    clock.advance(100.0)
    assert session.check_lock_status() is True
    assert len(session.list_entries()) == 1

    clock.advance(180.0)
    assert session.check_lock_status() is False
    assert session.is_locked is True

    with pytest.raises(VaultLockedError):
        session.list_entries()


def test_change_master_password_reencrypts_vault(tmp_path: Path) -> None:
    vault_file = tmp_path / "rekey.vku"
    session = VaultSession.create(vault_file, "OldMasterPass!1", kdf_params=FAST_KDF)
    session.add_entry("Proton", "alvino", "Unique!Pass#999")

    with pytest.raises(VaultCryptoError):
        session.change_master_password("WrongOldPass!", "NewMasterPass!2")

    session.change_master_password("OldMasterPass!1", "NewMasterPass!2")
    session.lock()

    with pytest.raises(VaultCryptoError):
        VaultSession.open(vault_file, "OldMasterPass!1")

    reopened = VaultSession.open(vault_file, "NewMasterPass!2")
    entries = reopened.list_entries()
    assert len(entries) == 1
    assert entries[0].password == "Unique!Pass#999"


def test_audit_security_detects_weak_and_duplicate_passwords(tmp_path: Path) -> None:
    vault_file = tmp_path / "audit.vku"
    session = VaultSession.create(vault_file, "MasterPass!2026", kdf_params=FAST_KDF)

    session.add_entry("SiteA", "user1", "123456")
    session.add_entry("SiteB", "user2", "Reused!Strong#Pass99")
    session.add_entry("SiteC", "user3", "Reused!Strong#Pass99")

    report = session.audit_security()
    assert len(report.weak_entries) == 1
    assert report.weak_entries[0][0].site == "SiteA"
    assert len(report.duplicate_groups) == 1
    assert {e.site for e in report.duplicate_groups[0]} == {"SiteB", "SiteC"}


def test_error_conditions(tmp_path: Path) -> None:
    missing = tmp_path / "missing.vku"
    with pytest.raises(VaultNotFoundError):
        VaultSession.open(missing, "MasterPass!2026")

    existing = tmp_path / "existing.vku"
    VaultSession.create(existing, "MasterPass!2026", kdf_params=FAST_KDF).lock()
    with pytest.raises(VaultExistsError):
        VaultSession.create(existing, "MasterPass!2026", kdf_params=FAST_KDF)
