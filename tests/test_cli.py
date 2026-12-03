"""End-to-end test untuk alur CLI VaultKu."""

from __future__ import annotations

from pathlib import Path
import io
import pytest

from vaultku.cli import VaultCLI, _read_masked_chars
from vaultku.clipboard import ClipboardManager


class FakeClipboardBackend:
    def __init__(self) -> None:
        self.value = ""

    def copy(self, text: str) -> None:
        self.value = text

    def paste(self) -> str:
        return self.value


def test_cli_full_flow_create_add_search_audit_passwd_and_exit(tmp_path: Path) -> None:
    vault_path = tmp_path / "cli_vault.vku"
    fake_clip = FakeClipboardBackend()
    clipboard = ClipboardManager(copy_fn=fake_clip.copy, paste_fn=fake_clip.paste)

    inputs = iter(
        [
            # create_vault_flow: weak check skipped since password kuat
            "add",
            "GitHub",
            "alvino",
            "n",  # tidak generate otomatis
            "Ini catatan github",
            "list",
            "search",
            "git",
            "audit",
            "passwd",
            "exit",
        ]
    )
    secrets_inputs = iter(
        [
            "MasterKu!Super2026",  # create master pw
            "MasterKu!Super2026",  # confirm master pw
            "password123",  # entry password (sengaja lemah untuk uji audit)
            "MasterKu!Super2026",  # current password untuk passwd
            "MasterBaru!Super2026",  # new password
            "MasterBaru!Super2026",  # confirm new password
        ]
    )
    outputs: list[str] = []

    cli = VaultCLI(
        input_fn=lambda _prompt: next(inputs),
        getpass_fn=lambda _prompt: next(secrets_inputs),
        print_fn=outputs.append,
        clipboard=clipboard,
        clipboard_timeout=10.0,
    )

    session = cli.create_vault_flow(vault_path, lock_timeout=180.0)
    assert session is not None
    cli.run_session(session)

    full_output = "\n".join(outputs)
    assert "Vault terenkripsi berhasil dibuat" in full_output
    assert "Entri 'GitHub' berhasil disimpan" in full_output
    assert "GitHub" in full_output
    assert "Password Lemah (1)" in full_output
    assert "Master password berhasil diubah" in full_output
    # Pastikan password entri tidak pernah tercetak di output
    assert "password123" not in full_output

    # Pastikan bisa dibuka ulang dengan master password baru
    reopen_cli = VaultCLI(
        input_fn=lambda _p: "exit",
        getpass_fn=lambda _p: "MasterBaru!Super2026",
        print_fn=outputs.append,
        clipboard=clipboard,
    )
    reopened = reopen_cli.unlock_vault_flow(vault_path, lock_timeout=180.0)
    assert reopened is not None
    assert len(reopened.list_entries()) == 1
    reopened.lock()


def test_read_masked_chars_echoes_asterisks_and_handles_backspace() -> None:
    keys = iter(["a", "b", "x", "\x08", "\xe0", "H", "c", "\r"])
    buf = io.StringIO()

    result = _read_masked_chars(lambda: next(keys), prompt="PW: ", out=buf)

    assert result == "abc"
    assert buf.getvalue() == "PW: ***\b \b*\n"


def test_read_masked_chars_ctrl_c_raises_keyboard_interrupt() -> None:
    keys = iter(["a", "\x03"])
    buf = io.StringIO()

    with pytest.raises(KeyboardInterrupt):
        _read_masked_chars(lambda: next(keys), prompt="PW: ", out=buf)

