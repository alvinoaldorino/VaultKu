"""Unit test untuk manajemen clipboard auto-clear."""

from __future__ import annotations

import time

from vaultku.clipboard import ClipboardManager


class FakeClipboard:
    def __init__(self) -> None:
        self.value = ""

    def copy(self, text: str) -> None:
        self.value = text

    def paste(self) -> str:
        return self.value


def test_clipboard_auto_clears_after_timeout() -> None:
    fake = FakeClipboard()
    mgr = ClipboardManager(copy_fn=fake.copy, paste_fn=fake.paste)

    mgr.copy_secret("rahasia-super", timeout_seconds=0.05)
    assert fake.value == "rahasia-super"

    time.sleep(0.15)
    assert fake.value == ""


def test_clipboard_does_not_overwrite_newer_user_content() -> None:
    fake = FakeClipboard()
    mgr = ClipboardManager(copy_fn=fake.copy, paste_fn=fake.paste)

    mgr.copy_secret("rahasia-lama", timeout_seconds=0.05)
    fake.copy("teks-baru-dari-user")

    time.sleep(0.15)
    assert fake.value == "teks-baru-dari-user"


def test_clipboard_clear_now() -> None:
    fake = FakeClipboard()
    mgr = ClipboardManager(copy_fn=fake.copy, paste_fn=fake.paste)

    mgr.copy_secret("secret-now", timeout_seconds=10.0)
    assert fake.value == "secret-now"

    mgr.clear_now()
    assert fake.value == ""
