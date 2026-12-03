"""Manajemen clipboard aman dengan pembersihan otomatis (F8)."""

from __future__ import annotations

import threading
from typing import Callable

import pyperclip


class ClipboardError(Exception):
    """Error saat mengakses clipboard sistem."""


class ClipboardManager:
    """Menyalin rahasia ke clipboard dan menghapusnya otomatis setelah jeda waktu."""

    def __init__(
        self,
        copy_fn: Callable[[str], None] | None = None,
        paste_fn: Callable[[], str] | None = None,
    ) -> None:
        self._copy_fn = copy_fn or pyperclip.copy
        self._paste_fn = paste_fn or pyperclip.paste
        self._lock = threading.Lock()
        self._timer: threading.Timer | None = None
        self._last_secret: str | None = None

    def copy_secret(self, secret: str, timeout_seconds: float = 20.0) -> None:
        """Salin ``secret`` ke clipboard lalu jadwalkan penghapusan otomatis."""
        if timeout_seconds <= 0:
            raise ValueError("Timeout clipboard harus lebih besar dari 0 detik.")

        with self._lock:
            self._cancel_timer_locked()
            try:
                self._copy_fn(secret)
            except Exception as exc:
                raise ClipboardError(
                    "Clipboard tidak tersedia di lingkungan ini."
                ) from exc

            self._last_secret = secret
            timer = threading.Timer(
                timeout_seconds,
                self._clear_if_unchanged,
                args=(secret,),
            )
            timer.daemon = True
            self._timer = timer
            timer.start()

    def clear_now(self) -> None:
        """Batalkan timer dan bersihkan clipboard jika masih berisi rahasia terakhir."""
        with self._lock:
            self._cancel_timer_locked()
            expected = self._last_secret
            self._last_secret = None
            if expected is None:
                return
            self._clear_if_matches_locked(expected)

    def _cancel_timer_locked(self) -> None:
        if self._timer is not None:
            self._timer.cancel()
            self._timer = None

    def _clear_if_unchanged(self, expected_secret: str) -> None:
        with self._lock:
            self._timer = None
            if self._last_secret != expected_secret:
                return
            self._last_secret = None
            self._clear_if_matches_locked(expected_secret)

    def _clear_if_matches_locked(self, expected_secret: str) -> None:
        try:
            current = self._paste_fn()
        except Exception:
            return
        # Hanya bersihkan jika clipboard belum ditimpa oleh data lain milik user.
        if current == expected_secret:
            try:
                self._copy_fn("")
            except Exception:
                pass
