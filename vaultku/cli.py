"""Antarmuka CLI interaktif untuk VaultKu."""

from __future__ import annotations

import argparse
import getpass
import sys
import time
from pathlib import Path
from typing import Callable

from .clipboard import ClipboardError, ClipboardManager
from .crypto import VaultCryptoError
from .generator import (
    PasswordOptions,
    evaluate_password_strength,
    generate_password,
)
from .vault import (
    DEFAULT_LOCK_TIMEOUT_SECONDS,
    MIN_MASTER_PASSWORD_LENGTH,
    EntryNotFoundError,
    VaultExistsError,
    VaultLockedError,
    VaultNotFoundError,
    VaultSession,
)

DEFAULT_VAULT_PATH = Path.home() / ".vaultku" / "vault.vku"
DEFAULT_CLIPBOARD_TIMEOUT_SECONDS = 20.0


def _mask_secret(secret: str) -> str:
    return "*" * min(max(len(secret), 8), 12)


def _read_masked_chars(
    getch_fn: Callable[[], str],
    prompt: str = "",
    out: object | None = None,
) -> str:
    """Baca input password per karakter sambil menampilkan ``*`` di layar."""
    stream = out if out is not None else sys.stdout
    stream.write(prompt)
    stream.flush()

    chars: list[str] = []
    while True:
        ch = getch_fn()
        if ch in ("\r", "\n"):
            stream.write("\n")
            stream.flush()
            return "".join(chars)
        if ch == "\x03":
            stream.write("\n")
            stream.flush()
            raise KeyboardInterrupt
        if ch in ("\x08", "\x7f"):
            if chars:
                chars.pop()
                stream.write("\b \b")
                stream.flush()
            continue
        if ch in ("\x00", "\xe0"):
            # Abaikan tombol khusus Windows (panah, F1-F12, dll.)
            getch_fn()
            continue
        if ch.isprintable():
            chars.append(ch)
            stream.write("*")
            stream.flush()


def masked_input(prompt: str = "") -> str:
    """Input password tersembunyi yang menampilkan ``*`` untuk setiap karakter."""
    if not sys.stdin.isatty():
        return getpass.getpass(prompt)

    if sys.platform == "win32":
        import msvcrt

        return _read_masked_chars(msvcrt.getwch, prompt)

    import termios
    import tty

    fd = sys.stdin.fileno()
    old_settings = termios.tcgetattr(fd)
    try:
        tty.setcbreak(fd)
        return _read_masked_chars(lambda: sys.stdin.read(1), prompt)
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old_settings)


class VaultCLI:
    """Handler antarmuka CLI dengan injeksi dependensi untuk kemudahan pengujian."""

    def __init__(
        self,
        input_fn: Callable[[str], str] = input,
        getpass_fn: Callable[[str], str] = masked_input,
        print_fn: Callable[[str], None] = print,
        clipboard: ClipboardManager | None = None,
        clock: Callable[[], float] = time.monotonic,
        clipboard_timeout: float = DEFAULT_CLIPBOARD_TIMEOUT_SECONDS,
    ) -> None:
        self.input = input_fn
        self.getpass = getpass_fn
        self.print = print_fn
        self.clipboard = clipboard or ClipboardManager()
        self.clock = clock
        self.clipboard_timeout = clipboard_timeout

    def _prompt_yes_no(self, question: str, default: bool = False) -> bool:
        suffix = "[Y/n]" if default else "[y/N]"
        answer = self.input(f"{question} {suffix}: ").strip().lower()
        if not answer:
            return default
        return answer in {"y", "ya", "yes"}

    def _prompt_int(self, prompt: str, default: int, min_val: int, max_val: int) -> int:
        raw = self.input(f"{prompt} [{default}]: ").strip()
        if not raw:
            return default
        try:
            val = int(raw)
        except ValueError:
            self.print(f"Input bukan angka, memakai default ({default}).")
            return default
        if val < min_val or val > max_val:
            self.print(
                f"Nilai harus antara {min_val}-{max_val}, memakai default ({default})."
            )
            return default
        return val

    def _prompt_new_master_password(self) -> str | None:
        while True:
            pw1 = self.getpass(
                f"Masukkan master password (min. {MIN_MASTER_PASSWORD_LENGTH} karakter): "
            )
            if len(pw1) < MIN_MASTER_PASSWORD_LENGTH:
                self.print(
                    f"Master password terlalu pendek (minimal {MIN_MASTER_PASSWORD_LENGTH} karakter)."
                )
                continue

            strength = evaluate_password_strength(pw1)
            self.print(
                f"Kekuatan master password: {strength.label} (~{strength.entropy_bits} bit)"
            )
            for tip in strength.feedback:
                self.print(f"  - {tip}")
            if strength.is_weak:
                if not self._prompt_yes_no(
                    "Master password dinilai lemah. Tetap gunakan?", default=False
                ):
                    continue

            pw2 = self.getpass("Konfirmasi master password: ")
            if pw1 != pw2:
                self.print("Konfirmasi password tidak cocok. Silakan ulangi.")
                continue
            return pw1

    def create_vault_flow(
        self, vault_path: Path, lock_timeout: float
    ) -> VaultSession | None:
        self.print(f"\nMembuat vault baru di: {vault_path}")
        if vault_path.exists():
            self.print("Error: File vault sudah ada di lokasi tersebut.")
            return None
        master_pw = self._prompt_new_master_password()
        if master_pw is None:
            return None
        try:
            session = VaultSession.create(
                vault_path,
                master_pw,
                lock_timeout_seconds=lock_timeout,
                clock=self.clock,
            )
        except (VaultExistsError, ValueError) as exc:
            self.print(f"Error: {exc}")
            return None
        self.print("Vault terenkripsi berhasil dibuat dan siap digunakan.")
        return session

    def unlock_vault_flow(
        self, vault_path: Path, lock_timeout: float, max_attempts: int = 3
    ) -> VaultSession | None:
        if not vault_path.exists():
            self.print(f"Error: File vault tidak ditemukan di {vault_path}")
            return None

        for attempt in range(1, max_attempts + 1):
            pw = self.getpass("Masukkan master password: ")
            try:
                session = VaultSession.open(
                    vault_path,
                    pw,
                    lock_timeout_seconds=lock_timeout,
                    clock=self.clock,
                )
                self.print("Vault berhasil dibuka.")
                return session
            except VaultCryptoError as exc:
                self.print(f"{exc} (percobaan {attempt}/{max_attempts})")
            except VaultNotFoundError as exc:
                self.print(str(exc))
                return None
        self.print("Batas percobaan tercapai. Vault tetap terkunci.")
        return None

    def _print_menu(self) -> None:
        self.print("\n=== Menu VaultKu ===")
        self.print("1. list   - Lihat semua entri")
        self.print("2. search - Cari entri")
        self.print("3. add    - Tambah entri baru")
        self.print("4. view   - Lihat detail / salin password")
        self.print("5. edit   - Edit entri")
        self.print("6. delete - Hapus entri")
        self.print("7. gen    - Generator password")
        self.print("8. audit  - Cek password lemah & duplikat")
        self.print("9. passwd - Ganti master password")
        self.print("0. lock   - Kunci vault sekarang")
        self.print("q. exit   - Kunci & keluar")

    def _handle_list(self, session: VaultSession) -> None:
        entries = session.list_entries()
        if not entries:
            self.print("Vault masih kosong. Gunakan perintah 'add' untuk menambah entri.")
            return
        self.print(f"\nDaftar Entri ({len(entries)}):")
        self.print(f"{'ID':<10} {'Situs':<24} {'Username':<24} {'Kekuatan':<14}")
        self.print("-" * 74)
        for e in entries:
            strength = evaluate_password_strength(e.password)
            self.print(
                f"{e.id:<10} {e.site[:23]:<24} {e.username[:23]:<24} {strength.label:<14}"
            )

    def _handle_search(self, session: VaultSession) -> None:
        query = self.input("Cari (nama situs/username): ").strip()
        matches = session.search_entries(query)
        if not matches:
            self.print("Tidak ada entri yang cocok.")
            return
        self.print(f"\nHasil Pencarian ({len(matches)}):")
        for e in matches:
            self.print(f"- [{e.id}] {e.site} | user: {e.username} | pw: {_mask_secret(e.password)}")

    def _prompt_password_for_entry(self) -> str:
        if self._prompt_yes_no("Buat password acak otomatis?", default=True):
            length = self._prompt_int("Panjang password", 16, 8, 128)
            use_symbols = self._prompt_yes_no("Sertakan simbol?", default=True)
            pw = generate_password(
                PasswordOptions(length=length, use_symbols=use_symbols)
            )
            strength = evaluate_password_strength(pw)
            self.print(
                f"Password dibuat (kekuatan: {strength.label}, ~{strength.entropy_bits} bit)."
            )
            if self._prompt_yes_no("Salin password baru ke clipboard?", default=True):
                self._copy_to_clipboard(pw)
            return pw

        while True:
            pw = self.getpass("Masukkan password entri: ")
            if not pw:
                self.print("Password tidak boleh kosong.")
                continue
            strength = evaluate_password_strength(pw)
            self.print(f"Kekuatan: {strength.label} (~{strength.entropy_bits} bit)")
            for tip in strength.feedback:
                self.print(f"  - {tip}")
            return pw

    def _copy_to_clipboard(self, secret: str) -> None:
        try:
            self.clipboard.copy_secret(secret, timeout_seconds=self.clipboard_timeout)
            self.print(
                f"Password disalin ke clipboard (akan dibersihkan otomatis dalam {int(self.clipboard_timeout)} detik)."
            )
        except ClipboardError as exc:
            self.print(f"Peringatan clipboard: {exc}")

    def _handle_add(self, session: VaultSession) -> None:
        site = self.input("Nama situs/layanan: ").strip()
        username = self.input("Username/email: ").strip()
        password = self._prompt_password_for_entry()
        notes = self.input("Catatan (opsional): ").strip()
        try:
            entry = session.add_entry(site, username, password, notes)
            self.print(f"Entri '{entry.site}' berhasil disimpan dengan ID: {entry.id}")
        except ValueError as exc:
            self.print(f"Error: {exc}")

    def _handle_view(self, session: VaultSession) -> None:
        entry_id = self.input("Masukkan ID entri: ").strip()
        try:
            entry = session.get_entry(entry_id)
        except EntryNotFoundError as exc:
            self.print(str(exc))
            return

        strength = evaluate_password_strength(entry.password)
        self.print(f"\nID        : {entry.id}")
        self.print(f"Situs     : {entry.site}")
        self.print(f"Username  : {entry.username}")
        self.print(f"Password  : {_mask_secret(entry.password)}")
        self.print(f"Kekuatan  : {strength.label} (~{strength.entropy_bits} bit)")
        if entry.notes:
            self.print(f"Catatan   : {entry.notes}")
        self.print(f"Diperbarui: {entry.updated_at}")

        if self._prompt_yes_no("Salin password ke clipboard?", default=True):
            self._copy_to_clipboard(entry.password)
        if self._prompt_yes_no("Tampilkan password di layar?", default=False):
            self.print(f"Password plaintext: {entry.password}")

    def _handle_edit(self, session: VaultSession) -> None:
        entry_id = self.input("Masukkan ID entri yang akan diubah: ").strip()
        try:
            current = session.get_entry(entry_id)
        except EntryNotFoundError as exc:
            self.print(str(exc))
            return

        self.print("Kosongkan input jika tidak ingin mengubah field tersebut.")
        site_in = self.input(f"Situs [{current.site}]: ").strip()
        user_in = self.input(f"Username [{current.username}]: ").strip()
        notes_in = self.input(f"Catatan [{current.notes}]: ")

        new_pw: str | None = None
        if self._prompt_yes_no("Ubah password entri?", default=False):
            new_pw = self._prompt_password_for_entry()

        try:
            updated = session.update_entry(
                entry_id,
                site=site_in if site_in else None,
                username=user_in if user_in else None,
                password=new_pw,
                notes=notes_in if notes_in != "" else None,
            )
            self.print(f"Entri [{updated.id}] '{updated.site}' berhasil diperbarui.")
        except ValueError as exc:
            self.print(f"Error: {exc}")

    def _handle_delete(self, session: VaultSession) -> None:
        entry_id = self.input("Masukkan ID entri yang akan dihapus: ").strip()
        try:
            current = session.get_entry(entry_id)
        except EntryNotFoundError as exc:
            self.print(str(exc))
            return

        if not self._prompt_yes_no(
            f"Yakin ingin menghapus entri '{current.site}' ({current.username})?",
            default=False,
        ):
            self.print("Penghapusan dibatalkan.")
            return
        session.delete_entry(entry_id)
        self.print(f"Entri '{current.site}' berhasil dihapus.")

    def _handle_generate(self) -> None:
        length = self._prompt_int("Panjang password", 16, 8, 128)
        use_lower = self._prompt_yes_no("Sertakan huruf kecil?", default=True)
        use_upper = self._prompt_yes_no("Sertakan huruf besar?", default=True)
        use_digits = self._prompt_yes_no("Sertakan angka?", default=True)
        use_symbols = self._prompt_yes_no("Sertakan simbol?", default=True)
        exclude_amb = self._prompt_yes_no("Hindari karakter ambigu (Il1O0)?", default=False)
        try:
            pw = generate_password(
                PasswordOptions(
                    length=length,
                    use_lower=use_lower,
                    use_upper=use_upper,
                    use_digits=use_digits,
                    use_symbols=use_symbols,
                    exclude_ambiguous=exclude_amb,
                )
            )
        except ValueError as exc:
            self.print(f"Error: {exc}")
            return

        strength = evaluate_password_strength(pw)
        self.print(f"Password ter-generate: {pw}")
        self.print(f"Kekuatan: {strength.label} (~{strength.entropy_bits} bit)")
        if self._prompt_yes_no("Salin ke clipboard?", default=True):
            self._copy_to_clipboard(pw)

    def _handle_audit(self, session: VaultSession) -> None:
        report = session.audit_security()
        self.print("\n=== Audit Keamanan Vault ===")
        if not report.weak_entries and not report.duplicate_groups:
            self.print("Bagus! Tidak ditemukan password lemah maupun duplikat.")
            return

        if report.weak_entries:
            self.print(f"\nPassword Lemah ({len(report.weak_entries)}):")
            for entry, strength in report.weak_entries:
                self.print(
                    f"  - [{entry.id}] {entry.site} ({entry.username}) -> {strength.label}"
                )
        if report.duplicate_groups:
            self.print(
                f"\nPassword Duplikat ({len(report.duplicate_groups)} kelompok):"
            )
            for idx, group in enumerate(report.duplicate_groups, start=1):
                sites = ", ".join(f"{e.site} ({e.username})" for e in group)
                self.print(f"  - Kelompok {idx}: {sites}")

    def _handle_change_master_password(self, session: VaultSession) -> None:
        current_pw = self.getpass("Masukkan master password saat ini: ")
        new_pw = self._prompt_new_master_password()
        if new_pw is None:
            return
        try:
            session.change_master_password(current_pw, new_pw)
            self.print(
                "Master password berhasil diubah dan seluruh vault telah dienkripsi ulang."
            )
        except (VaultCryptoError, ValueError) as exc:
            self.print(f"Error: {exc}")

    def run_session(self, session: VaultSession) -> None:
        """Jalankan loop interaktif saat vault terbuka."""
        try:
            self._print_menu()
            while True:
                try:
                    raw_cmd = self.input("\nvaultku> ").strip().lower()
                except (EOFError, KeyboardInterrupt):
                    self.print("\nMengunci vault dan keluar...")
                    break

                # Periksa auto-lock segera setelah menerima input (F7)
                if not session.check_lock_status():
                    self.print(
                        "Vault terkunci otomatis karena melebihi batas waktu inaktivitas."
                    )
                    self.clipboard.clear_now()
                    if self._prompt_yes_no("Buka kembali vault?", default=True):
                        reopened = self.unlock_vault_flow(
                            session.path, session.lock_timeout_seconds
                        )
                        if reopened is None:
                            break
                        session = reopened
                        continue
                    break

                if raw_cmd in {"0", "lock"}:
                    session.lock()
                    self.clipboard.clear_now()
                    self.print("Vault dikunci.")
                    if self._prompt_yes_no("Buka kembali vault?", default=False):
                        reopened = self.unlock_vault_flow(
                            session.path, session.lock_timeout_seconds
                        )
                        if reopened is None:
                            break
                        session = reopened
                        continue
                    break
                if raw_cmd in {"q", "quit", "exit"}:
                    self.print("Mengunci vault dan membersihkan clipboard...")
                    break
                if raw_cmd in {"help", "h", "?"}:
                    self._print_menu()
                    continue

                try:
                    if raw_cmd in {"1", "list"}:
                        self._handle_list(session)
                    elif raw_cmd in {"2", "search"}:
                        self._handle_search(session)
                    elif raw_cmd in {"3", "add"}:
                        self._handle_add(session)
                    elif raw_cmd in {"4", "view"}:
                        self._handle_view(session)
                    elif raw_cmd in {"5", "edit"}:
                        self._handle_edit(session)
                    elif raw_cmd in {"6", "delete"}:
                        self._handle_delete(session)
                    elif raw_cmd in {"7", "gen", "generate"}:
                        self._handle_generate()
                    elif raw_cmd in {"8", "audit"}:
                        self._handle_audit(session)
                    elif raw_cmd in {"9", "passwd"}:
                        self._handle_change_master_password(session)
                    elif raw_cmd == "":
                        continue
                    else:
                        self.print("Perintah tidak dikenal. Ketik 'help' untuk daftar menu.")
                except VaultLockedError as exc:
                    self.print(str(exc))
                    self.clipboard.clear_now()
                    if self._prompt_yes_no("Buka kembali vault?", default=True):
                        reopened = self.unlock_vault_flow(
                            session.path, session.lock_timeout_seconds
                        )
                        if reopened is None:
                            break
                        session = reopened
                    else:
                        break
        finally:
            session.lock()
            self.clipboard.clear_now()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vaultku",
        description="VaultKu — Password manager lokal terenkripsi (Argon2id + AES-256-GCM)",
    )
    parser.add_argument(
        "--vault",
        type=Path,
        default=DEFAULT_VAULT_PATH,
        help=f"Lokasi file vault (default: {DEFAULT_VAULT_PATH})",
    )
    parser.add_argument(
        "--lock-timeout",
        type=float,
        default=DEFAULT_LOCK_TIMEOUT_SECONDS,
        help="Batas waktu inaktivitas auto-lock dalam detik (default: 180)",
    )
    parser.add_argument(
        "--clipboard-timeout",
        type=float,
        default=DEFAULT_CLIPBOARD_TIMEOUT_SECONDS,
        help="Jeda pembersihan otomatis clipboard dalam detik (default: 20)",
    )
    subparsers = parser.add_subparsers(dest="command")
    init_parser = subparsers.add_parser("init", help="Buat file vault baru")
    init_parser.add_argument(
        "--no-shell",
        action="store_true",
        help="Langsung keluar setelah membuat vault tanpa masuk menu interaktif",
    )
    subparsers.add_parser("unlock", help="Buka file vault yang sudah ada")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    cli = VaultCLI(clipboard_timeout=args.clipboard_timeout)
    cli.print("VaultKu v1.0 — Password Manager Terenkripsi Lokal")
    cli.print("Catatan: Project edukasi keamanan; belum diaudit pihak ketiga.\n")

    vault_path: Path = args.vault
    session: VaultSession | None = None

    if args.command == "init":
        session = cli.create_vault_flow(vault_path, args.lock_timeout)
        if session is None:
            return 1
        if args.no_shell:
            session.lock()
            return 0
    elif args.command == "unlock":
        session = cli.unlock_vault_flow(vault_path, args.lock_timeout)
        if session is None:
            return 1
    else:
        if vault_path.exists():
            cli.print(f"Vault ditemukan di: {vault_path}")
            session = cli.unlock_vault_flow(vault_path, args.lock_timeout)
        else:
            cli.print(f"Belum ada vault di: {vault_path}")
            if cli._prompt_yes_no("Buat vault baru di lokasi ini?", default=True):
                session = cli.create_vault_flow(vault_path, args.lock_timeout)
        if session is None:
            return 1

    cli.run_session(session)
    return 0


if __name__ == "__main__":
    sys.exit(main())
