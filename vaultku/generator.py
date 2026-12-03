"""Generator password kriptografis dan evaluator kekuatan password (F6, F9)."""

from __future__ import annotations

import math
import re
import secrets
import string
from dataclasses import dataclass

AMBIGUOUS_CHARS = set("Il1O0")
SYMBOLS = "!@#$%^&*()-_=+[]{};:,.?/"

COMMON_WEAK_PASSWORDS = frozenset(
    {
        "password",
        "password123",
        "123456",
        "12345678",
        "123456789",
        "1234567890",
        "qwerty",
        "qwerty123",
        "admin",
        "admin123",
        "letmein",
        "welcome",
        "iloveyou",
        "passw0rd",
        "abc123",
        "monkey",
        "dragon",
        "rahasia",
        "indonesia",
    }
)


@dataclass(frozen=True)
class PasswordOptions:
    """Konfigurasi pembuatan password acak."""

    length: int = 16
    use_lower: bool = True
    use_upper: bool = True
    use_digits: bool = True
    use_symbols: bool = True
    exclude_ambiguous: bool = False


@dataclass(frozen=True)
class PasswordStrength:
    """Hasil evaluasi kekuatan password."""

    score: int  # 0 (Sangat Lemah) .. 4 (Sangat Kuat)
    label: str
    entropy_bits: float
    feedback: list[str]

    @property
    def is_weak(self) -> bool:
        return self.score <= 1


def _filter_ambiguous(chars: str, exclude: bool) -> str:
    if not exclude:
        return chars
    return "".join(c for c in chars if c not in AMBIGUOUS_CHARS)


def generate_password(options: PasswordOptions | None = None) -> str:
    """Buat password acak kuat menggunakan CSPRNG (``secrets``).

    Menjamin minimal satu karakter dari setiap kategori yang diaktifkan, lalu
    mengacak posisi menggunakan Fisher-Yates dengan ``secrets.randbelow``.
    """
    opts = options or PasswordOptions()

    pools: list[str] = []
    if opts.use_lower:
        pools.append(_filter_ambiguous(string.ascii_lowercase, opts.exclude_ambiguous))
    if opts.use_upper:
        pools.append(_filter_ambiguous(string.ascii_uppercase, opts.exclude_ambiguous))
    if opts.use_digits:
        pools.append(_filter_ambiguous(string.digits, opts.exclude_ambiguous))
    if opts.use_symbols:
        pools.append(SYMBOLS)

    pools = [p for p in pools if p]
    if not pools:
        raise ValueError("Minimal satu jenis karakter harus dipilih.")
    if opts.length < len(pools):
        raise ValueError(
            f"Panjang minimal harus {len(pools)} karakter sesuai jumlah kategori aktif."
        )
    if opts.length > 128:
        raise ValueError("Panjang password maksimal 128 karakter.")

    chars = [secrets.choice(pool) for pool in pools]
    combined_pool = "".join(pools)
    chars.extend(secrets.choice(combined_pool) for _ in range(opts.length - len(pools)))

    # Fisher-Yates shuffle dengan RNG kriptografis
    for i in range(len(chars) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        chars[i], chars[j] = chars[j], chars[i]

    return "".join(chars)


def _has_sequence(text: str, min_run: int = 4) -> bool:
    """Deteksi pola berurutan seperti '1234', 'abcd', atau karakter berulang 'aaaa'."""
    lower = text.lower()
    if re.search(rf"(.)\1{{{min_run - 1},}}", lower):
        return True

    asc_run = 1
    desc_run = 1
    for i in range(1, len(lower)):
        diff = ord(lower[i]) - ord(lower[i - 1])
        asc_run = asc_run + 1 if diff == 1 else 1
        desc_run = desc_run + 1 if diff == -1 else 1
        if asc_run >= min_run or desc_run >= min_run:
            return True
    return False


def evaluate_password_strength(password: str) -> PasswordStrength:
    """Nilai kekuatan password berdasarkan entropi pool, variasi, dan pola umum."""
    if not password:
        return PasswordStrength(
            score=0,
            label="Sangat Lemah",
            entropy_bits=0.0,
            feedback=["Password kosong."],
        )

    feedback: list[str] = []
    has_lower = any(c.islower() for c in password)
    has_upper = any(c.isupper() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_symbol = any(not c.isalnum() for c in password)

    pool_size = 0
    if has_lower:
        pool_size += 26
    if has_upper:
        pool_size += 26
    if has_digit:
        pool_size += 10
    if has_symbol:
        pool_size += len(SYMBOLS)
    pool_size = max(pool_size, 1)

    entropy_bits = round(len(password) * math.log2(pool_size), 1)
    categories = sum([has_lower, has_upper, has_digit, has_symbol])

    if len(password) < 8:
        feedback.append("Terlalu pendek (minimal 12 karakter disarankan).")
    elif len(password) < 12:
        feedback.append("Sebaiknya gunakan minimal 12 karakter.")

    if categories < 3:
        feedback.append("Kombinasikan huruf besar, huruf kecil, angka, dan simbol.")

    lower_pw = password.lower()
    is_common = lower_pw in COMMON_WEAK_PASSWORDS
    has_seq = _has_sequence(password)
    if is_common:
        feedback.append("Password termasuk daftar password umum yang mudah ditebak.")
    elif has_seq:
        feedback.append("Hindari urutan atau pengulangan karakter (mis. 1234, abcd, aaaa).")

    # Skor awal berbasis entropi
    if entropy_bits < 36:
        score = 0
    elif entropy_bits < 55:
        score = 1
    elif entropy_bits < 75:
        score = 2
    elif entropy_bits < 95:
        score = 3
    else:
        score = 4

    # Penalti untuk kelemahan struktural
    if len(password) < 8:
        score = min(score, 1)
    if is_common:
        score = 0
    elif has_seq and score > 1:
        score -= 1
    if categories == 1 and len(password) < 16:
        score = min(score, 1)

    labels = {
        0: "Sangat Lemah",
        1: "Lemah",
        2: "Sedang",
        3: "Kuat",
        4: "Sangat Kuat",
    }
    return PasswordStrength(
        score=score,
        label=labels[score],
        entropy_bits=entropy_bits,
        feedback=feedback,
    )
