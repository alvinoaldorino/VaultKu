"""Unit test untuk generator dan evaluator kekuatan password."""

from __future__ import annotations

import string

import pytest

from vaultku.generator import (
    AMBIGUOUS_CHARS,
    PasswordOptions,
    SYMBOLS,
    evaluate_password_strength,
    generate_password,
)


def test_generate_password_default_includes_all_categories() -> None:
    pw = generate_password(PasswordOptions(length=20))
    assert len(pw) == 20
    assert any(c.islower() for c in pw)
    assert any(c.isupper() for c in pw)
    assert any(c.isdigit() for c in pw)
    assert any(c in SYMBOLS for c in pw)


def test_generate_password_respects_custom_options() -> None:
    pw = generate_password(
        PasswordOptions(
            length=14,
            use_lower=True,
            use_upper=False,
            use_digits=True,
            use_symbols=False,
            exclude_ambiguous=True,
        )
    )
    assert len(pw) == 14
    assert all(c in string.ascii_lowercase + string.digits for c in pw)
    assert not any(c in AMBIGUOUS_CHARS for c in pw)


def test_generate_password_uniqueness() -> None:
    samples = {generate_password(PasswordOptions(length=16)) for _ in range(25)}
    assert len(samples) == 25


def test_generate_password_invalid_options() -> None:
    with pytest.raises(ValueError):
        generate_password(
            PasswordOptions(
                length=12,
                use_lower=False,
                use_upper=False,
                use_digits=False,
                use_symbols=False,
            )
        )
    with pytest.raises(ValueError):
        generate_password(PasswordOptions(length=3))


def test_evaluate_password_strength_levels() -> None:
    common = evaluate_password_strength("password123")
    assert common.score == 0
    assert common.is_weak

    short_seq = evaluate_password_strength("abcd1234")
    assert short_seq.is_weak

    generated = generate_password(PasswordOptions(length=20))
    strong = evaluate_password_strength(generated)
    assert strong.score >= 3
    assert not strong.is_weak
    assert strong.entropy_bits > 90
