"""Cihaza gönderilecek komut satırları için saf doğrulama yardımcıları.

Uygulama içi bağımlılık yoktur; sürücüler ve API katmanı tarafından kullanılır.
"""
from __future__ import annotations

import re
from typing import Iterable

MAX_COMMAND_LINE_LENGTH = 512

TURKISH_CHAR_ERROR = "Lütfen Türkçe Karakter Kullanmayınız !"

_TOKEN_RE = re.compile(r"^[A-Za-z0-9_.:/-]+$")


class UnsafeCommandError(ValueError):
    """Komut satırı güvensiz karakter içeriyor."""


def assert_safe_line(line: str) -> str:
    """Satırı değiştirmeden döndürür; güvensizse UnsafeCommandError fırlatır."""
    if not isinstance(line, str):
        raise UnsafeCommandError("Komut satırı metin olmalıdır")
    if len(line) > MAX_COMMAND_LINE_LENGTH:
        raise UnsafeCommandError(
            f"Komut satırı çok uzun (en fazla {MAX_COMMAND_LINE_LENGTH} karakter)"
        )
    for ch in line:
        code = ord(ch)
        if code > 0x7E:
            raise UnsafeCommandError(TURKISH_CHAR_ERROR)
        if code < 0x20 or code == 0x7F:
            raise UnsafeCommandError(
                "Komut satırı yalnızca yazdırılabilir ASCII karakterler içerebilir "
                "(satır sonu, kontrol veya ASCII dışı karakter yasak)"
            )
    if "?" in line:
        raise UnsafeCommandError("Komut satırı '?' karakteri içeremez")
    return line


def assert_safe_lines(lines: Iterable[str]) -> None:
    """Her eleman tek bir güvenli satır olmalıdır."""
    for line in lines:
        assert_safe_line(line)


def assert_safe_token(value: str, *, max_length: int = 64) -> str:
    """Boşluksuz bir belirteç: ^[A-Za-z0-9_.:/-]+$"""
    if not isinstance(value, str) or not value:
        raise UnsafeCommandError("Değer boş olamaz")
    if len(value) > max_length:
        raise UnsafeCommandError(f"Değer çok uzun (en fazla {max_length} karakter)")
    if any(ord(ch) > 0x7E for ch in value):
        raise UnsafeCommandError(TURKISH_CHAR_ERROR)
    if not _TOKEN_RE.match(value):
        raise UnsafeCommandError(
            "Değer yalnızca harf, rakam ve _ . : / - karakterlerini içerebilir"
        )
    return value
