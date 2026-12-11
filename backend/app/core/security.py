import base64
import hashlib
import re
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from cryptography.fernet import Fernet, InvalidToken

from app.config import get_settings

_ph = PasswordHasher()


def hash_password(password: str) -> str:
    return _ph.hash(password)


def verify_password(plain_password: str, password_hash: str) -> bool:
    try:
        return _ph.verify(password_hash, plain_password)
    except VerifyMismatchError:
        return False
    except Exception:
        return False


def _get_fernet() -> Fernet:
    settings = get_settings()
    raw_key = settings.VAULT_MASTER_KEY.strip()
    if raw_key:
        try:
            return Fernet(raw_key.encode("utf-8"))
        except Exception:
            digest = hashlib.sha256(raw_key.encode("utf-8")).digest()
            return Fernet(base64.urlsafe_b64encode(digest))
    # Derive deterministic dev vault key from JWT_SECRET_KEY when VAULT_MASTER_KEY is unset
    digest = hashlib.sha256(f"vault::{settings.JWT_SECRET_KEY}".encode("utf-8")).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


def encrypt_secret(plaintext: str) -> str:
    if not plaintext:
        return ""
    return _get_fernet().encrypt(plaintext.encode("utf-8")).decode("utf-8")


def decrypt_secret(ciphertext: str) -> str:
    if not ciphertext:
        return ""
    try:
        return _get_fernet().decrypt(ciphertext.encode("utf-8")).decode("utf-8")
    except InvalidToken:
        raise ValueError("Failed to decrypt credential vault entry. Check VAULT_MASTER_KEY.")


def create_access_token(
    subject: str,
    role: str,
    user_id: int,
    session_id: str | None = None,
    expires_delta: timedelta | None = None,
) -> tuple[str, str]:
    settings = get_settings()
    sid = session_id or secrets.token_urlsafe(24)
    now = datetime.now(timezone.utc)
    expire = now + (expires_delta or timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES))
    payload: dict[str, Any] = {
        "sub": subject,
        "uid": user_id,
        "role": role,
        "sid": sid,
        "iat": int(now.timestamp()),
        "exp": int(expire.timestamp()),
    }
    token = jwt.encode(payload, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)
    return token, sid


def decode_access_token(token: str) -> dict[str, Any]:
    settings = get_settings()
    return jwt.decode(token, settings.JWT_SECRET_KEY, algorithms=[settings.JWT_ALGORITHM])


def generate_otp_code(length: int = 6) -> str:
    return "".join(str(secrets.randbelow(10)) for _ in range(length))


_SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(enable\s+(?:secret|password)\s+\d*\s*)\S+", re.IGNORECASE), r"\1********"),
    (re.compile(r"(username\s+\S+.*?(?:secret|password)\s+\d*\s*)\S+", re.IGNORECASE), r"\1********"),
    (re.compile(r"(snmp-server\s+community\s+)\S+", re.IGNORECASE), r"\1********"),
    (re.compile(r"(\bkey\s+\d*\s*)\S+", re.IGNORECASE), r"\1********"),
    (re.compile(r"(password\s+\d*\s*)\S+", re.IGNORECASE), r"\1********"),
]


def mask_cisco_config(config_text: str) -> str:
    """Mask passwords, enable secrets, SNMP communities, and AAA keys in Cisco configs."""
    lines: list[str] = []
    for line in config_text.splitlines():
        masked = line
        for pattern, repl in _SECRET_PATTERNS:
            masked = pattern.sub(repl, masked)
        lines.append(masked)
    return "\n".join(lines)
