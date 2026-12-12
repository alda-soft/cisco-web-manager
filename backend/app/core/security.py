import base64
import hashlib
import os
import re
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from cryptography.fernet import Fernet, InvalidToken, MultiFernet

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


class VaultKeyError(RuntimeError):
    """Raised when the credential vault key is missing or malformed."""


def _build_fernet(raw_key: str, label: str) -> Fernet:
    try:
        return Fernet(raw_key.encode("utf-8"))
    except Exception as exc:
        raise VaultKeyError(
            f"{label} geçersiz: 32 baytlık url-safe base64 Fernet anahtarı olmalıdır "
            "(üretmek için: python -c \"from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())\")."
        ) from exc


def _get_fernet() -> Fernet | MultiFernet:
    settings = get_settings()
    raw_key = (settings.VAULT_MASTER_KEY or "").strip()
    if raw_key:
        primary = _build_fernet(raw_key, "VAULT_MASTER_KEY")
        old_key = (getattr(settings, "VAULT_MASTER_KEY_OLD", None) or os.environ.get("VAULT_MASTER_KEY_OLD", "")).strip()
        if old_key:
            return MultiFernet([primary, _build_fernet(old_key, "VAULT_MASTER_KEY_OLD")])
        return primary
    if str(getattr(settings, "ENVIRONMENT", "")).strip().lower() == "development":
        # Derive deterministic dev vault key from JWT_SECRET_KEY (development only)
        digest = hashlib.sha256(f"vault::{settings.JWT_SECRET_KEY}".encode("utf-8")).digest()
        return Fernet(base64.urlsafe_b64encode(digest))
    raise VaultKeyError("VAULT_MASTER_KEY tanımlı değil; development dışındaki ortamlarda zorunludur.")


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


# ---------------------------------------------------------------------------
# Config masking. Every rule is anchored to a keyword and masks everything after
# it up to the end of the line. Patterns use [ \t] (not \s) and have no nested
# unbounded quantifiers, so they stay linear on hostile device output.
# ---------------------------------------------------------------------------
_MASK = "********"
_MAX_LINE = 4096
_T = r"(?:[0-9][ \t]+(?=\S))?"  # optional single-digit encryption type (kept visible)
_TAIL = r"\S[^\r\n]*"
_I = re.IGNORECASE


def _rule(pattern: str, gate: str | None = None, count: int = 1):
    return (re.compile(gate, _I) if gate else None, re.compile(pattern, _I), r"\1" + _MASK, count)


_MASK_RULES = [
    # enable secret|password [level N] [type] X / enable algorithm-type … secret X
    _rule(r"^([ \t]*enable[ \t]+(?:(?:secret|password)[ \t]+(?:level[ \t]+\d+[ \t]+)?"
          r"|algorithm-type[ \t]+\S+[ \t]+secret[ \t]+)" + _T + r")" + _TAIL),
    # username … secret|password [type] X…
    _rule(r"((?:^|[ \t])(?:secret|password)[ \t]+" + _T + r")" + _TAIL, gate=r"^[ \t]*username[ \t]"),
    _rule(r"^([ \t]*snmp-server[ \t]+community[ \t]+" + _T + r")" + _TAIL),
    _rule(r"^([ \t]*snmp-server[ \t]+host[ \t]+\S+[ \t]+(?:vrf[ \t]+\S+[ \t]+)?(?:(?:traps?|informs?)[ \t]+)?"
          r"(?:version[ \t]+\S+[ \t]+(?:(?:auth|noauth|priv)[ \t]+)?)?(?:(?:traps?|informs?)[ \t]+)?)" + _TAIL),
    _rule(r"(\bauth(?:entication)?[ \t]+\S+[ \t]+)" + _TAIL, gate=r"^[ \t]*snmp-server[ \t]+user[ \t]"),
    _rule(r"^([ \t]*snmp[ \t]+mib[ \t]+community-map[ \t]+)" + _TAIL),
    _rule(r"^([ \t]*ntp[ \t]+authentication-key[ \t]+\d+[ \t]+\S+[ \t]+" + _T + r")" + _TAIL),
    _rule(r"(\bmessage-digest-key[ \t]+\d+[ \t]+\S+[ \t]+" + _T + r")" + _TAIL),
    _rule(r"(\bauthentication-key[ \t]+" + _T + r")" + _TAIL),
    _rule(r"(\b(?:isis[ \t]+password|domain-password|area-password)[ \t]+" + _T + r")" + _TAIL),
    _rule(r"(\bkey-string[ \t]+(?:text[ \t]+)?" + _T + r")" + _TAIL),
    _rule(r"^([ \t]*(?:standby|vrrp|glbp)[ \t]+(?:\S+[ \t]+)?authentication[ \t]+(?:(?:text|md5)[ \t]+)?"
          r"(?:key-string[ \t]+)?" + _T + r")" + _TAIL),
    _rule(r"^([ \t]*authentication[ \t]+(?:text|md5)[ \t]+(?:key-string[ \t]+)?" + _T + r")" + _TAIL),
    _rule(r"(\bwpa-psk[ \t]+(?:(?:ascii|hex)[ \t]+)?" + _T + r")" + _TAIL),
    _rule(r"(\bset-key[ \t]+(?:(?:ascii|hex)[ \t]+)?" + _T + r")" + _TAIL),
    _rule(r"(\bpre-shared-key[ \t]+(?:(?:local|remote)[ \t]+)?(?:(?:ascii|hex)[ \t]+)?" + _T + r")" + _TAIL),
    _rule(r"(\bencryption[ \t]+key[ \t]+\d+[ \t]+size[ \t]+\S+[ \t]+)" + _TAIL),
    _rule(r"^([ \t]*key[ \t]+config-key[ \t]+\S+[ \t]+)" + _TAIL),
    _rule(r"(\bnhrp[ \t]+authentication[ \t]+)" + _TAIL),
    _rule(r"(\bipsec[ \t]+spi[ \t]+\d+[ \t]+\S+[ \t]+" + _T + r")" + _TAIL),
    _rule(r"^([ \t]*(?:digest[ \t]+)?secret[ \t]+" + _T + r")" + _TAIL),
    # tacacs / radius keys (sub-mode `key [type] X` excludes `key chain NAME` and bare key ids)
    _rule(r"(\bkey[ \t]+" + _T + r")" + _TAIL, gate=r"^[ \t]*(?:ip[ \t]+)?(?:tacacs|radius)"),
    _rule(r"^([ \t]*key[ \t]+(?!chain\b|\d{1,3}[ \t]*$)" + _T + r")" + _TAIL),
    _rule(r"(\bserver-key[ \t]+" + _T + r")" + _TAIL),
    _rule(r"(\bpassword[ \t]+" + _T + r")" + _TAIL, gate=r"^[ \t]*neighbor[ \t]"),
    _rule(r"^([ \t]*vtp[ \t]+password[ \t]+)" + _TAIL),
    _rule(r"(\bpassword[ \t]+" + _T + r")" + _TAIL, gate=r"^[ \t]*ppp[ \t]+(?:chap|pap)[ \t]"),
    _rule(r"^([ \t]*password[ \t]+" + _T + r")" + _TAIL),
    _rule(r"^([ \t]*crypto[ \t]+isakmp[ \t]+key[ \t]+" + _T + r")" + _TAIL),
    _rule(r"(\btunnel[ \t]+key[ \t]+)" + _TAIL),
    _rule(r"^([ \t]*event[ \t]+manager[ \t]+environment[ \t]+\S+[ \t]+)" + _TAIL),
    _rule(r"(\b[a-z][a-z0-9+.\-]{0,15}://[^\s:/@]+:)\S+@", count=0),
]
# the URL rule keeps the "@"
_MASK_RULES[-1] = (None, _MASK_RULES[-1][1], r"\1" + _MASK + "@", 0)

_PEM_BEGIN = re.compile(r"-----BEGIN[ \t][A-Z0-9 \t]{1,40}-----")
_PEM_END = re.compile(r"-----END[ \t][A-Z0-9 \t]{1,40}-----")
_PKI_CHAIN = re.compile(r"^[ \t]*crypto[ \t]+pki[ \t]+certificate[ \t]+chain[ \t]", _I)
_KEYSTRING_ONLY = re.compile(r"^[ \t]*key-string[ \t]*$", _I)
_CERT_HDR = re.compile(r"^([ \t]*certificate[ \t]+(?:(?:ca|self-signed)[ \t]+)?)\S+[ \t]*$", _I)


_PROMPT = re.compile(r"^([^\s#>()]{1,64}(?:\([^)\r\n]{0,40}\))?[#>][ \t]*)")


_SEGMENT_SPLIT = re.compile(r"([:;][ \t]+)")


def _mask_segment(seg: str) -> str:
    prompt = _PROMPT.match(seg)  # device output echoes commands after a CLI prompt: host(config)# cmd
    if prompt:
        return prompt.group(1) + _mask_segment(seg[prompt.end():])
    for gate, pattern, repl, count in _MASK_RULES:
        if gate is not None and not gate.search(seg):
            continue
        seg = pattern.sub(repl, seg, count=count)
    return seg


def _mask_line(line: str) -> str:
    if len(line) > _MAX_LINE:
        return _MASK
    # Audit summaries embed commands after "...: " / "...; ": treat each segment as its own command line.
    return "".join(_mask_segment(part) if i % 2 == 0 else part for i, part in enumerate(_SEGMENT_SPLIT.split(line)))


def mask_cisco_config(config_text: str) -> str:
    """Mask passwords, enable secrets, SNMP/NTP/OSPF keys, AAA keys, URL credentials,
    PEM blocks and PKI certificate/key bodies in Cisco configs."""
    out: list[str] = []
    in_pem = False
    in_pki = False       # inside `crypto pki certificate chain`
    in_hexbody = False   # inside multi-line `key-string` body
    for line in config_text.splitlines():
        if in_pem:
            if _PEM_END.search(line) and len(line) <= _MAX_LINE:
                m = _PEM_END.search(line)
                out.append(m.group(0))
                in_pem = False
            continue
        m = _PEM_BEGIN.search(line) if len(line) <= _MAX_LINE else None
        if m is None and len(line) > _MAX_LINE and "-----BEGIN" in line:
            in_pem = True
            out.append(_MASK)
            continue
        if m:
            out.append(m.group(0))
            out.append(_MASK)
            tail = line[m.end():]
            em = _PEM_END.search(tail)
            if em:
                out.append(em.group(0))
            else:
                in_pem = True
            continue
        if in_pki or in_hexbody:
            stripped = line.strip().lower()
            if stripped == "quit":
                out.append(line)
                in_hexbody = False
                continue
            if line[:1] not in (" ", "\t") and stripped:
                in_pki = False
                in_hexbody = False
            elif in_hexbody:
                out.append(_MASK)
                continue
            else:
                hm = _CERT_HDR.match(line)
                out.append(hm.group(1) + _MASK if hm else (line[: len(line) - len(line.lstrip())] + _MASK if stripped else line))
                continue
        if _PKI_CHAIN.match(line):
            in_pki = True
            out.append(line)
            continue
        if _KEYSTRING_ONLY.match(line):
            in_hexbody = True
            out.append(line)
            continue
        out.append(_mask_line(line))
    return "\n".join(out)
