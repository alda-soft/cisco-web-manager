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
# Config masking. Rules are anchored to a keyword and mask the value (or everything after
# it up to the end of the line). Patterns use [ \t] (not \s) and have no nested unbounded
# quantifiers, so they stay linear on hostile device output. A leading diff marker
# (+ - < > !) and no|default|do are stripped before matching and put back afterwards;
# keywords match by IOS-style unambiguous prefix (`ena sec`, `usern`, `snmp-server comm`).
# ---------------------------------------------------------------------------
_MASK = "********"
_MAX_LINE = 4096
_MAX_SEGMENTS = 16   # a line with more ": " / "; " segments than this is masked wholesale
_SEGMENT_BUDGET = 20000  # segment evaluations per mask_cisco_config call; beyond it split lines are masked wholesale
_T = r"(?:[0-9][ \t]+(?=\S))?"  # optional single-digit encryption type (kept visible)
_TAIL = r"\S[^\r\n]*"
_I = re.IGNORECASE


def _ab(word: str, minlen: int) -> str:
    """Regex for `word` or any prefix of it at least `minlen` long (ena, enab, enabl, enable)."""
    rest = word[minlen:]
    return word[:minlen] + "".join("(?:" + c for c in rest) + ")?" * len(rest)


_ENABLE, _SECRET, _PASSWORD = _ab("enable", 3), _ab("secret", 3), _ab("password", 3)
_SNMP, _COMM, _USERNAME, _NEIGHBOR = _ab("snmp-server", 6), _ab("community", 4), _ab("username", 5), _ab("neighbor", 3)


def _rule(needle: str | tuple[str, ...], pattern: str, gate: str | None = None, count: int = 1,
          repl: str | None = None, bare: bool = False):
    """(needles, gate, pattern, replacement, count, bare). A rule is only tried when one of its lower-case
    `needle` substrings occurs in the line (cheap `in` test before any regex). `bare` rules start with a lone keyword
    (`password X`, `key X`, `secret X`) and only apply at the start of a line, never to a
    ": "/"; " segment, where the same words are ordinary prose."""
    return (((needle,) if isinstance(needle, str) else needle), re.compile(gate, _I) if gate else None, re.compile(pattern, _I), repl or r"\1" + _MASK, count, bare)


_MASK_RULES = [
    # enable secret|password [level N] [type] X / enable algorithm-type … secret X
    _rule("ena", r"^([ \t]*" + _ENABLE + r"[ \t]+(?:(?:" + _SECRET + "|" + _PASSWORD + r")[ \t]+(?:level[ \t]+\d+[ \t]+)?"
          r"|algorithm-type[ \t]+\S+[ \t]+" + _SECRET + r"[ \t]+)" + _T + r")" + _TAIL),
    # username … secret|password [type] X… (also `ap mgmtuser username …`); the tail covers a second secret
    _rule("usern", r"((?<!\S)(?:" + _SECRET + "|" + _PASSWORD + r")[ \t]+" + _T + r")" + _TAIL,
          gate=r"(?<!\S)" + _USERNAME + r"[ \t]"),
    # snmp-server community X [RO|RW] [acl]: only the community is hidden, access mode and ACL stay
    _rule("snmp-s", r"^([ \t]*" + _SNMP + r"[ \t]+" + _COMM + r"[ \t]+" + _T + r")\S+"),
    _rule("snmp-s", r"^([ \t]*" + _SNMP + r"[ \t]+host[ \t]+\S+[ \t]+(?:vrf[ \t]+\S+[ \t]+)?(?:(?:traps?|informs?)[ \t]+)?"
          r"(?:version[ \t]+\S+[ \t]+(?:(?:auth|noauth|priv)[ \t]+)?)?(?:(?:traps?|informs?)[ \t]+)?)" + _TAIL),
    _rule("snmp-s", r"(\bauth(?:entication)?[ \t]+\S+[ \t]+)" + _TAIL, gate=r"^[ \t]*" + _SNMP + r"[ \t]+user[ \t]"),
    _rule("snmp", r"^([ \t]*snmp[ \t]+mib[ \t]+community-map[ \t]+)" + _TAIL),
    _rule("ntp", r"^([ \t]*ntp[ \t]+authentication-key[ \t]+\d+[ \t]+\S+[ \t]+" + _T + r")" + _TAIL),
    _rule("message-digest-key", r"(\bmessage-digest-key[ \t]+\d+[ \t]+\S+[ \t]+" + _T + r")" + _TAIL),
    _rule("authentication-key", r"(\bauthentication-key[ \t]+" + _T + r")" + _TAIL),
    _rule(("isis", "domain-pass", "area-pass"), r"(\b(?:isis[ \t]+password|domain-password|area-password)[ \t]+" + _T + r")" + _TAIL),
    _rule("key-string", r"(\bkey-string[ \t]+(?:text[ \t]+)?" + _T + r")" + _TAIL),
    _rule(("standby", "vrrp", "glbp"), r"^([ \t]*(?:standby|vrrp|glbp)[ \t]+(?:\S+[ \t]+)?authentication[ \t]+(?:(?:text|md5)[ \t]+)?"
          r"(?:key-string[ \t]+)?" + _T + r")" + _TAIL),
    _rule("authentication", r"^([ \t]*authentication[ \t]+(?:text|md5)[ \t]+(?:key-string[ \t]+)?" + _T + r")" + _TAIL),
    _rule("wpa-psk", r"(\bwpa-psk[ \t]+(?:(?:ascii|hex)[ \t]+)?" + _T + r")" + _TAIL),
    _rule("set-key", r"(\bset-key[ \t]+(?:(?:ascii|hex)[ \t]+)?" + _T + r")" + _TAIL),
    _rule("pre-shared-key", r"(\bpre-shared-key[ \t]+(?:(?:local|remote)[ \t]+)?(?:(?:ascii|hex)[ \t]+)?" + _T + r")" + _TAIL),
    _rule("encryption", r"(\bencryption[ \t]+key[ \t]+\d+[ \t]+size[ \t]+\S+[ \t]+)" + _TAIL),
    _rule("config-key", r"^([ \t]*key[ \t]+config-key[ \t]+\S+[ \t]+)" + _TAIL),
    _rule("nhrp", r"(\bnhrp[ \t]+authentication[ \t]+)" + _TAIL),
    _rule("spi", r"(\bipsec[ \t]+spi[ \t]+\d+[ \t]+\S+[ \t]+" + _T + r")" + _TAIL),
    _rule("secret", r"^([ \t]*(?:digest[ \t]+)?secret[ \t]+" + _T + r")" + _TAIL, bare=True),
    # tacacs / radius keys (`k`/`key`); sub-mode `key [type] X` excludes `key chain NAME` and bare key ids
    _rule(("tacacs", "radius"), r"((?<!\S)k(?:e(?:y)?)?[ \t]+" + _T + r")" + _TAIL, gate=r"^[ \t]*(?:ip[ \t]+)?(?:tacacs|radius)"),
    _rule("key", r"^([ \t]*key[ \t]+(?!chain\b|\d{1,3}[ \t]*$)" + _T + r")" + _TAIL, bare=True),
    _rule("server-key", r"(\bserver-key[ \t]+" + _T + r")" + _TAIL),
    _rule("nei", r"((?<!\S)" + _PASSWORD + r"[ \t]+" + _T + r")" + _TAIL, gate=r"^[ \t]*" + _NEIGHBOR + r"[ \t]"),
    _rule("vtp", r"^([ \t]*vtp[ \t]+" + _PASSWORD + r"[ \t]+)" + _TAIL),
    _rule("ppp", r"(\bpassword[ \t]+" + _T + r")" + _TAIL, gate=r"^[ \t]*ppp[ \t]+(?:chap|pap)[ \t]"),
    _rule("password", r"^([ \t]*password[ \t]+" + _T + r")" + _TAIL, bare=True),
    _rule("isakmp", r"^([ \t]*crypto[ \t]+isakmp[ \t]+key[ \t]+" + _T + r")" + _TAIL),
    _rule("tunnel", r"(\btunnel[ \t]+key[ \t]+)" + _TAIL),
    _rule("key-octet-string", r"(\bkey-octet-string[ \t]+" + _T + r")\S+"),
    _rule("hello-auth", r"(\bhello-authentication[ \t]+\S+[ \t]+" + _T + r")\S+"),
    _rule("session-key", r"(\bsession-key[ \t]+(?:inbound|outbound)[ \t]+(?:ah|esp)[ \t]+\d+[ \t]+)" + _TAIL),
    _rule("wep-key", r"(\bwep-key[ \t]+\d+[ \t]+" + _T + r")" + _TAIL),
    _rule("event", r"^([ \t]*event[ \t]+manager[ \t]+environment[ \t]+\S+[ \t]+)" + _TAIL),
]
# Fallback for command lines no specific rule knows: `password|secret|passphrase|idtoken|key` anywhere on
# the line, optional type digit, then the value to the end of the line. `key chain NAME`, `key <id>` and
# `crypto key generate|zeroize` are structure, not secrets.
_GENERIC = re.compile(
    r"((?<!\S)(?:password|secret|passphrase|idtoken|key(?![ \t]+(?:chain\b|generate\b|zeroize\b|pubkey-chain\b|\d{1,3}[ \t]*$)))"
    r"[ \t]+" + _T + r")" + _TAIL, _I)
_GENERIC_NEEDLES = ("password", "secret", "passphrase", "idtoken", "key")
_URL_CRED = re.compile(r"(\b[a-z][a-z0-9+.\-]{0,15}://[^\s:/@]+:)\S+@", _I)  # keeps the "@"
# show-output forms ("Community name: X", "VTP Password: X", 'Authentication text, string "X"')
_SHOW_RULES = [
    re.compile(r"^([ \t]*community[ \t]+name[ \t]*:[ \t]*)\S[^\r\n]*", _I),
    re.compile(r"^([ \t]*vtp[ \t]+password[ \t]*:[ \t]*)\S[^\r\n]*", _I),
    re.compile(r"(\bauthentication[ \t]+text,[ \t]*string[ \t]+)\S[^\r\n]*", _I),
]
# Cheap pre-filter: lines without any of these stems cannot be touched by any rule above.
_QUICK = ("ena", "sec", "pas", "key", "comm", "usern", "auth", "digest", "psk", "encrypt", "nhrp", "spi", "tunnel",
          "event", "idtoken", "snmp", "ntp", "vtp", "tacacs", "radius", "://")
_PREFIX = re.compile(r"[ \t]*(?:[+\-<>!]+[ \t]*)?(?:(?:no|default|do)[ \t]+)*", _I)  # indentation, diff marker, negation
# Free text: the rest of these lines is prose, never a secret.
_FREE_TOKENS = frozenset({"remark", "name", "banner"})
_FREE_SNMP = re.compile(r"snmp-server[ \t]+(?:contact|location)\b", _I)
# First tokens that start a real command; a ": "/"; " segment is only masked when it starts like one.
_CMD_FIRST = frozenset({
    "username", "snmp-server", "snmp", "ntp", "tacacs-server", "tacacs", "radius-server", "radius", "crypto", "ip", "ipv6",
    "cts", "license", "ap", "neighbor", "vtp", "mpls", "router", "line", "aaa", "server-private", "bind", "pac", "copy",
    "event", "tunnel", "ppp", "standby", "vrrp", "glbp", "authentication", "enable", "key", "password", "secret",
})
_BARE_FIRST = frozenset({"key", "password", "secret"})  # prose-prone: not command starts inside segments

# Forms that carry a command inside other text, or whose ": " would split the command apart; handled on the whole line.
_PKI_XFER = re.compile(r"^([ \t]*crypto[ \t]+pki[ \t]+(?:export|import)[ \t]+[^\r\n]*?[ \t]password[ \t]+" + _T + r")" + _TAIL, _I)
_EMBEDDED = re.compile(
    r"(\blogged[ \t]+command[ \t]*:[ \t]*)([^\r\n]*)|(\bCMD[ \t]*:[ \t]*')([^'\r\n]*)|(\bcli[ \t]+command[ \t]+[\"']?)([^\"'\r\n]*)", _I)
_LINENUM = re.compile(r"^([ \t]*\d+[ \t]*:[ \t]+)([^\r\n]*)")  # `show running-config linenum`
_TYPED = re.compile(r"^\S+[ \t]+[0-9][ \t]+\S")  # `password 7 X`: a stored secret, not prose
_MAX_DEPTH = 3
_BANNER_LINES = 12  # a banner body relaxes the bare-word rules for at most this many lines
_PEM_BEGIN = re.compile(r"-----BEGIN[ \t][A-Z0-9 \t]{1,40}-----")
_PEM_END = re.compile(r"-----END[ \t][A-Z0-9 \t]{1,40}-----")
_PKI_CHAIN = re.compile(r"^[ \t]*crypto[ \t]+pki[ \t]+certificate[ \t]+chain[ \t]", _I)
_KEYSTRING_ONLY = re.compile(r"^[ \t]*key-string[ \t]*$", _I)
_CERT_HDR = re.compile(r"^([ \t]*certificate[ \t]+(?:(?:ca|self-signed)[ \t]+)?)\S+[ \t]*$", _I)


_PROMPT = re.compile(r"^([^\s#>()]{1,64}(?:\([^)\r\n]{0,40}\))?[#>][ \t]*)")
_SEGMENT_SPLIT = re.compile(r"([:;][ \t]+)")
_BANNER = re.compile(r"^[ \t]*banner[ \t]+\S+[ \t]*(\^C|\S)?", _I)


def _lead(seg: str) -> tuple[str, str, str]:
    """Split a segment into (CLI prompt + indentation/diff marker/negation, command body, lower-cased first token)."""
    prompt = _PROMPT.match(seg)  # device output echoes commands after a CLI prompt: host(config)# cmd
    start = prompt.end() if prompt else 0
    end = start + _PREFIX.match(seg, start).end() - start
    body = seg[end:]
    return seg[:end], body, (body.split(None, 1)[0].lower() if body.strip() else "")


_FREE_INLINE = re.compile(r"^(?:neighbor\s+\S+|access-list\s+\S+|\d+)\s+(?:remark|desc\w*)\b", re.IGNORECASE)


def _is_free_text(tok: str, body: str) -> bool:
    if _FREE_INLINE.match(body):
        return True  # `neighbor X description ...`, `access-list N remark ...`, `10 remark ...`
    return tok in _FREE_TOKENS or (len(tok) >= 4 and "description".startswith(tok)) or bool(_FREE_SNMP.match(body))


def _starts_command(tok: str) -> bool:
    return (tok in _CMD_FIRST and tok not in _BARE_FIRST) or (len(tok) >= 3 and "enable".startswith(tok)) or (
        len(tok) >= 5 and "username".startswith(tok))


def _mask_segment(seg: str, first: bool = True, banner: bool = False) -> str:
    head, body, tok = _lead(seg)
    if not tok or _is_free_text(tok, body):
        return seg
    if not first and not _starts_command(tok):
        return seg  # a ": " segment that is not a command is prose ("Note: password reset")
    if banner and tok in _BARE_FIRST and seg[:1] not in (" ", "\t") and not _TYPED.match(body):
        return seg  # unindented prose inside a banner body ("password policy applies")
    low = body.lower()
    for needles, gate, pattern, repl, count, bare in _MASK_RULES:
        if bare and not first:
            continue
        if not any(n in low for n in needles):
            continue
        if gate is not None and not gate.search(body):
            continue
        out, n = pattern.subn(repl, body, count=count)
        if n:
            return head + out
    if not any(n in low for n in _GENERIC_NEEDLES):
        return seg
    return head + _GENERIC.sub(r"\1" + _MASK, body, count=1)


def _mask_line(line: str, banner: bool = False, budget: list[int] | None = None, depth: int = 0) -> str:
    if len(line) > _MAX_LINE:
        return _MASK
    ln = _LINENUM.match(line) if depth < _MAX_DEPTH else None
    if ln:
        return ln.group(1) + _mask_line(ln.group(2), banner, budget, depth + 1)  # bounded recursion (hostile `1 : 1 : …`)
    low = line.lower()
    if not any(n in low for n in _QUICK):
        return line
    if "pki" in low:
        line = _PKI_XFER.sub(r"\1" + _MASK, line, count=1)
    if "command" in low or "cmd" in low:
        em = _EMBEDDED.search(line)
        if em:
            if depth >= _MAX_DEPTH:
                return _MASK
            g = 1 if em.group(1) is not None else 3 if em.group(3) is not None else 5
            line = line[: em.start(g + 1)] + _mask_line(em.group(g + 1), False, budget, depth + 1) + line[em.end(g + 1):]
    if "://" in line:
        line = _URL_CRED.sub(r"\1" + _MASK + "@", line)
    if ":" in line or "string" in low:
        for rx in _SHOW_RULES:
            line = rx.sub(r"\1" + _MASK, line, count=1)
    parts = _SEGMENT_SPLIT.split(line)
    if len(parts) == 1:
        return _mask_segment(line, True, banner)
    if len(parts) > 2 * _MAX_SEGMENTS - 1:
        return _MASK  # hostile / unparseable: fail closed instead of spending time on it
    _, body, tok = _lead(parts[0])
    if _is_free_text(tok, body):
        return line
    if budget is not None:
        budget[0] -= len(parts) // 2 + 1
        if budget[0] < 0:
            return _MASK
    # Audit summaries embed commands after "...: " / "...; ": each segment that starts like a command is masked on its own.
    # After "; " the segment is a whole command (bare and generic rules apply); after ": " only if it starts like one.
    return "".join(
        _mask_segment(part, i == 0 or parts[i - 1][0] == ";", banner and i == 0)
        if i % 2 == 0 and any(n in part.lower() for n in _QUICK) else part
        for i, part in enumerate(parts)
    )


def mask_cisco_config(config_text: str) -> str:
    """Mask passwords, enable secrets, SNMP/NTP/OSPF keys, AAA keys, URL credentials,
    PEM blocks and PKI certificate/key bodies in Cisco configs."""
    out: list[str] = []
    in_pem = False
    in_pki = False       # inside `crypto pki certificate chain`
    in_hexbody = False   # inside multi-line `key-string` body
    budget = [_SEGMENT_BUDGET]
    banner_end = ""      # delimiter that closes the banner body we are in
    banner_left = 0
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
        if banner_end:
            banner_left -= 1
            tok = line.split(None, 1)[0].lower() if line.strip() else ""
            closes = banner_end in line
            prose = closes or not (banner_left <= 0 or line.startswith("!") or (line[:1] not in (" ", "\t") and _starts_command(tok)))
            if closes or not prose:
                banner_end = ""  # delimiter, bounded length, or the next config command ends the exemption
            out.append(_mask_line(line, prose, budget))
            continue
        bm = _BANNER.match(line) if len(line) <= _MAX_LINE else None
        if bm and bm.group(1) and bm.group(1) not in line[bm.end():]:
            banner_end, banner_left = bm.group(1), _BANNER_LINES  # multi-line banner: unindented prose lines are exempt
        out.append(_mask_line(line, False, budget))
    return "\n".join(out)
