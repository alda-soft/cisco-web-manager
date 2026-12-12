"""Pure-Python RFC 2865 + RFC 3579 (Message-Authenticator) RADIUS client with Access-Challenge 2FA support."""

from dataclasses import dataclass, field
import hashlib
import hmac
import re
import secrets
import socket
import struct
from typing import Any

from app.config import get_settings
from app.core.rbac import Role

# RADIUS Packet Codes (RFC 2865)
CODE_ACCESS_REQUEST = 1
CODE_ACCESS_ACCEPT = 2
CODE_ACCESS_REJECT = 3
CODE_ACCESS_CHALLENGE = 11

# RADIUS Standard Attribute Types
ATTR_USER_NAME = 1
ATTR_USER_PASSWORD = 2
ATTR_NAS_IP_ADDRESS = 4
ATTR_FILTER_ID = 11
ATTR_REPLY_MESSAGE = 18
ATTR_STATE = 24
ATTR_CLASS = 25
ATTR_VENDOR_SPECIFIC = 26
ATTR_NAS_IDENTIFIER = 32
ATTR_MESSAGE_AUTHENTICATOR = 80


@dataclass
class RadiusAuthResult:
    status: str  # "accept" | "challenge" | "reject" | "error"
    username: str = ""
    reply_message: str = ""
    state_hex: str = ""
    attributes: list[str] = field(default_factory=list)
    mapped_role: Role | None = None
    server_used: str = ""
    error: str | None = None


def _pack_attr(attr_type: int, value: bytes) -> bytes:
    if len(value) > 253:
        value = value[:253]
    return struct.pack("!BB", attr_type, len(value) + 2) + value


def _encode_pap_password(password: str, secret: bytes, authenticator: bytes) -> bytes:
    """Encode User-Password per RFC 2865 Section 5.2."""
    pw = password.encode("utf-8")
    if len(pw) == 0:
        pw = b"\x00" * 16
    elif len(pw) % 16 != 0:
        pw = pw + b"\x00" * (16 - (len(pw) % 16))
    if len(pw) > 128:
        pw = pw[:128]

    result = bytearray()
    prev = authenticator
    for offset in range(0, len(pw), 16):
        block = pw[offset : offset + 16]
        pad = hashlib.md5(secret + prev).digest()
        cipher = bytes(a ^ b for a, b in zip(block, pad))
        result.extend(cipher)
        prev = cipher
    return bytes(result)


def _build_access_request(
    *,
    packet_id: int,
    secret: bytes,
    username: str,
    password: str,
    nas_identifier: str = "cisco-web-manager",
    state_bytes: bytes | None = None,
) -> tuple[bytes, bytes]:
    """Build RFC 2865 Access-Request packet with Blast-RADIUS compliant Message-Authenticator at offset 20."""
    req_auth = secrets.token_bytes(16)
    attrs = bytearray()
    # Place Message-Authenticator FIRST (byte offset 20) for strict Blast-RADIUS compliance
    attrs.extend(_pack_attr(ATTR_MESSAGE_AUTHENTICATOR, b"\x00" * 16))
    attrs.extend(_pack_attr(ATTR_USER_NAME, username.encode("utf-8")))
    attrs.extend(_pack_attr(ATTR_USER_PASSWORD, _encode_pap_password(password, secret, req_auth)))
    if nas_identifier:
        attrs.extend(_pack_attr(ATTR_NAS_IDENTIFIER, nas_identifier.encode("utf-8")))
    if state_bytes:
        attrs.extend(_pack_attr(ATTR_STATE, state_bytes))

    total_len = 20 + len(attrs)
    header = struct.pack("!BBH16s", CODE_ACCESS_REQUEST, packet_id, total_len, req_auth)
    packet = bytearray(header + attrs)

    digest = hmac.new(secret, bytes(packet), hashlib.md5).digest()
    packet[22:38] = digest
    return bytes(packet), req_auth


def _extract_vsa_strings(vsa_bytes: bytes) -> list[str]:
    """Extract printable group/role strings from Vendor-Specific (Type 26) sub-attributes (Cisco, Fortinet, MS)."""
    out: list[str] = []
    if len(vsa_bytes) < 6:
        return out
    pos = 4  # skip 4-byte Vendor-Id
    while pos + 2 <= len(vsa_bytes):
        sub_len = vsa_bytes[pos + 1]
        if sub_len < 2 or pos + sub_len > len(vsa_bytes):
            break
        val = vsa_bytes[pos + 2 : pos + sub_len]
        try:
            text = val.decode("utf-8").strip()
            if text and all(32 <= ord(c) < 127 or c.isalpha() for c in text):
                out.append(text)
        except Exception:
            pass
        pos += sub_len
    return out


def _parse_response(
    raw: bytes,
    *,
    expected_id: int,
    req_auth: bytes,
    secret: bytes,
) -> tuple[int, str, str, list[str]]:
    """Validate RADIUS response authenticator and extract Reply-Message, State, and role attributes."""
    if len(raw) < 20:
        raise ValueError("Geçersiz RADIUS yanıt paketi (20 byte'tan kısa).")

    resp_code, resp_id, resp_len, resp_auth = struct.unpack("!BBH16s", raw[:20])
    if resp_id != expected_id:
        raise ValueError("RADIUS paket kimliği (Identifier) eşleşmedi.")
    if resp_len > len(raw) or resp_len < 20:
        raise ValueError("Bozuk RADIUS yanıt uzunluğu.")

    attrs_raw = raw[20:resp_len]
    expected_auth = hashlib.md5(
        struct.pack("!BBH", resp_code, resp_id, resp_len) + req_auth + attrs_raw + secret
    ).digest()
    if not hmac.compare_digest(resp_auth, expected_auth):
        raise ValueError("RADIUS yanıt imzası doğrulanamadı (Shared Secret hatalı olabilir).")

    reply_messages: list[str] = []
    state_hex = ""
    role_attrs: list[str] = []
    msg_auth_offset: int | None = None

    pos = 0
    while pos + 2 <= len(attrs_raw):
        atype, alen = struct.unpack("!BB", attrs_raw[pos : pos + 2])
        if alen < 2 or pos + alen > len(attrs_raw):
            break
        aval = attrs_raw[pos + 2 : pos + alen]
        if atype == ATTR_MESSAGE_AUTHENTICATOR and alen == 18:
            msg_auth_offset = pos + 2
        pos += alen

        if atype == ATTR_REPLY_MESSAGE:
            reply_messages.append(aval.decode("utf-8", errors="ignore").strip())
        elif atype == ATTR_STATE:
            state_hex = aval.hex()
        elif atype in (ATTR_FILTER_ID, ATTR_CLASS):
            decoded = aval.decode("utf-8", errors="ignore").strip()
            if decoded:
                role_attrs.append(decoded)
        elif atype == ATTR_VENDOR_SPECIFIC:
            role_attrs.extend(_extract_vsa_strings(aval))

    if msg_auth_offset is not None:
        # RFC 3579: HMAC-MD5 over the response with the Request Authenticator and a zeroed Message-Authenticator
        zeroed = attrs_raw[:msg_auth_offset] + b"\x00" * 16 + attrs_raw[msg_auth_offset + 16 :]
        expected_ma = hmac.new(
            secret,
            struct.pack("!BBH", resp_code, resp_id, resp_len) + req_auth + zeroed,
            hashlib.md5,
        ).digest()
        if not hmac.compare_digest(attrs_raw[msg_auth_offset : msg_auth_offset + 16], expected_ma):
            raise ValueError("RADIUS Message-Authenticator doğrulanamadı.")
    elif resp_code in (CODE_ACCESS_ACCEPT, CODE_ACCESS_CHALLENGE) and not get_settings().is_development:
        raise ValueError("RADIUS yanıtında Message-Authenticator yok (Blast-RADIUS koruması).")

    return resp_code, " ".join(m for m in reply_messages if m), state_hex, role_attrs


def map_radius_attributes_to_role(attributes: list[str], mapping: dict[str, str]) -> Role | None:
    """Resolve highest-privilege RBAC role from Filter-Id / Class / Vendor-Specific attributes."""
    priority = [Role.SUPER_ADMIN, Role.NETWORK_ENGINEER, Role.HELPDESK, Role.READ_ONLY]
    normalized_attrs = [a.strip().lower() for a in attributes if a.strip()]

    def _tokens(value: str) -> list[str]:
        return [t for t in re.split(r"[=,;:\s]+", value) if t]

    matched: set[Role] = set()
    for group_key, role_str in (mapping or {}).items():
        target = (group_key or "").strip().lower()
        target_tokens = _tokens(target)
        if not target_tokens:
            continue
        for attr in normalized_attrs:
            # Whole-token match only (exact value, or the group name as complete tokens inside CN=..., key=value lists)
            attr_tokens = _tokens(attr)
            n = len(target_tokens)
            if attr == target or any(
                attr_tokens[i : i + n] == target_tokens for i in range(len(attr_tokens) - n + 1)
            ):
                try:
                    matched.add(Role(role_str))
                except ValueError:
                    pass

    for r in priority:
        if r in matched:
            return r
    return None


def authenticate_radius_user(
    username: str,
    password: str,
    radius_config: dict[str, Any],
    *,
    state_hex: str | None = None,
) -> RadiusAuthResult:
    """Authenticate a user (or answer an Access-Challenge) against Primary/Secondary RADIUS servers."""
    if not radius_config.get("enabled"):
        return RadiusAuthResult(status="error", error="RADIUS entegrasyonu aktif değil.")

    primary_host = (radius_config.get("server_host") or "").strip()
    primary_port = int(radius_config.get("server_port") or 1812)
    secondary_host = (radius_config.get("secondary_host") or "").strip()
    secondary_port = int(radius_config.get("secondary_port") or 1812)
    secret_str = (radius_config.get("shared_secret") or "").strip()
    nas_id = (radius_config.get("nas_identifier") or "cisco-web-manager").strip()
    timeout_sec = max(2, min(30, int(radius_config.get("timeout_seconds") or 5)))

    if not primary_host or not secret_str:
        return RadiusAuthResult(status="error", error="RADIUS sunucu adresi veya Shared Secret yapılandırılmamış.")

    servers: list[tuple[str, int]] = [(primary_host, primary_port)]
    if secondary_host:
        servers.append((secondary_host, secondary_port))

    secret = secret_str.encode("utf-8")
    state_bytes = bytes.fromhex(state_hex) if state_hex else None
    clean_user = username.strip()

    last_err = "RADIUS sunucusuna erişilemedi."
    for host, port in servers:
        packet_id = secrets.randbelow(256)
        packet, req_auth = _build_access_request(
            packet_id=packet_id,
            secret=secret,
            username=clean_user,
            password=password,
            nas_identifier=nas_id,
            state_bytes=state_bytes,
        )
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout_sec)
        try:
            sock.sendto(packet, (host, port))
            raw_resp, _ = sock.recvfrom(4096)
            code, reply_msg, resp_state_hex, role_attrs = _parse_response(
                raw_resp,
                expected_id=packet_id,
                req_auth=req_auth,
                secret=secret,
            )
            server_label = f"{host}:{port}"
            if code == CODE_ACCESS_ACCEPT:
                mapped = map_radius_attributes_to_role(
                    role_attrs, radius_config.get("group_role_mapping") or {}
                )
                return RadiusAuthResult(
                    status="accept",
                    username=clean_user.split("\\")[-1].split("@")[0],
                    reply_message=reply_msg or "RADIUS kimlik doğrulaması başarılı.",
                    attributes=role_attrs,
                    mapped_role=mapped,
                    server_used=server_label,
                )
            if code == CODE_ACCESS_CHALLENGE:
                return RadiusAuthResult(
                    status="challenge",
                    username=clean_user.split("\\")[-1].split("@")[0],
                    reply_message=reply_msg or "RADIUS 2FA doğrulama (OTP / Token) kodunuzu giriniz.",
                    state_hex=resp_state_hex,
                    attributes=role_attrs,
                    server_used=server_label,
                )
            # Access-Reject (do not fail over on explicit reject)
            return RadiusAuthResult(
                status="reject",
                username=clean_user.split("\\")[-1].split("@")[0],
                reply_message=reply_msg,
                server_used=server_label,
                error=reply_msg or "RADIUS kimlik doğrulaması reddedildi (Access-Reject).",
            )
        except socket.timeout:
            last_err = f"RADIUS sunucusu yanıt vermedi ({host}:{port}, {timeout_sec} sn zaman aşımı)."
            continue
        except Exception as exc:
            last_err = f"RADIUS hatası ({host}:{port}): {exc}"
            continue
        finally:
            sock.close()

    return RadiusAuthResult(status="error", error=last_err)
