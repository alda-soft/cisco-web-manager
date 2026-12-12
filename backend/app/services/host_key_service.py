"""SSH host-key pinning (trust-on-first-use) for managed devices."""
import base64
import hashlib
import os
import threading
from collections.abc import Callable

import paramiko
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.models.host_key import SshHostKey

POLICY_TOFU = "tofu"
POLICY_STRICT = "strict"
POLICY_OFF = "off"

_table_lock = threading.Lock()
_table_ready: set[int] = set()


class HostKeyError(Exception):
    """Host key unknown (strict policy) or changed; the connection must not proceed."""


def get_policy() -> str:
    from app.config import get_settings

    value = (os.environ.get("SSH_HOST_KEY_POLICY") or get_settings().SSH_HOST_KEY_POLICY or POLICY_TOFU).strip().lower()
    return value if value in (POLICY_TOFU, POLICY_STRICT, POLICY_OFF) else POLICY_TOFU


def fingerprint_sha256(key: paramiko.PKey) -> str:
    digest = hashlib.sha256(key.asbytes()).digest()
    return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")


def _default_factory() -> Session:
    from app.database import SessionLocal

    return SessionLocal()


def _ensure_table(db: Session) -> None:
    bind = db.get_bind()
    with _table_lock:
        if id(bind) in _table_ready:
            return
        SshHostKey.__table__.create(bind=bind, checkfirst=True)
        _table_ready.add(id(bind))


def check_server_key(
    host: str,
    port: int,
    key: paramiko.PKey,
    *,
    session_factory: Callable[[], Session] | None = None,
) -> None:
    """Raise HostKeyError unless the presented key is acceptable under the current policy.

    Called with the key the authenticating transport actually negotiated (see PinningPolicy), so the
    pin cannot be bypassed by a man in the middle that treats separate connections differently.
    """
    policy = get_policy()
    if policy == POLICY_OFF:
        return
    fp = fingerprint_sha256(key)
    key_type = key.get_name()

    def _mismatch(row: SshHostKey) -> HostKeyError:
        return HostKeyError(
            f"SSH host key değişti ({host}:{port}). Kayıtlı: {row.key_type} {row.fingerprint_sha256}; "
            f"sunulan: {key_type} {fp}. Olası araya girme (MITM) veya cihaz değişimi; "
            "kimlik bilgileri gönderilmedi. Cihaz bilinçli olarak değiştirildiyse kayıtlı anahtarı sıfırlayın."
        )

    db = (session_factory or _default_factory)()
    try:
        _ensure_table(db)
        row = db.query(SshHostKey).filter(SshHostKey.host == host, SshHostKey.port == port).first()
        if row is None:
            if policy == POLICY_STRICT:
                raise HostKeyError(
                    f"SSH host key bilinmiyor ({host}:{port}, {key_type} {fp}); "
                    "SSH_HOST_KEY_POLICY=strict olduğu için bağlantı reddedildi."
                )
            try:
                db.add(SshHostKey(host=host, port=port, key_type=key_type, fingerprint_sha256=fp))
                db.commit()
                return
            except IntegrityError:
                # A parallel first connection stored the pin first: compare against it.
                db.rollback()
                row = db.query(SshHostKey).filter(SshHostKey.host == host, SshHostKey.port == port).first()
                if row is None:
                    raise
        if row.fingerprint_sha256 != fp or row.key_type != key_type:
            raise _mismatch(row)
    finally:
        db.close()


class PinningPolicy(paramiko.MissingHostKeyPolicy):
    """paramiko host-key policy that pins on the authenticating transport.

    paramiko calls it after key exchange and before authentication, and only for hosts missing from
    its (empty) host-key store, so the password is never sent to a key that failed the pin check.
    """

    def __init__(self, host: str, port: int, session_factory: Callable[[], Session] | None = None) -> None:
        self.host = host
        self.port = port
        self.session_factory = session_factory

    def missing_host_key(self, client, hostname, key) -> None:  # noqa: ANN001
        try:
            check_server_key(self.host, self.port, key, session_factory=self.session_factory)
        except Exception:
            client.close()
            raise


def forget_host_key(host: str, port: int, session_factory: Callable[[], Session] | None = None) -> bool:
    """Delete the pinned key (legitimate device replacement). Returns True if a key was removed."""
    db = (session_factory or _default_factory)()
    try:
        _ensure_table(db)
        deleted = db.query(SshHostKey).filter(SshHostKey.host == host, SshHostKey.port == port).delete()
        db.commit()
        return bool(deleted)
    finally:
        db.close()
