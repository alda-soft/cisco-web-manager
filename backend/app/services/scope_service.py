import re
from contextlib import contextmanager

from fastapi import HTTPException, status
from sqlalchemy import and_, delete, false, or_, select
from sqlalchemy.orm import Session

from app.core.rbac import Permission, Role, has_permission
from app.core.store import get_state_store
from app.models.device import Device
from app.models.user import User, UserDeviceAccess, UserDeviceScope

# Matches Omurga / Core / Backbone (-BB / _BB) / Spine / Nexus / Distribution switches
_CORE_BB_RE = re.compile(
    r"(?:^|[\s_\-,/])(?:core|omurga|backbone|bb|spine|nexus|dist)(?:$|[\s_\-,/])|(?:core|omurga|backbone|spine|nexus)",
    re.IGNORECASE,
)


def is_core_or_backbone_device(device: Device) -> bool:
    """Identify Omurga / Core / Backbone (-BB) switches that Helpdesk operators must never access."""
    haystack = f"{device.hostname} {device.tags} {device.location} {device.model}"
    return bool(_CORE_BB_RE.search(haystack))


def get_user_device_scope(db: Session, user: User) -> tuple[bool, set[int]]:
    """Return (restricted, explicit_allowed_device_ids). Super Admins are always unrestricted."""
    if user.role == Role.SUPER_ADMIN.value:
        return False, set()

    scope = db.get(UserDeviceScope, user.id)
    if not scope or not scope.restricted:
        return False, set()

    rows = db.scalars(
        select(UserDeviceAccess.device_id).where(UserDeviceAccess.user_id == user.id)
    ).all()
    return True, set(rows)


def get_allowed_device_ids(db: Session, user: User) -> set[int] | None:
    """Return None if user can access all devices, or a set of authorized device IDs.

    Policy:
    - Super Admin: always unrestricted (None).
    - Helpdesk: NEVER allowed to access Omurga / Core / Backbone (-BB) switches; only edge/access switches.
      If user also has explicit device scope restriction, intersection of explicit IDs and edge switches is returned.
    - Other roles: None unless explicitly restricted.
    """
    if user.role == Role.SUPER_ADMIN.value:
        return None

    restricted, explicit_ids = get_user_device_scope(db, user)

    if user.role == Role.HELPDESK.value:
        all_devices = db.scalars(select(Device)).all()
        edge_ids = {d.id for d in all_devices if not is_core_or_backbone_device(d)}
        return (explicit_ids & edge_ids) if restricted else edge_ids

    return explicit_ids if restricted else None


def filter_visible_devices(db: Session, user: User, devices: list[Device]) -> list[Device]:
    """Filter a list of devices according to the user's allowed device scope and Helpdesk Core/BB exclusion."""
    allowed = get_allowed_device_ids(db, user)
    if allowed is None:
        return devices
    return [d for d in devices if d.id in allowed]


def log_scope_clause(db: Session, user: User, model):
    """SQL clause limiting log rows (AuditLog / CommandLog / AuthLog) to the caller's scope.

    Returns None when the caller is not device-restricted. Otherwise a row is visible when it
    references an allowed device, or when it has no device reference and belongs to the caller.
    Single shared helper for logs and dashboard so aggregates cannot drift apart.
    """
    allowed = get_allowed_device_ids(db, user)
    if allowed is None:
        return None
    own = model.username == user.username
    if hasattr(model, "user_id"):
        own = or_(own, model.user_id == user.id)
    if not hasattr(model, "device_id"):  # AuthLog: no device reference
        return own
    on_device = model.device_id.in_(allowed) if allowed else false()
    return or_(on_device, and_(model.device_id.is_(None), own))


def assert_device_access(db: Session, user: User, device_id: int) -> None:
    """Raise 403 Forbidden if user tries to access/modify an unauthorized or Helpdesk-blocked Core/BB device."""
    allowed = get_allowed_device_ids(db, user)
    if allowed is not None and device_id not in allowed:
        if user.role == Role.HELPDESK.value:
            dev = db.get(Device, device_id)
            if dev and is_core_or_backbone_device(dev):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Güvenlik politikası gereği Helpdesk kullanıcıları Omurga / Core / BB cihazlarına erişemez.",
                )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Bu cihaz üzerinde erişim veya işlem yetkiniz bulunmamaktadır (Cihaz Erişim Kapsamı).",
        )


def set_user_device_scope(
    db: Session,
    user: User,
    *,
    restricted: bool,
    device_ids: list[int],
) -> tuple[bool, list[int]]:
    """Persist per-user device scope safely (Super Admin always remains unrestricted; Helpdesk excludes Core/BB)."""
    if user.role == Role.SUPER_ADMIN.value:
        restricted = False
        valid_ids: list[int] = []
    else:
        unique_ids = sorted({int(did) for did in device_ids})
        if restricted and unique_ids:
            found = db.scalars(select(Device).where(Device.id.in_(unique_ids)).order_by(Device.id)).all()
            if user.role == Role.HELPDESK.value:
                valid_ids = [d.id for d in found if not is_core_or_backbone_device(d)]
            else:
                valid_ids = [d.id for d in found]
        else:
            valid_ids = []

    scope = db.get(UserDeviceScope, user.id)
    if scope:
        scope.restricted = restricted
    else:
        db.add(UserDeviceScope(user_id=user.id, restricted=restricted))

    db.execute(delete(UserDeviceAccess).where(UserDeviceAccess.user_id == user.id))
    if restricted:
        for did in valid_ids:
            db.add(UserDeviceAccess(user_id=user.id, device_id=did))

    db.commit()
    return restricted, valid_ids


@contextmanager
def scan_guard(user: User, kind: str, refresh: bool, ttl_seconds: int = 180):
    """Guard fan-out scans (SSH to every device).

    `refresh=true` requires a role that can manage devices and takes a single-flight store lock
    `scan:<kind>`; when a scan is already running the cached result is served with a notice.
    Yields (effective_refresh, notice).
    """
    if not refresh:
        yield False, None
        return
    if not has_permission(user.role, Permission.MANAGE_DEVICES):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Canlı yenileme (refresh) yalnızca cihaz yönetimi yetkisi olan roller için kullanılabilir.",
        )
    store = get_state_store()
    lock_key = f"scan:{kind}"
    if not store.acquire_lock(lock_key, ttl_seconds):
        yield False, "Bu tarama zaten çalışıyor; önbellekteki son sonuç gösteriliyor."
        return
    try:
        yield True, None
    finally:
        store.release_lock(lock_key)
