import re

from fastapi import HTTPException, status
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.core.rbac import Role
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
