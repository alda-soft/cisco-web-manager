from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.api.deps import get_client_ip, require_device_access, require_permission
from app.core.rbac import Permission
from app.database import get_db
from app.drivers.factory import get_driver_for_device
from app.models.device import Device, ProtectedPort
from app.models.user import User
from app.schemas.port import (
    DevicePortsResponse,
    DryRunResponse,
    PortActionResult,
    PortChangeRequest,
    ProtectedPortToggleRequest,
)
from app.services.logging_service import log_audit, log_command
from app.services.port_service import (
    apply_port_change,
    device_write_lock,
    get_device_ports_and_vlans,
    invalidate_device_ports_cache,
    preview_port_change,
    reset_port_poe,
)

router = APIRouter(
    prefix="/api/devices/{device_id}",
    tags=["Ports & Switch Operations"],
    dependencies=[Depends(require_device_access)],
)


def _load_device(db: Session, device_id: int) -> Device:
    device = db.scalar(
        select(Device)
        .options(joinedload(Device.credential_profile), joinedload(Device.protected_ports))
        .where(Device.id == device_id)
    )
    if not device:
        raise HTTPException(status_code=404, detail="Cihaz bulunamadı.")
    return device


@router.get("/ports", response_model=DevicePortsResponse)
def list_device_ports(
    device_id: int,
    refresh: bool = Query(default=False, description="Önbelleği atlayıp cihazdan canlı oku"),
    _: User = Depends(require_permission(Permission.VIEW_PORTS)),
    db: Session = Depends(get_db),
):
    device = _load_device(db, device_id)
    return get_device_ports_and_vlans(db, device, force_refresh=refresh)


@router.post("/ports/{port_name:path}/dry-run", response_model=DryRunResponse)
def dry_run_port(
    device_id: int,
    port_name: str,
    payload: PortChangeRequest,
    current_user: User = Depends(require_permission(Permission.VIEW_PORTS)),
    db: Session = Depends(get_db),
):
    device = _load_device(db, device_id)
    return preview_port_change(db, device, port_name, payload, current_user)


@router.patch("/ports/{port_name:path}", response_model=PortActionResult)
def update_port(
    device_id: int,
    port_name: str,
    payload: PortChangeRequest,
    request: Request,
    current_user: User = Depends(require_permission(Permission.EDIT_ACCESS_PORTS)),
    db: Session = Depends(get_db),
):
    device = _load_device(db, device_id)
    return apply_port_change(db, device, port_name, payload, current_user, get_client_ip(request))


@router.post("/ports/{port_name:path}/poe-reset", response_model=PortActionResult)
def poe_reset(
    device_id: int,
    port_name: str,
    request: Request,
    current_user: User = Depends(require_permission(Permission.RESET_POE)),
    db: Session = Depends(get_db),
):
    device = _load_device(db, device_id)
    return reset_port_poe(db, device, port_name, current_user, get_client_ip(request))


@router.put("/ports/{port_name:path}/protect")
def toggle_protected_port(
    device_id: int,
    port_name: str,
    payload: ProtectedPortToggleRequest,
    request: Request,
    current_user: User = Depends(require_permission(Permission.MANAGE_PROTECTED_PORTS)),
    db: Session = Depends(get_db),
):
    device = _load_device(db, device_id)
    # Resolve to the device's canonical port name (same lookup the PATCH route uses)
    ports = get_driver_for_device(device).get_ports()
    port = next((p for p in ports if p.name == port_name or p.short_name == port_name), None)
    if port is not None:
        names = {port.name, port.short_name, port_name}
        port_name = port.name
    elif payload.is_protected:
        raise HTTPException(status_code=404, detail=f"Port bulunamadı: {port_name}")
    else:
        names = {port_name}  # allow removing a stale entry whose port no longer exists
    rows = db.scalars(
        select(ProtectedPort).where(
            ProtectedPort.device_id == device.id,
            ProtectedPort.port_name.in_(names),
        )
    ).all()
    existing = next((r for r in rows if r.port_name == port_name), rows[0] if rows else None)
    if existing is not None and payload.is_protected and existing.port_name != port_name:
        existing.port_name = port_name  # migrate legacy non-canonical entry to the canonical name

    if payload.is_protected:
        if existing:
            existing.reason = payload.reason
        else:
            db.add(
                ProtectedPort(
                    device_id=device.id,
                    port_name=port_name,
                    reason=payload.reason,
                    created_by=current_user.username,
                )
            )
        summary = f"{port_name} Korumalı Port olarak işaretlendi ({payload.reason})."
    else:
        for r in rows:
            db.delete(r)
        summary = f"{port_name} Korumalı Port etiketi kaldırıldı."

    db.commit()
    invalidate_device_ports_cache(device.id)
    log_audit(
        db,
        user_id=current_user.id,
        username=current_user.username,
        role=current_user.role,
        ip_address=get_client_ip(request),
        device_id=device.id,
        device_hostname=device.hostname,
        action="protected_port_toggle",
        target=port_name,
        before_state={"protected": bool(existing)},
        after_state={"protected": payload.is_protected, "reason": payload.reason if payload.is_protected else ""},
        summary=summary,
    )
    return {"port_name": port_name, "is_protected": payload.is_protected, "message": summary}


@router.post("/save-config")
def save_device_config(
    device_id: int,
    request: Request,
    current_user: User = Depends(require_permission(Permission.SAVE_CONFIG)),
    db: Session = Depends(get_db),
):
    device = _load_device(db, device_id)
    driver = get_driver_for_device(device)
    with device_write_lock(device):
        res = driver.save_config()

    if res.success:
        device.last_backup_at = datetime.now(timezone.utc)
        db.commit()

    log_command(
        db,
        user_id=current_user.id,
        username=current_user.username,
        device_id=device.id,
        device_hostname=device.hostname,
        commands=res.commands,
        output=res.output,
        success=res.success,
        duration_ms=res.duration_ms,
    )
    log_audit(
        db,
        user_id=current_user.id,
        username=current_user.username,
        role=current_user.role,
        ip_address=get_client_ip(request),
        device_id=device.id,
        device_hostname=device.hostname,
        action="write_memory",
        target=device.hostname,
        summary="Çalışan konfigürasyon kalıcı belleğe kaydedildi (write memory).",
        status="success" if res.success else "failed",
    )
    return {"success": res.success, "output": res.output, "message": "Konfigürasyon kaydedildi (write memory)."}
