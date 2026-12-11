import re

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.api.deps import get_client_ip, require_device_access, require_permission
from app.core.rbac import Permission
from app.core.store import get_state_store
from app.database import get_db
from app.drivers.factory import get_driver_for_device
from app.models.device import Device
from app.models.user import User
from app.services.backup_service import create_device_backup
from app.services.logging_service import log_audit, log_command
from app.services.port_service import invalidate_device_ports_cache
from app.services.settings_service import get_backup_settings, get_security_settings

router = APIRouter(
    prefix="/api/devices/{device_id}/vlans",
    tags=["VLAN Management (L3)"],
    dependencies=[Depends(require_device_access)],
)

_RESERVED_VLANS = {1, 1002, 1003, 1004, 1005}
_VLAN_NAME_RE = re.compile(r"^[A-Za-z0-9_\-\.]+$")


class VlanCreateRequest(BaseModel):
    vlan_id: int = Field(..., ge=2, le=4094)
    name: str = Field(..., min_length=1, max_length=32)
    save_config: bool | None = None


class VlanDryRunResponse(BaseModel):
    allowed: bool
    blocked_reason: str | None = None
    commands: list[str]
    summary: str


def _load_device(db: Session, device_id: int) -> Device:
    dev = db.scalar(
        select(Device).options(joinedload(Device.credential_profile)).where(Device.id == device_id)
    )
    if not dev:
        raise HTTPException(status_code=404, detail="Cihaz bulunamadı.")
    return dev


def _validate_vlan_name(name: str) -> str:
    clean = name.strip().replace(" ", "_")
    if not _VLAN_NAME_RE.match(clean):
        raise HTTPException(
            status_code=400,
            detail="VLAN adı yalnızca harf, rakam, tire (-), nokta (.) veya alt çizgi (_) içerebilir.",
        )
    return clean


@router.post("/dry-run", response_model=VlanDryRunResponse)
def dry_run_create_vlan(
    device_id: int,
    payload: VlanCreateRequest,
    _: User = Depends(require_permission(Permission.MANAGE_VLANS)),
    db: Session = Depends(get_db),
):
    _load_device(db, device_id)
    if payload.vlan_id in _RESERVED_VLANS:
        return VlanDryRunResponse(
            allowed=False,
            blocked_reason=f"VLAN {payload.vlan_id} Cisco sistem VLAN'ıdır ve değiştirilemez.",
            commands=[],
            summary="Sistem VLAN engeli",
        )
    clean_name = _validate_vlan_name(payload.name)
    sec_cfg = get_security_settings(db)
    will_save = sec_cfg.auto_write_memory if payload.save_config is None else payload.save_config
    cmds = [f"vlan {payload.vlan_id}", f"name {clean_name}", "exit", "end"]
    if will_save:
        cmds.append("write memory")
    return VlanDryRunResponse(
        allowed=True,
        commands=cmds,
        summary=f"VLAN {payload.vlan_id} ({clean_name}) oluşturulacak / güncellenecek.",
    )


@router.post("", status_code=status.HTTP_201_CREATED)
def create_or_update_vlan(
    device_id: int,
    payload: VlanCreateRequest,
    request: Request,
    current_user: User = Depends(require_permission(Permission.MANAGE_VLANS)),
    db: Session = Depends(get_db),
):
    device = _load_device(db, device_id)
    if payload.vlan_id in _RESERVED_VLANS:
        raise HTTPException(status_code=400, detail=f"VLAN {payload.vlan_id} Cisco sistem VLAN'ıdır.")
    clean_name = _validate_vlan_name(payload.name)

    store = get_state_store()
    lock_key = f"device:{device.id}"
    if not store.acquire_lock(lock_key, ttl_seconds=30):
        raise HTTPException(status_code=409, detail="Cihazda başka bir işlem devam ediyor.")

    try:
        # Optional pre-change config snapshot
        if get_backup_settings(db).pre_change_snapshot:
            try:
                create_device_backup(
                    db,
                    device,
                    created_by=current_user.username,
                    trigger_type="pre_change",
                    note=f"VLAN {payload.vlan_id} değişikliği öncesi otomatik yedek",
                    user_id=current_user.id,
                    role=current_user.role,
                    ip_address=get_client_ip(request),
                )
            except Exception:
                pass

        driver = get_driver_for_device(device)
        res = driver.create_vlan(payload.vlan_id, clean_name)
        invalidate_device_ports_cache(device.id)

        sec_cfg = get_security_settings(db)
        will_save = sec_cfg.auto_write_memory if payload.save_config is None else payload.save_config
        output = res.output
        cmds = list(res.commands)
        if res.success and will_save:
            save_res = driver.save_config()
            cmds.append("write memory")
            output = f"{output}\n\n{save_res.output}"

        log_command(
            db,
            user_id=current_user.id,
            username=current_user.username,
            device_id=device.id,
            device_hostname=device.hostname,
            commands=cmds,
            output=output,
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
            action="vlan_upsert",
            target=f"VLAN {payload.vlan_id}",
            after_state={"vlan_id": payload.vlan_id, "name": clean_name},
            summary=f"VLAN {payload.vlan_id} ({clean_name}) oluşturuldu/güncellendi.",
            status="success" if res.success else "failed",
        )
        return {"success": res.success, "message": f"VLAN {payload.vlan_id} ({clean_name}) uygulandı.", "output": output}
    finally:
        store.release_lock(lock_key)


@router.delete("/{vlan_id}")
def delete_vlan(
    device_id: int,
    vlan_id: int,
    request: Request,
    current_user: User = Depends(require_permission(Permission.MANAGE_VLANS)),
    db: Session = Depends(get_db),
):
    device = _load_device(db, device_id)
    if vlan_id in _RESERVED_VLANS:
        raise HTTPException(status_code=400, detail=f"VLAN {vlan_id} sistem VLAN'ıdır ve silinemez.")

    driver = get_driver_for_device(device)
    ports = driver.get_ports()
    assigned = [p.short_name for p in ports if p.vlan == str(vlan_id)]
    if assigned:
        raise HTTPException(
            status_code=409,
            detail=f"VLAN {vlan_id} şu an {len(assigned)} portta kullanılıyor ({', '.join(assigned[:5])}). Önce portları başka VLAN'a taşıyın.",
        )

    store = get_state_store()
    lock_key = f"device:{device.id}"
    if not store.acquire_lock(lock_key, ttl_seconds=30):
        raise HTTPException(status_code=409, detail="Cihazda başka bir işlem devam ediyor.")

    try:
        if get_backup_settings(db).pre_change_snapshot:
            try:
                create_device_backup(
                    db,
                    device,
                    created_by=current_user.username,
                    trigger_type="pre_change",
                    note=f"VLAN {vlan_id} silme öncesi otomatik yedek",
                    user_id=current_user.id,
                    role=current_user.role,
                    ip_address=get_client_ip(request),
                )
            except Exception:
                pass

        res = driver.delete_vlan(vlan_id)
        invalidate_device_ports_cache(device.id)
        cmds = list(res.commands)
        output = res.output
        if res.success and get_security_settings(db).auto_write_memory:
            save_res = driver.save_config()
            cmds.append("write memory")
            output = f"{output}\n\n{save_res.output}"

        log_command(
            db,
            user_id=current_user.id,
            username=current_user.username,
            device_id=device.id,
            device_hostname=device.hostname,
            commands=cmds,
            output=output,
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
            action="vlan_delete",
            target=f"VLAN {vlan_id}",
            before_state={"vlan_id": vlan_id},
            summary=f"VLAN {vlan_id} cihazdan silindi.",
            status="success" if res.success else "failed",
        )
        return {"success": res.success, "message": f"VLAN {vlan_id} silindi.", "output": output}
    finally:
        store.release_lock(lock_key)
