import re

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import PlainTextResponse
from sqlalchemy import desc, select
from sqlalchemy.orm import Session, joinedload

from app.api.deps import get_client_ip, require_permission
from app.core.rbac import Permission, has_permission
from app.core.security import mask_cisco_config
from app.database import get_db
from app.models.backup import ConfigBackup
from app.models.device import Device
from app.models.user import User
from app.schemas.backup import (
    ConfigBackupDetailOut,
    ConfigBackupOut,
    ConfigDiffResponse,
    CreateBackupRequest,
)
from app.services.backup_service import (
    backup_all_online_devices,
    compute_backup_diff,
    create_device_backup,
    read_config_text,
)
from app.services.logging_service import log_audit
from app.services.scope_service import assert_device_access, get_allowed_device_ids

router = APIRouter(prefix="/api", tags=["Config Backups & Diff"])


def _load_device(db: Session, device_id: int) -> Device:
    dev = db.scalar(
        select(Device).options(joinedload(Device.credential_profile)).where(Device.id == device_id)
    )
    if not dev:
        raise HTTPException(status_code=404, detail="Cihaz bulunamadı.")
    return dev


@router.get("/devices/{device_id}/backups", response_model=list[ConfigBackupOut])
def list_device_backups(
    device_id: int,
    current_user: User = Depends(require_permission(Permission.VIEW_BACKUPS)),
    db: Session = Depends(get_db),
):
    assert_device_access(db, current_user, device_id)
    _load_device(db, device_id)
    rows = db.scalars(
        select(ConfigBackup)
        .where(ConfigBackup.device_id == device_id)
        .order_by(desc(ConfigBackup.created_at), desc(ConfigBackup.id))
        .limit(100)
    ).all()
    return rows


@router.post(
    "/devices/{device_id}/backups",
    response_model=ConfigBackupOut,
    status_code=status.HTTP_201_CREATED,
)
def trigger_device_backup(
    device_id: int,
    payload: CreateBackupRequest,
    request: Request,
    current_user: User = Depends(require_permission(Permission.MANAGE_BACKUPS)),
    db: Session = Depends(get_db),
):
    assert_device_access(db, current_user, device_id)
    device = _load_device(db, device_id)
    return create_device_backup(
        db,
        device,
        created_by=current_user.username,
        trigger_type="manual",
        note=payload.note,
        user_id=current_user.id,
        role=current_user.role,
        ip_address=get_client_ip(request),
    )


@router.get("/devices/{device_id}/backups/diff", response_model=ConfigDiffResponse)
def diff_device_backups(
    device_id: int,
    left_id: int = Query(..., description="Eski yedek ID"),
    right_id: int = Query(..., description="Yeni yedek ID"),
    current_user: User = Depends(require_permission(Permission.VIEW_BACKUPS)),
    db: Session = Depends(get_db),
):
    assert_device_access(db, current_user, device_id)
    left = db.get(ConfigBackup, left_id)
    right = db.get(ConfigBackup, right_id)
    if not left or not right or left.device_id != device_id or right.device_id != device_id:
        raise HTTPException(status_code=404, detail="Karşılaştırılacak yedekler bulunamadı.")

    can_unmask = has_permission(current_user.role, Permission.VIEW_UNMASKED_CONFIG)
    return compute_backup_diff(left, right, masked=not can_unmask)


@router.get("/backups/{backup_id}", response_model=ConfigBackupDetailOut)
def get_backup_detail(
    backup_id: int,
    current_user: User = Depends(require_permission(Permission.VIEW_BACKUPS)),
    db: Session = Depends(get_db),
):
    bk = db.get(ConfigBackup, backup_id)
    if not bk:
        raise HTTPException(status_code=404, detail="Yedek bulunamadı.")
    assert_device_access(db, current_user, bk.device_id)
    can_unmask = has_permission(current_user.role, Permission.VIEW_UNMASKED_CONFIG)
    raw_cfg = read_config_text(bk)
    cfg = raw_cfg if can_unmask else mask_cisco_config(raw_cfg)
    base = ConfigBackupOut.model_validate(bk).model_dump()
    return ConfigBackupDetailOut(**base, masked=not can_unmask, config_text=cfg)


@router.get("/backups/{backup_id}/download")
def download_backup_file(
    backup_id: int,
    current_user: User = Depends(require_permission(Permission.VIEW_BACKUPS)),
    db: Session = Depends(get_db),
):
    bk = db.get(ConfigBackup, backup_id)
    if not bk:
        raise HTTPException(status_code=404, detail="Yedek bulunamadı.")
    assert_device_access(db, current_user, bk.device_id)
    can_unmask = has_permission(current_user.role, Permission.VIEW_UNMASKED_CONFIG)
    raw_cfg = read_config_text(bk)
    cfg = raw_cfg if can_unmask else mask_cisco_config(raw_cfg)
    ts = bk.created_at.strftime("%Y%m%d_%H%M%S")
    safe_host = re.sub(r"[^A-Za-z0-9._-]", "_", bk.device_hostname or "device")[:80]
    filename = f"{safe_host}_{ts}.cfg"
    return PlainTextResponse(
        content=cfg,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.delete("/backups/{backup_id}")
def delete_backup(
    backup_id: int,
    request: Request,
    current_user: User = Depends(require_permission(Permission.MANAGE_BACKUPS)),
    db: Session = Depends(get_db),
):
    bk = db.get(ConfigBackup, backup_id)
    if not bk:
        raise HTTPException(status_code=404, detail="Yedek bulunamadı.")
    assert_device_access(db, current_user, bk.device_id)
    hostname = bk.device_hostname
    db.delete(bk)
    db.commit()
    log_audit(
        db,
        user_id=current_user.id,
        username=current_user.username,
        role=current_user.role,
        ip_address=get_client_ip(request),
        device_hostname=hostname,
        action="config_backup_delete",
        target=f"backup#{backup_id}",
        summary=f"Konfigürasyon yedeği silindi (backup#{backup_id}).",
    )
    return {"message": "Yedek silindi."}


@router.post("/backups/run-all")
def run_all_backups(
    request: Request,
    current_user: User = Depends(require_permission(Permission.MANAGE_BACKUPS)),
    db: Session = Depends(get_db),
):
    stats = backup_all_online_devices(
        db,
        created_by=current_user.username,
        trigger_type="manual",
        user_id=current_user.id,
        role=current_user.role,
        ip_address=get_client_ip(request),
        allowed_ids=get_allowed_device_ids(db, current_user),
    )
    return {
        **stats,
        "message": f"{stats['succeeded']}/{stats['total']} cihaz başarıyla yedeklendi ({stats['changed']} değişiklik).",
    }
