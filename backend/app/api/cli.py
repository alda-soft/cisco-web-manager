from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.api.deps import get_client_ip, require_device_access, require_permission
from app.core.rbac import Permission, has_permission
from app.core.security import mask_cisco_config
from app.core.store import get_state_store
from app.database import get_db
from app.drivers.factory import get_driver_for_device
from app.models.device import Device
from app.models.user import User
from app.services.cli_policy import CLI_DIAGNOSTIC_PRESETS, evaluate_cli_command
from app.services.logging_service import log_audit, log_command
from app.services.port_service import take_pre_change_snapshot

router = APIRouter(
    prefix="/api/devices/{device_id}/cli",
    tags=["Safe CLI Console"],
    dependencies=[Depends(require_device_access)],
)


class CliExecuteRequest(BaseModel):
    command: str = Field(..., min_length=1, max_length=500)
    mode: str = Field(default="read", pattern="^(read|config)$")


class CliExecuteResponse(BaseModel):
    allowed: bool
    blocked_reason: str | None = None
    mode: str
    command: str
    output: str
    masked: bool = False
    duration_ms: int = 0


def _load_device(db: Session, device_id: int) -> Device:
    dev = db.scalar(
        select(Device).options(joinedload(Device.credential_profile)).where(Device.id == device_id)
    )
    if not dev:
        raise HTTPException(status_code=404, detail="Cihaz bulunamadı.")
    return dev


@router.get("/presets")
def get_cli_presets(
    device_id: int,
    current_user: User = Depends(require_permission(Permission.USE_CLI_READ)),
    db: Session = Depends(get_db),
):
    device = _load_device(db, device_id)
    return {
        "hostname": device.hostname,
        "can_config": has_permission(current_user.role, Permission.USE_CLI_CONFIG),
        "presets": CLI_DIAGNOSTIC_PRESETS,
    }


@router.post("/execute", response_model=CliExecuteResponse)
def execute_safe_cli(
    device_id: int,
    payload: CliExecuteRequest,
    request: Request,
    current_user: User = Depends(require_permission(Permission.USE_CLI_READ)),
    db: Session = Depends(get_db),
):
    device = _load_device(db, device_id)
    ip = get_client_ip(request)

    if payload.mode == "config" and not has_permission(current_user.role, Permission.USE_CLI_CONFIG):
        reason = "Config modu yalnızca Network Engineer (L3) ve Super Admin rollerine açıktır."
        log_audit(
            db,
            user_id=current_user.id,
            username=current_user.username,
            role=current_user.role,
            ip_address=ip,
            device_id=device.id,
            device_hostname=device.hostname,
            action="cli_config_denied",
            target=payload.command[:100],
            summary=reason,
            status="blocked",
        )
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=reason)

    can_unmask = has_permission(current_user.role, Permission.VIEW_UNMASKED_CONFIG)
    allowed, blocked_reason = evaluate_cli_command(payload.command, payload.mode, can_unmask)
    if not allowed:
        log_audit(
            db,
            user_id=current_user.id,
            username=current_user.username,
            role=current_user.role,
            ip_address=ip,
            device_id=device.id,
            device_hostname=device.hostname,
            action="cli_command_blocked",
            target=payload.command[:120],
            summary=blocked_reason or "Güvenlik politikası engeli.",
            status="blocked",
        )
        log_command(
            db,
            user_id=current_user.id,
            username=current_user.username,
            device_id=device.id,
            device_hostname=device.hostname,
            commands=payload.command,
            output=f"[BLOCKED] {blocked_reason}",
            success=False,
            duration_ms=0,
        )
        return CliExecuteResponse(
            allowed=False,
            blocked_reason=blocked_reason,
            mode=payload.mode,
            command=payload.command,
            output="",
        )

    driver = get_driver_for_device(device)
    if payload.mode == "read":
        res = driver.run_cli_show(payload.command)
        out_text = res.output if can_unmask else mask_cisco_config(res.output)
        log_command(
            db,
            user_id=current_user.id,
            username=current_user.username,
            device_id=device.id,
            device_hostname=device.hostname,
            commands=payload.command,
            output=out_text[:4000],
            success=res.success,
            duration_ms=res.duration_ms,
        )
        return CliExecuteResponse(
            allowed=True,
            mode="read",
            command=payload.command,
            output=out_text,
            masked=not can_unmask,
            duration_ms=res.duration_ms,
        )

    # Config mode (L3 / Super Admin)
    store = get_state_store()
    lock_key = f"device:{device.id}"
    if not store.acquire_lock(lock_key, ttl_seconds=120):
        raise HTTPException(status_code=409, detail="Cihazda başka bir işlem yürütülüyor.")

    try:
        lines = [ln.strip() for ln in payload.command.splitlines() if ln.strip()]
        take_pre_change_snapshot(
            db,
            device,
            username=current_user.username,
            user_id=current_user.id,
            role=current_user.role,
            client_ip=ip,
            note="CLI config modu öncesi otomatik snapshot",
        )
        res = driver.execute_config_commands(lines)
        log_command(
            db,
            user_id=current_user.id,
            username=current_user.username,
            device_id=device.id,
            device_hostname=device.hostname,
            commands=lines,
            output=res.output,
            success=res.success,
            duration_ms=res.duration_ms,
        )
        # Mask line by line BEFORE joining (any role): stored audit text must never hold a secret,
        # independent of how the masker treats a joined string.
        masked_lines = [mask_cisco_config(ln) for ln in lines]
        log_audit(
            db,
            user_id=current_user.id,
            username=current_user.username,
            role=current_user.role,
            ip_address=ip,
            device_id=device.id,
            device_hostname=device.hostname,
            action="cli_config_execute",
            target=masked_lines[0][:100],
            after_state={"commands": masked_lines},
            summary=f"Güvenli CLI (Config Modu): {'; '.join(masked_lines)[:250]}",
            status="success" if res.success else "failed",
        )
        return CliExecuteResponse(
            allowed=True,
            mode="config",
            command=payload.command,
            output=res.output,
            masked=False,
            duration_ms=res.duration_ms,
        )
    finally:
        store.release_lock(lock_key)
