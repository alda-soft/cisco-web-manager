from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
import json
from typing import Any

import re

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import desc, func, select, update
from sqlalchemy.orm import Session

from app.api.bulk import _execute_on_single_device
from app.api.deps import get_client_ip, get_current_user
from app.core.rbac import Permission, Role, has_permission
from app.core.security import mask_cisco_config
from app.database import get_db
from app.drivers.factory import get_driver_for_device
from app.models.approval import ChangeRequest
from app.models.device import Device
from app.models.user import User
from app.services.cli_policy import evaluate_config_commands
from app.services.command_safety import MAX_COMMAND_LINE_LENGTH
from app.services.logging_service import log_audit
from app.services.port_service import _check_port_guard, _protected_map
from app.services.scope_service import assert_device_access, get_allowed_device_ids

router = APIRouter(prefix="/api/approvals", tags=["4-Eyes Change Approval"])

MAX_COMMANDS = 200
# `interface X`, also behind do/no/default prefixes (`default interface range ...`, `no interface X`)
_INTERFACE_RE = re.compile(
    r"^(?:(?:do|no|default|def|defa|defau|defaul)\s+)*int(?:e(?:r(?:f(?:a(?:c(?:e)?)?)?)?)?)?\s+(.+)$",
    re.IGNORECASE,
)


def _split_commands(raw: list[str]) -> list[str]:
    """Each element may itself hold several lines; split into single stripped lines."""
    lines: list[str] = []
    for item in raw:
        for ln in item.splitlines():
            if ln.strip():
                lines.append(ln.strip())
    return lines


def _validate_commands(lines: list[str]) -> None:
    if len(lines) > MAX_COMMANDS:
        raise HTTPException(status_code=400, detail=f"En fazla {MAX_COMMANDS} komut satırı girilebilir.")
    danger = evaluate_config_commands(lines)
    if danger:
        raise HTTPException(status_code=400, detail=danger)


def _helpdesk_port_guard(db: Session, role: str, device_ids: list[int], lines: list[str]) -> str | None:
    """For helpdesk-authored requests: any `interface X` line must name an existing, unprotected access port."""
    if role != Role.HELPDESK.value:
        return None
    iface_names: list[str] = []
    for ln in lines:
        m = _INTERFACE_RE.match(" ".join(ln.split()))
        if m:
            iface_names.append(m.group(1).strip())
    if not iface_names:
        return None
    guard_user = User(username="", role=role)  # transient object, only the role is read by the guard
    for did in device_ids:
        device = db.get(Device, did)
        if device is None:
            continue
        ports = get_driver_for_device(device).get_ports()
        prot_lookup = _protected_map(db, device.id)
        for name in iface_names:
            if name.lower().startswith("range"):
                return "Helpdesk talepleri 'interface range' içeremez."
            port = next(
                (p for p in ports if name.lower() in (p.name.lower(), p.short_name.lower())),
                None,
            )
            if port is None:
                return f"Helpdesk talebinde doğrulanamayan arayüz: '{name}' ({device.hostname})."
            prot = prot_lookup.get(port.name) or prot_lookup.get(port.short_name)
            reason = _check_port_guard(guard_user, port, prot)
            if reason:
                return f"{device.hostname}: {reason}"
    return None


def fail_stale_executing(db: Session, older_than_minutes: int = 30) -> int:
    """Mark requests stuck in `executing` (e.g. process died mid-run) as `failed`; returns the row count."""
    cutoff = datetime.now(timezone.utc) - timedelta(minutes=older_than_minutes)
    stale = list(
        db.scalars(
            select(ChangeRequest).where(
                ChangeRequest.status == "executing",
                ChangeRequest.reviewed_at.is_not(None),
                ChangeRequest.reviewed_at < cutoff,
            )
        ).all()
    )
    count = 0
    for req in stale:
        claim = db.execute(
            update(ChangeRequest)
            .where(ChangeRequest.id == req.id, ChangeRequest.status == "executing")
            .values(
                status="failed",
                executed_at=datetime.now(timezone.utc),
                execution_result_json=json.dumps(
                    {"succeeded": 0, "failed": 0, "skipped": 0, "items": [], "error": "Yürütme zaman aşımı: talep 'executing' durumunda takılı kaldı."},
                    ensure_ascii=False,
                ),
            )
            .execution_options(synchronize_session=False)
        )
        db.commit()
        if claim.rowcount != 1:
            continue
        count += 1
        log_audit(
            db,
            user_id=None,
            username="system",
            action="change_request_stale_failed",
            target=f"CHG#{req.id}",
            summary=f"CHG#{req.id} {older_than_minutes} dakikadan uzun süre 'executing' durumunda kaldı; 'failed' olarak işaretlendi.",
            status="failed",
        )
    return count


def _visible_to(viewer_allowed: set[int] | None, device_ids: list[int]) -> bool:
    return viewer_allowed is None or all(d in viewer_allowed for d in device_ids)


class ChangeRequestCreate(BaseModel):
    title: str = Field(min_length=3, max_length=200)
    change_type: str = Field(default="config_change")
    risk_level: str = Field(default="medium")
    device_ids: list[int] = Field(min_length=1, max_length=200)
    commands: list[str] = Field(min_length=1, max_length=MAX_COMMANDS)
    save_config: bool = True
    justification: str = Field(default="", max_length=1000)

    @field_validator("commands")
    @classmethod
    def _command_length(cls, v: list[str]) -> list[str]:
        for c in v:
            if len(c) > MAX_COMMAND_LINE_LENGTH:
                raise ValueError(f"Her komut en fazla {MAX_COMMAND_LINE_LENGTH} karakter olabilir.")
        return v


class ReviewAction(BaseModel):
    comment: str = Field(default="", max_length=500)


def _mask_for(user: User) -> bool:
    return not has_permission(user.role, Permission.VIEW_UNMASKED_CONFIG)


def _serialize_request(req: ChangeRequest, mask: bool = False) -> dict[str, Any]:
    try:
        device_ids = json.loads(req.target_device_ids_json or "[]")
    except Exception:
        device_ids = []
    try:
        targets = json.loads(req.target_devices_summary_json or "[]")
    except Exception:
        targets = []
    try:
        exec_res = json.loads(req.execution_result_json) if req.execution_result_json else None
    except Exception:
        exec_res = None

    commands_text = req.commands_text
    if mask:
        commands_text = mask_cisco_config(commands_text or "")
        if isinstance(exec_res, dict):
            exec_res = {
                **exec_res,
                "items": [
                    {**it, "output": mask_cisco_config(str(it.get("output", "")))} if isinstance(it, dict) else it
                    for it in exec_res.get("items", [])
                ],
            }

    return {
        "id": req.id,
        "title": req.title,
        "change_type": req.change_type,
        "risk_level": req.risk_level,
        "device_ids": device_ids,
        "targets": targets,
        "commands": [c for c in (commands_text or "").splitlines() if c.strip()],
        "commands_text": commands_text,
        "save_config": req.save_config,
        "justification": req.justification,
        "status": req.status,
        "requested_by_id": req.requested_by_id,
        "requested_by_username": req.requested_by_username,
        "requested_by_role": req.requested_by_role,
        "requested_at": req.requested_at.isoformat() if req.requested_at else None,
        "reviewed_by_id": req.reviewed_by_id,
        "reviewed_by_username": req.reviewed_by_username,
        "review_comment": req.review_comment,
        "reviewed_at": req.reviewed_at.isoformat() if req.reviewed_at else None,
        "execution_result": exec_res,
        "executed_at": req.executed_at.isoformat() if req.executed_at else None,
    }


@router.get("/pending-count")
def get_pending_count(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    stmt = select(func.count(ChangeRequest.id)).where(ChangeRequest.status == "pending")
    if current_user.role not in (Role.SUPER_ADMIN.value, Role.READ_ONLY.value):
        stmt = stmt.where(ChangeRequest.requested_by_id == current_user.id)
    count = int(db.scalar(stmt) or 0)
    return {"pending_count": count}


@router.get("")
def list_change_requests(
    status_filter: str = Query(default="all", alias="status"),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    stmt = select(ChangeRequest).order_by(desc(ChangeRequest.requested_at)).limit(100)
    if status_filter and status_filter != "all":
        stmt = stmt.where(ChangeRequest.status == status_filter)
    if current_user.role not in (Role.SUPER_ADMIN.value, Role.READ_ONLY.value):
        stmt = stmt.where(ChangeRequest.requested_by_id == current_user.id)

    rows = list(db.scalars(stmt).all())
    allowed = get_allowed_device_ids(db, current_user)
    if allowed is not None:
        visible = []
        for r in rows:
            try:
                ids = json.loads(r.target_device_ids_json or "[]")
            except Exception:
                ids = []
            if _visible_to(allowed, ids):
                visible.append(r)
        rows = visible
    mask = _mask_for(current_user)
    return {
        "items": [_serialize_request(r, mask) for r in rows],
        "summary": {
            "total": len(rows),
            "pending": sum(1 for r in rows if r.status == "pending"),
            "executed": sum(1 for r in rows if r.status == "executed"),
            "rejected": sum(1 for r in rows if r.status == "rejected"),
            "failed": sum(1 for r in rows if r.status == "failed"),
            "executing": sum(1 for r in rows if r.status == "executing"),
        },
    }


@router.post("", status_code=status.HTTP_201_CREATED)
def create_change_request(
    payload: ChangeRequestCreate,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if current_user.role == Role.READ_ONLY.value:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Salt okunur (Read-Only) kullanıcılar değişiklik talebi oluşturamaz.",
        )

    cleaned_cmds = _split_commands(payload.commands)
    if not cleaned_cmds:
        raise HTTPException(status_code=400, detail="En az bir CLI komutu gereklidir.")

    _validate_commands(cleaned_cmds)

    unique_ids = list(dict.fromkeys(payload.device_ids))
    for did in unique_ids:
        assert_device_access(db, current_user, did)

    devices = list(db.scalars(select(Device).where(Device.id.in_(unique_ids)).order_by(Device.hostname)).all())
    if not devices:
        raise HTTPException(status_code=404, detail="Hedef cihaz bulunamadı.")

    guard = _helpdesk_port_guard(db, current_user.role, [d.id for d in devices], cleaned_cmds)
    if guard:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=f"Korumalı Port engeli: {guard}")

    targets_summary = [{"id": d.id, "hostname": d.hostname, "ip_address": d.ip_address} for d in devices]

    risk = payload.risk_level if payload.risk_level in ("low", "medium", "high", "critical") else "medium"
    ctype = (
        payload.change_type
        if payload.change_type in ("bulk_cli", "compliance_remediation", "config_change", "port_change")
        else "config_change"
    )

    req = ChangeRequest(
        title=payload.title.strip(),
        change_type=ctype,
        risk_level=risk,
        target_device_ids_json=json.dumps([d.id for d in devices]),
        target_devices_summary_json=json.dumps(targets_summary, ensure_ascii=False),
        commands_text="\n".join(cleaned_cmds),
        save_config=payload.save_config,
        justification=payload.justification.strip(),
        status="pending",
        requested_by_id=current_user.id,
        requested_by_username=current_user.username,
        requested_by_role=current_user.role,
    )
    db.add(req)
    db.commit()
    db.refresh(req)

    log_audit(
        db,
        user_id=current_user.id,
        username=current_user.username,
        role=current_user.role,
        ip_address=get_client_ip(request),
        action="change_request_create",
        target=f"CHG#{req.id}",
        after_state={"title": req.title, "devices": [d.hostname for d in devices], "risk": risk},
        summary=f"4-Göz onay talebi oluşturuldu: CHG#{req.id} — {req.title} ({len(devices)} cihaz)",
        status="success",
    )
    return _serialize_request(req, _mask_for(current_user))


@router.post("/{request_id}/approve")
def approve_and_execute_change_request(
    request_id: int,
    payload: ReviewAction,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if current_user.role != Role.SUPER_ADMIN.value:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Değişiklik taleplerini yalnızca Super Admin onaylayabilir.",
        )

    req = db.get(ChangeRequest, request_id)
    if not req:
        raise HTTPException(status_code=404, detail="Değişiklik talebi bulunamadı.")
    if req.status != "pending":
        raise HTTPException(status_code=400, detail=f"Bu talep zaten işlenmiş (durum: {req.status}).")

    # Strict 4-Eyes Principle: requester cannot approve their own request!
    if req.requested_by_id is not None and req.requested_by_id == current_user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="4-Göz Kuralı (Four-Eyes): Kendi oluşturduğunuz değişiklik talebini onaylayamazsınız! Başka bir Super Admin onaylamalıdır.",
        )

    device_ids: list[int] = json.loads(req.target_device_ids_json or "[]")
    cmds = _split_commands([req.commands_text or ""])
    _validate_commands(cmds)

    # Re-check the REQUESTER's access to every target (scope may have changed since creation)
    requester = db.get(User, req.requested_by_id) if req.requested_by_id is not None else None
    if requester is None or not requester.is_active:
        raise HTTPException(status_code=400, detail="Talep sahibi bulunamadı veya pasif; talep uygulanamaz.")
    for did in device_ids:
        try:
            assert_device_access(db, requester, did)
        except HTTPException:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Talep sahibinin (@{requester.username}) cihaz #{did} üzerinde artık erişim yetkisi yok; talep uygulanamaz.",
            )
    guard = _helpdesk_port_guard(db, requester.role, device_ids, cmds)
    if guard:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=f"Korumalı Port engeli: {guard}")

    # Atomic claim: only one concurrent approver may move pending -> executing
    claim = db.execute(
        update(ChangeRequest)
        .where(ChangeRequest.id == request_id, ChangeRequest.status == "pending")
        .values(
            status="executing",
            reviewed_by_id=current_user.id,
            reviewed_by_username=current_user.username,
            reviewed_at=datetime.now(timezone.utc),
        )
        .execution_options(synchronize_session=False)
    )
    db.commit()
    if claim.rowcount != 1:
        raise HTTPException(status_code=409, detail="Bu talep başka bir işlem tarafından zaten işleniyor veya işlendi.")

    results: list[dict[str, Any]] = []
    try:
        db.refresh(req)
        client_ip = get_client_ip(request)
        if device_ids:
            with ThreadPoolExecutor(max_workers=min(5, len(device_ids))) as pool:
                futs = [
                    pool.submit(
                        _execute_on_single_device,
                        did,
                        cmds,
                        req.save_config,
                        f"{req.requested_by_username} (Onay: {current_user.username})",
                        current_user.id,
                        current_user.role,
                        client_ip,
                        f"[CHG#{req.id}] {req.title}",
                    )
                    for did in device_ids
                ]
                for f in as_completed(futs):
                    results.append(f.result())
        results.sort(key=lambda r: str(r.get("hostname", "")))
        succeeded = sum(1 for r in results if r["status"] == "success")
        failed = sum(1 for r in results if r["status"] == "failed")
        skipped = sum(1 for r in results if r["status"] == "skipped")

        now = datetime.now(timezone.utc)
        req.review_comment = payload.comment.strip() or "Onaylandı ve uygulandı."
        req.executed_at = now
        req.status = "executed" if (failed == 0 and succeeded > 0) else ("failed" if succeeded == 0 else "executed")
        req.execution_result_json = json.dumps(
            {
                "succeeded": succeeded,
                "failed": failed,
                "skipped": skipped,
                "items": results,
            },
            ensure_ascii=False,
        )
        db.commit()
        db.refresh(req)
    except Exception as exc:
        # Anything after the claim must not leave the request stuck in `executing`
        db.rollback()
        db.execute(
            update(ChangeRequest)
            .where(ChangeRequest.id == request_id, ChangeRequest.status == "executing")
            .values(
                status="failed",
                executed_at=datetime.now(timezone.utc),
                execution_result_json=json.dumps(
                    {"succeeded": 0, "failed": 0, "skipped": 0, "items": [], "error": str(exc)[:500]},
                    ensure_ascii=False,
                ),
            )
            .execution_options(synchronize_session=False)
        )
        db.commit()
        raise

    log_audit(
        db,
        user_id=current_user.id,
        username=current_user.username,
        role=current_user.role,
        ip_address=client_ip,
        action="change_request_approve",
        target=f"CHG#{req.id}",
        after_state={"succeeded": succeeded, "failed": failed, "skipped": skipped, "comment": req.review_comment},
        summary=f"4-Göz talebi onaylandı & uygulandı: CHG#{req.id} ({succeeded}/{len(results)} başarılı, talep: @{req.requested_by_username})",
        status="success" if failed == 0 else "failed",
    )
    return _serialize_request(req, _mask_for(current_user))


@router.post("/{request_id}/reject")
def reject_change_request(
    request_id: int,
    payload: ReviewAction,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if current_user.role != Role.SUPER_ADMIN.value:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Değişiklik taleplerini yalnızca Super Admin reddedebilir.",
        )

    req = db.get(ChangeRequest, request_id)
    if not req:
        raise HTTPException(status_code=404, detail="Değişiklik talebi bulunamadı.")
    if req.status != "pending":
        raise HTTPException(status_code=400, detail=f"Bu talep zaten işlenmiş (durum: {req.status}).")

    claim = db.execute(
        update(ChangeRequest)
        .where(ChangeRequest.id == request_id, ChangeRequest.status == "pending")
        .values(
            status="rejected",
            reviewed_by_id=current_user.id,
            reviewed_by_username=current_user.username,
            review_comment=payload.comment.strip() or "Reddedildi.",
            reviewed_at=datetime.now(timezone.utc),
        )
        .execution_options(synchronize_session=False)
    )
    db.commit()
    if claim.rowcount != 1:
        raise HTTPException(status_code=409, detail="Bu talep başka bir işlem tarafından zaten işlendi.")
    db.refresh(req)

    log_audit(
        db,
        user_id=current_user.id,
        username=current_user.username,
        role=current_user.role,
        ip_address=get_client_ip(request),
        action="change_request_reject",
        target=f"CHG#{req.id}",
        after_state={"comment": req.review_comment},
        summary=f"4-Göz talebi reddedildi: CHG#{req.id} — {req.title} (Sebep: {req.review_comment})",
        status="success",
    )
    return _serialize_request(req, _mask_for(current_user))


@router.post("/{request_id}/cancel")
def cancel_change_request(
    request_id: int,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    req = db.get(ChangeRequest, request_id)
    if not req:
        raise HTTPException(status_code=404, detail="Değişiklik talebi bulunamadı.")
    if req.status != "pending":
        raise HTTPException(status_code=400, detail="Yalnızca bekleyen talepler iptal edilebilir.")
    if req.requested_by_id != current_user.id and current_user.role != Role.SUPER_ADMIN.value:
        raise HTTPException(status_code=403, detail="Yalnızca kendi talebinizi iptal edebilirsiniz.")

    claim = db.execute(
        update(ChangeRequest)
        .where(ChangeRequest.id == request_id, ChangeRequest.status == "pending")
        .values(
            status="cancelled",
            reviewed_at=datetime.now(timezone.utc),
            review_comment=f"@{current_user.username} tarafından iptal edildi.",
        )
        .execution_options(synchronize_session=False)
    )
    db.commit()
    if claim.rowcount != 1:
        raise HTTPException(status_code=409, detail="Bu talep başka bir işlem tarafından zaten işlendi.")
    db.refresh(req)

    log_audit(
        db,
        user_id=current_user.id,
        username=current_user.username,
        role=current_user.role,
        ip_address=get_client_ip(request),
        action="change_request_cancel",
        target=f"CHG#{req.id}",
        summary=f"4-Göz talebi iptal edildi: CHG#{req.id} — {req.title}",
        status="success",
    )
    return _serialize_request(req, _mask_for(current_user))
