from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import json
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import desc, func, select
from sqlalchemy.orm import Session

from app.api.bulk import _check_dangerous, _execute_on_single_device
from app.api.deps import get_client_ip, get_current_user
from app.core.rbac import Role
from app.database import get_db
from app.models.approval import ChangeRequest
from app.models.device import Device
from app.models.user import User
from app.services.logging_service import log_audit
from app.services.scope_service import assert_device_access

router = APIRouter(prefix="/api/approvals", tags=["4-Eyes Change Approval"])


class ChangeRequestCreate(BaseModel):
    title: str = Field(min_length=3, max_length=200)
    change_type: str = Field(default="config_change")
    risk_level: str = Field(default="medium")
    device_ids: list[int] = Field(min_length=1)
    commands: list[str] = Field(min_length=1)
    save_config: bool = True
    justification: str = Field(default="", max_length=1000)


class ReviewAction(BaseModel):
    comment: str = Field(default="", max_length=500)


def _serialize_request(req: ChangeRequest) -> dict[str, Any]:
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

    return {
        "id": req.id,
        "title": req.title,
        "change_type": req.change_type,
        "risk_level": req.risk_level,
        "device_ids": device_ids,
        "targets": targets,
        "commands": [c for c in (req.commands_text or "").splitlines() if c.strip()],
        "commands_text": req.commands_text,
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
    return {
        "items": [_serialize_request(r) for r in rows],
        "summary": {
            "total": len(rows),
            "pending": sum(1 for r in rows if r.status == "pending"),
            "executed": sum(1 for r in rows if r.status == "executed"),
            "rejected": sum(1 for r in rows if r.status == "rejected"),
            "failed": sum(1 for r in rows if r.status == "failed"),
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

    cleaned_cmds = [c.strip() for c in payload.commands if c.strip()]
    if not cleaned_cmds:
        raise HTTPException(status_code=400, detail="En az bir CLI komutu gereklidir.")

    danger = _check_dangerous(cleaned_cmds)
    if danger:
        raise HTTPException(status_code=400, detail=danger)

    unique_ids = list(dict.fromkeys(payload.device_ids))
    for did in unique_ids:
        assert_device_access(db, current_user, did)

    devices = list(db.scalars(select(Device).where(Device.id.in_(unique_ids)).order_by(Device.hostname)).all())
    if not devices:
        raise HTTPException(status_code=404, detail="Hedef cihaz bulunamadı.")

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
    return _serialize_request(req)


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
    cmds = [c.strip() for c in (req.commands_text or "").splitlines() if c.strip()]
    danger = _check_dangerous(cmds)
    if danger:
        raise HTTPException(status_code=400, detail=danger)

    client_ip = get_client_ip(request)
    results: list[dict[str, Any]] = []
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
    req.reviewed_by_id = current_user.id
    req.reviewed_by_username = current_user.username
    req.review_comment = payload.comment.strip() or "Onaylandı ve uygulandı."
    req.reviewed_at = now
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
    return _serialize_request(req)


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

    req.status = "rejected"
    req.reviewed_by_id = current_user.id
    req.reviewed_by_username = current_user.username
    req.review_comment = payload.comment.strip() or "Reddedildi."
    req.reviewed_at = datetime.now(timezone.utc)
    db.commit()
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
    return _serialize_request(req)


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

    req.status = "cancelled"
    req.reviewed_at = datetime.now(timezone.utc)
    req.review_comment = f"@{current_user.username} tarafından iptal edildi."
    db.commit()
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
    return _serialize_request(req)
