import csv
import io
import json

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import StreamingResponse
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.api.deps import require_permission
from app.core.csv_safe import csv_safe
from app.core.rbac import Permission
from app.database import get_db
from app.models.log import AuditLog, AuthLog, CommandLog
from app.models.user import User
from app.schemas.log import AuditLogOut, AuthLogOut, CommandLogOut
from app.services.scope_service import log_scope_clause

router = APIRouter(prefix="/api/logs", tags=["Logging & Auditing"])


def _scoped(stmt, db: Session, user: User, model):
    clause = log_scope_clause(db, user, model)
    return stmt if clause is None else stmt.where(clause)


_EXPORT_MODELS = {
    "audit": (AuditLog, AuditLogOut),
    "auth": (AuthLog, AuthLogOut),
    "commands": (CommandLog, CommandLogOut),
}


@router.get("/audit", response_model=list[AuditLogOut])
def list_audit_logs(
    username: str | None = Query(default=None),
    device: str | None = Query(default=None),
    action: str | None = Query(default=None),
    q: str | None = Query(default=None, description="İşlem, özet, hedef veya diff metninde ara"),
    log_status: str | None = Query(default=None, alias="status"),
    limit: int = Query(default=100, ge=1, le=500),
    current_user: User = Depends(require_permission(Permission.VIEW_LOGS)),
    db: Session = Depends(get_db),
):
    stmt = _scoped(select(AuditLog), db, current_user, AuditLog).order_by(desc(AuditLog.created_at)).limit(limit)
    rows = db.scalars(stmt).all()
    q_norm = q.strip().casefold() if q else ""
    filtered = []
    for r in rows:
        if username and username.casefold() not in r.username.casefold():
            continue
        if device and device.casefold() not in r.device_hostname.casefold():
            continue
        if action and action.casefold() not in r.action.casefold():
            continue
        if log_status and log_status.casefold() != r.status.casefold():
            continue
        if q_norm:
            hay = f"{r.action} {r.summary} {r.target} {r.before_state} {r.after_state} {r.ip_address}".casefold()
            if q_norm not in hay:
                continue
        filtered.append(r)
    return filtered


@router.get("/auth", response_model=list[AuthLogOut])
def list_auth_logs(
    username: str | None = Query(default=None),
    event_type: str | None = Query(default=None),
    q: str | None = Query(default=None, description="Olay, detay veya IP içinde ara"),
    limit: int = Query(default=100, ge=1, le=500),
    current_user: User = Depends(require_permission(Permission.VIEW_LOGS)),
    db: Session = Depends(get_db),
):
    stmt = _scoped(select(AuthLog), db, current_user, AuthLog).order_by(desc(AuthLog.created_at)).limit(limit)
    rows = db.scalars(stmt).all()
    q_norm = q.strip().casefold() if q else ""
    filtered = []
    for r in rows:
        if username and username.casefold() not in r.username.casefold():
            continue
        if event_type and event_type.casefold() != r.event_type.casefold():
            continue
        if q_norm:
            hay = f"{r.event_type} {r.details} {r.ip_address} {r.auth_source}".casefold()
            if q_norm not in hay:
                continue
        filtered.append(r)
    return filtered


@router.get("/commands", response_model=list[CommandLogOut])
def list_command_logs(
    username: str | None = Query(default=None),
    device: str | None = Query(default=None),
    q: str | None = Query(default=None, description="CLI komutları veya cihaz çıktısında ara"),
    limit: int = Query(default=100, ge=1, le=500),
    current_user: User = Depends(require_permission(Permission.VIEW_LOGS)),
    db: Session = Depends(get_db),
):
    stmt = _scoped(select(CommandLog), db, current_user, CommandLog).order_by(desc(CommandLog.created_at)).limit(limit)
    rows = db.scalars(stmt).all()
    q_norm = q.strip().casefold() if q else ""
    filtered = []
    for r in rows:
        if username and username.casefold() not in r.username.casefold():
            continue
        if device and device.casefold() not in r.device_hostname.casefold():
            continue
        if q_norm:
            hay = f"{r.commands} {r.output}".casefold()
            if q_norm not in hay:
                continue
        filtered.append(r)
    return filtered


@router.get("/export/{log_type}")
def export_logs(
    log_type: str,
    fmt: str = Query(default="csv", pattern="^(csv|json)$"),
    current_user: User = Depends(require_permission(Permission.EXPORT_LOGS)),
    db: Session = Depends(get_db),
):
    if log_type not in _EXPORT_MODELS:
        raise HTTPException(status_code=404, detail="Bilinmeyen log türü.")
    model, out_schema = _EXPORT_MODELS[log_type]
    stmt = _scoped(select(model), db, current_user, model).order_by(desc(model.created_at)).limit(1000)
    rows = db.scalars(stmt).all()
    records = [out_schema.model_validate(r).model_dump(mode="json") for r in rows]

    if fmt == "json":
        payload = json.dumps(records, ensure_ascii=False, indent=2)
        return StreamingResponse(
            iter([payload]),
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="cisco_{log_type}_logs.json"'},
        )

    buf = io.StringIO()
    if records:
        writer = csv.DictWriter(buf, fieldnames=list(records[0].keys()))
        writer.writeheader()
        writer.writerows([{k: csv_safe(v) for k, v in rec.items()} for rec in records])
    else:
        buf.write("empty\n")
    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="cisco_{log_type}_logs.csv"'},
    )
