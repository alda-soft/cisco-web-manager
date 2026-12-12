from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends
from sqlalchemy import desc, func, select
from sqlalchemy.orm import Session

from app.api.deps import require_permission
from app.core.rbac import Permission
from app.database import get_db
from app.models.alert import AlertEvent
from app.models.device import Device, ProtectedPort
from app.models.log import AuditLog, AuthLog
from app.models.user import User
from app.schemas.log import AuditLogOut
from app.services.alert_service import get_cached_health_overview
from app.services.scope_service import get_allowed_device_ids, log_scope_clause

router = APIRouter(prefix="/api/dashboard", tags=["Dashboard"])


@router.get("/summary")
def get_dashboard_summary(
    current_user: User = Depends(require_permission(Permission.VIEW_DEVICES)),
    db: Session = Depends(get_db),
):
    since_24h = datetime.now(timezone.utc) - timedelta(hours=24)
    allowed_ids = get_allowed_device_ids(db, current_user)

    dev_stmt = select(Device).order_by(Device.hostname)
    if allowed_ids is not None:
        dev_stmt = dev_stmt.where(Device.id.in_(allowed_ids)) if allowed_ids else dev_stmt.where(Device.id == -1)
    all_devices = db.scalars(dev_stmt).all()

    total_devices = len(all_devices)
    online_devices = sum(1 for d in all_devices if d.status == "online")
    offline_devices = sum(1 for d in all_devices if d.status == "offline")

    pp_stmt = select(func.count(ProtectedPort.id))
    alert_stmt = select(func.count(AlertEvent.id)).where(AlertEvent.is_acknowledged.is_(False))
    if allowed_ids is not None:
        if allowed_ids:
            pp_stmt = pp_stmt.where(ProtectedPort.device_id.in_(allowed_ids))
            alert_stmt = alert_stmt.where(AlertEvent.device_id.in_(allowed_ids))
        else:
            pp_stmt = pp_stmt.where(ProtectedPort.id == -1)
            alert_stmt = alert_stmt.where(AlertEvent.id == -1)

    protected_ports = db.scalar(pp_stmt) or 0
    active_alerts = db.scalar(alert_stmt) or 0
    audit_clause = log_scope_clause(db, current_user, AuditLog)
    auth_clause = log_scope_clause(db, current_user, AuthLog)

    def _audit_where(stmt):
        return stmt if audit_clause is None else stmt.where(audit_clause)

    changes_24h = db.scalar(_audit_where(select(func.count(AuditLog.id)).where(AuditLog.created_at >= since_24h))) or 0
    blocked_24h = (
        db.scalar(
            _audit_where(
                select(func.count(AuditLog.id)).where(
                    AuditLog.created_at >= since_24h,
                    AuditLog.status == "blocked",
                )
            )
        )
        or 0
    )
    failed_stmt = select(func.count(AuthLog.id)).where(
        AuthLog.created_at >= since_24h,
        AuthLog.success.is_(False),
    )
    if auth_clause is not None:
        failed_stmt = failed_stmt.where(auth_clause)
    failed_logins_24h = db.scalar(failed_stmt) or 0

    locations: dict[str, dict[str, int]] = {}
    for d in all_devices:
        loc = locations.setdefault(d.location, {"total": 0, "online": 0, "offline": 0})
        loc["total"] += 1
        if d.status == "online":
            loc["online"] += 1
        elif d.status == "offline":
            loc["offline"] += 1

    recent_audits = db.scalars(_audit_where(select(AuditLog)).order_by(desc(AuditLog.created_at)).limit(10)).all()
    health_overview = get_cached_health_overview(db)
    health_devices = [
        d.model_dump()
        for d in health_overview.devices
        if allowed_ids is None or d.device_id in allowed_ids
    ]

    return {
        "kpis": {
            "total_devices": total_devices,
            "online_devices": online_devices,
            "offline_devices": offline_devices,
            "protected_ports": protected_ports,
            "active_alerts": active_alerts,
            "changes_24h": changes_24h,
            "blocked_24h": blocked_24h,
            "failed_logins_24h": failed_logins_24h,
        },
        "locations": [{"location": k, **v} for k, v in locations.items()],
        "health_devices": health_devices,
        "recent_audits": [AuditLogOut.model_validate(a).model_dump(mode="json") for a in recent_audits],
    }
