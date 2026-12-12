from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.api.deps import get_client_ip, require_permission
from app.core.rbac import Permission
from app.database import get_db
from app.models.alert import AlertEvent
from app.models.user import User
from app.schemas.alert import AlertEventOut, HealthOverviewResponse, TestNotificationResponse
from app.services.alert_service import (
    collect_health_and_evaluate,
    get_cached_health_overview,
    send_test_notification,
)
from app.services.logging_service import log_audit
from app.services.scope_service import assert_device_access, get_allowed_device_ids

router = APIRouter(prefix="/api/alerts", tags=["Health Monitoring & Alerting"])


@router.get("", response_model=list[AlertEventOut])
def list_alerts(
    only_active: bool = Query(default=False),
    severity: str | None = Query(default=None),
    current_user: User = Depends(require_permission(Permission.VIEW_ALERTS)),
    db: Session = Depends(get_db),
):
    allowed_ids = get_allowed_device_ids(db, current_user)
    stmt = select(AlertEvent).order_by(desc(AlertEvent.created_at)).limit(100)
    rows = db.scalars(stmt).all()
    out = []
    for r in rows:
        if allowed_ids is not None and r.device_id is not None and r.device_id not in allowed_ids:
            continue
        if only_active and r.is_acknowledged:
            continue
        if severity and r.severity.lower() != severity.lower():
            continue
        out.append(r)
    return out


@router.post("/{alert_id}/acknowledge", response_model=AlertEventOut)
def acknowledge_alert(
    alert_id: int,
    request: Request,
    current_user: User = Depends(require_permission(Permission.MANAGE_ALERTS)),
    db: Session = Depends(get_db),
):
    alert = db.get(AlertEvent, alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Uyarı kaydı bulunamadı.")
    if alert.device_id is not None:
        assert_device_access(db, current_user, alert.device_id)
    alert.is_acknowledged = True
    alert.acknowledged_by = current_user.username
    alert.acknowledged_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(alert)

    log_audit(
        db,
        user_id=current_user.id,
        username=current_user.username,
        role=current_user.role,
        ip_address=get_client_ip(request),
        device_id=alert.device_id,
        device_hostname=alert.device_hostname,
        action="alert_acknowledge",
        target=f"alert#{alert.id}",
        summary=f"Uyarı onaylandı (acknowledged): {alert.title}",
    )
    return alert


@router.get("/health-overview", response_model=HealthOverviewResponse)
def health_overview(
    current_user: User = Depends(require_permission(Permission.VIEW_ALERTS)),
    db: Session = Depends(get_db),
):
    overview = get_cached_health_overview(db)
    allowed_ids = get_allowed_device_ids(db, current_user)
    if allowed_ids is None:
        return overview
    filtered_devs = [d for d in overview.devices if d.device_id in allowed_ids]
    return overview.model_copy(update={"devices": filtered_devs})


@router.post("/scan-health", response_model=HealthOverviewResponse)
def scan_health_and_alerts(
    request: Request,
    current_user: User = Depends(require_permission(Permission.MANAGE_ALERTS)),
    db: Session = Depends(get_db),
):
    res = collect_health_and_evaluate(db, create_alerts=True, allowed_ids=get_allowed_device_ids(db, current_user))
    log_audit(
        db,
        user_id=current_user.id,
        username=current_user.username,
        role=current_user.role,
        ip_address=get_client_ip(request),
        action="health_scan",
        target="all_devices" if get_allowed_device_ids(db, current_user) is None else "scoped_devices",
        summary=f"Sağlık & Config Drift taraması yapıldı ({len(res.devices)} cihaz, {res.new_alerts_created} yeni uyarı).",
    )
    return res


@router.post("/test-notification", response_model=TestNotificationResponse)
def test_notification_channels(
    _: User = Depends(require_permission(Permission.MANAGE_SETTINGS)),
    db: Session = Depends(get_db),
):
    return send_test_notification(db)
