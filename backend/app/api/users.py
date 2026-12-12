from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import (
    bearer_scheme,
    find_users_ci,
    get_client_ip,
    require_permission,
    revoke_user_sessions,
)
from app.config import get_settings
from app.core.rbac import ROLE_LABELS, Permission, Role
from app.core.security import decode_access_token, hash_password
from app.database import get_db
from app.models.device import Device
from app.models.user import User
from app.schemas.user import UserCreate, UserDeviceScopeUpdate, UserOut, UserUpdate, normalize_username
from app.services.logging_service import log_audit
from app.services.scope_service import get_user_device_scope, set_user_device_scope
from app.services.settings_service import get_security_settings

router = APIRouter(prefix="/api/users", tags=["User & RBAC Management"])


def _is_break_glass(u: User) -> bool:
    return u.auth_source == "local" and normalize_username(u.username) == normalize_username(get_settings().INIT_ADMIN_USERNAME)


def _other_active_super_admins(db: Session, user: User) -> int:
    return db.scalar(
        select(func.count())
        .select_from(User)
        .where(User.role == Role.SUPER_ADMIN.value, User.is_active.is_(True), User.id != user.id)
    ) or 0


def _guard_admin_removal(db: Session, user: User, current_user: User, action: str) -> None:
    """Block deactivating/demoting/deleting the break-glass admin (by others) or the last active super_admin."""
    if _is_break_glass(user) and user.id != current_user.id:
        raise HTTPException(status_code=403, detail=f"Break-glass yönetici hesabı için bu işlem yapılamaz ({action}).")
    if user.role == Role.SUPER_ADMIN.value and user.is_active and _other_active_super_admins(db, user) == 0:
        raise HTTPException(status_code=400, detail="Son aktif Super Admin hesabı için bu işlem yapılamaz.")


def _serialize_user(db: Session, u: User) -> UserOut:
    role_enum = Role(u.role) if u.role in [r.value for r in Role] else Role.READ_ONLY
    restricted, allowed_set = get_user_device_scope(db, u)
    allowed_ids = sorted(allowed_set)
    allowed_hostnames: list[str] = []
    if restricted and allowed_ids:
        allowed_hostnames = list(
            db.scalars(select(Device.hostname).where(Device.id.in_(allowed_ids)).order_by(Device.hostname)).all()
        )
    sec_cfg = get_security_settings(db)
    app_cfg = get_settings()
    is_exempt_admin = (
        sec_cfg.exempt_local_admin_from_2fa
        and u.auth_source == "local"
        and u.username == app_cfg.INIT_ADMIN_USERNAME
    )
    global_enforced = bool(sec_cfg.enforce_2fa_globally and not is_exempt_admin and u.auth_source != "radius")
    effective_2fa = bool(global_enforced or u.two_factor_enabled)

    return UserOut(
        id=u.id,
        username=u.username,
        email=u.email,
        full_name=u.full_name,
        role=role_enum.value,
        role_label=ROLE_LABELS.get(role_enum, u.role),
        auth_source=u.auth_source,
        is_active=u.is_active,
        two_factor_enabled=u.two_factor_enabled,
        effective_2fa=effective_2fa,
        global_2fa_enforced=global_enforced,
        global_2fa_exempt=is_exempt_admin,
        failed_login_attempts=u.failed_login_attempts,
        locked_until=u.locked_until,
        last_login_at=u.last_login_at,
        created_at=u.created_at,
        restrict_devices=restricted,
        allowed_device_ids=allowed_ids,
        allowed_device_hostnames=allowed_hostnames,
    )


@router.get("", response_model=list[UserOut])
def list_users(
    _: User = Depends(require_permission(Permission.MANAGE_USERS)),
    db: Session = Depends(get_db),
):
    users = db.scalars(select(User).order_by(User.id)).all()
    return [_serialize_user(db, u) for u in users]


@router.post("/bulk-enable-2fa")
def bulk_enable_2fa_non_admin(
    request: Request,
    current_user: User = Depends(require_permission(Permission.MANAGE_USERS)),
    db: Session = Depends(get_db),
):
    """Enable per-user Email 2FA on all active local/AD users except the Break-Glass local admin."""
    app_cfg = get_settings()
    users = db.scalars(select(User)).all()
    updated_count = 0
    for u in users:
        if u.auth_source == "radius":
            continue
        if u.auth_source == "local" and u.username == app_cfg.INIT_ADMIN_USERNAME:
            continue
        if not u.two_factor_enabled:
            u.two_factor_enabled = True
            updated_count += 1
    db.commit()
    log_audit(
        db,
        user_id=current_user.id,
        username=current_user.username,
        role=current_user.role,
        ip_address=get_client_ip(request),
        action="users_bulk_enable_2fa",
        target="all_non_admin_users",
        summary=f"Yerel admin hariç tüm kullanıcılarda E-posta 2FA aktifleştirildi ({updated_count} kullanıcı güncellendi).",
    )
    return {
        "updated": updated_count,
        "message": f"Yerel admin hariç tüm kullanıcılarda E-posta 2FA aktif edildi ({updated_count} kullanıcı güncellendi).",
    }


@router.post("", response_model=UserOut, status_code=status.HTTP_201_CREATED)
def create_user(
    payload: UserCreate,
    request: Request,
    current_user: User = Depends(require_permission(Permission.MANAGE_USERS)),
    db: Session = Depends(get_db),
):
    if payload.role not in [r.value for r in Role]:
        raise HTTPException(status_code=400, detail="Geçersiz rol.")
    if find_users_ci(db, payload.username, turkish_fold=True):
        raise HTTPException(status_code=400, detail="Bu kullanıcı adı zaten kayıtlı.")

    user = User(
        username=payload.username,
        email=str(payload.email),
        full_name=payload.full_name,
        password_hash=hash_password(payload.password),
        role=payload.role,
        auth_source="local",
        is_active=True,
        two_factor_enabled=payload.two_factor_enabled,
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    if payload.restrict_devices:
        set_user_device_scope(
            db,
            user,
            restricted=True,
            device_ids=payload.allowed_device_ids,
        )

    log_audit(
        db,
        user_id=current_user.id,
        username=current_user.username,
        role=current_user.role,
        ip_address=get_client_ip(request),
        action="user_create",
        target=user.username,
        after_state={
            "role": user.role,
            "email": user.email,
            "two_factor_enabled": user.two_factor_enabled,
            "restrict_devices": payload.restrict_devices,
            "allowed_device_ids": payload.allowed_device_ids,
        },
        summary=f"Yeni kullanıcı oluşturuldu: {user.username} ({user.role})",
    )
    return _serialize_user(db, user)


@router.put("/{user_id}", response_model=UserOut)
def update_user(
    user_id: int,
    payload: UserUpdate,
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    current_user: User = Depends(require_permission(Permission.MANAGE_USERS)),
    db: Session = Depends(get_db),
):
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(status_code=404, detail="Kullanıcı bulunamadı.")

    before = {
        "role": user.role,
        "is_active": user.is_active,
        "two_factor_enabled": user.two_factor_enabled,
    }

    if payload.role is not None:
        if payload.role not in [r.value for r in Role]:
            raise HTTPException(status_code=400, detail="Geçersiz rol.")
        if user.id == current_user.id and payload.role != Role.SUPER_ADMIN.value:
            raise HTTPException(status_code=400, detail="Kendi Super Admin rolünüzü düşüremezsiniz.")
        if user.role == Role.SUPER_ADMIN.value and payload.role != Role.SUPER_ADMIN.value:
            _guard_admin_removal(db, user, current_user, "rol düşürme")
        user.role = payload.role
    if payload.email is not None:
        user.email = str(payload.email)
    if payload.full_name is not None:
        user.full_name = payload.full_name
    if payload.is_active is not None:
        if user.id == current_user.id and not payload.is_active:
            raise HTTPException(status_code=400, detail="Kendi hesabınızı pasif yapamazsınız.")
        if not payload.is_active and user.is_active:
            _guard_admin_removal(db, user, current_user, "pasif yapma")
        user.is_active = payload.is_active
    if payload.two_factor_enabled is not None:
        user.two_factor_enabled = payload.two_factor_enabled
    if payload.password:
        user.password_hash = hash_password(payload.password)

    db.commit()
    db.refresh(user)

    # Revoke every live session on privilege/credential change or deactivation
    if (
        bool(payload.password)
        or not user.is_active
        or user.role != before["role"]
    ):
        # Own password change keeps the caller's current session (same as /auth/change-password)
        keep_sid = None
        if user.id == current_user.id and credentials:
            try:
                keep_sid = decode_access_token(credentials.credentials).get("sid")
            except Exception:
                keep_sid = None
        revoke_user_sessions(user.id, keep_sid=keep_sid)

    if payload.restrict_devices is not None or payload.allowed_device_ids is not None:
        cur_restricted, cur_ids = get_user_device_scope(db, user)
        set_user_device_scope(
            db,
            user,
            restricted=cur_restricted if payload.restrict_devices is None else payload.restrict_devices,
            device_ids=sorted(cur_ids) if payload.allowed_device_ids is None else payload.allowed_device_ids,
        )

    log_audit(
        db,
        user_id=current_user.id,
        username=current_user.username,
        role=current_user.role,
        ip_address=get_client_ip(request),
        action="user_update",
        target=user.username,
        before_state=before,
        after_state={
            "role": user.role,
            "is_active": user.is_active,
            "two_factor_enabled": user.two_factor_enabled,
        },
        summary=f"Kullanıcı güncellendi: {user.username}",
    )
    return _serialize_user(db, user)


@router.put("/{user_id}/device-scope", response_model=UserOut)
def update_user_device_scope(
    user_id: int,
    payload: UserDeviceScopeUpdate,
    request: Request,
    current_user: User = Depends(require_permission(Permission.MANAGE_USERS)),
    db: Session = Depends(get_db),
):
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(status_code=404, detail="Kullanıcı bulunamadı.")
    if user.role == Role.SUPER_ADMIN.value and payload.restrict_devices:
        raise HTTPException(status_code=400, detail="Super Admin kullanıcılarının cihaz erişimi kısıtlanamaz.")

    before_restricted, before_ids = get_user_device_scope(db, user)
    restricted, valid_ids = set_user_device_scope(
        db,
        user,
        restricted=payload.restrict_devices,
        device_ids=payload.allowed_device_ids,
    )
    summary = (
        f"{user.username} için cihaz erişimi {len(valid_ids)} seçili cihazla sınırlandırıldı."
        if restricted
        else f"{user.username} için cihaz erişim kısıtlaması kaldırıldı (Tüm Cihazlar)."
    )
    log_audit(
        db,
        user_id=current_user.id,
        username=current_user.username,
        role=current_user.role,
        ip_address=get_client_ip(request),
        action="user_device_scope_update",
        target=user.username,
        before_state={"restrict_devices": before_restricted, "allowed_device_ids": sorted(before_ids)},
        after_state={"restrict_devices": restricted, "allowed_device_ids": valid_ids},
        summary=summary,
    )
    return _serialize_user(db, user)


@router.post("/{user_id}/unlock", response_model=UserOut)
def unlock_user(
    user_id: int,
    request: Request,
    current_user: User = Depends(require_permission(Permission.MANAGE_USERS)),
    db: Session = Depends(get_db),
):
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(status_code=404, detail="Kullanıcı bulunamadı.")
    user.failed_login_attempts = 0
    user.locked_until = None
    db.commit()
    db.refresh(user)
    log_audit(
        db,
        user_id=current_user.id,
        username=current_user.username,
        role=current_user.role,
        ip_address=get_client_ip(request),
        action="user_unlock",
        target=user.username,
        summary=f"Hesap kilidi kaldırıldı: {user.username}",
    )
    return _serialize_user(db, user)


@router.delete("/{user_id}")
def delete_user(
    user_id: int,
    request: Request,
    current_user: User = Depends(require_permission(Permission.MANAGE_USERS)),
    db: Session = Depends(get_db),
):
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(status_code=404, detail="Kullanıcı bulunamadı.")
    if user.id == current_user.id:
        raise HTTPException(status_code=400, detail="Kendi hesabınızı silemezsiniz.")
    _guard_admin_removal(db, user, current_user, "silme")
    uname = user.username
    db.delete(user)
    db.commit()
    revoke_user_sessions(user_id)
    log_audit(
        db,
        user_id=current_user.id,
        username=current_user.username,
        role=current_user.role,
        ip_address=get_client_ip(request),
        action="user_delete",
        target=uname,
        summary=f"Kullanıcı silindi: {uname}",
    )
    return {"message": f"{uname} silindi."}
