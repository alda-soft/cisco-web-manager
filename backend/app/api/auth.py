from datetime import datetime, timedelta, timezone
import secrets
from time import time

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import bearer_scheme, get_client_ip, get_current_user
from app.config import get_settings
from app.core.ldap_auth import authenticate_ad_user
from app.core.mailer import send_otp_email
from app.core.radius_auth import authenticate_radius_user
from app.core.rbac import ROLE_LABELS, ROLE_PERMISSIONS, Role
from app.core.security import (
    create_access_token,
    decode_access_token,
    generate_otp_code,
    hash_password,
    verify_password,
)
from app.core.store import get_state_store
from app.database import get_db
from app.models.user import User
from app.schemas.auth import (
    ChangePasswordRequest,
    LoginRequest,
    LoginResponse,
    UserProfile,
    Verify2FARequest,
)
from app.services.logging_service import log_audit, log_auth
from app.services.scope_service import set_user_device_scope
from app.services.settings_service import (
    get_ad_settings,
    get_radius_settings,
    get_security_settings,
    get_smtp_settings,
)

router = APIRouter(prefix="/api/auth", tags=["Authentication"])


@router.get("/methods")
def get_auth_methods(db: Session = Depends(get_db)):
    """Public endpoint returning active authentication methods and default login tab."""
    app_cfg = get_settings()
    ad_cfg = get_ad_settings(db)
    radius_cfg = get_radius_settings(db, decrypt_secret_value=False)
    sec_cfg = get_security_settings(db)

    default_method = sec_cfg.default_login_method
    if default_method == "radius" and not radius_cfg.enabled:
        default_method = "ad" if ad_cfg.enabled else "local"
    elif default_method == "ad" and not ad_cfg.enabled:
        default_method = "radius" if radius_cfg.enabled else "local"

    return {
        "local": True,
        "ad": bool(ad_cfg.enabled),
        "radius": bool(radius_cfg.enabled),
        "default_method": default_method,
        "demo_mode": bool(app_cfg.SEED_DEMO_DATA),
    }


def _resolve_and_provision_radius_user(
    db: Session,
    *,
    username: str,
    mapped_role: Role | None,
    role_source: str,
    ip: str,
) -> User:
    existing = db.scalar(select(User).where(User.username == username))
    if existing and not existing.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Hesabınız pasif durumda.")

    resolved_role: str | None = mapped_role.value if mapped_role else None
    if not resolved_role and role_source == "attribute_or_existing" and existing:
        resolved_role = existing.role

    if not resolved_role:
        log_auth(
            db,
            username=username,
            auth_source="radius",
            ip_address=ip,
            event_type="radius_role_denied",
            details="RADIUS doğrulaması geçti ancak yetkili RBAC grubu/rolü eşleşmedi.",
            success=False,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="RADIUS doğrulaması başarılı ancak yetkili bir RBAC grubuna/rolüne eşleşmeniz bulunmamaktadır.",
        )

    if not existing:
        ad_cfg = get_ad_settings(db)
        domain = (ad_cfg.domain or "corp.local").strip() or "corp.local"
        user = User(
            username=username,
            email=f"{username}@{domain}",
            full_name=username,
            role=resolved_role,
            auth_source="radius",
            is_active=True,
            two_factor_enabled=False,
        )
        db.add(user)
        db.commit()
        db.refresh(user)
        if user.role in (Role.HELPDESK.value, Role.READ_ONLY.value):
            set_user_device_scope(db, user, restricted=True, device_ids=[])
            log_audit(
                db,
                user_id=user.id,
                username=user.username,
                role=user.role,
                ip_address=ip,
                action="radius_user_provisioned",
                target=user.username,
                summary=f"Yeni RADIUS kullanıcısı 0 cihaz yetkisiyle oluşturuldu ({user.role}); yönetici cihaz ataması bekleniyor.",
            )
        return user

    if mapped_role:
        existing.role = mapped_role.value
        db.commit()
        db.refresh(existing)
    return existing


def _build_user_profile(user: User) -> UserProfile:
    role_enum = Role(user.role) if user.role in [r.value for r in Role] else Role.READ_ONLY
    perms = sorted([p.value for p in ROLE_PERMISSIONS.get(role_enum, set())])
    return UserProfile(
        id=user.id,
        username=user.username,
        email=user.email,
        full_name=user.full_name,
        role=role_enum.value,
        role_label=ROLE_LABELS.get(role_enum, user.role),
        auth_source=user.auth_source,
        is_active=user.is_active,
        two_factor_enabled=user.two_factor_enabled,
        permissions=perms,
        last_login_at=user.last_login_at,
    )


def _issue_session_response(db: Session, user: User, idle_minutes: int) -> LoginResponse:
    token, sid = create_access_token(subject=user.username, role=user.role, user_id=user.id)
    store = get_state_store()
    store.set_json(
        f"session:{sid}",
        {"uid": user.id, "last_seen": int(time())},
        ttl_seconds=idle_minutes * 60,
    )
    user.last_login_at = datetime.now(timezone.utc)
    user.failed_login_attempts = 0
    user.locked_until = None
    db.commit()
    db.refresh(user)
    return LoginResponse(
        requires_2fa=False,
        access_token=token,
        idle_timeout_minutes=idle_minutes,
        user=_build_user_profile(user),
        message="Giriş başarılı.",
    )


@router.post("/login", response_model=LoginResponse)
def login(payload: LoginRequest, request: Request, db: Session = Depends(get_db)):
    ip = get_client_ip(request)
    sec_cfg = get_security_settings(db)
    now = datetime.now(timezone.utc)

    user: User | None = None

    if payload.auth_source == "radius":
        radius_cfg = get_radius_settings(db, decrypt_secret_value=True).model_dump()
        rad_res = authenticate_radius_user(payload.username, payload.password, radius_cfg)

        if rad_res.status == "challenge":
            challenge_token = secrets.token_urlsafe(32)
            get_state_store().set_json(
                f"otp:{challenge_token}",
                {
                    "type": "radius",
                    "username": payload.username.strip(),
                    "state_hex": rad_res.state_hex,
                    "attempts": 0,
                    "auth_source": "radius",
                },
                ttl_seconds=300,
            )
            log_auth(
                db,
                username=rad_res.username or payload.username,
                auth_source="radius",
                ip_address=ip,
                event_type="radius_challenge",
                details=rad_res.reply_message or "RADIUS 2FA Access-Challenge istendi.",
                success=True,
            )
            return LoginResponse(
                requires_2fa=True,
                challenge_type="radius",
                challenge_token=challenge_token,
                idle_timeout_minutes=sec_cfg.idle_timeout_minutes,
                message=rad_res.reply_message or "RADIUS 2FA doğrulama (OTP / Token) kodunuzu giriniz.",
            )

        if rad_res.status != "accept":
            log_auth(
                db,
                username=payload.username,
                auth_source="radius",
                ip_address=ip,
                event_type="radius_error" if rad_res.status == "error" else "login_failed",
                details=rad_res.error or "RADIUS doğrulama başarısız.",
                success=False,
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=rad_res.error or "RADIUS kimlik doğrulaması başarısız.",
            )

        user = _resolve_and_provision_radius_user(
            db,
            username=rad_res.username,
            mapped_role=rad_res.mapped_role,
            role_source=radius_cfg.get("role_source", "attribute_or_existing"),
            ip=ip,
        )
        log_auth(
            db,
            username=user.username,
            auth_source="radius",
            ip_address=ip,
            event_type="login_success",
            details=f"RADIUS ile başarılı giriş ({rad_res.server_used}).",
            success=True,
        )
        return _issue_session_response(db, user, sec_cfg.idle_timeout_minutes)

    if payload.auth_source == "ad":
        ad_cfg = get_ad_settings(db).model_dump()
        ad_res = authenticate_ad_user(payload.username, payload.password, ad_cfg)
        if not ad_res.success:
            log_auth(
                db,
                username=payload.username,
                auth_source="ad",
                ip_address=ip,
                event_type="ad_error",
                details=ad_res.error or "AD doğrulama başarısız.",
                success=False,
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=ad_res.error or "Active Directory kimlik doğrulaması başarısız.",
            )

        # Sync or provision AD user in local DB
        user = db.scalar(select(User).where(User.username == ad_res.username))
        if not user:
            user = User(
                username=ad_res.username,
                email=ad_res.email,
                full_name=ad_res.full_name,
                role=ad_res.mapped_role.value,
                auth_source="ad",
                is_active=True,
                two_factor_enabled=bool(sec_cfg.enforce_2fa_globally or sec_cfg.auto_enable_2fa_for_ad),
            )
            db.add(user)
            db.commit()
            db.refresh(user)
            # Zero-Trust first login: new Helpdesk / Read-Only AD users start with 0 authorized devices
            if user.role in (Role.HELPDESK.value, Role.READ_ONLY.value):
                set_user_device_scope(db, user, restricted=True, device_ids=[])
                log_audit(
                    db,
                    user_id=user.id,
                    username=user.username,
                    role=user.role,
                    ip_address=ip,
                    action="ad_user_provisioned",
                    target=user.username,
                    summary=f"Yeni AD kullanıcısı 0 cihaz yetkisiyle oluşturuldu ({user.role}); yönetici onayı/cihaz ataması bekleniyor.",
                )
        else:
            if not user.is_active:
                raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Hesabınız pasif durumda.")
            user.role = ad_res.mapped_role.value
            user.email = ad_res.email or user.email
            user.full_name = ad_res.full_name or user.full_name
            db.commit()
            db.refresh(user)
    else:
        user = db.scalar(select(User).where(User.username == payload.username))
        if not user or user.auth_source != "local":
            log_auth(
                db,
                username=payload.username,
                auth_source="local",
                ip_address=ip,
                event_type="login_failed",
                details="Kullanıcı bulunamadı veya lokal hesap değil.",
                success=False,
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Kullanıcı adı veya şifre hatalı.",
            )

        if not user.is_active:
            log_auth(
                db,
                username=user.username,
                auth_source="local",
                ip_address=ip,
                event_type="login_failed",
                details="Pasif kullanıcı giriş denemesi.",
                success=False,
            )
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Hesabınız pasif durumda.")

        # Check brute-force lock
        if user.locked_until:
            locked_until = user.locked_until
            if locked_until.tzinfo is None:
                locked_until = locked_until.replace(tzinfo=timezone.utc)
            if locked_until > now:
                remaining_min = max(1, int((locked_until - now).total_seconds() // 60) + 1)
                log_auth(
                    db,
                    username=user.username,
                    auth_source="local",
                    ip_address=ip,
                    event_type="account_locked",
                    details=f"Kilitli hesap giriş denemesi ({remaining_min} dk kaldı).",
                    success=False,
                )
                raise HTTPException(
                    status_code=status.HTTP_423_LOCKED,
                    detail=f"Çok fazla başarısız deneme. Hesap {remaining_min} dakika boyunca kilitli.",
                )
            else:
                user.locked_until = None
                user.failed_login_attempts = 0

        if not user.password_hash or not verify_password(payload.password, user.password_hash):
            user.failed_login_attempts += 1
            if user.failed_login_attempts >= sec_cfg.max_failed_logins:
                user.locked_until = now + timedelta(minutes=sec_cfg.lockout_minutes)
                db.commit()
                log_auth(
                    db,
                    username=user.username,
                    auth_source="local",
                    ip_address=ip,
                    event_type="account_locked",
                    details=f"{sec_cfg.max_failed_logins} başarısız deneme sonucu {sec_cfg.lockout_minutes} dk kilitlendi.",
                    success=False,
                )
                raise HTTPException(
                    status_code=status.HTTP_423_LOCKED,
                    detail=f"{sec_cfg.max_failed_logins} başarısız deneme nedeniyle hesap {sec_cfg.lockout_minutes} dakika kilitlendi.",
                )
            db.commit()
            remaining_tries = sec_cfg.max_failed_logins - user.failed_login_attempts
            log_auth(
                db,
                username=user.username,
                auth_source="local",
                ip_address=ip,
                event_type="login_failed",
                details=f"Hatalı şifre (Kalan hak: {remaining_tries}).",
                success=False,
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=f"Kullanıcı adı veya şifre hatalı. (Kalan deneme hakkı: {remaining_tries})",
            )

    # Check if Email 2FA is required (global policy with optional local admin exemption, or per-user)
    app_cfg = get_settings()
    is_exempt_admin = (
        sec_cfg.exempt_local_admin_from_2fa
        and user.auth_source == "local"
        and user.username == app_cfg.INIT_ADMIN_USERNAME
    )
    requires_2fa = bool((sec_cfg.enforce_2fa_globally and not is_exempt_admin) or user.two_factor_enabled)
    if requires_2fa:
        otp_code = generate_otp_code(6)
        challenge_token = secrets.token_urlsafe(32)
        store = get_state_store()
        store.set_json(
            f"otp:{challenge_token}",
            {
                "type": "email",
                "uid": user.id,
                "username": user.username,
                "code": otp_code,
                "attempts": 0,
                "auth_source": user.auth_source,
            },
            ttl_seconds=300,  # 5 minutes
        )
        smtp_cfg = get_smtp_settings(db, decrypt_password=True).model_dump()
        sent, dev_hint = send_otp_email(user.email, otp_code, smtp_cfg)
        if not sent:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail="2FA doğrulama e-postası gönderilemedi. SMTP ayarlarını kontrol edin.",
            )
        log_auth(
            db,
            username=user.username,
            auth_source=user.auth_source,
            ip_address=ip,
            event_type="2fa_sent",
            details=f"6 haneli doğrulama kodu {user.email} adresine gönderildi.",
            success=True,
        )
        return LoginResponse(
            requires_2fa=True,
            challenge_type="email",
            challenge_token=challenge_token,
            idle_timeout_minutes=sec_cfg.idle_timeout_minutes,
            message=f"6 haneli doğrulama kodu {user.email} adresine gönderildi (5 dakika geçerli).",
            dev_otp_hint=dev_hint,
        )

    log_auth(
        db,
        username=user.username,
        auth_source=user.auth_source,
        ip_address=ip,
        event_type="login_success",
        details="Başarılı giriş.",
        success=True,
    )
    return _issue_session_response(db, user, sec_cfg.idle_timeout_minutes)


@router.post("/verify-2fa", response_model=LoginResponse)
def verify_2fa(payload: Verify2FARequest, request: Request, db: Session = Depends(get_db)):
    ip = get_client_ip(request)
    store = get_state_store()
    key = f"otp:{payload.challenge_token}"
    challenge = store.get_json(key)
    if not challenge:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Doğrulama kodunun süresi dolmuş veya geçersiz. Tekrar giriş yapın.",
        )

    sec_cfg = get_security_settings(db)

    # Branch 1: RADIUS Access-Challenge OTP Verification
    if challenge.get("type") == "radius":
        radius_cfg = get_radius_settings(db, decrypt_secret_value=True).model_dump()
        rad_res = authenticate_radius_user(
            challenge["username"],
            payload.code.strip(),
            radius_cfg,
            state_hex=challenge.get("state_hex") or None,
        )
        if rad_res.status == "challenge":
            challenge["state_hex"] = rad_res.state_hex
            store.set_json(key, challenge, ttl_seconds=300)
            return LoginResponse(
                requires_2fa=True,
                challenge_type="radius",
                challenge_token=payload.challenge_token,
                idle_timeout_minutes=sec_cfg.idle_timeout_minutes,
                message=rad_res.reply_message or "Ek doğrulama kodunu giriniz.",
            )

        if rad_res.status != "accept":
            challenge["attempts"] = int(challenge.get("attempts", 0)) + 1
            if challenge["attempts"] >= 5:
                store.delete(key)
                detail = "Çok fazla hatalı RADIUS 2FA denemesi. Giriş iptal edildi."
            else:
                store.set_json(key, challenge, ttl_seconds=300)
                detail = rad_res.error or "RADIUS 2FA kodu doğrulanamadı."
            log_auth(
                db,
                username=challenge["username"],
                auth_source="radius",
                ip_address=ip,
                event_type="2fa_failed",
                details=detail,
                success=False,
            )
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=detail)

        store.delete(key)
        user = _resolve_and_provision_radius_user(
            db,
            username=rad_res.username,
            mapped_role=rad_res.mapped_role,
            role_source=radius_cfg.get("role_source", "attribute_or_existing"),
            ip=ip,
        )
        log_auth(
            db,
            username=user.username,
            auth_source="radius",
            ip_address=ip,
            event_type="2fa_success",
            details=f"RADIUS 2FA doğrulaması başarılı ({rad_res.server_used}).",
            success=True,
        )
        return _issue_session_response(db, user, sec_cfg.idle_timeout_minutes)

    # Branch 2: Email OTP Verification
    if challenge["code"] != payload.code.strip():
        challenge["attempts"] = int(challenge.get("attempts", 0)) + 1
        if challenge["attempts"] >= 5:
            store.delete(key)
            detail = "Çok fazla hatalı 2FA kodu girildi. Giriş iptal edildi."
        else:
            store.set_json(key, challenge, ttl_seconds=300)
            detail = "Doğrulama kodu hatalı."
        log_auth(
            db,
            username=challenge["username"],
            auth_source=challenge.get("auth_source", "local"),
            ip_address=ip,
            event_type="2fa_failed",
            details=detail,
            success=False,
        )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=detail)

    store.delete(key)
    user = db.get(User, challenge["uid"])
    if not user or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Kullanıcı bulunamadı.")

    log_auth(
        db,
        username=user.username,
        auth_source=user.auth_source,
        ip_address=ip,
        event_type="2fa_success",
        details="2FA doğrulaması başarılı, oturum açıldı.",
        success=True,
    )
    return _issue_session_response(db, user, sec_cfg.idle_timeout_minutes)


@router.post("/logout")
def logout(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if credentials:
        try:
            payload = decode_access_token(credentials.credentials)
            sid = payload.get("sid")
            if sid:
                get_state_store().delete(f"session:{sid}")
        except Exception:
            pass
    log_auth(
        db,
        username=current_user.username,
        auth_source=current_user.auth_source,
        ip_address=get_client_ip(request),
        event_type="logout",
        details="Kullanıcı çıkış yaptı.",
        success=True,
    )
    return {"message": "Oturum kapatıldı."}


@router.get("/me", response_model=UserProfile)
def me(current_user: User = Depends(get_current_user)):
    return _build_user_profile(current_user)


@router.post("/change-password")
def change_password(
    payload: ChangePasswordRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if current_user.auth_source != "local":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Active Directory kullanıcılarının şifreleri AD üzerinden değiştirilmelidir.",
        )
    if not current_user.password_hash or not verify_password(payload.current_password, current_user.password_hash):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Mevcut şifre hatalı.")

    current_user.password_hash = hash_password(payload.new_password)
    db.commit()
    log_audit(
        db,
        user_id=current_user.id,
        username=current_user.username,
        role=current_user.role,
        ip_address=get_client_ip(request),
        action="change_password",
        target=current_user.username,
        summary="Kullanıcı kendi şifresini güncelledi.",
    )
    return {"message": "Şifre başarıyla güncellendi."}
