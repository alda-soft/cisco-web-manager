from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import logging
import secrets
from time import time

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials
from sqlalchemy import update
from sqlalchemy.orm import Session

from app.api.deps import (
    bearer_scheme,
    find_users_ci as _find_users_ci,
    get_client_ip,
    get_current_user,
    register_session,
    revoke_user_sessions,
    store_lock,
    throttle_check,
    throttle_clear,
    throttle_hit,
)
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
from app.schemas.user import normalize_username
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
    SecretDecryptError,
    get_ad_settings,
    get_radius_settings,
    get_security_settings,
    get_smtp_settings,
)

router = APIRouter(prefix="/api/auth", tags=["Authentication"])
logger = logging.getLogger("cisco_web_manager.auth")


def _decrypted_settings(loader, db: Session, **kwargs) -> dict:
    """Load settings that need a vault decrypt; a wrong/rotated vault key fails closed with a clear 503."""
    try:
        return loader(db, **kwargs).model_dump()
    except SecretDecryptError:
        logger.error("Vault decrypt failed while loading auth settings; check VAULT_MASTER_KEY")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Kimlik doğrulama ayarları okunamadı (vault anahtarı). Sistem yöneticinize başvurun.",
        )

GENERIC_LOGIN_ERROR = "Kullanıcı adı veya şifre hatalı."
IP_FAIL_LIMIT = 20  # failed logins per client IP per window
USER_FAIL_LIMIT = 10  # failed logins per username per window
THROTTLE_WINDOW_SECONDS = 300
CHANGE_PW_FAIL_LIMIT = 5
CHANGE_PW_WINDOW_SECONDS = 900
OTP_TTL_SECONDS = 300

_dummy_hash: str | None = None


def _dummy_verify(password: str) -> None:
    """Burn an Argon2 verification so unknown users cost the same as wrong passwords."""
    global _dummy_hash
    if _dummy_hash is None:
        _dummy_hash = hash_password("dummy-password-for-timing")
    verify_password(password, _dummy_hash)


def _is_break_glass(auth_source: str, username: str) -> bool:
    return auth_source == "local" and normalize_username(username) == normalize_username(get_settings().INIT_ADMIN_USERNAME)


def _external_name(raw: str) -> str:
    return normalize_username(raw.strip().split("\\")[-1].split("@")[0])


def _user_throttle_key(source: str, name: str) -> str:
    """Throttle/lock keys never embed the raw username (could carry ':' or other separators): hash it."""
    return f"{source}:{hashlib.sha256(name.encode('utf-8')).hexdigest()[:32]}"


def _register_failure(
    db: Session,
    *,
    ip: str,
    source: str,
    name: str,
    row: User | None,
    sec_cfg,
    now: datetime,
) -> bool:
    """Count a failed credential check (IP/username throttle + atomic DB counter). Returns True if the row got locked."""
    break_glass = row is not None and _is_break_glass(row.auth_source, row.username)
    throttle_hit("ip", ip, THROTTLE_WINDOW_SECONDS)
    if not break_glass and not _is_break_glass(source, name):
        throttle_hit("user", _user_throttle_key(source, name), THROTTLE_WINDOW_SECONDS)
    if row is None:
        return False
    db.execute(
        update(User).where(User.id == row.id).values(failed_login_attempts=User.failed_login_attempts + 1)
    )
    db.commit()
    db.refresh(row)
    if not break_glass and row.failed_login_attempts >= sec_cfg.max_failed_logins:
        row.locked_until = now + timedelta(minutes=sec_cfg.lockout_minutes)
        db.commit()
        return True
    return False


def _raise_if_locked(db: Session, user: User, ip: str, now: datetime) -> None:
    if not user.locked_until or _is_break_glass(user.auth_source, user.username):
        return
    locked_until = user.locked_until
    if locked_until.tzinfo is None:
        locked_until = locked_until.replace(tzinfo=timezone.utc)
    if locked_until > now:
        remaining_min = max(1, int((locked_until - now).total_seconds() // 60) + 1)
        log_auth(
            db,
            username=user.username,
            auth_source=user.auth_source,
            ip_address=ip,
            event_type="account_locked",
            details=f"Kilitli hesap giriş denemesi ({remaining_min} dk kaldı).",
            success=False,
        )
        raise HTTPException(
            status_code=status.HTTP_423_LOCKED,
            detail=f"Çok fazla başarısız deneme. Hesap {remaining_min} dakika boyunca kilitli.",
        )
    user.locked_until = None
    user.failed_login_attempts = 0
    db.commit()


def _check_external_rows(db: Session, rows: list[User], source: str, name: str, ip: str) -> User | None:
    """Return the existing same-source row; refuse on any foreign-source or inactive case variant."""
    if any(r.auth_source != source for r in rows):
        log_auth(
            db,
            username=name,
            auth_source=source,
            ip_address=ip,
            event_type="login_failed",
            details="Aynı kullanıcı adıyla farklı kimlik kaynağına ait hesap mevcut; giriş reddedildi.",
            success=False,
        )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=GENERIC_LOGIN_ERROR)
    if any(not r.is_active for r in rows):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Hesabınız pasif durumda.")
    return rows[0] if rows else None


def _store_challenge(ident: str, token: str, data: dict) -> None:
    """Keep at most one live OTP challenge per user: issuing a new one invalidates the previous."""
    store = get_state_store()
    with store_lock(f"otp_issue:{ident}"):
        prev = store.get_json(f"otp_user:{ident}")
        if prev and prev.get("token"):
            store.delete(f"otp:{prev['token']}")
        data = {**data, "exp": time() + OTP_TTL_SECONDS, "ident": ident}
        store.set_json(f"otp:{token}", data, ttl_seconds=OTP_TTL_SECONDS)
        store.set_json(f"otp_user:{ident}", {"token": token}, ttl_seconds=OTP_TTL_SECONDS)


def _remaining_ttl(challenge: dict) -> int:
    return max(1, int(challenge.get("exp", time() + OTP_TTL_SECONDS) - time()))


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
    username = _external_name(username)
    if not username:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=GENERIC_LOGIN_ERROR)
    existing = _check_external_rows(db, _find_users_ci(db, username), "radius", username, ip)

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
    # Index first, then write the session, both under the per-user sessions lock (see register_session)
    register_session(
        user.id,
        sid,
        session_data={"uid": user.id, "last_seen": int(time())},
        session_ttl_seconds=idle_minutes * 60,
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
    source = payload.auth_source
    lookup_name = normalize_username(payload.username) if source == "local" else _external_name(payload.username)
    if source == "local" and not any(r.auth_source == "local" for r in _find_users_ci(db, lookup_name)):
        # Turkish İ/I/ı/i typed in another case (GÖKHAN.YILMAZ for gökhan.yılmaz): accept only an unambiguous
        # local match and continue under that account's own name, so throttle and lockout stay per account.
        folded = [r for r in _find_users_ci(db, lookup_name, turkish_fold=True) if r.auth_source == "local"]
        if len(folded) == 1:
            lookup_name = normalize_username(folded[0].username)
    if not lookup_name:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=GENERIC_LOGIN_ERROR)

    # Throttle before any credential check (break-glass admin is only throttled per IP, never locked per account)
    throttle_check("ip", ip, IP_FAIL_LIMIT)
    if not _is_break_glass(source, lookup_name):
        throttle_check("user", _user_throttle_key(source, lookup_name), USER_FAIL_LIMIT)

    if source == "radius":
        existing_rows = _find_users_ci(db, lookup_name)
        same_source = next((r for r in existing_rows if r.auth_source == "radius"), None)
        if same_source:
            _raise_if_locked(db, same_source, ip, now)
        radius_cfg = _decrypted_settings(get_radius_settings, db, decrypt_secret_value=True)
        rad_res = authenticate_radius_user(payload.username, payload.password, radius_cfg)

        if rad_res.status == "challenge":
            challenge_token = secrets.token_urlsafe(32)
            _store_challenge(
                f"radius:{lookup_name}",
                challenge_token,
                {
                    "type": "radius",
                    "username": payload.username.strip(),
                    "state_hex": rad_res.state_hex,
                    "attempts": 0,
                    "auth_source": "radius",
                },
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
            if rad_res.status != "error":
                _register_failure(
                    db, ip=ip, source="radius", name=lookup_name, row=same_source, sec_cfg=sec_cfg, now=now
                )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="RADIUS kimlik doğrulaması başarısız.",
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

    if source == "ad":
        existing_rows = _find_users_ci(db, lookup_name)
        same_source = next((r for r in existing_rows if r.auth_source == "ad"), None)
        if same_source:
            _raise_if_locked(db, same_source, ip, now)
        ad_cfg = get_ad_settings(db).model_dump()
        ad_res = authenticate_ad_user(payload.username, payload.password, ad_cfg)
        if not ad_res.success:
            log_auth(
                db,
                username=payload.username,
                auth_source="ad",
                ip_address=ip,
                event_type="ad_error",
                details=ad_res.internal_error or ad_res.error or "AD doğrulama başarısız.",
                success=False,
            )
            _register_failure(db, ip=ip, source="ad", name=lookup_name, row=same_source, sec_cfg=sec_cfg, now=now)
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=ad_res.error or "Active Directory kimlik doğrulaması başarısız.",
            )

        # Sync or provision AD user in local DB (canonical lowercase username; never touch foreign-source rows)
        ad_username = _external_name(ad_res.username)
        if not ad_username:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=GENERIC_LOGIN_ERROR)
        user = _check_external_rows(db, _find_users_ci(db, ad_username), "ad", ad_username, ip)
        if not user:
            user = User(
                username=ad_username,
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
            user.role = ad_res.mapped_role.value
            user.email = ad_res.email or user.email
            user.full_name = ad_res.full_name or user.full_name
            db.commit()
            db.refresh(user)
    else:
        local_rows = [r for r in _find_users_ci(db, lookup_name) if r.auth_source == "local"]
        user = next((r for r in local_rows if r.username == payload.username.strip()), None) or (
            local_rows[0] if local_rows else None
        )
        if not user:
            _dummy_verify(payload.password)
            _register_failure(db, ip=ip, source="local", name=lookup_name, row=None, sec_cfg=sec_cfg, now=now)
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
                detail=GENERIC_LOGIN_ERROR,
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

        # Check brute-force lock (the break-glass admin is never account-locked)
        _raise_if_locked(db, user, ip, now)

        if not user.password_hash or not verify_password(payload.password, user.password_hash):
            locked = _register_failure(
                db, ip=ip, source="local", name=lookup_name, row=user, sec_cfg=sec_cfg, now=now
            )
            if locked:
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
            log_auth(
                db,
                username=user.username,
                auth_source="local",
                ip_address=ip,
                event_type="login_failed",
                details=f"Hatalı şifre (Başarısız deneme sayısı: {user.failed_login_attempts}).",
                success=False,
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=GENERIC_LOGIN_ERROR,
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
        smtp_cfg = _decrypted_settings(get_smtp_settings, db, decrypt_password=True)
        if not app_cfg.is_development and (
            not smtp_cfg.get("enabled") or not (smtp_cfg.get("host") or "").strip()
        ):
            log_auth(
                db,
                username=user.username,
                auth_source=user.auth_source,
                ip_address=ip,
                event_type="2fa_failed",
                details="SMTP yapılandırılmamış; 2FA kodu gönderilemedi.",
                success=False,
            )
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="SMTP yapılandırılmamış. 2FA doğrulama kodu gönderilemiyor; lütfen sistem yöneticinize başvurun.",
            )
        otp_code = generate_otp_code(6)
        challenge_token = secrets.token_urlsafe(32)
        sent, dev_hint = send_otp_email(user.email, otp_code, smtp_cfg)
        if not sent:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail="2FA doğrulama e-postası gönderilemedi. SMTP ayarlarını kontrol edin.",
            )
        _store_challenge(
            f"uid:{user.id}",
            challenge_token,
            {
                "type": "email",
                "uid": user.id,
                "username": user.username,
                "code": otp_code,
                "attempts": 0,
                "auth_source": user.auth_source,
            },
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
    sec_cfg = get_security_settings(db)
    now = datetime.now(timezone.utc)
    throttle_check("ip", ip, IP_FAIL_LIMIT)

    # The attempt counter is a read-modify-write: serialise it per challenge (RADIUS lock covers the network round-trip)
    with store_lock(f"verify:{payload.challenge_token}", ttl_seconds=70, wait_seconds=5.0):
        challenge = store.get_json(key)
        if not challenge:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Doğrulama kodunun süresi dolmuş veya geçersiz. Tekrar giriş yapın.",
            )
        ident = challenge.get("ident", "")

        # Branch 1: RADIUS Access-Challenge OTP Verification
        if challenge.get("type") == "radius":
            r_name = _external_name(challenge["username"])
            throttle_check("user", _user_throttle_key("radius", r_name), USER_FAIL_LIMIT)
            r_row = next((r for r in _find_users_ci(db, r_name) if r.auth_source == "radius"), None)
            if r_row:
                _raise_if_locked(db, r_row, ip, now)
            radius_cfg = _decrypted_settings(get_radius_settings, db, decrypt_secret_value=True)
            rad_res = authenticate_radius_user(
                challenge["username"],
                payload.code.strip(),
                radius_cfg,
                state_hex=challenge.get("state_hex") or None,
            )
            if rad_res.status == "challenge":
                challenge["state_hex"] = rad_res.state_hex
                store.set_json(key, challenge, ttl_seconds=_remaining_ttl(challenge))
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
                    store.delete(f"otp_user:{ident}")
                    detail = "Çok fazla hatalı RADIUS 2FA denemesi. Giriş iptal edildi."
                else:
                    store.set_json(key, challenge, ttl_seconds=_remaining_ttl(challenge))
                    detail = "RADIUS 2FA kodu doğrulanamadı."
                if rad_res.status != "error":
                    _register_failure(
                        db, ip=ip, source="radius", name=r_name, row=r_row, sec_cfg=sec_cfg, now=now
                    )
                log_auth(
                    db,
                    username=challenge["username"],
                    auth_source="radius",
                    ip_address=ip,
                    event_type="2fa_failed",
                    details=rad_res.error or detail,
                    success=False,
                )
                raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=detail)

            store.delete(key)
            store.delete(f"otp_user:{ident}")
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
        user = db.get(User, challenge["uid"])
        if user:
            _raise_if_locked(db, user, ip, now)
        if not hmac.compare_digest(str(challenge["code"]).encode(), payload.code.strip().encode()):
            challenge["attempts"] = int(challenge.get("attempts", 0)) + 1
            if challenge["attempts"] >= 5:
                store.delete(key)
                store.delete(f"otp_user:{ident}")
                detail = "Çok fazla hatalı 2FA kodu girildi. Giriş iptal edildi."
            else:
                store.set_json(key, challenge, ttl_seconds=_remaining_ttl(challenge))
                detail = "Doğrulama kodu hatalı."
            # Failed OTPs count per user across challenges, into the same lockout as password failures
            locked = False
            if user:
                locked = _register_failure(
                    db,
                    ip=ip,
                    source=user.auth_source,
                    name=normalize_username(user.username),
                    row=user,
                    sec_cfg=sec_cfg,
                    now=now,
                )
            else:
                throttle_hit("ip", ip, THROTTLE_WINDOW_SECONDS)
            if locked:
                store.delete(key)
                store.delete(f"otp_user:{ident}")
                detail = f"{sec_cfg.max_failed_logins} başarısız deneme nedeniyle hesap {sec_cfg.lockout_minutes} dakika kilitlendi."
            log_auth(
                db,
                username=challenge["username"],
                auth_source=challenge.get("auth_source", "local"),
                ip_address=ip,
                event_type="2fa_failed",
                details=detail,
                success=False,
            )
            raise HTTPException(
                status_code=status.HTTP_423_LOCKED if locked else status.HTTP_401_UNAUTHORIZED,
                detail=detail,
            )

        store.delete(key)
        store.delete(f"otp_user:{ident}")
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
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if current_user.auth_source != "local":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Active Directory kullanıcılarının şifreleri AD üzerinden değiştirilmelidir.",
        )
    throttle_check("chpw", str(current_user.id), CHANGE_PW_FAIL_LIMIT)
    if not current_user.password_hash or not verify_password(payload.current_password, current_user.password_hash):
        throttle_hit("chpw", str(current_user.id), CHANGE_PW_WINDOW_SECONDS)
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Mevcut şifre hatalı.")
    throttle_clear("chpw", str(current_user.id))

    current_user.password_hash = hash_password(payload.new_password)
    db.commit()
    keep_sid = None
    if credentials:
        try:
            keep_sid = decode_access_token(credentials.credentials).get("sid")
        except Exception:
            keep_sid = None
    revoke_user_sessions(current_user.id, keep_sid=keep_sid)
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
