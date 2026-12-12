from email.message import EmailMessage
import logging
import smtplib
import socket
import ssl
import time
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import get_client_ip, require_permission
from app.core.ldap_auth import authenticate_ad_user
from app.core.radius_auth import authenticate_radius_user
from app.core.rbac import ROLE_LABELS, Permission
from app.database import get_db
from app.models.user import User
from app.schemas.settings import AdSettings, AllSystemSettings, RadiusSettings, SmtpSettings
from app.services.alert_service import is_https_webhook_url
from app.services.logging_service import log_audit
from app.services.settings_service import (
    SecretDecryptError,
    get_all_settings,
    get_radius_settings,
    get_smtp_settings,
    update_all_settings,
)

router = APIRouter(prefix="/api/settings", tags=["System Settings"])
logger = logging.getLogger("cisco_web_manager.settings")

_MASKED = "********"
_REENTER_SECRET = "Bağlantı bilgileri değiştiği için kayıtlı parola/secret kullanılamaz; lütfen yeniden girin."


def _smtp_target_unchanged(cfg: SmtpSettings, saved: SmtpSettings) -> bool:
    return (
        cfg.host.strip() == saved.host.strip()
        and cfg.port == saved.port
        and cfg.username.strip() == saved.username.strip()
    )


def _radius_target_unchanged(cfg: dict, saved: RadiusSettings) -> bool:
    return (
        (cfg.get("server_host") or "").strip() == saved.server_host.strip()
        and cfg.get("server_port") == saved.server_port
        and (cfg.get("secondary_host") or "").strip() == saved.secondary_host.strip()
        and cfg.get("secondary_port") == saved.secondary_port
    )


class TestAdRequest(BaseModel):
    ad: AdSettings
    test_username: str = Field(default="", max_length=150)
    test_password: str = Field(default="", max_length=200)


class TestAdResponse(BaseModel):
    success: bool
    message: str
    latency_ms: int = 0
    matched_role: str | None = None
    full_name: str | None = None
    email: str | None = None
    groups: list[str] = Field(default_factory=list)


class TestSmtpRequest(BaseModel):
    smtp: SmtpSettings
    to_email: str = Field(..., min_length=5, max_length=255)


class TestSmtpResponse(BaseModel):
    success: bool
    message: str
    latency_ms: int = 0


class TestRadiusRequest(BaseModel):
    radius: RadiusSettings
    test_username: str = Field(..., min_length=1, max_length=150)
    test_password: str = Field(..., min_length=1, max_length=200)
    challenge_state: str = Field(default="", max_length=512)


class TestRadiusResponse(BaseModel):
    success: bool
    status: str  # "accept" | "challenge" | "reject" | "error"
    message: str
    latency_ms: int = 0
    server_used: str = ""
    matched_role: str | None = None
    challenge_state: str = ""
    attributes: list[str] = Field(default_factory=list)


def _extract_group_cn(dn: str) -> str:
    first = dn.split(",")[0].strip()
    if first.lower().startswith("cn="):
        return first[3:].strip()
    return dn


@router.get("", response_model=AllSystemSettings)
def read_settings(
    _: User = Depends(require_permission(Permission.MANAGE_SETTINGS)),
    db: Session = Depends(get_db),
):
    return get_all_settings(db)


@router.put("", response_model=AllSystemSettings)
def save_settings(
    payload: AllSystemSettings,
    request: Request,
    current_user: User = Depends(require_permission(Permission.MANAGE_SETTINGS)),
    db: Session = Depends(get_db),
):
    if payload.smtp.password == _MASKED and not _smtp_target_unchanged(payload.smtp, get_smtp_settings(db)):
        raise HTTPException(status_code=400, detail=_REENTER_SECRET)
    if payload.radius.shared_secret == _MASKED and not _radius_target_unchanged(
        payload.radius.model_dump(), get_radius_settings(db)
    ):
        raise HTTPException(status_code=400, detail=_REENTER_SECRET)
    for hook in (payload.alerts.teams_webhook_url, payload.alerts.slack_webhook_url):
        if hook.strip() and not is_https_webhook_url(hook):
            raise HTTPException(status_code=400, detail="Webhook adresleri https:// ile başlamalıdır.")
    updated = update_all_settings(db, payload)
    log_audit(
        db,
        user_id=current_user.id,
        username=current_user.username,
        role=current_user.role,
        ip_address=get_client_ip(request),
        action="settings_update",
        target="system_settings",
        summary="Sistem ayarları (AD/SMTP/Güvenlik/Syslog) güncellendi.",
    )
    return updated


@router.post("/test-ad", response_model=TestAdResponse)
def test_ad_connection(
    payload: TestAdRequest,
    _: User = Depends(require_permission(Permission.MANAGE_SETTINGS)),
):
    started = time.perf_counter()
    ad_dict = payload.ad.model_dump()
    ad_dict["enabled"] = True
    server_url = (ad_dict.get("server_url") or "").strip()

    if not server_url:
        return TestAdResponse(success=False, message="LDAP Sunucu URL alanı boş olamaz.")

    # If test credentials are provided, run full bind + group mapping verification
    if payload.test_username.strip():
        if not payload.test_password:
            return TestAdResponse(success=False, message="Kullanıcı doğrulama testi için şifre giriniz.")
        res = authenticate_ad_user(payload.test_username.strip(), payload.test_password, ad_dict)
        elapsed = max(1, int((time.perf_counter() - started) * 1000))
        short_groups = [_extract_group_cn(g) for g in (res.groups or [])]
        if res.success:
            role_label = ROLE_LABELS.get(res.mapped_role, res.mapped_role.value)
            return TestAdResponse(
                success=True,
                message=f"AD bağlantısı ve kullanıcı doğrulaması başarılı ({elapsed} ms). Eşleşen rol: {role_label}.",
                latency_ms=elapsed,
                matched_role=f"{res.mapped_role.value} ({role_label})",
                full_name=res.full_name,
                email=res.email,
                groups=short_groups,
            )
        logger.info("AD test failed: %s", res.error)
        return TestAdResponse(
            success=False,
            message=f"AD doğrulaması başarısız: {res.internal_error or res.error or 'bilinmeyen hata'}"[:300],
            latency_ms=elapsed,
        )

    # Otherwise perform TCP + TLS/port reachability test
    try:
        parsed = urlparse(server_url if "://" in server_url else f"ldap://{server_url}")
        host = parsed.hostname
        if not host:
            return TestAdResponse(success=False, message="Geçersiz LDAP URL formatı.")
        default_port = 636 if parsed.scheme.lower() == "ldaps" else 389
        port = parsed.port or default_port
        with socket.create_connection((host, port), timeout=5):
            pass
        elapsed = max(1, int((time.perf_counter() - started) * 1000))
        return TestAdResponse(
            success=True,
            message=f"AD sunucusuna TCP erişimi başarılı: {host}:{port} ({elapsed} ms). Rol/grup eşleştirmesini doğrulamak için test kullanıcısı girip tekrar test edebilirsiniz.",
            latency_ms=elapsed,
        )
    except Exception as exc:
        elapsed = max(1, int((time.perf_counter() - started) * 1000))
        logger.info("AD reachability test failed: %s", exc)
        return TestAdResponse(success=False, message="AD sunucusuna bağlanılamadı.", latency_ms=elapsed)


@router.post("/test-smtp", response_model=TestSmtpResponse)
def test_smtp_connection(
    payload: TestSmtpRequest,
    _: User = Depends(require_permission(Permission.MANAGE_SETTINGS)),
    db: Session = Depends(get_db),
):
    started = time.perf_counter()
    cfg = payload.smtp
    host = cfg.host.strip()
    if not host:
        return TestSmtpResponse(success=False, message="SMTP Host alanı boş olamaz.")

    password = cfg.password
    if password == _MASKED:
        try:
            saved = get_smtp_settings(db, decrypt_password=True)
        except SecretDecryptError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        if not _smtp_target_unchanged(cfg, saved):
            raise HTTPException(status_code=400, detail=_REENTER_SECRET)
        password = saved.password

    try:
        msg = EmailMessage()
        msg["Subject"] = "[Cisco Web Manager] SMTP Test E-postası"
        msg["From"] = cfg.from_email.strip() or cfg.username.strip() or "noreply@cisco-web-manager.local"
        msg["To"] = payload.to_email.strip()
        msg.set_content(
            "Merhaba,\n\n"
            "Bu e-posta Cisco Web Manager Sistem Ayarları üzerinden gönderilen SMTP doğrulama testidir.\n"
            "Bu mesajı aldıysanız 2FA OTP ve sistem uyarı e-postaları sorunsuz çalışıyor demektir.\n"
        )

        tls_context = ssl.create_default_context()
        if cfg.port == 465:
            with smtplib.SMTP_SSL(host, cfg.port, timeout=10, context=tls_context) as server:
                if cfg.username.strip() and password:
                    server.login(cfg.username.strip(), password)
                server.send_message(msg)
        else:
            with smtplib.SMTP(host, cfg.port, timeout=10) as server:
                server.ehlo()
                if cfg.use_tls:
                    server.starttls(context=tls_context)
                    server.ehlo()
                if cfg.username.strip() and password:
                    server.login(cfg.username.strip(), password)
                server.send_message(msg)

        elapsed = max(1, int((time.perf_counter() - started) * 1000))
        return TestSmtpResponse(
            success=True,
            message=f"Test e-postası '{payload.to_email.strip()}' adresine başarıyla gönderildi ({elapsed} ms).",
            latency_ms=elapsed,
        )
    except Exception as exc:
        elapsed = max(1, int((time.perf_counter() - started) * 1000))
        logger.info("SMTP test failed (%s:%s): %s", host, cfg.port, exc)
        return TestSmtpResponse(success=False, message="SMTP bağlantı / gönderim hatası.", latency_ms=elapsed)


@router.post("/test-radius", response_model=TestRadiusResponse)
def test_radius_connection(
    payload: TestRadiusRequest,
    _: User = Depends(require_permission(Permission.MANAGE_SETTINGS)),
    db: Session = Depends(get_db),
):
    started = time.perf_counter()
    rad_dict = payload.radius.model_dump()
    rad_dict["enabled"] = True

    if rad_dict.get("shared_secret") == _MASKED:
        try:
            saved = get_radius_settings(db, decrypt_secret_value=True)
        except SecretDecryptError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        if not _radius_target_unchanged(rad_dict, saved):
            raise HTTPException(status_code=400, detail=_REENTER_SECRET)
        rad_dict["shared_secret"] = saved.shared_secret

    res = authenticate_radius_user(
        payload.test_username.strip(),
        payload.test_password,
        rad_dict,
        state_hex=payload.challenge_state.strip() or None,
    )
    elapsed = max(1, int((time.perf_counter() - started) * 1000))

    if res.status == "accept":
        role_text = (
            f"{res.mapped_role.value} ({ROLE_LABELS.get(res.mapped_role, res.mapped_role.value)})"
            if res.mapped_role
            else None
        )
        role_note = f" Eşleşen rol: {role_text}." if role_text else " (RADIUS attribute ile rol eşleşmedi — mevcut kullanıcı rolü veya grup eşleştirmesi gerekir.)"
        return TestRadiusResponse(
            success=True,
            status="accept",
            message=f"RADIUS Access-Accept ({res.server_used}, {elapsed} ms).{role_note}",
            latency_ms=elapsed,
            server_used=res.server_used,
            matched_role=role_text,
            attributes=res.attributes,
        )
    if res.status == "challenge":
        return TestRadiusResponse(
            success=True,
            status="challenge",
            message=f"RADIUS Access-Challenge ({res.server_used}, {elapsed} ms): {res.reply_message}",
            latency_ms=elapsed,
            server_used=res.server_used,
            challenge_state=res.state_hex,
            attributes=res.attributes,
        )
    logger.info("RADIUS test failed (status=%s): %s", res.status, res.error)
    return TestRadiusResponse(
        success=False,
        status="error",
        message="RADIUS doğrulaması başarısız.",
        latency_ms=elapsed,
    )
