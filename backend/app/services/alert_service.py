from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from email.message import EmailMessage
import hashlib
import logging
import smtplib
import ssl
import threading
from urllib.request import HTTPRedirectHandler, HTTPSHandler, Request as UrlRequest, build_opener
import json

from sqlalchemy import desc, select
from sqlalchemy.orm import Session, joinedload

from app.core.store import get_state_store
from app.database import SessionLocal
from app.drivers.factory import get_driver_for_device
from app.models.alert import AlertEvent
from app.models.backup import ConfigBackup
from app.models.device import Device
from app.schemas.alert import DeviceHealthItem, HealthOverviewResponse, TestNotificationResponse
from app.services.settings_service import SecretDecryptError, get_alert_settings, get_smtp_settings

logger = logging.getLogger("cisco_web_manager.alerts")
_HEALTH_CACHE_KEY = "cache:health_overview"
_BG_REFRESH_LOCK = threading.Lock()
_BG_REFRESH_RUNNING = False


class _HttpsOnlyRedirect(HTTPRedirectHandler):
    """Follow redirects only when the target is https (no downgrade / file:// / ftp://)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.lower().startswith("https://"):
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def is_https_webhook_url(url: str) -> bool:
    return url.strip().lower().startswith("https://")


def _post_webhook(url: str, payload: dict) -> tuple[bool, str]:
    if not is_https_webhook_url(url):
        return False, "Webhook adresi https:// ile başlamalıdır."
    try:
        data = json.dumps(payload).encode("utf-8")
        req = UrlRequest(url.strip(), data=data, headers={"Content-Type": "application/json"}, method="POST")
        opener = build_opener(HTTPSHandler(context=ssl.create_default_context()), _HttpsOnlyRedirect())
        with opener.open(req, timeout=5) as resp:
            if 200 <= resp.status < 300:
                return True, f"HTTP {resp.status}"
            return False, f"HTTP {resp.status}"
    except Exception as exc:
        logger.warning("Webhook delivery failed: %s", exc)
        return False, "Webhook gönderilemedi"


def _send_alert_email(db: Session, recipients: list[str], title: str, message: str) -> tuple[bool, str]:
    try:
        smtp_cfg = get_smtp_settings(db, decrypt_password=True)
    except SecretDecryptError:
        return False, "SMTP parolası çözülemedi"
    if not smtp_cfg.enabled or not smtp_cfg.host.strip():
        logger.info("[DEV ALERT EMAIL] To=%s Subject=%s Body=%s", recipients, title, message)
        return True, "SMTP devre dışı (geliştirme günlüğüne yazıldı)"

    try:
        msg = EmailMessage()
        msg["Subject"] = f"[Cisco Web Manager] {title}"
        msg["From"] = smtp_cfg.from_email or smtp_cfg.username or "alerts@cisco-web-manager.local"
        msg["To"] = ", ".join(recipients)
        msg.set_content(message)
        with smtplib.SMTP(smtp_cfg.host, smtp_cfg.port, timeout=10) as server:
            if smtp_cfg.use_tls:
                server.starttls(context=ssl.create_default_context())
            if smtp_cfg.username and smtp_cfg.password:
                server.login(smtp_cfg.username, smtp_cfg.password)
            server.send_message(msg)
        return True, "SMTP ile gönderildi"
    except Exception as exc:
        logger.warning("Alert SMTP delivery failed: %s", exc)
        return False, "SMTP gönderimi başarısız"


def dispatch_alert_channels(db: Session, severity: str, title: str, message: str) -> tuple[list[str], list[str]]:
    """Send alert notification to enabled Microsoft Teams, Slack, and Email channels."""
    cfg = get_alert_settings(db)
    channels: list[str] = []
    details: list[str] = []
    color = "dc2626" if severity == "critical" else ("f59e0b" if severity == "warning" else "06b6d4")

    if cfg.teams_webhook_url.strip():
        ok, info = _post_webhook(
            cfg.teams_webhook_url.strip(),
            {
                "@type": "MessageCard",
                "@context": "http://schema.org/extensions",
                "themeColor": color,
                "summary": title,
                "sections": [
                    {
                        "activityTitle": f"Cisco Web Manager ({severity.upper()})",
                        "activitySubtitle": title,
                        "text": message,
                    }
                ],
            },
        )
        channels.append("teams")
        details.append(f"Microsoft Teams: {'Başarılı' if ok else 'Hata'} ({info})")

    if cfg.slack_webhook_url.strip():
        emoji = ":rotating_light:" if severity == "critical" else ":warning:"
        ok, info = _post_webhook(
            cfg.slack_webhook_url.strip(),
            {"text": f"{emoji} *Cisco Web Manager — {title}*\n{message}"},
        )
        channels.append("slack")
        details.append(f"Slack: {'Başarılı' if ok else 'Hata'} ({info})")

    if cfg.email_enabled and cfg.email_recipients.strip():
        recips = [e.strip() for e in cfg.email_recipients.split(",") if e.strip()]
        if recips:
            ok, info = _send_alert_email(db, recips, title, message)
            channels.append("email")
            details.append(f"E-posta ({len(recips)} alıcı): {'Başarılı' if ok else 'Hata'} ({info})")

    if not channels:
        channels.append("in_app")
        details.append("Uygulama içi uyarı kaydedildi (Teams/Slack/Email webhook tanımlı değil).")

    return channels, details


def _create_alert_if_new(
    db: Session,
    *,
    severity: str,
    category: str,
    device: Device,
    title: str,
    message: str,
) -> bool:
    existing = db.scalar(
        select(AlertEvent).where(
            AlertEvent.device_id == device.id,
            AlertEvent.category == category,
            AlertEvent.is_acknowledged.is_(False),
        )
    )
    if existing:
        return False

    channels, _ = dispatch_alert_channels(db, severity, title, message)
    db.add(
        AlertEvent(
            severity=severity,
            category=category,
            device_id=device.id,
            device_hostname=device.hostname,
            title=title,
            message=message,
            notified_channels=",".join(channels),
        )
    )
    db.commit()
    return True


def _probe_single_device_health(device_id: int, cpu_threshold: int, memory_threshold: int, detect_drift: bool) -> dict:
    """Thread-safe worker probing one device's health over SSH or Mock."""
    db = SessionLocal()
    try:
        dev = db.scalar(
            select(Device).options(joinedload(Device.credential_profile)).where(Device.id == device_id)
        )
        if not dev:
            return {}
        if dev.status == "offline":
            return {
                "item": DeviceHealthItem(
                    device_id=dev.id,
                    hostname=dev.hostname,
                    ip_address=dev.ip_address,
                    location=dev.location,
                    model=dev.model,
                    status="offline",
                    cpu_percent=0,
                    memory_percent=0,
                    temperature_c=0,
                    uptime="Erişilemiyor",
                    interfaces_up=0,
                    interfaces_total=0,
                    poe_used_watts=0.0,
                    poe_budget_watts=0.0,
                ),
                "offline": True,
            }

        driver = get_driver_for_device(dev)
        health = driver.get_health()
        drift = False
        if detect_drift and dev.driver_mode == "mock":
            # Fast drift check for mock; for live SSH devices only check drift during explicit scan
            latest_bk = db.scalar(
                select(ConfigBackup)
                .where(ConfigBackup.device_id == dev.id)
                .order_by(desc(ConfigBackup.created_at), desc(ConfigBackup.id))
                .limit(1)
            )
            if latest_bk:
                live_hash = hashlib.sha256(driver.get_running_config().encode("utf-8")).hexdigest()
                drift = live_hash != latest_bk.config_hash

        cpu_over = health.cpu_percent >= cpu_threshold
        mem_over = health.memory_percent >= memory_threshold
        return {
            "item": DeviceHealthItem(
                device_id=dev.id,
                hostname=dev.hostname,
                ip_address=dev.ip_address,
                location=dev.location,
                model=dev.model,
                status=dev.status,
                cpu_percent=health.cpu_percent,
                memory_percent=health.memory_percent,
                temperature_c=health.temperature_c,
                uptime=health.uptime,
                interfaces_up=health.interfaces_up,
                interfaces_total=health.interfaces_total,
                poe_used_watts=health.poe_used_watts,
                poe_budget_watts=health.poe_budget_watts,
                config_drift=drift,
                cpu_alert=cpu_over,
                memory_alert=mem_over,
            ),
            "offline": False,
        }
    except Exception as exc:
        logger.debug("Health probe skipped for device_id=%s: %s", device_id, exc)
        return {}
    finally:
        db.close()


def collect_health_and_evaluate(
    db: Session, *, create_alerts: bool = False, allowed_ids: set[int] | None = None
) -> HealthOverviewResponse:
    alert_cfg = get_alert_settings(db)
    dev_stmt = select(Device).order_by(Device.hostname)
    if allowed_ids is not None:
        dev_stmt = dev_stmt.where(Device.id.in_(allowed_ids)) if allowed_ids else dev_stmt.where(Device.id == -1)
    devices = db.scalars(dev_stmt).all()
    dev_by_id = {d.id: d for d in devices}

    items: list[DeviceHealthItem] = []
    if devices:
        with ThreadPoolExecutor(max_workers=min(6, len(devices))) as pool:
            futs = [
                pool.submit(
                    _probe_single_device_health,
                    d.id,
                    alert_cfg.cpu_threshold,
                    alert_cfg.memory_threshold,
                    alert_cfg.detect_config_drift,
                )
                for d in devices
            ]
            for f in as_completed(futs):
                res = f.result()
                if res and "item" in res:
                    items.append(res["item"])

    items.sort(key=lambda x: x.hostname)
    new_alerts = 0

    if create_alerts and alert_cfg.enabled:
        for it in items:
            dev = dev_by_id.get(it.device_id)
            if not dev:
                continue
            if it.status == "offline":
                if _create_alert_if_new(
                    db,
                    severity="critical",
                    category="device_offline",
                    device=dev,
                    title=f"Cihaz Erişilemiyor: {dev.hostname}",
                    message=f"{dev.hostname} ({dev.ip_address} - {dev.location}) çevrimdışı durumda.",
                ):
                    new_alerts += 1
            else:
                if it.cpu_alert and _create_alert_if_new(
                    db,
                    severity="warning",
                    category="high_cpu",
                    device=dev,
                    title=f"Yüksek CPU Kullanımı: {dev.hostname} (%{it.cpu_percent})",
                    message=f"{dev.hostname} CPU kullanımı %{it.cpu_percent} ile belirlenen %{alert_cfg.cpu_threshold} eşiğini aştı.",
                ):
                    new_alerts += 1
                if it.memory_alert and _create_alert_if_new(
                    db,
                    severity="warning",
                    category="high_memory",
                    device=dev,
                    title=f"Yüksek Bellek Kullanımı: {dev.hostname} (%{it.memory_percent})",
                    message=f"{dev.hostname} RAM kullanımı %{it.memory_percent} ile belirlenen %{alert_cfg.memory_threshold} eşiğini aştı.",
                ):
                    new_alerts += 1
                if it.config_drift and _create_alert_if_new(
                    db,
                    severity="warning",
                    category="config_drift",
                    device=dev,
                    title=f"Konfigürasyon Farkı (Config Drift): {dev.hostname}",
                    message=f"{dev.hostname} üzerinde son alınan yedekten farklı çalışan konfigürasyon tespit edildi.",
                ):
                    new_alerts += 1

    response = HealthOverviewResponse(
        cpu_threshold=alert_cfg.cpu_threshold,
        memory_threshold=alert_cfg.memory_threshold,
        checked_at=datetime.now(timezone.utc),
        devices=items,
        new_alerts_created=new_alerts,
    )
    if allowed_ids is None:  # a scoped (partial) result must never replace the global cache
        get_state_store().set_json(_HEALTH_CACHE_KEY, response.model_dump(mode="json"), ttl_seconds=300)
    return response


def _trigger_background_health_refresh() -> None:
    global _BG_REFRESH_RUNNING
    with _BG_REFRESH_LOCK:
        if _BG_REFRESH_RUNNING:
            return
        _BG_REFRESH_RUNNING = True

    def _run():
        global _BG_REFRESH_RUNNING
        db = SessionLocal()
        try:
            collect_health_and_evaluate(db, create_alerts=True)
        except Exception as exc:
            logger.debug("Background health refresh warning: %s", exc)
        finally:
            db.close()
            with _BG_REFRESH_LOCK:
                _BG_REFRESH_RUNNING = False

    threading.Thread(target=_run, daemon=True).start()


def get_cached_health_overview(db: Session) -> HealthOverviewResponse:
    """Instant (<15ms) health overview from cache; triggers async refresh if cache is cold."""
    cached = get_state_store().get_json(_HEALTH_CACHE_KEY)
    if cached:
        return HealthOverviewResponse(**cached)

    # If only mock devices exist, collect synchronously (fast ~5ms); if real SSH devices exist, return immediate summary + refresh in background!
    has_real_ssh = db.scalar(select(Device.id).where(Device.driver_mode == "netmiko").limit(1)) is not None
    if not has_real_ssh:
        return collect_health_and_evaluate(db, create_alerts=False)

    alert_cfg = get_alert_settings(db)
    devices = db.scalars(select(Device).order_by(Device.hostname)).all()
    placeholders = [
        DeviceHealthItem(
            device_id=d.id,
            hostname=d.hostname,
            ip_address=d.ip_address,
            location=d.location,
            model=d.model,
            status=d.status,
            cpu_percent=0,
            memory_percent=0,
            temperature_c=0,
            uptime="Arka planda taranıyor...",
            interfaces_up=0,
            interfaces_total=0,
            poe_used_watts=0.0,
            poe_budget_watts=0.0,
        )
        for d in devices
    ]
    _trigger_background_health_refresh()
    return HealthOverviewResponse(
        cpu_threshold=alert_cfg.cpu_threshold,
        memory_threshold=alert_cfg.memory_threshold,
        checked_at=datetime.now(timezone.utc),
        devices=placeholders,
        new_alerts_created=0,
    )


def send_test_notification(db: Session) -> TestNotificationResponse:
    channels, details = dispatch_alert_channels(
        db,
        "info",
        "Test Bildirimi — Cisco Web Manager",
        "Bu bir bağlantı test mesajıdır. Bildirim kanallarınız başarıyla yapılandırıldı.",
    )
    return TestNotificationResponse(success=True, channels_tested=channels, details=details)
