import json
import logging
from typing import Any
from sqlalchemy.orm import Session

from app.core.security import decrypt_secret, encrypt_secret
from app.models.settings import SystemSetting
from app.schemas.settings import (
    AdSettings,
    AlertSettings,
    AllSystemSettings,
    BackupSettings,
    RadiusSettings,
    SecuritySettings,
    SmtpSettings,
    SyslogSettings,
)


logger = logging.getLogger("cisco_web_manager.settings")


class SecretDecryptError(RuntimeError):
    """A stored settings secret could not be decrypted (wrong/rotated VAULT_MASTER_KEY)."""


def _decrypt_setting(enc: str, label: str) -> str:
    try:
        return decrypt_secret(enc)
    except Exception as exc:
        logger.error("Stored %s could not be decrypted (check VAULT_MASTER_KEY / VAULT_MASTER_KEY_OLD): %s", label, exc)
        raise SecretDecryptError(
            f"Kayıtlı {label} çözülemedi. VAULT_MASTER_KEY değişmiş olabilir; secret'ı ayarlardan yeniden girin."
        ) from exc


def _get_raw(db: Session, key: str) -> dict[str, Any]:
    row = db.get(SystemSetting, key)
    if not row:
        return {}
    try:
        return json.loads(row.value_json)
    except Exception:
        return {}


def _set_raw(db: Session, key: str, data: dict[str, Any]) -> None:
    row = db.get(SystemSetting, key)
    payload = json.dumps(data)
    if row:
        row.value_json = payload
    else:
        db.add(SystemSetting(key=key, value_json=payload))
    db.commit()


def get_ad_settings(db: Session) -> AdSettings:
    raw = _get_raw(db, "ad")
    return AdSettings(**raw) if raw else AdSettings()


def get_radius_settings(db: Session, decrypt_secret_value: bool = False) -> RadiusSettings:
    raw = _get_raw(db, "radius")
    if not raw:
        return RadiusSettings()
    enc_secret = raw.pop("encrypted_secret", "")
    model = RadiusSettings(**raw)
    if decrypt_secret_value and enc_secret:
        model.shared_secret = _decrypt_setting(enc_secret, "RADIUS shared secret")
    else:
        model.shared_secret = "********" if enc_secret else ""
    return model


def get_smtp_settings(db: Session, decrypt_password: bool = False) -> SmtpSettings:
    raw = _get_raw(db, "smtp")
    if not raw:
        return SmtpSettings()
    enc_pw = raw.pop("encrypted_password", "")
    model = SmtpSettings(**raw)
    if decrypt_password and enc_pw:
        model.password = _decrypt_setting(enc_pw, "SMTP parolası")
    else:
        model.password = "********" if enc_pw else ""
    return model


def get_security_settings(db: Session) -> SecuritySettings:
    raw = _get_raw(db, "security")
    return SecuritySettings(**raw) if raw else SecuritySettings()


def get_backup_settings(db: Session) -> BackupSettings:
    raw = _get_raw(db, "backup")
    return BackupSettings(**raw) if raw else BackupSettings()


def get_alert_settings(db: Session) -> AlertSettings:
    raw = _get_raw(db, "alerts")
    return AlertSettings(**raw) if raw else AlertSettings()


def get_syslog_settings(db: Session) -> SyslogSettings:
    raw = _get_raw(db, "syslog")
    return SyslogSettings(**raw) if raw else SyslogSettings()


def get_all_settings(db: Session) -> AllSystemSettings:
    return AllSystemSettings(
        ad=get_ad_settings(db),
        radius=get_radius_settings(db, decrypt_secret_value=False),
        smtp=get_smtp_settings(db, decrypt_password=False),
        security=get_security_settings(db),
        backup=get_backup_settings(db),
        alerts=get_alert_settings(db),
        syslog=get_syslog_settings(db),
    )


def update_all_settings(db: Session, payload: AllSystemSettings) -> AllSystemSettings:
    _set_raw(db, "ad", payload.ad.model_dump())

    existing_radius = _get_raw(db, "radius")
    radius_dict = payload.radius.model_dump()
    incoming_secret = radius_dict.pop("shared_secret", "")
    if incoming_secret and incoming_secret != "********":
        radius_dict["encrypted_secret"] = encrypt_secret(incoming_secret)
    elif existing_radius.get("encrypted_secret") and incoming_secret == "********":
        radius_dict["encrypted_secret"] = existing_radius["encrypted_secret"]
    else:
        radius_dict["encrypted_secret"] = ""
    _set_raw(db, "radius", radius_dict)

    existing_smtp = _get_raw(db, "smtp")
    smtp_dict = payload.smtp.model_dump()
    incoming_pw = smtp_dict.pop("password", "")
    if incoming_pw and incoming_pw != "********":
        smtp_dict["encrypted_password"] = encrypt_secret(incoming_pw)
    elif existing_smtp.get("encrypted_password") and incoming_pw == "********":
        smtp_dict["encrypted_password"] = existing_smtp["encrypted_password"]
    else:
        smtp_dict["encrypted_password"] = ""
    _set_raw(db, "smtp", smtp_dict)

    _set_raw(db, "security", payload.security.model_dump())
    _set_raw(db, "backup", payload.backup.model_dump())
    _set_raw(db, "alerts", payload.alerts.model_dump())
    _set_raw(db, "syslog", payload.syslog.model_dump())
    return get_all_settings(db)
