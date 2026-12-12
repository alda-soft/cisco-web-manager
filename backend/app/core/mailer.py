import logging
import smtplib
import ssl
from email.message import EmailMessage
from typing import Any

from app.config import get_settings

logger = logging.getLogger("cisco_web_manager.mailer")


def send_otp_email(to_email: str, otp_code: str, smtp_config: dict[str, Any]) -> tuple[bool, str | None]:
    """
    Send a 6-digit OTP email via configured SMTP server.
    In development mode when SMTP is disabled/unconfigured, logs the code and returns a dev preview hint.
    Returns (sent_successfully, dev_preview_code_or_none).
    """
    settings = get_settings()
    enabled = bool(smtp_config.get("enabled", False))
    host = (smtp_config.get("host") or "").strip()

    if not enabled or not host:
        if not settings.is_development:
            logger.error("SMTP yapılandırılmamış; 2FA kodu gönderilemedi (Recipient=%s).", to_email)
            return False, None
        logger.warning("[DEV 2FA OTP] Recipient=%s Code=%s (SMTP not configured)", to_email, otp_code)
        print(f"\n[Cisco Web Manager - 2FA OTP] {to_email} -> {otp_code} (5 dakika geçerli)\n")
        return True, otp_code

    port = int(smtp_config.get("port") or 587)
    username = (smtp_config.get("username") or "").strip()
    password = smtp_config.get("password") or ""
    from_email = (smtp_config.get("from_email") or username or "noreply@cisco-web-manager.local").strip()
    use_tls = bool(smtp_config.get("use_tls", True))

    msg = EmailMessage()
    msg["Subject"] = "Cisco Web Manager - Tek Kullanımlık Giriş Kodu (2FA)"
    msg["From"] = from_email
    msg["To"] = to_email
    msg.set_content(
        f"Merhaba,\n\n"
        f"Cisco Web Manager giriş doğrulama kodunuz: {otp_code}\n\n"
        f"Bu kod 5 dakika süreyle geçerlidir. Eğer bu giriş denemesini siz yapmadıysanız "
        f"sistem yöneticinizle iletişime geçiniz.\n"
    )

    try:
        with smtplib.SMTP(host, port, timeout=10) as server:
            if use_tls:
                server.starttls(context=ssl.create_default_context())
            if username and password:
                server.login(username, password)
            server.send_message(msg)
        return True, None
    except Exception as exc:
        logger.error("SMTP send failed: %s", exc)
        return False, None
