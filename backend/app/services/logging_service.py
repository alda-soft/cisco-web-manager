import json
import logging
import socket
from typing import Any
from sqlalchemy.orm import Session

from app.models.log import AuditLog, AuthLog, CommandLog
from app.services.settings_service import get_syslog_settings

logger = logging.getLogger("cisco_web_manager.audit")


def _forward_syslog(db: Session, facility_tag: str, message: str) -> None:
    try:
        cfg = get_syslog_settings(db)
        if not cfg.enabled or not cfg.host.strip():
            return
        packet = f"<134>cisco-web-manager[{facility_tag}]: {message}".encode("utf-8", errors="ignore")
        if cfg.protocol == "tcp":
            with socket.create_connection((cfg.host.strip(), cfg.port), timeout=2) as sock:
                sock.sendall(packet + b"\n")
        else:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(1)
                sock.sendto(packet, (cfg.host.strip(), cfg.port))
    except Exception as exc:
        logger.debug("Syslog forward skipped/failed: %s", exc)


def log_audit(
    db: Session,
    *,
    username: str,
    action: str,
    summary: str,
    user_id: int | None = None,
    role: str = "",
    ip_address: str = "",
    device_id: int | None = None,
    device_hostname: str = "",
    target: str = "",
    before_state: dict[str, Any] | str | None = None,
    after_state: dict[str, Any] | str | None = None,
    status: str = "success",
) -> AuditLog:
    before_str = json.dumps(before_state, ensure_ascii=False) if isinstance(before_state, dict) else (before_state or "")
    after_str = json.dumps(after_state, ensure_ascii=False) if isinstance(after_state, dict) else (after_state or "")

    entry = AuditLog(
        user_id=user_id,
        username=username,
        role=role,
        ip_address=ip_address,
        device_id=device_id,
        device_hostname=device_hostname,
        action=action,
        target=target,
        before_state=before_str,
        after_state=after_str,
        summary=summary,
        status=status,
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)

    _forward_syslog(
        db,
        "audit",
        f"user={username} ip={ip_address} device={device_hostname or '-'} action={action} target={target or '-'} status={status} summary={summary}",
    )
    return entry


def log_auth(
    db: Session,
    *,
    username: str,
    event_type: str,
    success: bool,
    auth_source: str = "local",
    ip_address: str = "",
    details: str = "",
) -> AuthLog:
    entry = AuthLog(
        username=username,
        auth_source=auth_source,
        ip_address=ip_address,
        event_type=event_type,
        details=details,
        success=success,
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)

    _forward_syslog(
        db,
        "auth",
        f"user={username} source={auth_source} ip={ip_address} event={event_type} success={success} details={details}",
    )
    return entry


def log_command(
    db: Session,
    *,
    username: str,
    commands: list[str] | str,
    output: str,
    user_id: int | None = None,
    device_id: int | None = None,
    device_hostname: str = "",
    dry_run: bool = False,
    success: bool = True,
    duration_ms: int = 0,
) -> CommandLog:
    cmd_text = "\n".join(commands) if isinstance(commands, list) else commands
    entry = CommandLog(
        user_id=user_id,
        username=username,
        device_id=device_id,
        device_hostname=device_hostname,
        commands=cmd_text,
        output=output,
        dry_run=dry_run,
        success=success,
        duration_ms=duration_ms,
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)

    _forward_syslog(
        db,
        "command",
        f"user={username} device={device_hostname or '-'} dry_run={dry_run} success={success} cmds={cmd_text.replace(chr(10), ' ; ')}",
    )
    return entry
