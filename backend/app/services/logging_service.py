import json
import logging
import re
import socket
from typing import Any
from sqlalchemy.orm import Session

from app.core.security import mask_cisco_config
from app.models.log import AuditLog, AuthLog, CommandLog
from app.services.settings_service import get_syslog_settings

logger = logging.getLogger("cisco_web_manager.audit")


_SENSITIVE_KEY_RE = re.compile(r"pass(?:word|wd)|secret|community|token|psk|private", re.IGNORECASE)


def _mask_value(value: Any) -> Any:
    """Mask config secrets in any str inside a (possibly nested) audit state value."""
    if isinstance(value, str):
        return mask_cisco_config(value)
    if isinstance(value, dict):
        return {
            k: ("********" if isinstance(v, str) and v and _SENSITIVE_KEY_RE.search(str(k)) else _mask_value(v))
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_mask_value(v) for v in value]
    return value


def _state_to_str(state: dict[str, Any] | str | None) -> str:
    if state is None:
        return ""
    masked = _mask_value(state)
    return json.dumps(masked, ensure_ascii=False, default=str) if isinstance(masked, dict) else (masked or "")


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
    # Secrets are masked at write time so no caller can persist or forward them.
    summary = mask_cisco_config(summary or "")
    target = mask_cisco_config(target or "")
    before_str = _state_to_str(before_state)
    after_str = _state_to_str(after_state)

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
    cmd_text = mask_cisco_config("\n".join(commands) if isinstance(commands, list) else commands)
    output = mask_cisco_config(output or "")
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
