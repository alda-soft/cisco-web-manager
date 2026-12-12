from datetime import datetime, timezone
import difflib
import hashlib

from sqlalchemy import desc, select
from sqlalchemy.orm import Session, joinedload

from app.core.security import decrypt_secret, encrypt_secret, mask_cisco_config
from app.drivers.factory import get_driver_for_device
from app.models.backup import ConfigBackup
from app.models.device import Device
from app.schemas.backup import ConfigBackupOut, ConfigDiffResponse, DiffRow
from app.services.logging_service import log_audit, log_command


_ENC_PREFIX = "enc:v1:"


def store_config_text(plain: str) -> str:
    """Encrypt backup config text at rest with the vault key (recognisable prefix)."""
    return _ENC_PREFIX + encrypt_secret(plain) if plain else plain


def read_config_text(backup: ConfigBackup) -> str:
    """Single read path for ConfigBackup.config_text; legacy plaintext rows are returned as-is."""
    raw = backup.config_text or ""
    if raw.startswith(_ENC_PREFIX):
        return decrypt_secret(raw[len(_ENC_PREFIX):])
    return raw


def create_device_backup(
    db: Session,
    device: Device,
    *,
    created_by: str,
    trigger_type: str = "manual",
    note: str = "",
    user_id: int | None = None,
    role: str = "",
    ip_address: str = "",
) -> ConfigBackup:
    driver = get_driver_for_device(device)
    config_text = driver.get_running_config()
    cfg_hash = hashlib.sha256(config_text.encode("utf-8")).hexdigest()

    prev = db.scalar(
        select(ConfigBackup)
        .where(ConfigBackup.device_id == device.id)
        .order_by(desc(ConfigBackup.created_at), desc(ConfigBackup.id))
        .limit(1)
    )
    has_changes = True if not prev else (prev.config_hash != cfg_hash)

    backup = ConfigBackup(
        device_id=device.id,
        device_hostname=device.hostname,
        trigger_type=trigger_type,
        created_by=created_by,
        note=note,
        config_text=store_config_text(config_text),
        config_hash=cfg_hash,
        line_count=len(config_text.splitlines()),
        size_bytes=len(config_text.encode("utf-8")),
        has_changes=has_changes,
    )
    db.add(backup)
    device.last_backup_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(backup)

    log_command(
        db,
        user_id=user_id,
        username=created_by,
        device_id=device.id,
        device_hostname=device.hostname,
        commands=["show running-config"],
        output=f"Config backup #{backup.id} kaydedildi ({backup.line_count} satır, değişiklik={'var' if has_changes else 'yok'}).",
        success=True,
        duration_ms=42,
    )
    log_audit(
        db,
        user_id=user_id,
        username=created_by,
        role=role,
        ip_address=ip_address,
        device_id=device.id,
        device_hostname=device.hostname,
        action="config_backup",
        target=f"backup#{backup.id}",
        summary=f"Konfigürasyon yedeği alındı ({trigger_type}{f' - {note}' if note else ''}).",
    )
    return backup


def backup_all_online_devices(
    db: Session,
    *,
    created_by: str = "scheduler",
    trigger_type: str = "scheduled",
    user_id: int | None = None,
    role: str = "system",
    ip_address: str = "127.0.0.1",
    allowed_ids: set[int] | None = None,
) -> dict:
    stmt = (
        select(Device)
        .options(joinedload(Device.credential_profile))
        .where(Device.status != "offline")
        .order_by(Device.hostname)
    )
    if allowed_ids is not None:
        stmt = stmt.where(Device.id.in_(allowed_ids)) if allowed_ids else stmt.where(Device.id == -1)
    devices = db.scalars(stmt).unique().all()

    succeeded = 0
    failed = 0
    changed = 0
    for dev in devices:
        try:
            bk = create_device_backup(
                db,
                dev,
                created_by=created_by,
                trigger_type=trigger_type,
                note="Zamanlanmış toplu yedek" if trigger_type == "scheduled" else "Toplu manuel yedek",
                user_id=user_id,
                role=role,
                ip_address=ip_address,
            )
            succeeded += 1
            if bk.has_changes:
                changed += 1
        except Exception:
            failed += 1
    return {"total": len(devices), "succeeded": succeeded, "failed": failed, "changed": changed}


def compute_backup_diff(
    left: ConfigBackup,
    right: ConfigBackup,
    *,
    masked: bool,
) -> ConfigDiffResponse:
    left_txt = mask_cisco_config(read_config_text(left)) if masked else read_config_text(left)
    right_txt = mask_cisco_config(read_config_text(right)) if masked else read_config_text(right)

    left_lines = left_txt.splitlines()
    right_lines = right_txt.splitlines()

    matcher = difflib.SequenceMatcher(None, left_lines, right_lines)
    rows: list[DiffRow] = []
    added = 0
    removed = 0

    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            for offset in range(i2 - i1):
                rows.append(
                    DiffRow(
                        kind="equal",
                        left_line_no=i1 + offset + 1,
                        right_line_no=j1 + offset + 1,
                        left_text=left_lines[i1 + offset],
                        right_text=right_lines[j1 + offset],
                    )
                )
        elif tag == "delete":
            for idx in range(i1, i2):
                removed += 1
                rows.append(
                    DiffRow(
                        kind="removed",
                        left_line_no=idx + 1,
                        right_line_no=None,
                        left_text=left_lines[idx],
                        right_text="",
                    )
                )
        elif tag == "insert":
            for idx in range(j1, j2):
                added += 1
                rows.append(
                    DiffRow(
                        kind="added",
                        left_line_no=None,
                        right_line_no=idx + 1,
                        left_text="",
                        right_text=right_lines[idx],
                    )
                )
        elif tag == "replace":
            max_len = max(i2 - i1, j2 - j1)
            for k in range(max_len):
                l_idx = i1 + k if (i1 + k) < i2 else None
                r_idx = j1 + k if (j1 + k) < j2 else None
                if l_idx is not None:
                    removed += 1
                if r_idx is not None:
                    added += 1
                rows.append(
                    DiffRow(
                        kind="changed" if (l_idx is not None and r_idx is not None) else ("removed" if r_idx is None else "added"),
                        left_line_no=(l_idx + 1) if l_idx is not None else None,
                        right_line_no=(r_idx + 1) if r_idx is not None else None,
                        left_text=left_lines[l_idx] if l_idx is not None else "",
                        right_text=right_lines[r_idx] if r_idx is not None else "",
                    )
                )

    return ConfigDiffResponse(
        device_id=right.device_id,
        hostname=right.device_hostname,
        masked=masked,
        left_backup=ConfigBackupOut.model_validate(left),
        right_backup=ConfigBackupOut.model_validate(right),
        identical=(added == 0 and removed == 0),
        added_lines=added,
        removed_lines=removed,
        rows=rows,
    )
