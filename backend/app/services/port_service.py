from datetime import datetime, timezone
import re
from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.rbac import Permission, has_permission
from app.core.store import get_state_store
from app.drivers.base import PortData
from app.drivers.factory import get_driver_for_device
from app.models.device import Device, ProtectedPort
from app.models.user import User
from app.schemas.port import (
    DevicePortsResponse,
    DryRunResponse,
    PortActionResult,
    PortChangeRequest,
    PortOut,
    VlanOut,
)
from app.services.backup_service import create_device_backup
from app.services.logging_service import log_audit, log_command
from app.services.settings_service import get_backup_settings, get_security_settings

_SAFE_DESC_RE = re.compile(r"[\r\n]+")


def _sanitize_description(desc: str) -> str:
    # Prevent CLI newline injection
    cleaned = _SAFE_DESC_RE.sub(" ", desc).strip()
    return cleaned[:200]


def _protected_map(db: Session, device_id: int) -> dict[str, ProtectedPort]:
    rows = db.scalars(select(ProtectedPort).where(ProtectedPort.device_id == device_id)).all()
    return {r.port_name: r for r in rows}


def _to_port_out(p: PortData, protected_lookup: dict[str, ProtectedPort]) -> PortOut:
    prot = protected_lookup.get(p.name) or protected_lookup.get(p.short_name)
    is_protected = prot is not None
    reason = prot.reason if prot else None
    return PortOut(
        name=p.name,
        short_name=p.short_name,
        description=p.description,
        status=p.status,
        admin_status=p.admin_status,
        vlan=p.vlan,
        mode=p.mode,
        duplex=p.duplex,
        speed=p.speed,
        media_type=p.media_type,
        poe_supported=p.poe_supported,
        poe_status=p.poe_status,
        poe_watts=p.poe_watts,
        mac_count=len(p.connected_macs),
        connected_macs=p.connected_macs,
        is_protected=is_protected,
        protected_reason=reason,
    )


def invalidate_device_ports_cache(device_id: int) -> None:
    get_state_store().delete(f"cache:device_ports:{device_id}")


def get_device_ports_and_vlans(
    db: Session,
    device: Device,
    *,
    force_refresh: bool = False,
) -> DevicePortsResponse:
    store = get_state_store()
    cache_key = f"cache:device_ports:{device.id}"

    # Return cached snapshot immediately for real SSH devices (60s TTL) unless force_refresh=True
    if not force_refresh and device.driver_mode == "netmiko":
        cached = store.get_json(cache_key)
        if cached:
            return DevicePortsResponse(**cached)

    driver = get_driver_for_device(device)
    raw_ports, raw_vlans = driver.get_ports_and_vlans()
    prot_lookup = _protected_map(db, device.id)

    # Auto-protect all Trunk ports if not already registered in protected_ports
    added_protected = False
    for p in raw_ports:
        if p.mode == "trunk" and p.name not in prot_lookup and p.short_name not in prot_lookup:
            entry = ProtectedPort(
                device_id=device.id,
                port_name=p.name,
                reason="Otomatik Trunk Port Koruması",
                created_by="auto",
            )
            db.add(entry)
            prot_lookup[p.name] = entry
            added_protected = True

    # Mark device online since live port inspection succeeded
    status_changed = False
    if device.status != "online":
        device.status = "online"
        status_changed = True
    device.last_checked_at = datetime.now(timezone.utc)

    if added_protected or status_changed:
        db.commit()

    ports = [_to_port_out(p, prot_lookup) for p in raw_ports]
    vlan_counts: dict[str, int] = {}
    for p in raw_ports:
        vlan_counts[p.vlan] = vlan_counts.get(p.vlan, 0) + 1

    vlans = [
        VlanOut(
            vlan_id=v.vlan_id,
            name=v.name,
            status=v.status,
            port_count=vlan_counts.get(str(v.vlan_id), 0),
        )
        for v in raw_vlans
    ]
    response = DevicePortsResponse(
        device_id=device.id,
        hostname=device.hostname,
        model=device.model,
        driver_mode=device.driver_mode,
        ports=ports,
        vlans=vlans,
    )
    if device.driver_mode == "netmiko":
        store.set_json(cache_key, response.model_dump(mode="json"), ttl_seconds=60)
    return response


def _check_port_guard(
    user: User,
    port: PortData,
    prot: ProtectedPort | None,
) -> str | None:
    """Return a block reason string if user is not allowed to modify this port, else None."""
    if has_permission(user.role, Permission.EDIT_PROTECTED_PORTS):
        return None

    if not has_permission(user.role, Permission.EDIT_ACCESS_PORTS):
        return "Bu rolün port konfigürasyonu değiştirme yetkisi yoktur."

    if prot is not None:
        return f"Korumalı Port (Protected Port) engeli: {port.short_name} ({prot.reason}). Sadece L3/Admin değiştirebilir."

    if port.mode in ("trunk", "routed") or port.media_type == "sfp":
        return f"Uplink / Trunk port koruması: Helpdesk rolü {port.short_name} ({port.mode}) portuna müdahale edemez."

    return None


def _build_port_commands(
    port: PortData,
    payload: PortChangeRequest,
    *,
    auto_save: bool,
) -> tuple[list[str], dict, dict, list[str]]:
    cmds: list[str] = [f"interface {port.name}"]
    before: dict = {}
    after: dict = {}
    changes: list[str] = []

    if payload.description is not None:
        clean_desc = _sanitize_description(payload.description)
        if clean_desc != port.description:
            before["description"] = port.description
            after["description"] = clean_desc
            if clean_desc:
                cmds.append(f"description {clean_desc}")
                changes.append(f"Description: '{port.description or '-'}' -> '{clean_desc}'")
            else:
                cmds.append("no description")
                changes.append(f"Description silindi (önceki: '{port.description}')")

    if payload.vlan_id is not None:
        new_vlan = str(payload.vlan_id)
        if new_vlan != port.vlan or port.mode != "access":
            before["vlan"] = port.vlan
            after["vlan"] = new_vlan
            cmds.append("switchport mode access")
            cmds.append(f"switchport access vlan {payload.vlan_id}")
            changes.append(f"VLAN {port.vlan} -> VLAN {new_vlan}")

    if payload.admin_state is not None and payload.admin_state != port.admin_status:
        before["admin_status"] = port.admin_status
        after["admin_status"] = payload.admin_state
        if payload.admin_state == "down":
            cmds.append("shutdown")
            changes.append("Port kapatıldı (shutdown)")
        else:
            cmds.append("no shutdown")
            changes.append("Port açıldı (no shutdown)")

    if len(cmds) == 1:
        # No effective change
        return [], before, after, changes

    cmds.append("end")
    will_save = auto_save if payload.save_config is None else payload.save_config
    if will_save:
        cmds.append("write memory")

    return cmds, before, after, changes


def preview_port_change(
    db: Session,
    device: Device,
    port_name: str,
    payload: PortChangeRequest,
    user: User,
) -> DryRunResponse:
    driver = get_driver_for_device(device)
    ports = driver.get_ports()
    port = next((p for p in ports if p.name == port_name or p.short_name == port_name), None)
    if not port:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Port bulunamadı: {port_name}")

    prot_lookup = _protected_map(db, device.id)
    prot = prot_lookup.get(port.name) or prot_lookup.get(port.short_name)
    blocked_reason = _check_port_guard(user, port, prot)

    sec_cfg = get_security_settings(db)
    cmds, before, after, changes = _build_port_commands(port, payload, auto_save=sec_cfg.auto_write_memory)
    summary = f"{port.short_name}: " + (", ".join(changes) if changes else "Değişiklik tespit edilmedi.")

    return DryRunResponse(
        device_id=device.id,
        hostname=device.hostname,
        port_name=port.name,
        allowed=blocked_reason is None,
        blocked_reason=blocked_reason,
        commands=cmds,
        summary=summary,
        before=before,
        after=after,
    )


def apply_port_change(
    db: Session,
    device: Device,
    port_name: str,
    payload: PortChangeRequest,
    user: User,
    client_ip: str,
) -> PortActionResult:
    driver = get_driver_for_device(device)
    ports = driver.get_ports()
    port = next((p for p in ports if p.name == port_name or p.short_name == port_name), None)
    if not port:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Port bulunamadı: {port_name}")

    prot_lookup = _protected_map(db, device.id)
    prot = prot_lookup.get(port.name) or prot_lookup.get(port.short_name)
    blocked_reason = _check_port_guard(user, port, prot)

    if blocked_reason:
        log_audit(
            db,
            user_id=user.id,
            username=user.username,
            role=user.role,
            ip_address=client_ip,
            device_id=device.id,
            device_hostname=device.hostname,
            action="port_update_blocked",
            target=port.short_name,
            summary=blocked_reason,
            status="blocked",
        )
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=blocked_reason)

    sec_cfg = get_security_settings(db)
    will_save = sec_cfg.auto_write_memory if payload.save_config is None else payload.save_config
    cmds, before, after, changes = _build_port_commands(port, payload, auto_save=will_save)
    if not cmds:
        return PortActionResult(
            success=True,
            message="Herhangi bir değişiklik yapılmadı (mevcut değerlerle aynı).",
            commands=[],
            output="",
            saved_config=False,
            port=_to_port_out(port, prot_lookup),
        )

    store = get_state_store()
    lock_key = f"device:{device.id}"
    if not store.acquire_lock(lock_key, ttl_seconds=30):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"{device.hostname} üzerinde başka bir işlem devam ediyor. Lütfen birkaç saniye sonra tekrar deneyin.",
        )

    try:
        # Automatic pre-change snapshot for rollback/diff traceability
        if get_backup_settings(db).pre_change_snapshot:
            try:
                create_device_backup(
                    db,
                    device,
                    created_by=user.username,
                    trigger_type="pre_change",
                    note=f"{port.short_name} değişikliği öncesi otomatik snapshot",
                    user_id=user.id,
                    role=user.role,
                    ip_address=client_ip,
                )
            except Exception:
                pass

        config_cmds = [c for c in cmds if c not in ("end", "write memory")]
        clean_desc = _sanitize_description(payload.description) if payload.description is not None else None
        exec_res = driver.apply_port_commands(
            port.name,
            config_cmds,
            description=clean_desc,
            vlan_id=payload.vlan_id,
            admin_state=payload.admin_state,
        )

        full_output = exec_res.output
        saved = False
        total_ms = exec_res.duration_ms
        if exec_res.success and will_save:
            save_res = driver.save_config()
            saved = save_res.success
            full_output = f"{full_output}\n\n{save_res.output}"
            total_ms += save_res.duration_ms

        log_command(
            db,
            user_id=user.id,
            username=user.username,
            device_id=device.id,
            device_hostname=device.hostname,
            commands=cmds,
            output=full_output,
            dry_run=False,
            success=exec_res.success,
            duration_ms=total_ms,
        )

        summary = f"{port.short_name}: " + ", ".join(changes)
        log_audit(
            db,
            user_id=user.id,
            username=user.username,
            role=user.role,
            ip_address=client_ip,
            device_id=device.id,
            device_hostname=device.hostname,
            action="port_update",
            target=port.short_name,
            before_state=before,
            after_state=after,
            summary=summary,
            status="success" if exec_res.success else "failed",
        )

        updated_ports = driver.get_ports()
        invalidate_device_ports_cache(device.id)
        updated_port = next((p for p in updated_ports if p.name == port.name), port)
        return PortActionResult(
            success=exec_res.success,
            message="Port konfigürasyonu başarıyla uygulandı." if exec_res.success else "Komut uygulanırken hata oluştu.",
            commands=cmds,
            output=full_output,
            saved_config=saved,
            port=_to_port_out(updated_port, prot_lookup),
        )
    finally:
        store.release_lock(lock_key)


def reset_port_poe(
    db: Session,
    device: Device,
    port_name: str,
    user: User,
    client_ip: str,
) -> PortActionResult:
    driver = get_driver_for_device(device)
    ports = driver.get_ports()
    port = next((p for p in ports if p.name == port_name or p.short_name == port_name), None)
    if not port:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Port bulunamadı: {port_name}")

    prot_lookup = _protected_map(db, device.id)
    prot = prot_lookup.get(port.name) or prot_lookup.get(port.short_name)
    blocked_reason = _check_port_guard(user, port, prot)
    if blocked_reason:
        log_audit(
            db,
            user_id=user.id,
            username=user.username,
            role=user.role,
            ip_address=client_ip,
            device_id=device.id,
            device_hostname=device.hostname,
            action="poe_reset_blocked",
            target=port.short_name,
            summary=blocked_reason,
            status="blocked",
        )
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=blocked_reason)

    store = get_state_store()
    lock_key = f"device:{device.id}"
    if not store.acquire_lock(lock_key, ttl_seconds=30):
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Cihazda başka bir işlem yürütülüyor.")

    try:
        res = driver.reset_poe(port.name)
        log_command(
            db,
            user_id=user.id,
            username=user.username,
            device_id=device.id,
            device_hostname=device.hostname,
            commands=res.commands,
            output=res.output,
            success=res.success,
            duration_ms=res.duration_ms,
        )
        log_audit(
            db,
            user_id=user.id,
            username=user.username,
            role=user.role,
            ip_address=client_ip,
            device_id=device.id,
            device_hostname=device.hostname,
            action="poe_reset",
            target=port.short_name,
            summary=f"{port.short_name} PoE güç döngüsü (power inline never -> auto) uygulandı.",
            status="success" if res.success else "failed",
        )
        updated_ports = driver.get_ports()
        invalidate_device_ports_cache(device.id)
        updated_port = next((p for p in updated_ports if p.name == port.name), port)
        return PortActionResult(
            success=res.success,
            message="PoE başarıyla resetlendi." if res.success else res.output,
            commands=res.commands,
            output=res.output,
            saved_config=False,
            port=_to_port_out(updated_port, prot_lookup),
        )
    finally:
        store.release_lock(lock_key)
