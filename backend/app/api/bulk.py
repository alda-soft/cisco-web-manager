from concurrent.futures import ThreadPoolExecutor, as_completed
import ipaddress
import re
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import desc, select
from sqlalchemy.orm import Session, joinedload

from app.api.deps import get_client_ip, require_permission
from app.core.rbac import Permission, has_permission
from app.core.security import mask_cisco_config
from app.core.store import get_state_store
from app.database import SessionLocal, get_db
from app.drivers.factory import get_driver_for_device
from app.models.bulk import BulkJob, BulkJobItem
from app.models.device import Device
from app.models.user import User
from app.schemas.bulk import (
    BulkDryRunResponse,
    BulkDryRunTarget,
    BulkJobOut,
    BulkOperationRequest,
)
from app.services.cli_policy import evaluate_config_commands
from app.services.command_safety import (
    UnsafeCommandError,
    assert_safe_line,
    assert_safe_lines,
)
from app.services.logging_service import log_audit, log_command
from app.services.port_service import take_pre_change_snapshot
from app.services.scope_service import assert_device_access, get_allowed_device_ids

router = APIRouter(prefix="/api/bulk", tags=["Bulk Operations Engine"])

# printable ASCII, no whitespace / control chars / "?" (the template does not quote the community)
_SNMP_COMMUNITY_RE = re.compile(r"[\x21-\x3e\x40-\x7e]{1,32}")
_HOST_RE = re.compile(r"[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?")
_TRAP_LEVELS = {
    "emergencies", "alerts", "critical", "errors", "warnings", "notifications", "informational", "debugging",
    "0", "1", "2", "3", "4", "5", "6", "7",
}
MAX_CUSTOM_LINES = 200


def _bad(detail: str) -> HTTPException:
    return HTTPException(status_code=400, detail=detail)


def _host_param(params: dict[str, Any], key: str, label: str, *, required: bool) -> str:
    val = str(params.get(key) or "").strip()
    if not val:
        if required:
            raise _bad(f"{label} zorunludur.")
        return ""
    try:
        return str(ipaddress.ip_address(val))
    except ValueError:
        pass
    if len(val) > 253 or not _HOST_RE.fullmatch(val):
        raise _bad(f"Geçersiz {label}: geçerli bir IP adresi veya ana makine adı giriniz.")
    return val


def _line_param(value: Any, label: str) -> str:
    val = str(value or "").strip()
    try:
        return assert_safe_line(val)
    except UnsafeCommandError as exc:
        raise _bad(f"Geçersiz {label}: {exc}")


def assert_safe_lines_or_400(cmds: list[str]) -> None:
    try:
        assert_safe_lines(cmds)
    except UnsafeCommandError as exc:
        raise _bad(f"Geçersiz komut satırı: {exc}")


def _build_bulk_commands(template_type: str, params: dict[str, Any]) -> tuple[str, list[str]]:
    if template_type == "create_vlan":
        try:
            vid = int(params.get("vlan_id") or 0)
        except (TypeError, ValueError):
            raise _bad("Geçerli bir VLAN ID giriniz (2–4094, sistem VLAN'ları hariç).")
        name = str(params.get("name") or "").strip().replace(" ", "_")
        if vid < 2 or vid > 4094 or vid in (1002, 1003, 1004, 1005):
            raise HTTPException(status_code=400, detail="Geçerli bir VLAN ID giriniz (2–4094, sistem VLAN'ları hariç).")
        if not name or len(name) > 32 or not re.fullmatch(r"[A-Za-z0-9_\-\.]+", name):
            raise HTTPException(status_code=400, detail="Geçerli bir VLAN adı giriniz (harf/rakam/_/-).")
        return f"Toplu VLAN Oluşturma: VLAN {vid} ({name})", [f"vlan {vid}", f"name {name}", "exit"]

    if template_type == "set_ntp":
        primary = _host_param(params, "primary_ip", "Birincil NTP sunucu adresi", required=True)
        secondary = _host_param(params, "secondary_ip", "İkincil NTP sunucu adresi", required=False)
        cmds = [f"ntp server {primary} prefer"]
        if secondary:
            cmds.append(f"ntp server {secondary}")
        return f"NTP Sunucu Güncelleme ({primary})", cmds

    if template_type == "set_syslog":
        host = _host_param(params, "syslog_ip", "Syslog sunucu adresi", required=True)
        trap = str(params.get("trap_level") or "informational").strip().lower()
        if trap not in _TRAP_LEVELS:
            raise _bad("Geçersiz trap seviyesi (örn. informational, warnings, errors).")
        return (
            f"Syslog Sunucu Ayarı ({host})",
            [f"logging host {host}", f"logging trap {trap}", "service timestamps log datetime msec"],
        )

    if template_type == "set_banner":
        raw_banner = str(params.get("banner_text") or "").replace("\r\n", "\n").replace("\r", "\n").strip()
        if not raw_banner:
            raise _bad("Banner metni boş olamaz.")
        if "^" in raw_banner:
            raise _bad("Banner metni '^' (sınırlayıcı) karakterini içeremez.")
        banner_lines = [_line_param(ln, "banner satırı") for ln in raw_banner.split("\n")]
        if len(banner_lines) == 1:
            cmds = [f"banner motd ^C {banner_lines[0]} ^C"]
        else:
            cmds = [f"banner motd ^C {banner_lines[0]}", *banner_lines[1:-1], f"{banner_lines[-1]} ^C"]
        assert_safe_lines_or_400(cmds)
        return "Kurumsal MOTD Banner Güncelleme", cmds

    if template_type == "set_snmp":
        community = str(params.get("community") or "").strip()
        access = str(params.get("access") or "RO").upper()
        location = str(params.get("location") or "").strip()
        contact = str(params.get("contact") or "").strip()
        cmds = []
        if community:
            if not _SNMP_COMMUNITY_RE.fullmatch(community):
                raise _bad(
                    "Geçersiz SNMP community: 1-32 karakter, boşluk/kontrol karakteri/'?' içermeyen "
                    "yazdırılabilir ASCII olmalıdır."
                )
            cmds.append(f"snmp-server community {community} {'RW' if access == 'RW' else 'RO'}")
        if location:
            cmds.append(f"snmp-server location {_line_param(location, 'SNMP location')}")
        if contact:
            cmds.append(f"snmp-server contact {_line_param(contact, 'SNMP contact')}")
        if not cmds:
            raise _bad("En az bir SNMP parametresi giriniz.")
        assert_safe_lines_or_400(cmds)
        return "SNMP Yapılandırması Güncelleme", cmds

    # custom_config
    raw_cmds = str(params.get("commands") or "")
    lines = [ln.strip() for ln in raw_cmds.splitlines() if ln.strip()]
    if not lines:
        raise HTTPException(status_code=400, detail="En az bir CLI konfigürasyon satırı giriniz.")
    if len(lines) > MAX_CUSTOM_LINES:
        raise _bad(f"En fazla {MAX_CUSTOM_LINES} komut satırı girilebilir.")
    return f"Özel Konfigürasyon ({len(lines)} komut)", lines


@router.post("/dry-run", response_model=BulkDryRunResponse)
def bulk_dry_run(
    payload: BulkOperationRequest,
    current_user: User = Depends(require_permission(Permission.RUN_BULK_OPERATIONS)),
    db: Session = Depends(get_db),
):
    for did in payload.device_ids:
        assert_device_access(db, current_user, did)
    title, cmds = _build_bulk_commands(payload.template_type, payload.params)
    danger = evaluate_config_commands(cmds)

    devices = db.scalars(
        select(Device).where(Device.id.in_(payload.device_ids)).order_by(Device.hostname)
    ).all()
    if not devices:
        raise HTTPException(status_code=404, detail="Hedef cihaz bulunamadı.")

    preview_cmds = list(cmds) + ["end"] + (["write memory"] if payload.save_config else [])
    targets = [
        BulkDryRunTarget(
            device_id=d.id,
            hostname=d.hostname,
            ip_address=d.ip_address,
            status=d.status,
            will_skip=(d.status == "offline"),
            skip_reason="Cihaz çevrimdışı (offline) — işlem atlanacak." if d.status == "offline" else None,
        )
        for d in devices
    ]
    return BulkDryRunResponse(
        allowed=(danger is None),
        blocked_reason=danger,
        title=title,
        commands=preview_cmds,
        targets=targets,
    )


def _execute_on_single_device(
    device_id: int,
    commands: list[str],
    save_config: bool,
    username: str,
    user_id: int,
    role: str,
    client_ip: str,
    title: str,
) -> dict:
    db = SessionLocal()
    store = get_state_store()
    lock_key = f"device:{device_id}"
    try:
        # Re-evaluate at execution time with the same policy as the CLI endpoint
        danger = evaluate_config_commands(commands)
        if danger:
            return {"device_id": device_id, "hostname": f"#{device_id}", "ip": "", "status": "failed", "output": danger, "duration_ms": 0}
        device = db.scalar(
            select(Device).options(joinedload(Device.credential_profile)).where(Device.id == device_id)
        )
        if not device:
            return {"device_id": device_id, "hostname": f"#{device_id}", "ip": "", "status": "failed", "output": "Cihaz bulunamadı.", "duration_ms": 0}

        if device.status == "offline":
            return {
                "device_id": device.id,
                "hostname": device.hostname,
                "ip": device.ip_address,
                "status": "skipped",
                "output": "Cihaz çevrimdışı olduğu için atlandı.",
                "duration_ms": 0,
            }

        if not store.acquire_lock(lock_key, ttl_seconds=120):
            return {
                "device_id": device.id,
                "hostname": device.hostname,
                "ip": device.ip_address,
                "status": "failed",
                "output": "Cihaz üzerinde başka bir işlem kilitli (lock).",
                "duration_ms": 0,
            }

        try:
            try:
                take_pre_change_snapshot(
                    db,
                    device,
                    username=username,
                    user_id=user_id,
                    role=role,
                    client_ip=client_ip,
                    note=f"Toplu işlem öncesi: {title}",
                )
            except HTTPException as exc:
                return {
                    "device_id": device.id,
                    "hostname": device.hostname,
                    "ip": device.ip_address,
                    "status": "failed",
                    "output": str(exc.detail),
                    "duration_ms": 0,
                }

            driver = get_driver_for_device(device)
            res = driver.execute_config_commands(commands)
            output = res.output
            all_cmds = list(commands)
            total_ms = res.duration_ms
            if res.success and save_config:
                save_res = driver.save_config()
                all_cmds.append("write memory")
                output = f"{output}\n\n{save_res.output}"
                total_ms += save_res.duration_ms

            log_command(
                db,
                user_id=user_id,
                username=username,
                device_id=device.id,
                device_hostname=device.hostname,
                commands=all_cmds,
                output=output,
                success=res.success,
                duration_ms=total_ms,
            )
            return {
                "device_id": device.id,
                "hostname": device.hostname,
                "ip": device.ip_address,
                "status": "success" if res.success else "failed",
                "output": output,
                "duration_ms": total_ms,
            }
        finally:
            store.release_lock(lock_key)
    except Exception as exc:
        return {
            "device_id": device_id,
            "hostname": f"#{device_id}",
            "ip": "",
            "status": "failed",
            "output": f"Beklenmeyen hata: {exc}",
            "duration_ms": 0,
        }
    finally:
        db.close()


@router.post("/execute", response_model=BulkJobOut, status_code=status.HTTP_201_CREATED)
def execute_bulk_operation(
    payload: BulkOperationRequest,
    request: Request,
    current_user: User = Depends(require_permission(Permission.RUN_BULK_OPERATIONS)),
    db: Session = Depends(get_db),
):
    title, cmds = _build_bulk_commands(payload.template_type, payload.params)
    danger = evaluate_config_commands(cmds)
    if danger:
        raise HTTPException(status_code=400, detail=danger)

    client_ip = get_client_ip(request)
    unique_ids = list(dict.fromkeys(payload.device_ids))
    for did in unique_ids:
        assert_device_access(db, current_user, did)
    results: list[dict] = []

    with ThreadPoolExecutor(max_workers=min(5, len(unique_ids))) as pool:
        futures = [
            pool.submit(
                _execute_on_single_device,
                did,
                cmds,
                payload.save_config,
                current_user.username,
                current_user.id,
                current_user.role,
                client_ip,
                title,
            )
            for did in unique_ids
        ]
        for f in as_completed(futures):
            results.append(f.result())

    results.sort(key=lambda r: r["hostname"])
    succeeded = sum(1 for r in results if r["status"] == "success")
    failed = sum(1 for r in results if r["status"] == "failed")
    skipped = sum(1 for r in results if r["status"] == "skipped")

    job_status = "completed" if failed == 0 else ("failed" if succeeded == 0 else "partial")
    job = BulkJob(
        template_type=payload.template_type,
        title=title,
        commands_text="\n".join(cmds + (["write memory"] if payload.save_config else [])),
        created_by=current_user.username,
        save_config=payload.save_config,
        total_devices=len(results),
        succeeded_count=succeeded,
        failed_count=failed,
        skipped_count=skipped,
        status=job_status,
    )
    db.add(job)
    db.flush()

    for r in results:
        db.add(
            BulkJobItem(
                job_id=job.id,
                device_id=r["device_id"],
                device_hostname=r["hostname"],
                device_ip=r["ip"],
                status=r["status"],
                output=r["output"],
                duration_ms=r["duration_ms"],
            )
        )
    db.commit()

    log_audit(
        db,
        user_id=current_user.id,
        username=current_user.username,
        role=current_user.role,
        ip_address=client_ip,
        action="bulk_operation",
        target=f"bulk_job#{job.id}",
        after_state={"succeeded": succeeded, "failed": failed, "skipped": skipped},
        summary=f"{title} — {succeeded}/{len(results)} başarılı, {skipped} atlandı, {failed} hatalı.",
        status="success" if failed == 0 else "failed",
    )

    loaded = db.scalar(select(BulkJob).options(joinedload(BulkJob.items)).where(BulkJob.id == job.id))
    return loaded


@router.get("/jobs", response_model=list[BulkJobOut])
def list_bulk_jobs(
    current_user: User = Depends(require_permission(Permission.RUN_BULK_OPERATIONS)),
    db: Session = Depends(get_db),
):
    jobs = db.scalars(
        select(BulkJob).options(joinedload(BulkJob.items)).order_by(desc(BulkJob.created_at)).limit(200)
    ).unique().all()
    allowed = get_allowed_device_ids(db, current_user)
    if allowed is not None:
        # Own jobs, or jobs whose items are all within the viewer's allowed devices
        jobs = [
            j
            for j in jobs
            if j.created_by == current_user.username
            or (j.items and all(it.device_id is not None and it.device_id in allowed for it in j.items))
        ]
    out = [BulkJobOut.model_validate(j) for j in list(jobs)[:30]]
    if not has_permission(current_user.role, Permission.VIEW_UNMASKED_CONFIG):
        for j in out:
            j.commands_text = mask_cisco_config(j.commands_text)
            for it in j.items:
                it.output = mask_cisco_config(it.output)
    return out
