from concurrent.futures import ThreadPoolExecutor, as_completed
import csv
from datetime import datetime, timezone
import io
import time

from fastapi import APIRouter, Depends, File, HTTPException, Query, Request, UploadFile, status
from fastapi.responses import StreamingResponse
from pydantic import ValidationError
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session, joinedload

from app.api.deps import get_client_ip, require_permission
from app.core.csv_safe import csv_safe
from app.core.rbac import Permission, Role, has_permission
from app.core.security import encrypt_secret, mask_cisco_config
from app.database import get_db
from app.drivers.factory import get_driver_for_device, get_driver_for_test, resolve_device_credentials
from app.models.device import CredentialProfile, Device, DeviceLocation
from app.models.user import User, UserDeviceAccess
from app.schemas.device import (
    CredentialProfileCreate,
    CredentialProfileOut,
    CredentialProfileUpdate,
    DeviceConnectionTestRequest,
    DeviceConnectionTestResponse,
    DeviceCreate,
    DeviceLocationCreate,
    DeviceLocationOut,
    DeviceOut,
    DeviceUpdate,
    RunningConfigOut,
)
from app.services.host_key_service import forget_host_key
from app.services.logging_service import log_audit, log_command
from app.services.scope_service import assert_device_access, get_allowed_device_ids, get_user_device_scope

router = APIRouter(prefix="/api", tags=["Devices & Vault"])


def _serialize_device(d: Device) -> DeviceOut:
    return DeviceOut(
        id=d.id,
        hostname=d.hostname,
        ip_address=d.ip_address,
        ssh_port=d.ssh_port,
        device_type=d.device_type,
        driver_mode=d.driver_mode,
        legacy_ssh=d.legacy_ssh,
        model=d.model,
        ios_version=d.ios_version,
        location=d.location,
        tags=d.tags,
        credential_profile_id=d.credential_profile_id,
        credential_profile_name=d.credential_profile.name if d.credential_profile else None,
        has_custom_credentials=bool(d.custom_username and d.encrypted_custom_password),
        status=d.status,
        protected_port_count=len(d.protected_ports),
        last_checked_at=d.last_checked_at,
        last_backup_at=d.last_backup_at,
        created_at=d.created_at,
    )


def _can_manage_credentials(user: User) -> bool:
    return has_permission(user.role, Permission.MANAGE_CREDENTIALS)


def _require_credential_rights(user: User) -> None:
    if not _can_manage_credentials(user):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Kimlik kasası profilini bir cihaza bağlamak için kimlik yönetimi yetkisi gerekir.",
        )


def _forget_unshared_host_key(db: Session, host: str, port: int, *, excluding_device_id: int | None = None) -> None:
    """Drop the pinned SSH key for host:port only when no other device row still uses that address."""
    q = select(func.count()).select_from(Device).where(Device.ip_address == host, Device.ssh_port == port)
    if excluding_device_id is not None:
        q = q.where(Device.id != excluding_device_id)
    if not db.scalar(q):
        forget_host_key(host, port)


def _forbid_scoped_inventory_change(db: Session, user: User) -> None:
    """Device-scoped (restricted) users may not add devices: new devices would fall outside their own scope."""
    if user.role == Role.SUPER_ADMIN.value:
        return
    restricted, _ids = get_user_device_scope(db, user)
    if restricted:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cihaz erişim kapsamı kısıtlı kullanıcılar envantere cihaz ekleyemez.",
        )


# ---------------- Managed Locations / Groups ---------------- #


def _ensure_location_exists(db: Session, location_name: str) -> None:
    clean = (location_name or "").strip()
    if not clean:
        return
    existing = db.scalars(select(DeviceLocation)).all()
    if not any(loc.name.lower() == clean.lower() for loc in existing):
        db.add(DeviceLocation(name=clean, description=""))
        db.commit()


@router.get("/locations", response_model=list[DeviceLocationOut])
def list_device_locations(
    current_user: User = Depends(require_permission(Permission.VIEW_DEVICES)),
    db: Session = Depends(get_db),
):
    # Sync any existing device.location values from live DB into managed catalog automatically
    existing_locs = db.scalars(select(DeviceLocation)).all()
    existing_lower = {loc.name.lower() for loc in existing_locs}
    device_locs = db.scalars(select(Device.location).distinct()).all()
    added = False
    for loc_name in device_locs:
        clean = (loc_name or "").strip()
        if clean and clean.lower() not in existing_lower:
            db.add(DeviceLocation(name=clean, description=""))
            existing_lower.add(clean.lower())
            added = True
    if added:
        db.commit()

    all_locs = db.scalars(select(DeviceLocation).order_by(DeviceLocation.name)).all()
    visible_ids = get_allowed_device_ids(db, current_user)
    loc_stmt = select(Device.location)
    if visible_ids is not None:
        loc_stmt = loc_stmt.where(Device.id.in_(visible_ids)) if visible_ids else loc_stmt.where(Device.id == -1)
    all_devs = db.scalars(loc_stmt).all()
    counts: dict[str, int] = {}
    for dloc in all_devs:
        key = (dloc or "").strip().lower()
        counts[key] = counts.get(key, 0) + 1

    return [
        DeviceLocationOut(
            id=loc.id,
            name=loc.name,
            description=loc.description,
            device_count=counts.get(loc.name.lower(), 0),
            created_at=loc.created_at,
        )
        for loc in all_locs
    ]


@router.post("/locations", response_model=DeviceLocationOut, status_code=status.HTTP_201_CREATED)
def create_device_location(
    payload: DeviceLocationCreate,
    request: Request,
    current_user: User = Depends(require_permission(Permission.MANAGE_DEVICES)),
    db: Session = Depends(get_db),
):
    clean_name = payload.name.strip()
    if len(clean_name) < 2:
        raise HTTPException(status_code=400, detail="Lokasyon / Grup adı en az 2 karakter olmalıdır.")

    existing = db.scalars(select(DeviceLocation)).all()
    if any(loc.name.lower() == clean_name.lower() for loc in existing):
        raise HTTPException(status_code=400, detail="Bu isimde bir lokasyon / grup zaten mevcut.")

    loc = DeviceLocation(name=clean_name, description=payload.description.strip())
    db.add(loc)
    db.commit()
    db.refresh(loc)

    log_audit(
        db,
        user_id=current_user.id,
        username=current_user.username,
        role=current_user.role,
        ip_address=get_client_ip(request),
        action="location_create",
        target=loc.name,
        summary=f"Yeni lokasyon/grup oluşturuldu: {loc.name}",
    )
    return DeviceLocationOut(
        id=loc.id,
        name=loc.name,
        description=loc.description,
        device_count=0,
        created_at=loc.created_at,
    )


@router.delete("/locations/{location_id}")
def delete_device_location(
    location_id: int,
    request: Request,
    current_user: User = Depends(require_permission(Permission.MANAGE_DEVICES)),
    db: Session = Depends(get_db),
):
    loc = db.get(DeviceLocation, location_id)
    if not loc:
        raise HTTPException(status_code=404, detail="Lokasyon / grup bulunamadı.")

    assigned_count = sum(
        1 for dloc in db.scalars(select(Device.location)).all() if (dloc or "").strip().lower() == loc.name.lower()
    )
    if assigned_count > 0:
        raise HTTPException(
            status_code=400,
            detail=f"Bu lokasyona bağlı {assigned_count} cihaz var. Önce cihazların lokasyonunu değiştirin.",
        )

    name = loc.name
    db.delete(loc)
    db.commit()
    log_audit(
        db,
        user_id=current_user.id,
        username=current_user.username,
        role=current_user.role,
        ip_address=get_client_ip(request),
        action="location_delete",
        target=name,
        summary=f"Lokasyon/grup silindi: {name}",
    )
    return {"message": f"'{name}' lokasyonu silindi."}


# ---------------- Credential Vault Profiles ---------------- #


@router.get("/credentials", response_model=list[CredentialProfileOut])
def list_credential_profiles(
    _: User = Depends(require_permission(Permission.MANAGE_DEVICES)),
    db: Session = Depends(get_db),
):
    profiles = db.scalars(
        select(CredentialProfile).options(joinedload(CredentialProfile.devices)).order_by(CredentialProfile.name)
    ).unique().all()
    return [
        CredentialProfileOut(
            id=p.id,
            name=p.name,
            description=p.description,
            username=p.username,
            has_enable_secret=bool(p.encrypted_enable_secret),
            device_count=len(p.devices),
            created_at=p.created_at,
        )
        for p in profiles
    ]


@router.post("/credentials", response_model=CredentialProfileOut, status_code=status.HTTP_201_CREATED)
def create_credential_profile(
    payload: CredentialProfileCreate,
    request: Request,
    current_user: User = Depends(require_permission(Permission.MANAGE_CREDENTIALS)),
    db: Session = Depends(get_db),
):
    if db.scalar(select(CredentialProfile).where(CredentialProfile.name == payload.name)):
        raise HTTPException(status_code=400, detail="Bu isimde bir kimlik profili zaten mevcut.")

    profile = CredentialProfile(
        name=payload.name,
        description=payload.description,
        username=payload.username,
        encrypted_password=encrypt_secret(payload.password),
        encrypted_enable_secret=encrypt_secret(payload.enable_secret) if payload.enable_secret else "",
    )
    db.add(profile)
    db.commit()
    db.refresh(profile)

    log_audit(
        db,
        user_id=current_user.id,
        username=current_user.username,
        role=current_user.role,
        ip_address=get_client_ip(request),
        action="credential_create",
        target=profile.name,
        summary=f"Yeni şifreli kimlik profili oluşturuldu: {profile.name}",
    )
    return CredentialProfileOut(
        id=profile.id,
        name=profile.name,
        description=profile.description,
        username=profile.username,
        has_enable_secret=bool(profile.encrypted_enable_secret),
        device_count=0,
        created_at=profile.created_at,
    )


@router.put("/credentials/{profile_id}", response_model=CredentialProfileOut)
def update_credential_profile(
    profile_id: int,
    payload: CredentialProfileUpdate,
    request: Request,
    current_user: User = Depends(require_permission(Permission.MANAGE_CREDENTIALS)),
    db: Session = Depends(get_db),
):
    profile = db.get(CredentialProfile, profile_id)
    if not profile:
        raise HTTPException(status_code=404, detail="Kimlik profili bulunamadı.")

    if payload.name is not None:
        profile.name = payload.name
    if payload.description is not None:
        profile.description = payload.description
    if payload.username is not None:
        profile.username = payload.username
    if payload.password is not None:
        profile.encrypted_password = encrypt_secret(payload.password)
    if payload.enable_secret is not None:
        profile.encrypted_enable_secret = encrypt_secret(payload.enable_secret) if payload.enable_secret else ""

    db.commit()
    db.refresh(profile)
    log_audit(
        db,
        user_id=current_user.id,
        username=current_user.username,
        role=current_user.role,
        ip_address=get_client_ip(request),
        action="credential_update",
        target=profile.name,
        summary=f"Kimlik profili güncellendi: {profile.name}",
    )
    return CredentialProfileOut(
        id=profile.id,
        name=profile.name,
        description=profile.description,
        username=profile.username,
        has_enable_secret=bool(profile.encrypted_enable_secret),
        device_count=len(profile.devices),
        created_at=profile.created_at,
    )


@router.delete("/credentials/{profile_id}")
def delete_credential_profile(
    profile_id: int,
    request: Request,
    current_user: User = Depends(require_permission(Permission.MANAGE_CREDENTIALS)),
    db: Session = Depends(get_db),
):
    profile = db.get(CredentialProfile, profile_id)
    if not profile:
        raise HTTPException(status_code=404, detail="Kimlik profili bulunamadı.")
    name = profile.name
    db.delete(profile)
    db.commit()
    log_audit(
        db,
        user_id=current_user.id,
        username=current_user.username,
        role=current_user.role,
        ip_address=get_client_ip(request),
        action="credential_delete",
        target=name,
        summary=f"Kimlik profili silindi: {name}",
    )
    return {"message": "Kimlik profili silindi."}


# ---------------- Cisco Device Inventory ---------------- #


@router.get("/devices", response_model=list[DeviceOut])
def list_devices(
    search: str | None = Query(default=None),
    location: str | None = Query(default=None),
    device_status: str | None = Query(default=None, alias="status"),
    current_user: User = Depends(require_permission(Permission.VIEW_DEVICES)),
    db: Session = Depends(get_db),
):
    allowed_ids = get_allowed_device_ids(db, current_user)
    stmt = (
        select(Device)
        .options(joinedload(Device.credential_profile), joinedload(Device.protected_ports))
        .order_by(Device.hostname)
    )
    if allowed_ids is not None:
        if not allowed_ids:
            return []
        stmt = stmt.where(Device.id.in_(allowed_ids))
    devices = db.scalars(stmt).unique().all()

    result: list[DeviceOut] = []
    for d in devices:
        if search:
            q = search.lower()
            haystack = f"{d.hostname} {d.ip_address} {d.model} {d.location} {d.tags}".lower()
            if q not in haystack:
                continue
        if location and d.location.lower() != location.lower():
            continue
        if device_status and d.status.lower() != device_status.lower():
            continue
        result.append(_serialize_device(d))
    return result


@router.post("/devices/test-connection", response_model=DeviceConnectionTestResponse)
def test_connection_before_save(
    payload: DeviceConnectionTestRequest,
    current_user: User = Depends(require_permission(Permission.MANAGE_DEVICES)),
    db: Session = Depends(get_db),
):
    if payload.credential_profile_id and not _can_manage_credentials(current_user):
        # Vault credentials may only be tried against a host/port already bound to that profile
        # on a device the caller can access (otherwise the vault password could be sent to any host).
        allowed_ids = get_allowed_device_ids(db, current_user)
        bound = db.scalars(
            select(Device).where(
                Device.ip_address == payload.ip_address,
                Device.ssh_port == payload.ssh_port,
                Device.credential_profile_id == payload.credential_profile_id,
            )
        ).all()
        if not any(allowed_ids is None or d.id in allowed_ids for d in bound):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Kimlik kasası profili yalnızca profile bağlı ve erişiminiz olan bir cihazın adres/portunda denenebilir.",
            )
    profile = db.get(CredentialProfile, payload.credential_profile_id) if payload.credential_profile_id else None
    creds = resolve_device_credentials(
        profile=profile,
        host=payload.ip_address,
        port=payload.ssh_port,
        device_type=payload.device_type,
        legacy_ssh=payload.legacy_ssh,
        custom_username=payload.custom_username,
        custom_password=payload.custom_password,
        custom_enable_secret=payload.custom_enable_secret,
    )
    driver = get_driver_for_test(payload.driver_mode, creds)
    res = driver.test_connection()
    return DeviceConnectionTestResponse(
        success=res.success,
        message=res.message,
        hostname=res.hostname,
        model=res.model,
        ios_version=res.ios_version,
        latency_ms=res.latency_ms,
    )


@router.post("/devices/refresh-all")
def refresh_all_devices_status(
    request: Request,
    location: str | None = Query(default=None),
    current_user: User = Depends(require_permission(Permission.VIEW_DEVICES)),
    db: Session = Depends(get_db),
):
    """Test SSH reachability of all authorized devices in parallel and update their online/offline status."""
    started = time.perf_counter()
    allowed_ids = get_allowed_device_ids(db, current_user)
    stmt = (
        select(Device)
        .options(joinedload(Device.credential_profile))
        .order_by(Device.hostname)
    )
    if allowed_ids is not None:
        if not allowed_ids:
            return {"total": 0, "online": 0, "offline": 0, "duration_ms": 0, "message": "Kontrol edilecek yetkili cihaz yok."}
        stmt = stmt.where(Device.id.in_(allowed_ids))

    devices = db.scalars(stmt).unique().all()
    if location:
        devices = [d for d in devices if d.location.lower() == location.lower()]

    if not devices:
        return {"total": 0, "online": 0, "offline": 0, "duration_ms": 0, "message": "Kontrol edilecek cihaz bulunamadı."}

    # Build drivers on main thread for SQLAlchemy thread safety
    tasks = [(d, get_driver_for_device(d)) for d in devices]

    def _probe(dev: Device, drv):
        try:
            return dev, drv.test_connection()
        except Exception as exc:
            return dev, type("_Err", (), {"success": False, "model": "", "ios_version": "", "message": str(exc)})()

    now = datetime.now(timezone.utc)
    online_count = 0
    offline_count = 0

    with ThreadPoolExecutor(max_workers=min(8, len(tasks))) as pool:
        futures = [pool.submit(_probe, d, drv) for d, drv in tasks]
        for fut in as_completed(futures):
            dev, res = fut.result()
            dev.status = "online" if res.success else "offline"
            dev.last_checked_at = now
            if res.success:
                online_count += 1
                if getattr(res, "model", "") and dev.model == "Unknown":
                    dev.model = res.model
                if getattr(res, "ios_version", "") and dev.ios_version == "Unknown":
                    dev.ios_version = res.ios_version
            else:
                offline_count += 1

    db.commit()
    duration_ms = max(1, int((time.perf_counter() - started) * 1000))

    scope_label = f" ({location})" if location else ""
    summary = f"Toplu cihaz durum yenileme{scope_label}: {online_count}/{len(devices)} çevrimiçi, {offline_count} çevrimdışı ({duration_ms} ms)."
    log_audit(
        db,
        user_id=current_user.id,
        username=current_user.username,
        role=current_user.role,
        ip_address=get_client_ip(request),
        action="devices_refresh_all",
        target=location or "all_devices",
        summary=summary,
    )
    return {
        "total": len(devices),
        "online": online_count,
        "offline": offline_count,
        "duration_ms": duration_ms,
        "message": summary,
    }


@router.get("/devices/export/csv")
def export_devices_csv(
    current_user: User = Depends(require_permission(Permission.VIEW_DEVICES)),
    db: Session = Depends(get_db),
):
    allowed_ids = get_allowed_device_ids(db, current_user)
    stmt = select(Device).order_by(Device.hostname)
    if allowed_ids is not None:
        stmt = stmt.where(Device.id.in_(allowed_ids)) if allowed_ids else stmt.where(Device.id == -1)
    devices = db.scalars(stmt).all()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        ["hostname", "ip_address", "ssh_port", "device_type", "driver_mode", "model", "ios_version", "location", "tags", "status"]
    )
    for d in devices:
        writer.writerow(
            [
                csv_safe(v)
                for v in (d.hostname, d.ip_address, d.ssh_port, d.device_type, d.driver_mode, d.model, d.ios_version, d.location, d.tags, d.status)
            ]
        )
    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=\"cisco_devices_inventory.csv\""},
    )


@router.post("/devices/import/csv")
async def import_devices_csv(
    request: Request,
    file: UploadFile = File(...),
    current_user: User = Depends(require_permission(Permission.MANAGE_DEVICES)),
    db: Session = Depends(get_db),
):
    _forbid_scoped_inventory_change(db, current_user)
    raw = (await file.read(2_000_001)).decode("utf-8-sig", errors="ignore")
    if len(raw) > 2_000_000:
        raise HTTPException(status_code=413, detail="CSV dosyası çok büyük (en fazla 2 MB).")
    reader = csv.DictReader(io.StringIO(raw))
    # Only callers who may manage vault credentials get the default profile attached.
    default_profile = db.scalar(select(CredentialProfile).limit(1)) if _can_manage_credentials(current_user) else None

    created = 0
    skipped = 0
    for row in reader:
        hostname = (row.get("hostname") or "").strip()
        ip_address = (row.get("ip_address") or "").strip()
        if not hostname or not ip_address:
            skipped += 1
            continue
        if db.scalar(select(Device).where(Device.hostname == hostname)):
            skipped += 1
            continue

        try:
            data = DeviceCreate(
                hostname=hostname,
                ip_address=ip_address,
                ssh_port=int((row.get("ssh_port") or "22").strip()),
                device_type=(row.get("device_type") or "cisco_ios").strip(),
                driver_mode=(row.get("driver_mode") or "mock").strip(),
                model=(row.get("model") or "Catalyst 9200L-24P-4G").strip(),
                ios_version=(row.get("ios_version") or "17.9.4a").strip(),
                location=(row.get("location") or "Merkez").strip(),
                tags=(row.get("tags") or "").strip(),
                credential_profile_id=default_profile.id if default_profile else None,
            )
        except (ValidationError, ValueError):
            skipped += 1
            continue

        device = Device(
            hostname=data.hostname,
            ip_address=data.ip_address,
            ssh_port=data.ssh_port,
            device_type=data.device_type,
            driver_mode=data.driver_mode,
            model=data.model,
            ios_version=data.ios_version,
            location=data.location,
            tags=data.tags,
            credential_profile_id=data.credential_profile_id,
            status="unknown",
        )
        db.add(device)
        created += 1

    db.commit()
    log_audit(
        db,
        user_id=current_user.id,
        username=current_user.username,
        role=current_user.role,
        ip_address=get_client_ip(request),
        action="device_csv_import",
        target=file.filename or "csv",
        summary=f"CSV ile toplu cihaz aktarımı: {created} eklendi, {skipped} atlandı.",
    )
    message = f"{created} cihaz eklendi, {skipped} satır atlandı."
    without_profile = created if default_profile is None else 0
    if without_profile:
        message += " Cihazlara credential profili atanmadı; bağlantı için yetkili bir kullanıcının profil ataması gerekir."
    return {"created": created, "skipped": skipped, "created_without_profile": without_profile, "message": message}


@router.post("/devices", response_model=DeviceOut, status_code=status.HTTP_201_CREATED)
def create_device(
    payload: DeviceCreate,
    request: Request,
    current_user: User = Depends(require_permission(Permission.MANAGE_DEVICES)),
    db: Session = Depends(get_db),
):
    _forbid_scoped_inventory_change(db, current_user)
    if payload.credential_profile_id:
        _require_credential_rights(current_user)
    if db.scalar(select(Device).where(Device.hostname == payload.hostname)):
        raise HTTPException(status_code=400, detail="Bu hostname ile kayıtlı bir cihaz zaten var.")

    if payload.credential_profile_id and not db.get(CredentialProfile, payload.credential_profile_id):
        raise HTTPException(status_code=400, detail="Seçilen kimlik profili bulunamadı.")

    device = Device(
        hostname=payload.hostname,
        ip_address=payload.ip_address,
        ssh_port=payload.ssh_port,
        device_type=payload.device_type,
        driver_mode=payload.driver_mode,
        legacy_ssh=payload.legacy_ssh,
        model=payload.model,
        ios_version=payload.ios_version,
        location=payload.location,
        tags=payload.tags,
        credential_profile_id=payload.credential_profile_id,
        custom_username=payload.custom_username,
        encrypted_custom_password=encrypt_secret(payload.custom_password) if payload.custom_password else "",
        encrypted_custom_enable_secret=encrypt_secret(payload.custom_enable_secret) if payload.custom_enable_secret else "",
        status="online" if payload.driver_mode == "mock" and "offline" not in payload.hostname.lower() else "unknown",
        last_checked_at=datetime.now(timezone.utc) if payload.driver_mode == "mock" else None,
    )
    db.add(device)
    db.commit()
    db.refresh(device)
    _ensure_location_exists(db, device.location)

    log_audit(
        db,
        user_id=current_user.id,
        username=current_user.username,
        role=current_user.role,
        ip_address=get_client_ip(request),
        device_id=device.id,
        device_hostname=device.hostname,
        action="device_create",
        target=device.hostname,
        summary=f"Cihaz envantere eklendi: {device.hostname} ({device.ip_address})",
    )
    loaded = db.scalar(
        select(Device)
        .options(joinedload(Device.credential_profile), joinedload(Device.protected_ports))
        .where(Device.id == device.id)
    )
    return _serialize_device(loaded)


@router.get("/devices/{device_id}", response_model=DeviceOut)
def get_device(
    device_id: int,
    current_user: User = Depends(require_permission(Permission.VIEW_DEVICES)),
    db: Session = Depends(get_db),
):
    assert_device_access(db, current_user, device_id)
    device = db.scalar(
        select(Device)
        .options(joinedload(Device.credential_profile), joinedload(Device.protected_ports))
        .where(Device.id == device_id)
    )
    if not device:
        raise HTTPException(status_code=404, detail="Cihaz bulunamadı.")
    return _serialize_device(device)


@router.put("/devices/{device_id}", response_model=DeviceOut)
def update_device(
    device_id: int,
    payload: DeviceUpdate,
    request: Request,
    current_user: User = Depends(require_permission(Permission.MANAGE_DEVICES)),
    db: Session = Depends(get_db),
):
    assert_device_access(db, current_user, device_id)
    device = db.get(Device, device_id)
    if not device:
        raise HTTPException(status_code=404, detail="Cihaz bulunamadı.")

    if not _can_manage_credentials(current_user):
        # Changing where/how a vault-credentialed device is reached would replay the vault secret elsewhere.
        if payload.credential_profile_id is not None and payload.credential_profile_id != device.credential_profile_id:
            _require_credential_rights(current_user)
        has_custom_secrets = bool(device.encrypted_custom_password or device.encrypted_custom_enable_secret)
        if device.credential_profile_id is not None or has_custom_secrets:
            # Stored custom secrets are replaced (not replayed) only when the same request supplies a new
            # password, and the enable secret too if one is stored; a vault profile can never be exempt.
            secrets_replaced = (
                device.credential_profile_id is None
                and bool(payload.custom_password)
                and (not device.encrypted_custom_enable_secret or payload.custom_enable_secret is not None)
            )
            if not secrets_replaced:
                for field in ("ip_address", "ssh_port", "driver_mode", "device_type", "legacy_ssh"):
                    new_val = getattr(payload, field)
                    if new_val is not None and new_val != getattr(device, field) and not _can_manage_credentials(current_user):
                        raise HTTPException(
                            status_code=status.HTTP_403_FORBIDDEN,
                            detail=(
                                "Bu cihaz bir credential profiline veya kayıtlı parolaya bağlı; adres/port/driver "
                                "değişikliği için credential yönetimi yetkisi gerekir ya da aynı istekte yeni parolayı da girin."
                            ),
                        )

    old_host, old_port = device.ip_address, device.ssh_port

    for field in [
        "hostname",
        "ip_address",
        "ssh_port",
        "device_type",
        "driver_mode",
        "legacy_ssh",
        "model",
        "ios_version",
        "location",
        "tags",
        "credential_profile_id",
        "custom_username",
    ]:
        val = getattr(payload, field)
        if val is not None:
            setattr(device, field, val)

    if payload.custom_password is not None and payload.custom_password != "":
        device.encrypted_custom_password = encrypt_secret(payload.custom_password)
    if payload.custom_enable_secret is not None:
        device.encrypted_custom_enable_secret = (
            encrypt_secret(payload.custom_enable_secret) if payload.custom_enable_secret else ""
        )

    db.commit()
    # Pin sıfırlama MANAGE_CREDENTIALS gerektirir; yetkisiz taşımada eski pin kalır (yetim pin zararsızdır).
    if (device.ip_address, device.ssh_port) != (old_host, old_port) and _can_manage_credentials(current_user):
        _forget_unshared_host_key(db, old_host, old_port, excluding_device_id=device.id)
    _ensure_location_exists(db, device.location)
    log_audit(
        db,
        user_id=current_user.id,
        username=current_user.username,
        role=current_user.role,
        ip_address=get_client_ip(request),
        device_id=device.id,
        device_hostname=device.hostname,
        action="device_update",
        target=device.hostname,
        summary=f"Cihaz bilgileri güncellendi: {device.hostname}",
    )
    loaded = db.scalar(
        select(Device)
        .options(joinedload(Device.credential_profile), joinedload(Device.protected_ports))
        .where(Device.id == device.id)
    )
    return _serialize_device(loaded)


@router.delete("/devices/{device_id}/host-key")
def reset_device_host_key(
    device_id: int,
    request: Request,
    current_user: User = Depends(require_permission(Permission.MANAGE_CREDENTIALS)),
    db: Session = Depends(get_db),
):
    """Forget the pinned SSH host key after a legitimate device replacement (next connect re-learns it)."""
    assert_device_access(db, current_user, device_id)
    device = db.get(Device, device_id)
    if not device:
        raise HTTPException(status_code=404, detail="Cihaz bulunamadı.")
    removed = forget_host_key(device.ip_address, device.ssh_port)
    log_audit(
        db,
        user_id=current_user.id,
        username=current_user.username,
        role=current_user.role,
        ip_address=get_client_ip(request),
        action="device_host_key_reset",
        target=device.hostname,
        summary=f"{device.hostname} ({device.ip_address}:{device.ssh_port}) için kayıtlı SSH host key sıfırlandı.",
    )
    return {"removed": removed}


@router.delete("/devices/{device_id}")
def delete_device(
    device_id: int,
    request: Request,
    current_user: User = Depends(require_permission(Permission.MANAGE_DEVICES)),
    db: Session = Depends(get_db),
):
    assert_device_access(db, current_user, device_id)
    device = db.get(Device, device_id)
    if not device:
        raise HTTPException(status_code=404, detail="Cihaz bulunamadı.")
    hostname = device.hostname
    host, port = device.ip_address, device.ssh_port
    db.execute(delete(UserDeviceAccess).where(UserDeviceAccess.device_id == device.id))
    db.delete(device)
    db.commit()
    if _can_manage_credentials(current_user):
        _forget_unshared_host_key(db, host, port)
    log_audit(
        db,
        user_id=current_user.id,
        username=current_user.username,
        role=current_user.role,
        ip_address=get_client_ip(request),
        device_hostname=hostname,
        action="device_delete",
        target=hostname,
        summary=f"Cihaz envanterden silindi: {hostname}",
    )
    return {"message": f"{hostname} silindi."}


@router.post("/devices/{device_id}/test", response_model=DeviceConnectionTestResponse)
def test_saved_device_connection(
    device_id: int,
    current_user: User = Depends(require_permission(Permission.VIEW_DEVICES)),
    db: Session = Depends(get_db),
):
    assert_device_access(db, current_user, device_id)
    device = db.scalar(
        select(Device).options(joinedload(Device.credential_profile)).where(Device.id == device_id)
    )
    if not device:
        raise HTTPException(status_code=404, detail="Cihaz bulunamadı.")

    driver = get_driver_for_device(device)
    res = driver.test_connection()
    device.status = "online" if res.success else "offline"
    device.last_checked_at = datetime.now(timezone.utc)
    if res.success:
        if res.model and device.model == "Unknown":
            device.model = res.model
        if res.ios_version and device.ios_version == "Unknown":
            device.ios_version = res.ios_version
    db.commit()
    return DeviceConnectionTestResponse(
        success=res.success,
        message=res.message,
        hostname=res.hostname or device.hostname,
        model=res.model or device.model,
        ios_version=res.ios_version or device.ios_version,
        latency_ms=res.latency_ms,
    )


@router.get("/devices/{device_id}/running-config", response_model=RunningConfigOut)
def get_device_running_config(
    device_id: int,
    current_user: User = Depends(require_permission(Permission.VIEW_RUNNING_CONFIG)),
    db: Session = Depends(get_db),
):
    assert_device_access(db, current_user, device_id)
    device = db.scalar(
        select(Device).options(joinedload(Device.credential_profile)).where(Device.id == device_id)
    )
    if not device:
        raise HTTPException(status_code=404, detail="Cihaz bulunamadı.")

    driver = get_driver_for_device(device)
    raw_config = driver.get_running_config()
    can_unmask = has_permission(current_user.role, Permission.VIEW_UNMASKED_CONFIG)
    # Mask sensitive secrets for Read-Only/Auditor (and keep secrets masked unless explicitly unmasked)
    config_text = raw_config if can_unmask else mask_cisco_config(raw_config)

    log_command(
        db,
        user_id=current_user.id,
        username=current_user.username,
        device_id=device.id,
        device_hostname=device.hostname,
        commands=["show running-config"],
        output=f"[{len(config_text.splitlines())} satır döndürüldü, masked={not can_unmask}]",
        success=True,
        duration_ms=45,
    )
    return RunningConfigOut(
        device_id=device.id,
        hostname=device.hostname,
        masked=not can_unmask,
        config=config_text,
    )
