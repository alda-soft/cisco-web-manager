import ipaddress
import re

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.api.deps import get_client_ip, require_device_access, require_permission
from app.core.rbac import Permission
from app.core.store import get_state_store
from app.database import get_db
from app.drivers.factory import get_driver_for_device
from app.models.device import Device
from app.models.user import User
from app.services.logging_service import log_audit, log_command
from app.services.port_service import take_pre_change_snapshot
from app.services.settings_service import get_security_settings

router = APIRouter(
    prefix="/api/devices/{device_id}/routing",
    tags=["L3 Routing (Static & OSPF)"],
    dependencies=[Depends(require_device_access)],
)

_SAFE_NAME_RE = re.compile(r"[A-Za-z0-9_\-\.]*")
_AREA_RE = re.compile(r"\d{1,10}|\d{1,3}(\.\d{1,3}){3}")
_DEFAULT_ROUTE_BLOCK = (
    "Varsayılan rota (0.0.0.0/0) bu API üzerinden eklenemez veya silinemez "
    "(varsayılan rota kilidi). Gerekirse cihaz konsolundan değiştirin."
)


class RouteOut(BaseModel):
    protocol: str
    network: str
    mask: str
    next_hop: str
    interface: str
    admin_distance: int
    metric: int
    name: str = ""


class OspfNetworkOut(BaseModel):
    process_id: int
    router_id: str
    network: str
    wildcard: str
    area: str


class RoutingOverviewResponse(BaseModel):
    device_id: int
    hostname: str
    routes: list[RouteOut]
    ospf_networks: list[OspfNetworkOut]


class StaticRouteRequest(BaseModel):
    destination: str = Field(..., description="Hedef ağ IPv4 (örn. 192.168.50.0)")
    mask: str = Field(..., description="Alt ağ maskesi (örn. 255.255.255.0)")
    next_hop: str = Field(..., description="Next-hop IPv4 (örn. 10.10.1.1)")
    admin_distance: int = Field(default=1, ge=1, le=255)
    name: str = Field(default="", max_length=64)
    save_config: bool | None = None


class StaticRouteDeleteRequest(BaseModel):
    destination: str
    mask: str
    next_hop: str
    save_config: bool | None = None


class OspfNetworkRequest(BaseModel):
    process_id: int = Field(default=1, ge=1, le=65535)
    network: str = Field(..., description="Ağ IPv4 (örn. 10.30.0.0)")
    wildcard: str = Field(..., description="Wildcard maske (örn. 0.0.0.255)")
    area: str = Field(default="0", max_length=32)
    save_config: bool | None = None

    @field_validator("area")
    @classmethod
    def _area_is_safe(cls, v: str) -> str:
        v = v.strip()
        if not _AREA_RE.fullmatch(v):
            raise ValueError("OSPF area yalnızca rakam (örn. 0) veya noktalı IPv4 biçimi (örn. 0.0.0.0) olabilir.")
        if v.isdigit() and int(v) > 4294967295:
            raise ValueError("OSPF area numarası çok büyük.")
        if "." in v and any(int(o) > 255 for o in v.split(".")):
            raise ValueError("OSPF area noktalı biçimi geçersiz.")
        return v


class RoutingDryRunResponse(BaseModel):
    allowed: bool
    warning: str | None = None
    commands: list[str]
    summary: str


def _load_device(db: Session, device_id: int) -> Device:
    dev = db.scalar(
        select(Device).options(joinedload(Device.credential_profile)).where(Device.id == device_id)
    )
    if not dev:
        raise HTTPException(status_code=404, detail="Cihaz bulunamadı.")
    return dev


def _validate_ipv4(val: str, field_label: str) -> str:
    try:
        return str(ipaddress.IPv4Address(val.strip()))
    except Exception:
        raise HTTPException(status_code=400, detail=f"Geçersiz IPv4 adresi ({field_label}): {val}")


def _validate_netmask(dest: str, mask: str) -> tuple[str, str]:
    d = _validate_ipv4(dest, "Hedef Ağ")
    m = _validate_ipv4(mask, "Alt Ağ Maskesi")
    try:
        ipaddress.IPv4Network(f"{d}/{m}", strict=False)
    except Exception:
        raise HTTPException(status_code=400, detail=f"Geçersiz alt ağ maskesi: {mask}")
    return d, m


def _is_default_route(dest: str, mask: str) -> bool:
    """True when the parsed destination/mask describes 0.0.0.0/0 (any notation, any VRF)."""
    try:
        return ipaddress.IPv4Network(f"{dest}/{mask}", strict=False).prefixlen == 0
    except Exception:
        return False


def _assert_not_default_route(dest: str, mask: str) -> None:
    if _is_default_route(dest, mask):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=_DEFAULT_ROUTE_BLOCK)


@router.get("", response_model=RoutingOverviewResponse)
def get_routing_overview(
    device_id: int,
    _: User = Depends(require_permission(Permission.VIEW_ROUTING)),
    db: Session = Depends(get_db),
):
    device = _load_device(db, device_id)
    driver = get_driver_for_device(device)
    routes = driver.get_routing_table()
    ospf = driver.get_ospf_networks()
    return RoutingOverviewResponse(
        device_id=device.id,
        hostname=device.hostname,
        routes=[RouteOut(**r.__dict__) for r in routes],
        ospf_networks=[OspfNetworkOut(**o.__dict__) for o in ospf],
    )


@router.post("/static/dry-run", response_model=RoutingDryRunResponse)
def dry_run_static_route(
    device_id: int,
    payload: StaticRouteRequest,
    _: User = Depends(require_permission(Permission.MANAGE_ROUTING)),
    db: Session = Depends(get_db),
):
    _load_device(db, device_id)
    dest, mask = _validate_netmask(payload.destination, payload.mask)
    nh = _validate_ipv4(payload.next_hop, "Next-Hop")
    clean_name = payload.name.strip().replace(" ", "_")
    if not _SAFE_NAME_RE.fullmatch(clean_name):
        raise HTTPException(status_code=400, detail="Rota adı sadece harf, rakam, _, - ve . içerebilir.")

    cmd = f"ip route {dest} {mask} {nh}"
    if payload.admin_distance != 1:
        cmd += f" {payload.admin_distance}"
    if clean_name:
        cmd += f" name {clean_name}"

    will_save = get_security_settings(db).auto_write_memory if payload.save_config is None else payload.save_config
    cmds = [cmd, "end"] + (["write memory"] if will_save else [])
    is_default = _is_default_route(dest, mask)
    warning = _DEFAULT_ROUTE_BLOCK if is_default else None
    return RoutingDryRunResponse(
        allowed=not is_default,
        warning=warning,
        commands=cmds,
        summary=f"Static Route: {dest} {mask} -> {nh} (AD {payload.admin_distance})",
    )


@router.post("/static", status_code=status.HTTP_201_CREATED)
def add_static_route(
    device_id: int,
    payload: StaticRouteRequest,
    request: Request,
    current_user: User = Depends(require_permission(Permission.MANAGE_ROUTING)),
    db: Session = Depends(get_db),
):
    device = _load_device(db, device_id)
    dest, mask = _validate_netmask(payload.destination, payload.mask)
    nh = _validate_ipv4(payload.next_hop, "Next-Hop")
    clean_name = payload.name.strip().replace(" ", "_")
    if not _SAFE_NAME_RE.fullmatch(clean_name):
        raise HTTPException(status_code=400, detail="Geçersiz rota adı.")
    _assert_not_default_route(dest, mask)

    store = get_state_store()
    lock_key = f"device:{device.id}"
    if not store.acquire_lock(lock_key, ttl_seconds=120):
        raise HTTPException(status_code=409, detail="Cihaz üzerinde başka bir işlem devam ediyor.")

    try:
        take_pre_change_snapshot(
            db,
            device,
            username=current_user.username,
            user_id=current_user.id,
            role=current_user.role,
            client_ip=get_client_ip(request),
            note=f"Static Route ({dest}/{mask}) öncesi otomatik snapshot",
        )

        driver = get_driver_for_device(device)
        res = driver.add_static_route(dest, mask, nh, payload.admin_distance, clean_name)
        will_save = get_security_settings(db).auto_write_memory if payload.save_config is None else payload.save_config
        cmds = list(res.commands)
        output = res.output
        if res.success and will_save:
            sres = driver.save_config()
            cmds.append("write memory")
            output = f"{output}\n\n{sres.output}"

        log_command(
            db,
            user_id=current_user.id,
            username=current_user.username,
            device_id=device.id,
            device_hostname=device.hostname,
            commands=cmds,
            output=output,
            success=res.success,
            duration_ms=res.duration_ms,
        )
        log_audit(
            db,
            user_id=current_user.id,
            username=current_user.username,
            role=current_user.role,
            ip_address=get_client_ip(request),
            device_id=device.id,
            device_hostname=device.hostname,
            action="static_route_add",
            target=f"{dest} {mask}",
            after_state={"next_hop": nh, "ad": payload.admin_distance, "name": clean_name},
            summary=f"Static Route eklendi: {dest} {mask} via {nh}",
            status="success" if res.success else "failed",
        )
        return {"success": res.success, "message": f"Static route ({dest} via {nh}) eklendi.", "output": output}
    finally:
        store.release_lock(lock_key)


@router.post("/static/delete")
def remove_static_route(
    device_id: int,
    payload: StaticRouteDeleteRequest,
    request: Request,
    current_user: User = Depends(require_permission(Permission.MANAGE_ROUTING)),
    db: Session = Depends(get_db),
):
    device = _load_device(db, device_id)
    dest, mask = _validate_netmask(payload.destination, payload.mask)
    nh = _validate_ipv4(payload.next_hop, "Next-Hop")
    _assert_not_default_route(dest, mask)

    store = get_state_store()
    lock_key = f"device:{device.id}"
    if not store.acquire_lock(lock_key, ttl_seconds=120):
        raise HTTPException(status_code=409, detail="Cihaz üzerinde başka bir işlem devam ediyor.")

    try:
        take_pre_change_snapshot(
            db,
            device,
            username=current_user.username,
            user_id=current_user.id,
            role=current_user.role,
            client_ip=get_client_ip(request),
            note=f"Static Route silme ({dest}) öncesi otomatik snapshot",
        )

        driver = get_driver_for_device(device)
        res = driver.delete_static_route(dest, mask, nh)
        will_save = get_security_settings(db).auto_write_memory if payload.save_config is None else payload.save_config
        cmds = list(res.commands)
        output = res.output
        if res.success and will_save:
            sres = driver.save_config()
            cmds.append("write memory")
            output = f"{output}\n\n{sres.output}"

        log_command(
            db,
            user_id=current_user.id,
            username=current_user.username,
            device_id=device.id,
            device_hostname=device.hostname,
            commands=cmds,
            output=output,
            success=res.success,
            duration_ms=res.duration_ms,
        )
        log_audit(
            db,
            user_id=current_user.id,
            username=current_user.username,
            role=current_user.role,
            ip_address=get_client_ip(request),
            device_id=device.id,
            device_hostname=device.hostname,
            action="static_route_delete",
            target=f"{dest} {mask}",
            before_state={"next_hop": nh},
            summary=f"Static Route silindi: {dest} {mask} via {nh}",
            status="success" if res.success else "failed",
        )
        return {"success": res.success, "message": f"Static route ({dest} via {nh}) silindi.", "output": output}
    finally:
        store.release_lock(lock_key)


@router.post("/ospf/dry-run", response_model=RoutingDryRunResponse)
def dry_run_ospf_network(
    device_id: int,
    payload: OspfNetworkRequest,
    _: User = Depends(require_permission(Permission.MANAGE_ROUTING)),
    db: Session = Depends(get_db),
):
    _load_device(db, device_id)
    net = _validate_ipv4(payload.network, "OSPF Network")
    wc = _validate_ipv4(payload.wildcard, "Wildcard Mask")
    area = payload.area.strip()
    will_save = get_security_settings(db).auto_write_memory if payload.save_config is None else payload.save_config
    cmds = [f"router ospf {payload.process_id}", f"network {net} {wc} area {area}", "exit", "end"]
    if will_save:
        cmds.append("write memory")
    return RoutingDryRunResponse(
        allowed=True,
        commands=cmds,
        summary=f"OSPF Process {payload.process_id}: {net} {wc} -> Area {area}",
    )


@router.post("/ospf", status_code=status.HTTP_201_CREATED)
def add_ospf_network(
    device_id: int,
    payload: OspfNetworkRequest,
    request: Request,
    current_user: User = Depends(require_permission(Permission.MANAGE_ROUTING)),
    db: Session = Depends(get_db),
):
    device = _load_device(db, device_id)
    net = _validate_ipv4(payload.network, "OSPF Network")
    wc = _validate_ipv4(payload.wildcard, "Wildcard Mask")
    area = payload.area.strip()

    store = get_state_store()
    lock_key = f"device:{device.id}"
    if not store.acquire_lock(lock_key, ttl_seconds=120):
        raise HTTPException(status_code=409, detail="Cihaz üzerinde başka bir işlem devam ediyor.")

    try:
        take_pre_change_snapshot(
            db,
            device,
            username=current_user.username,
            user_id=current_user.id,
            role=current_user.role,
            client_ip=get_client_ip(request),
            note=f"OSPF ağı ({net} area {area}) ekleme öncesi otomatik snapshot",
        )
        driver = get_driver_for_device(device)
        res = driver.add_ospf_network(payload.process_id, net, wc, area)
        will_save = get_security_settings(db).auto_write_memory if payload.save_config is None else payload.save_config
        cmds = list(res.commands)
        output = res.output
        if res.success and will_save:
            sres = driver.save_config()
            cmds.append("write memory")
            output = f"{output}\n\n{sres.output}"

        log_command(
            db,
            user_id=current_user.id,
            username=current_user.username,
            device_id=device.id,
            device_hostname=device.hostname,
            commands=cmds,
            output=output,
            success=res.success,
            duration_ms=res.duration_ms,
        )
        log_audit(
            db,
            user_id=current_user.id,
            username=current_user.username,
            role=current_user.role,
            ip_address=get_client_ip(request),
            device_id=device.id,
            device_hostname=device.hostname,
            action="ospf_network_add",
            target=f"OSPF {payload.process_id}",
            after_state={"network": net, "wildcard": wc, "area": area},
            summary=f"OSPF ağı eklendi: {net} {wc} area {area} (Process {payload.process_id})",
            status="success" if res.success else "failed",
        )
        return {"success": res.success, "message": f"OSPF ağı ({net} area {area}) eklendi.", "output": output}
    finally:
        store.release_lock(lock_key)


@router.post("/ospf/delete")
def remove_ospf_network(
    device_id: int,
    payload: OspfNetworkRequest,
    request: Request,
    current_user: User = Depends(require_permission(Permission.MANAGE_ROUTING)),
    db: Session = Depends(get_db),
):
    device = _load_device(db, device_id)
    net = _validate_ipv4(payload.network, "OSPF Network")
    wc = _validate_ipv4(payload.wildcard, "Wildcard Mask")
    area = payload.area.strip()

    store = get_state_store()
    lock_key = f"device:{device.id}"
    if not store.acquire_lock(lock_key, ttl_seconds=120):
        raise HTTPException(status_code=409, detail="Cihaz üzerinde başka bir işlem devam ediyor.")

    try:
        take_pre_change_snapshot(
            db,
            device,
            username=current_user.username,
            user_id=current_user.id,
            role=current_user.role,
            client_ip=get_client_ip(request),
            note=f"OSPF ağı ({net} area {area}) silme öncesi otomatik snapshot",
        )
        driver = get_driver_for_device(device)
        res = driver.delete_ospf_network(payload.process_id, net, wc, area)
        cmds = list(res.commands)
        output = res.output
        if res.success and get_security_settings(db).auto_write_memory:
            sres = driver.save_config()
            cmds.append("write memory")
            output = f"{output}\n\n{sres.output}"

        log_command(
            db,
            user_id=current_user.id,
            username=current_user.username,
            device_id=device.id,
            device_hostname=device.hostname,
            commands=cmds,
            output=output,
            success=res.success,
            duration_ms=res.duration_ms,
        )
        log_audit(
            db,
            user_id=current_user.id,
            username=current_user.username,
            role=current_user.role,
            ip_address=get_client_ip(request),
            device_id=device.id,
            device_hostname=device.hostname,
            action="ospf_network_delete",
            target=f"OSPF {payload.process_id}",
            before_state={"network": net, "wildcard": wc, "area": area},
            summary=f"OSPF ağı kaldırıldı: {net} {wc} area {area}",
            status="success" if res.success else "failed",
        )
        return {"success": res.success, "message": f"OSPF ağı ({net} area {area}) kaldırıldı.", "output": output}
    finally:
        store.release_lock(lock_key)
