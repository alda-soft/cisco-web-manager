import ipaddress
import re

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.api.deps import get_client_ip, require_device_access, require_permission
from app.core.rbac import Permission
from app.core.store import get_state_store
from app.database import get_db
from app.drivers.factory import get_driver_for_device
from app.models.device import Device
from app.models.user import User
from app.services.command_safety import UnsafeCommandError, assert_safe_line
from app.services.logging_service import log_audit, log_command
from app.services.port_service import take_pre_change_snapshot
from app.services.settings_service import get_security_settings

router = APIRouter(
    prefix="/api/devices/{device_id}/policy",
    tags=["ACL, Prefix-List, Route-Map & BGP"],
    dependencies=[Depends(require_device_access)],
)

_NAME_RE = re.compile(r"^[A-Za-z0-9_\-\.]+$")


def _clean_name(val: str, label: str) -> str:
    c = val.strip().replace(" ", "_")
    if not c or not _NAME_RE.match(c):
        raise HTTPException(status_code=400, detail=f"Geçersiz {label} adı: sadece harf, rakam, _, - ve . kullanılabilir.")
    return c


def _clean_line(val: str) -> str:
    # Control characters (CR/LF/Ctrl-U ...) and '?' are rejected rather than rewritten
    cleaned = val.strip()
    try:
        return assert_safe_line(cleaned)
    except UnsafeCommandError as exc:
        raise HTTPException(status_code=422, detail=f"Geçersiz değer: {exc}")


def _load_device(db: Session, device_id: int) -> Device:
    dev = db.scalar(
        select(Device).options(joinedload(Device.credential_profile)).where(Device.id == device_id)
    )
    if not dev:
        raise HTTPException(status_code=404, detail="Cihaz bulunamadı.")
    return dev


def _validate_cidr(cidr: str) -> ipaddress.IPv4Network:
    try:
        return ipaddress.IPv4Network(cidr.strip(), strict=False)
    except Exception:
        raise HTTPException(status_code=400, detail=f"Geçersiz CIDR formatı (örn. 10.10.0.0/16): {cidr}")


def _validate_ipv4(val: str, label: str) -> str:
    try:
        return str(ipaddress.IPv4Address(val.strip()))
    except Exception:
        raise HTTPException(status_code=400, detail=f"Geçersiz {label} IPv4 adresi: {val}")


# ---------------- Schemas ---------------- #


class PolicyDryRunResponse(BaseModel):
    allowed: bool
    blocked_reason: str | None = None
    warning: str | None = None
    commands: list[str]
    summary: str


class AclRuleRequest(BaseModel):
    acl_name: str = Field(..., min_length=1, max_length=64)
    acl_type: str = Field(default="extended", pattern="^(extended|standard)$")
    seq: int = Field(default=10, ge=1, le=2147483647)
    action: str = Field(..., pattern="^(permit|deny)$")
    protocol: str = Field(default="ip", pattern="^(ip|tcp|udp|icmp)$")
    source: str = Field(default="any", min_length=1, max_length=64)
    destination: str = Field(default="any", min_length=1, max_length=64)
    port: str = Field(default="", max_length=32)
    save_config: bool | None = None


class AclDeleteRequest(BaseModel):
    acl_name: str
    acl_type: str = Field(default="extended", pattern="^(extended|standard)$")
    seq: int


class PrefixListRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=64)
    seq: int = Field(default=10, ge=1, le=4294967294)
    action: str = Field(..., pattern="^(permit|deny)$")
    prefix: str = Field(..., description="CIDR örn. 10.10.0.0/16")
    ge: int | None = Field(default=None, ge=1, le=32)
    le: int | None = Field(default=None, ge=1, le=32)
    save_config: bool | None = None


class PrefixListDeleteRequest(BaseModel):
    name: str
    seq: int


class RouteMapRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=64)
    seq: int = Field(default=10, ge=1, le=65535)
    action: str = Field(default="permit", pattern="^(permit|deny)$")
    match_prefix_list: str = Field(default="", max_length=64)
    match_acl: str = Field(default="", max_length=64)
    set_local_pref: int | None = Field(default=None, ge=0, le=4294967295)
    set_metric: int | None = Field(default=None, ge=0, le=4294967295)
    set_as_path_prepend: str = Field(default="", max_length=80)
    save_config: bool | None = None


class RouteMapDeleteRequest(BaseModel):
    name: str
    seq: int


class BgpNeighborRequest(BaseModel):
    local_as: int = Field(..., ge=1, le=4294967295)
    neighbor_ip: str
    remote_as: int = Field(..., ge=1, le=4294967295)
    description: str = Field(default="", max_length=120)
    route_map_in: str = Field(default="", max_length=64)
    route_map_out: str = Field(default="", max_length=64)
    save_config: bool | None = None


class BgpNeighborDeleteRequest(BaseModel):
    local_as: int
    neighbor_ip: str


class BgpNetworkRequest(BaseModel):
    local_as: int = Field(..., ge=1, le=4294967295)
    network_cidr: str
    save_config: bool | None = None


# ---------------- Helper wrapper for audited write ops ---------------- #


def _run_audited_policy_op(
    db: Session,
    device: Device,
    user: User,
    client_ip: str,
    action: str,
    target: str,
    summary: str,
    save_override: bool | None,
    op_fn,
):
    store = get_state_store()
    lock_key = f"device:{device.id}"
    if not store.acquire_lock(lock_key, ttl_seconds=120):
        raise HTTPException(status_code=409, detail="Cihaz üzerinde başka bir işlem devam ediyor.")

    try:
        take_pre_change_snapshot(
            db,
            device,
            username=user.username,
            user_id=user.id,
            role=user.role,
            client_ip=client_ip,
            note=f"{action} ({target}) öncesi otomatik snapshot",
        )

        driver = get_driver_for_device(device)
        res = op_fn(driver)
        will_save = get_security_settings(db).auto_write_memory if save_override is None else save_override
        cmds = list(res.commands)
        output = res.output
        if res.success and will_save:
            sres = driver.save_config()
            cmds.append("write memory")
            output = f"{output}\n\n{sres.output}"

        log_command(
            db,
            user_id=user.id,
            username=user.username,
            device_id=device.id,
            device_hostname=device.hostname,
            commands=cmds,
            output=output,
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
            action=action,
            target=target,
            summary=summary,
            status="success" if res.success else "failed",
        )
        return {"success": res.success, "message": summary, "output": output}
    finally:
        store.release_lock(lock_key)


# ---------------- Overview & Capabilities ---------------- #


@router.get("")
def get_policy_overview(
    device_id: int,
    _: User = Depends(require_permission(Permission.VIEW_ROUTING)),
    db: Session = Depends(get_db),
):
    device = _load_device(db, device_id)
    driver = get_driver_for_device(device)
    bgp = driver.get_bgp_summary()
    return {
        "device_id": device.id,
        "hostname": device.hostname,
        "model": device.model,
        "device_type": device.device_type,
        "capabilities": bgp.capabilities.__dict__,
        "acls": [a.__dict__ for a in driver.get_acls()],
        "prefix_lists": [p.__dict__ for p in driver.get_prefix_lists()],
        "route_maps": [r.__dict__ for r in driver.get_route_maps()],
        "bgp": {
            "supported": bgp.capabilities.bgp_supported,
            "active": bgp.capabilities.bgp_active,
            "reason": bgp.capabilities.bgp_reason,
            "license_tier": bgp.capabilities.license_tier,
            "local_as": bgp.local_as,
            "router_id": bgp.router_id,
            "neighbors": [n.__dict__ for n in bgp.neighbors],
            "networks": bgp.networks,
        },
    }


# ---------------- ACL Endpoints ---------------- #


@router.post("/acl/dry-run", response_model=PolicyDryRunResponse)
def dry_run_acl(
    device_id: int,
    payload: AclRuleRequest,
    _: User = Depends(require_permission(Permission.MANAGE_ROUTING)),
    db: Session = Depends(get_db),
):
    _load_device(db, device_id)
    name = _clean_name(payload.acl_name, "ACL")
    src = _clean_line(payload.source)
    dst = _clean_line(payload.destination)
    port = _clean_line(payload.port)
    rule_cmd = (
        f"{payload.seq} {payload.action} {src}"
        if payload.acl_type == "standard"
        else f"{payload.seq} {payload.action} {payload.protocol} {src} {dst}" + (f" {port}" if port else "")
    )
    will_save = get_security_settings(db).auto_write_memory if payload.save_config is None else payload.save_config
    cmds = [f"ip access-list {payload.acl_type} {name}", rule_cmd, "exit", "end"]
    if will_save:
        cmds.append("write memory")
    warning = (
        "Düşük sıra numarasında 'deny ip any any' kuralı ekliyorsunuz — sonraki permit kuralları ezilebilir!"
        if (payload.action == "deny" and src.lower() == "any" and dst.lower() == "any" and payload.seq <= 10)
        else None
    )
    return PolicyDryRunResponse(
        allowed=True,
        warning=warning,
        commands=cmds,
        summary=f"ACL {name} ({payload.acl_type}) seq {payload.seq}: {rule_cmd}",
    )


@router.post("/acl", status_code=status.HTTP_201_CREATED)
def add_acl_rule(
    device_id: int,
    payload: AclRuleRequest,
    request: Request,
    current_user: User = Depends(require_permission(Permission.MANAGE_ROUTING)),
    db: Session = Depends(get_db),
):
    device = _load_device(db, device_id)
    name = _clean_name(payload.acl_name, "ACL")
    src = _clean_line(payload.source)
    dst = _clean_line(payload.destination)
    port = _clean_line(payload.port)
    return _run_audited_policy_op(
        db,
        device,
        current_user,
        get_client_ip(request),
        action="acl_rule_add",
        target=f"{name} seq {payload.seq}",
        summary=f"ACL kuralı eklendi: {name} seq {payload.seq} {payload.action} {payload.protocol} {src} {dst}",
        save_override=payload.save_config,
        op_fn=lambda drv: drv.add_acl_rule(name, payload.acl_type, payload.seq, payload.action, payload.protocol, src, dst, port),
    )


@router.post("/acl/delete")
def delete_acl_rule(
    device_id: int,
    payload: AclDeleteRequest,
    request: Request,
    current_user: User = Depends(require_permission(Permission.MANAGE_ROUTING)),
    db: Session = Depends(get_db),
):
    device = _load_device(db, device_id)
    name = _clean_name(payload.acl_name, "ACL")
    return _run_audited_policy_op(
        db,
        device,
        current_user,
        get_client_ip(request),
        action="acl_rule_delete",
        target=f"{name} seq {payload.seq}",
        summary=f"ACL kuralı silindi: {name} seq {payload.seq}",
        save_override=None,
        op_fn=lambda drv: drv.delete_acl_rule(name, payload.acl_type, payload.seq),
    )


# ---------------- Prefix-List Endpoints ---------------- #


def _validate_prefix_bounds(prefix_str: str, ge: int | None, le: int | None) -> str:
    net = _validate_cidr(prefix_str)
    plen = net.prefixlen
    if ge is not None and ge < plen:
        raise HTTPException(status_code=400, detail=f"'ge' değeri ({ge}) prefix uzunluğundan ({plen}) küçük olamaz.")
    if le is not None and le < plen:
        raise HTTPException(status_code=400, detail=f"'le' değeri ({le}) prefix uzunluğundan ({plen}) küçük olamaz.")
    if ge is not None and le is not None and ge > le:
        raise HTTPException(status_code=400, detail=f"'ge' değeri ({ge}) 'le' değerinden ({le}) büyük olamaz.")
    return str(net)


@router.post("/prefix-list/dry-run", response_model=PolicyDryRunResponse)
def dry_run_prefix_list(
    device_id: int,
    payload: PrefixListRequest,
    _: User = Depends(require_permission(Permission.MANAGE_ROUTING)),
    db: Session = Depends(get_db),
):
    _load_device(db, device_id)
    name = _clean_name(payload.name, "Prefix-List")
    cidr = _validate_prefix_bounds(payload.prefix, payload.ge, payload.le)
    cmd = f"ip prefix-list {name} seq {payload.seq} {payload.action} {cidr}"
    if payload.ge is not None:
        cmd += f" ge {payload.ge}"
    if payload.le is not None:
        cmd += f" le {payload.le}"
    will_save = get_security_settings(db).auto_write_memory if payload.save_config is None else payload.save_config
    cmds = [cmd, "end"] + (["write memory"] if will_save else [])
    return PolicyDryRunResponse(allowed=True, commands=cmds, summary=f"Prefix-List {name} seq {payload.seq}: {cidr}")


@router.post("/prefix-list", status_code=status.HTTP_201_CREATED)
def add_prefix_list(
    device_id: int,
    payload: PrefixListRequest,
    request: Request,
    current_user: User = Depends(require_permission(Permission.MANAGE_ROUTING)),
    db: Session = Depends(get_db),
):
    device = _load_device(db, device_id)
    name = _clean_name(payload.name, "Prefix-List")
    cidr = _validate_prefix_bounds(payload.prefix, payload.ge, payload.le)
    return _run_audited_policy_op(
        db,
        device,
        current_user,
        get_client_ip(request),
        action="prefix_list_add",
        target=f"{name} seq {payload.seq}",
        summary=f"Prefix-List kuralı eklendi: {name} seq {payload.seq} {payload.action} {cidr}",
        save_override=payload.save_config,
        op_fn=lambda drv: drv.add_prefix_list_entry(name, payload.seq, payload.action, cidr, payload.ge, payload.le),
    )


@router.post("/prefix-list/delete")
def delete_prefix_list(
    device_id: int,
    payload: PrefixListDeleteRequest,
    request: Request,
    current_user: User = Depends(require_permission(Permission.MANAGE_ROUTING)),
    db: Session = Depends(get_db),
):
    device = _load_device(db, device_id)
    name = _clean_name(payload.name, "Prefix-List")
    return _run_audited_policy_op(
        db,
        device,
        current_user,
        get_client_ip(request),
        action="prefix_list_delete",
        target=f"{name} seq {payload.seq}",
        summary=f"Prefix-List kuralı silindi: {name} seq {payload.seq}",
        save_override=None,
        op_fn=lambda drv: drv.delete_prefix_list_entry(name, payload.seq),
    )


# ---------------- Route-Map Endpoints ---------------- #


@router.post("/route-map/dry-run", response_model=PolicyDryRunResponse)
def dry_run_route_map(
    device_id: int,
    payload: RouteMapRequest,
    _: User = Depends(require_permission(Permission.MANAGE_ROUTING)),
    db: Session = Depends(get_db),
):
    _load_device(db, device_id)
    name = _clean_name(payload.name, "Route-Map")
    mpl = _clean_name(payload.match_prefix_list, "Prefix-List") if payload.match_prefix_list.strip() else ""
    macl = _clean_name(payload.match_acl, "ACL") if payload.match_acl.strip() else ""
    prepend = _clean_line(payload.set_as_path_prepend)
    if prepend and not re.match(r"^[\d\s]+$", prepend):
        raise HTTPException(status_code=400, detail="AS-Path Prepend sadece boşlukla ayrılmış AS numaraları içerebilir.")

    cmds = [f"route-map {name} {payload.action} {payload.seq}"]
    if mpl:
        cmds.append(f"match ip address prefix-list {mpl}")
    if macl:
        cmds.append(f"match ip address {macl}")
    if payload.set_local_pref is not None:
        cmds.append(f"set local-preference {payload.set_local_pref}")
    if payload.set_metric is not None:
        cmds.append(f"set metric {payload.set_metric}")
    if prepend:
        cmds.append(f"set as-path prepend {prepend}")
    cmds.extend(["exit", "end"])
    will_save = get_security_settings(db).auto_write_memory if payload.save_config is None else payload.save_config
    if will_save:
        cmds.append("write memory")

    return PolicyDryRunResponse(allowed=True, commands=cmds, summary=f"Route-Map {name} {payload.action} {payload.seq}")


@router.post("/route-map", status_code=status.HTTP_201_CREATED)
def add_route_map(
    device_id: int,
    payload: RouteMapRequest,
    request: Request,
    current_user: User = Depends(require_permission(Permission.MANAGE_ROUTING)),
    db: Session = Depends(get_db),
):
    device = _load_device(db, device_id)
    name = _clean_name(payload.name, "Route-Map")
    mpl = _clean_name(payload.match_prefix_list, "Prefix-List") if payload.match_prefix_list.strip() else ""
    macl = _clean_name(payload.match_acl, "ACL") if payload.match_acl.strip() else ""
    prepend = _clean_line(payload.set_as_path_prepend)
    if prepend and not re.match(r"^[\d\s]+$", prepend):
        raise HTTPException(status_code=400, detail="AS-Path Prepend sadece rakam ve boşluk içerebilir.")

    return _run_audited_policy_op(
        db,
        device,
        current_user,
        get_client_ip(request),
        action="route_map_add",
        target=f"{name} seq {payload.seq}",
        summary=f"Route-Map eklendi: {name} {payload.action} {payload.seq}",
        save_override=payload.save_config,
        op_fn=lambda drv: drv.add_route_map_entry(
            name, payload.seq, payload.action, mpl, macl, payload.set_local_pref, payload.set_metric, prepend
        ),
    )


@router.post("/route-map/delete")
def delete_route_map(
    device_id: int,
    payload: RouteMapDeleteRequest,
    request: Request,
    current_user: User = Depends(require_permission(Permission.MANAGE_ROUTING)),
    db: Session = Depends(get_db),
):
    device = _load_device(db, device_id)
    name = _clean_name(payload.name, "Route-Map")
    return _run_audited_policy_op(
        db,
        device,
        current_user,
        get_client_ip(request),
        action="route_map_delete",
        target=f"{name} seq {payload.seq}",
        summary=f"Route-Map silindi: {name} seq {payload.seq}",
        save_override=None,
        op_fn=lambda drv: drv.delete_route_map_entry(name, payload.seq),
    )


# ---------------- BGP Endpoints (Capability Guarded!) ---------------- #


def _assert_bgp_supported(device: Device) -> None:
    caps = get_driver_for_device(device).get_capabilities()
    if not caps.bgp_supported:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"BGP desteklenmiyor: {caps.bgp_reason}",
        )


@router.post("/bgp/neighbor/dry-run", response_model=PolicyDryRunResponse)
def dry_run_bgp_neighbor(
    device_id: int,
    payload: BgpNeighborRequest,
    _: User = Depends(require_permission(Permission.MANAGE_ROUTING)),
    db: Session = Depends(get_db),
):
    device = _load_device(db, device_id)
    caps = get_driver_for_device(device).get_capabilities()
    if not caps.bgp_supported:
        return PolicyDryRunResponse(
            allowed=False,
            blocked_reason=caps.bgp_reason,
            commands=[],
            summary="Cihaz BGP desteklemiyor",
        )
    nip = _validate_ipv4(payload.neighbor_ip, "BGP Komşu")
    desc = _clean_line(payload.description)
    r_in = _clean_name(payload.route_map_in, "Route-Map IN") if payload.route_map_in.strip() else ""
    r_out = _clean_name(payload.route_map_out, "Route-Map OUT") if payload.route_map_out.strip() else ""

    cmds: list[str] = []
    if device.device_type == "cisco_nxos":
        cmds.append("feature bgp")
    cmds.extend([f"router bgp {payload.local_as}", f"neighbor {nip} remote-as {payload.remote_as}"])
    if desc:
        cmds.append(f"neighbor {nip} description {desc}")
    if r_in:
        cmds.append(f"neighbor {nip} route-map {r_in} in")
    if r_out:
        cmds.append(f"neighbor {nip} route-map {r_out} out")
    cmds.extend(["exit", "end"])
    will_save = get_security_settings(db).auto_write_memory if payload.save_config is None else payload.save_config
    if will_save:
        cmds.append("write memory")

    warning = (
        "Cihazda BGP henüz aktif değil; bu işlem BGP sürecini (router bgp) başlatacaktır."
        if not caps.bgp_active
        else None
    )
    return PolicyDryRunResponse(
        allowed=True,
        warning=warning,
        commands=cmds,
        summary=f"BGP AS {payload.local_as} -> Komşu {nip} (Remote AS {payload.remote_as})",
    )


@router.post("/bgp/neighbor", status_code=status.HTTP_201_CREATED)
def add_bgp_neighbor(
    device_id: int,
    payload: BgpNeighborRequest,
    request: Request,
    current_user: User = Depends(require_permission(Permission.MANAGE_ROUTING)),
    db: Session = Depends(get_db),
):
    device = _load_device(db, device_id)
    _assert_bgp_supported(device)
    nip = _validate_ipv4(payload.neighbor_ip, "BGP Komşu")
    desc = _clean_line(payload.description)
    r_in = _clean_name(payload.route_map_in, "Route-Map IN") if payload.route_map_in.strip() else ""
    r_out = _clean_name(payload.route_map_out, "Route-Map OUT") if payload.route_map_out.strip() else ""

    return _run_audited_policy_op(
        db,
        device,
        current_user,
        get_client_ip(request),
        action="bgp_neighbor_add",
        target=f"AS {payload.local_as} -> {nip}",
        summary=f"BGP komşusu eklendi: {nip} (Remote AS {payload.remote_as})",
        save_override=payload.save_config,
        op_fn=lambda drv: drv.add_bgp_neighbor(payload.local_as, nip, payload.remote_as, desc, r_in, r_out),
    )


@router.post("/bgp/neighbor/delete")
def delete_bgp_neighbor(
    device_id: int,
    payload: BgpNeighborDeleteRequest,
    request: Request,
    current_user: User = Depends(require_permission(Permission.MANAGE_ROUTING)),
    db: Session = Depends(get_db),
):
    device = _load_device(db, device_id)
    _assert_bgp_supported(device)
    nip = _validate_ipv4(payload.neighbor_ip, "BGP Komşu")
    return _run_audited_policy_op(
        db,
        device,
        current_user,
        get_client_ip(request),
        action="bgp_neighbor_delete",
        target=f"AS {payload.local_as} -> {nip}",
        summary=f"BGP komşusu kaldırıldı: {nip}",
        save_override=None,
        op_fn=lambda drv: drv.delete_bgp_neighbor(payload.local_as, nip),
    )


@router.post("/bgp/network/dry-run", response_model=PolicyDryRunResponse)
def dry_run_bgp_network(
    device_id: int,
    payload: BgpNetworkRequest,
    _: User = Depends(require_permission(Permission.MANAGE_ROUTING)),
    db: Session = Depends(get_db),
):
    device = _load_device(db, device_id)
    caps = get_driver_for_device(device).get_capabilities()
    if not caps.bgp_supported:
        return PolicyDryRunResponse(allowed=False, blocked_reason=caps.bgp_reason, commands=[], summary="BGP desteklenmiyor")
    net = _validate_cidr(payload.network_cidr)
    will_save = get_security_settings(db).auto_write_memory if payload.save_config is None else payload.save_config
    cmds = [f"router bgp {payload.local_as}", f"network {net.network_address} mask {net.netmask}", "exit", "end"]
    if will_save:
        cmds.append("write memory")
    return PolicyDryRunResponse(allowed=True, commands=cmds, summary=f"BGP Network Anonsu: {net}")


@router.post("/bgp/network", status_code=status.HTTP_201_CREATED)
def add_bgp_network(
    device_id: int,
    payload: BgpNetworkRequest,
    request: Request,
    current_user: User = Depends(require_permission(Permission.MANAGE_ROUTING)),
    db: Session = Depends(get_db),
):
    device = _load_device(db, device_id)
    _assert_bgp_supported(device)
    net = _validate_cidr(payload.network_cidr)
    return _run_audited_policy_op(
        db,
        device,
        current_user,
        get_client_ip(request),
        action="bgp_network_add",
        target=str(net),
        summary=f"BGP ağ anonsu eklendi: {net} (AS {payload.local_as})",
        save_override=payload.save_config,
        op_fn=lambda drv: drv.add_bgp_network(payload.local_as, str(net)),
    )


@router.post("/bgp/network/delete")
def delete_bgp_network(
    device_id: int,
    payload: BgpNetworkRequest,
    request: Request,
    current_user: User = Depends(require_permission(Permission.MANAGE_ROUTING)),
    db: Session = Depends(get_db),
):
    device = _load_device(db, device_id)
    _assert_bgp_supported(device)
    net = _validate_cidr(payload.network_cidr)
    return _run_audited_policy_op(
        db,
        device,
        current_user,
        get_client_ip(request),
        action="bgp_network_delete",
        target=str(net),
        summary=f"BGP ağ anonsu kaldırıldı: {net}",
        save_override=None,
        op_fn=lambda drv: drv.delete_bgp_network(payload.local_as, str(net)),
    )
