from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import hashlib
import re
import time

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.api.deps import require_permission
from app.core.rbac import Permission, has_permission
from app.core.store import get_state_store
from app.database import get_db
from app.drivers.base import normalize_mac
from app.drivers.factory import get_driver_for_device
from app.models.device import Device
from app.models.user import User
from app.services.scope_service import get_allowed_device_ids

router = APIRouter(prefix="/api/finder", tags=["Smart MAC/IP Port Finder"])

_MAC_CHARS_RE = re.compile(r"^[0-9a-fA-F:.\-]+$")


class FinderMatch(BaseModel):
    device_id: int
    device_hostname: str
    device_ip: str
    location: str
    port_name: str
    port_short_name: str
    port_description: str
    port_status: str
    port_mode: str
    vlan: str
    mac_address: str
    ip_address: str | None = None
    is_uplink: bool = False
    is_protected: bool = False
    poe_status: str = "off"
    poe_watts: float = 0.0
    match_reason: str = ""


class FinderResponse(BaseModel):
    query: str
    normalized_query: str
    scanned_devices: int
    skipped_offline: int
    duration_ms: int
    total_matches: int
    matches: list[FinderMatch]
    checked_at: datetime


def _normalize_search_mac(q: str) -> str:
    """Extract hex digits to allow partial/full MAC matching across colon, dash, and Cisco dot formats."""
    return "".join(ch for ch in q.lower() if ch in "0123456789abcdef")


_SEARCH_CACHE_TTL = 60
_SEARCH_LOCK_TTL = 90
_SEARCH_RATE_LIMIT = 20  # uncached fan-out searches per minute for roles that cannot manage devices


def _search_cache_key(allowed_ids: set[int] | None, q: str, include_uplinks: bool) -> str:
    scope = "all" if allowed_ids is None else ",".join(str(i) for i in sorted(allowed_ids))
    digest = hashlib.sha256(f"{scope}|{q.lower()}|{include_uplinks}".encode("utf-8")).hexdigest()[:32]
    return f"cache:finder_search:{digest}"


@router.get("/search", response_model=FinderResponse)
def search_mac_or_ip(
    q: str = Query(..., min_length=2, max_length=120, description="MAC adresi, IP adresi veya port açıklaması"),
    include_uplinks: bool = Query(default=False, description="Uplink/Trunk portlarını da göster"),
    current_user: User = Depends(require_permission(Permission.VIEW_PORTS)),
    db: Session = Depends(get_db),
):
    start = time.perf_counter()
    raw_q = q.strip()
    lower_q = raw_q.lower()
    is_mac_like = bool(_MAC_CHARS_RE.match(raw_q)) and any(c in raw_q for c in (":", "-", ".")) or (
        len(raw_q) >= 4 and all(c in "0123456789abcdefABCDEF" for c in raw_q)
    )
    hex_q = _normalize_search_mac(raw_q) if is_mac_like else ""

    allowed_ids = get_allowed_device_ids(db, current_user)
    store = get_state_store()
    cache_key = _search_cache_key(allowed_ids, raw_q, include_uplinks)
    cached = store.get_json(cache_key)
    if cached:
        return FinderResponse(**cached)

    # Uncached search fans out SSH sessions to every device: rate-limit the lowest roles and single-flight it.
    if not has_permission(current_user.role, Permission.MANAGE_DEVICES):
        if store.incr(f"ratelimit:finder:{current_user.id}", 60) > _SEARCH_RATE_LIMIT:
            raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail="Çok sık arama yapıldı; lütfen bir dakika bekleyin.")
    # One scan per user: different helpdesk users searching at the same time must not block each other.
    lock_key = f"scan:finder:{current_user.id}"
    if not store.acquire_lock(lock_key, _SEARCH_LOCK_TTL):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Önceki port arama taramanız hâlâ çalışıyor; birkaç saniye sonra tekrar deneyin.",
        )
    try:
        response = _run_finder_search(db, allowed_ids, raw_q, lower_q, hex_q, include_uplinks, start)
    finally:
        store.release_lock(lock_key)
    store.set_json(cache_key, response.model_dump(mode="json"), ttl_seconds=_SEARCH_CACHE_TTL)
    return response


def _run_finder_search(db: Session, allowed_ids, raw_q: str, lower_q: str, hex_q: str, include_uplinks: bool, start: float) -> FinderResponse:
    stmt = (
        select(Device)
        .options(joinedload(Device.credential_profile), joinedload(Device.protected_ports))
        .order_by(Device.hostname)
    )
    if allowed_ids is not None:
        stmt = stmt.where(Device.id.in_(allowed_ids)) if allowed_ids else stmt.where(Device.id == -1)
    devices = db.scalars(stmt).unique().all()

    online_devices = [d for d in devices if d.status != "offline"]
    skipped_offline = len(devices) - len(online_devices)

    # Phase 1: Collect global ARP & MAC maps across online devices in parallel
    mac_to_ip: dict[str, str] = {}
    ip_to_mac: dict[str, str] = {}
    device_cache: list[tuple[Device, list, list]] = []

    def _scan_one(dev: Device, driver):
        try:
            ports = driver.get_ports()
            macs = driver.get_mac_table()
            arps = driver.get_arp_table()
            return dev, ports, macs, arps
        except Exception:
            return None

    if online_devices:
        # Build drivers on the main thread to avoid cross-thread SQLAlchemy ORM access
        device_drivers = [(d, get_driver_for_device(d)) for d in online_devices]
        with ThreadPoolExecutor(max_workers=min(8, len(device_drivers))) as pool:
            for fut in as_completed([pool.submit(_scan_one, d, drv) for d, drv in device_drivers]):
                res = fut.result()
                if not res:
                    continue
                dev, ports, macs, arps = res
                for a in arps:
                    nmac = normalize_mac(a.mac_address)
                    mac_to_ip[nmac] = a.ip_address
                    ip_to_mac[a.ip_address.lower()] = nmac
                device_cache.append((dev, ports, macs))

    # If user searched an IP (full or partial), find matching MACs from ARP table
    matched_macs_from_ip: set[str] = set()
    for ip_str, mac_str in ip_to_mac.items():
        if lower_q in ip_str:
            matched_macs_from_ip.add(mac_str)

    matches: list[FinderMatch] = []

    for dev, ports, mac_entries in device_cache:
        port_map = {}
        for p in ports:
            port_map[p.name] = p
            port_map[p.short_name] = p
        prot_names = {pp.port_name for pp in dev.protected_ports}

        seen_port_mac: set[tuple[str, str]] = set()

        for entry in mac_entries:
            port = port_map.get(entry.port_name)
            if not port:
                continue
            is_uplink = port.mode in ("trunk", "routed") or port.media_type == "sfp"
            if is_uplink and not include_uplinks:
                continue

            norm_mac = normalize_mac(entry.mac_address)
            mac_hex = _normalize_search_mac(norm_mac)
            ip_addr = mac_to_ip.get(norm_mac)

            reason = ""
            if norm_mac in matched_macs_from_ip or (ip_addr and lower_q in ip_addr.lower()):
                reason = "IP / ARP Eşleşmesi"
            elif hex_q and len(hex_q) >= 3 and hex_q in mac_hex:
                reason = "MAC Tablosu Eşleşmesi"
            elif lower_q in port.description.lower() or lower_q in port.short_name.lower():
                reason = "Port / Açıklama Eşleşmesi"

            if reason:
                key = (port.name, norm_mac)
                if key in seen_port_mac:
                    continue
                seen_port_mac.add(key)
                matches.append(
                    FinderMatch(
                        device_id=dev.id,
                        device_hostname=dev.hostname,
                        device_ip=dev.ip_address,
                        location=dev.location,
                        port_name=port.name,
                        port_short_name=port.short_name,
                        port_description=port.description,
                        port_status=port.status,
                        port_mode=port.mode,
                        vlan=port.vlan,
                        mac_address=norm_mac,
                        ip_address=ip_addr,
                        is_uplink=is_uplink,
                        is_protected=(port.name in prot_names or port.short_name in prot_names),
                        poe_status=port.poe_status,
                        poe_watts=port.poe_watts,
                        match_reason=reason,
                    )
                )

    # Sort access ports before uplinks, connected first
    matches.sort(key=lambda m: (m.is_uplink, m.port_status != "connected", m.device_hostname, m.port_short_name))

    return FinderResponse(
        query=raw_q,
        normalized_query=normalize_mac(raw_q) if (hex_q and len(hex_q) == 12) else raw_q,
        scanned_devices=len(device_cache),
        skipped_offline=skipped_offline,
        duration_ms=max(1, int((time.perf_counter() - start) * 1000)),
        total_matches=len(matches),
        matches=matches,
        checked_at=datetime.now(timezone.utc),
    )


@router.get("/samples")
def get_finder_sample_hints(
    current_user: User = Depends(require_permission(Permission.VIEW_PORTS)),
    db: Session = Depends(get_db),
):
    """Return a few live endpoints (IP, MAC, description) so operators/evaluators can test Port Finder in one click."""
    allowed_ids = get_allowed_device_ids(db, current_user)
    cache_key = "cache:finder_samples" if allowed_ids is None else f"cache:finder_samples:u:{current_user.id}"
    store = get_state_store()
    cached = store.get_json(cache_key)
    if cached:
        return cached

    stmt = (
        select(Device)
        .options(joinedload(Device.credential_profile))
        .where(Device.status != "offline")
        .order_by(Device.hostname)
    )
    if allowed_ids is not None:
        if not allowed_ids:
            return {"samples": []}
        stmt = stmt.where(Device.id.in_(allowed_ids))
    devices = db.scalars(stmt.limit(3)).unique().all()

    device_drivers = [(dev.hostname, get_driver_for_device(dev)) for dev in devices]

    def _fetch_sample(hostname: str, driver):
        try:
            arps = driver.get_arp_table()
            if arps:
                sample = arps[min(4, len(arps) - 1)]
                return {
                    "label": f"{hostname} — {sample.ip_address}",
                    "ip": sample.ip_address,
                    "mac": sample.mac_address,
                }
        except Exception:
            return None
        return None

    samples = []
    if device_drivers:
        with ThreadPoolExecutor(max_workers=len(device_drivers)) as pool:
            for fut in as_completed([pool.submit(_fetch_sample, h, drv) for h, drv in device_drivers]):
                item = fut.result()
                if item:
                    samples.append(item)

    payload = {"samples": samples}
    store.set_json(cache_key, payload, ttl_seconds=120)
    return payload
