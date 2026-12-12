from concurrent.futures import ThreadPoolExecutor, as_completed
import csv
import io
import re
from typing import Any

from fastapi import APIRouter, Depends, Query
from fastapi.responses import StreamingResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import require_permission
from app.core.csv_safe import csv_safe
from app.core.rbac import Permission
from app.core.store import get_state_store
from app.database import SessionLocal, get_db
from app.drivers.factory import get_driver_for_device
from app.models.device import Device
from app.models.user import User
from app.services.scope_service import (
    filter_visible_devices,
    get_allowed_device_ids,
    is_core_or_backbone_device,
    scan_guard,
)

router = APIRouter(prefix="/api/topology", tags=["Topology & Hardware Inventory"])


def _classify_external_node(name: str, platform: str, capabilities: str) -> str:
    txt = f"{name} {platform} {capabilities}".lower()
    if any(k in txt for k in ("forti", "firewall", "asa", "palo", "checkpoint", "fw-")):
        return "firewall"
    if any(k in txt for k in ("ap-", "air-", "c91", "ap_", "trans-bridge", "wireless", "wifi")):
        return "ap"
    if any(k in txt for k in ("asr", "isr", "router", "isp", "wan")):
        return "router"
    return "external"


def _shorten_if(intf: str) -> str:
    if not intf:
        return ""
    s = intf.strip()
    repl = [
        ("TenGigabitEthernet", "Te"),
        ("TwentyFiveGigE", "Twe"),
        ("FortyGigabitEthernet", "Fo"),
        ("GigabitEthernet", "Gi"),
        ("FastEthernet", "Fa"),
        ("Ethernet", "Eth"),
        ("Port-channel", "Po"),
    ]
    for long_p, short_p in repl:
        if s.startswith(long_p):
            return short_p + s[len(long_p) :]
    return s


def _fetch_device_neighbors(device_id: int, force_refresh: bool = False) -> tuple[int, list[dict[str, Any]], str | None]:
    store = get_state_store()
    cache_key = f"topology:neighbors:{device_id}"
    if not force_refresh:
        cached = store.get_json(cache_key)
        if isinstance(cached, list):
            return device_id, cached, None

    db = SessionLocal()
    try:
        device = db.get(Device, device_id)
        if not device or device.status == "offline":
            return device_id, [], None
        driver = get_driver_for_device(device)
        neighbors = driver.get_neighbors()
        rows = [
            {
                "local_interface": n.local_interface,
                "local_short": _shorten_if(n.local_interface),
                "remote_device": n.remote_device,
                "remote_interface": n.remote_interface,
                "remote_short": _shorten_if(n.remote_interface),
                "remote_ip": n.remote_ip,
                "platform": n.platform,
                "protocol": n.protocol,
                "capabilities": n.capabilities,
            }
            for n in neighbors
        ]
        store.set_json(cache_key, rows, ttl_seconds=120)
        return device_id, rows, None
    except Exception as exc:
        return device_id, [], str(exc)
    finally:
        db.close()


def _fetch_device_hardware(device_id: int, force_refresh: bool = False) -> dict[str, Any]:
    store = get_state_store()
    cache_key = f"topology:hardware:{device_id}"
    if not force_refresh:
        cached = store.get_json(cache_key)
        if isinstance(cached, dict):
            return cached

    db = SessionLocal()
    try:
        device = db.get(Device, device_id)
        if not device:
            return {"device_id": device_id, "error": "Cihaz bulunamadı"}
        if device.status == "offline":
            return {
                "device_id": device.id,
                "hostname": device.hostname,
                "ip_address": device.ip_address,
                "model": device.model or "-",
                "ios_version": device.ios_version or "-",
                "location": device.location or "Genel",
                "status": device.status,
                "chassis_serial": "-",
                "stack_count": 1,
                "psu_summary": "Çevrimdışı",
                "fan_summary": "Çevrimdışı",
                "sfp_count": 0,
                "components": [],
                "stack_members": [],
                "error": "Cihaz çevrimdışı",
            }
        driver = get_driver_for_device(device)
        hw = driver.get_hardware_inventory()
        comps = [
            {
                "name": c.name,
                "description": c.description,
                "pid": c.pid,
                "vid": c.vid,
                "serial_number": c.serial_number,
                "component_type": c.component_type,
            }
            for c in hw.components
        ]
        stacks = [
            {
                "switch_num": s.switch_num,
                "role": s.role,
                "mac_address": s.mac_address,
                "priority": s.priority,
                "state": s.state,
                "model": s.model,
                "serial_number": s.serial_number,
            }
            for s in hw.stack_members
        ]
        data = {
            "device_id": device.id,
            "hostname": device.hostname,
            "ip_address": device.ip_address,
            "model": device.model or "-",
            "ios_version": device.ios_version or "-",
            "location": device.location or "Genel",
            "status": device.status,
            "chassis_serial": hw.chassis_serial or "-",
            "stack_count": hw.stack_count,
            "psu_summary": hw.psu_summary,
            "fan_summary": hw.fan_summary,
            "sfp_count": sum(1 for c in comps if c["component_type"] == "sfp"),
            "components": comps,
            "stack_members": stacks,
            "error": None,
        }
        store.set_json(cache_key, data, ttl_seconds=180)
        return data
    except Exception as exc:
        return {
            "device_id": device_id,
            "hostname": f"#{device_id}",
            "ip_address": "-",
            "model": "-",
            "ios_version": "-",
            "location": "-",
            "status": "error",
            "chassis_serial": "-",
            "stack_count": 1,
            "psu_summary": "-",
            "fan_summary": "-",
            "sfp_count": 0,
            "components": [],
            "stack_members": [],
            "error": str(exc),
        }
    finally:
        db.close()


@router.get("/map")
def get_topology_map(
    location: str = Query(default=""),
    refresh: bool = Query(default=False),
    current_user: User = Depends(require_permission(Permission.VIEW_DEVICES)),
    db: Session = Depends(get_db),
):
    with scan_guard(current_user, "topology", refresh) as (effective_refresh, notice):
        result = _build_topology_map(location, effective_refresh, current_user, db)
    if notice:
        result["notice"] = notice
    return result


def _build_topology_map(location: str, refresh: bool, current_user: User, db: Session):
    all_devices = list(db.scalars(select(Device).order_by(Device.hostname)).all())
    visible_devices = filter_visible_devices(db, current_user, all_devices)
    locations = sorted({(d.location or "Genel").strip() for d in visible_devices if (d.location or "").strip()})

    if location:
        visible_devices = [d for d in visible_devices if (d.location or "Genel").strip() == location.strip()]

    by_hostname: dict[str, Device] = {d.hostname.lower(): d for d in visible_devices}
    by_ip: dict[str, Device] = {d.ip_address: d for d in visible_devices}

    # Managed devices the caller may not see (e.g. core switches for Helpdesk): never expose their details.
    allowed_ids = get_allowed_device_ids(db, current_user)
    hidden_by_hostname: dict[str, Device] = {}
    hidden_by_ip: dict[str, Device] = {}
    if allowed_ids is not None:
        for d in all_devices:
            if d.id not in allowed_ids:
                hidden_by_hostname[d.hostname.lower()] = d
                hidden_by_ip[d.ip_address] = d
    hidden_slots: dict[int, str] = {}

    nodes: dict[str, dict[str, Any]] = {}
    for d in visible_devices:
        tier = "core" if is_core_or_backbone_device(d) else "access"
        nodes[f"dev:{d.id}"] = {
            "id": f"dev:{d.id}",
            "device_id": d.id,
            "label": d.hostname,
            "ip": d.ip_address,
            "model": d.model or d.device_type,
            "location": d.location or "Genel",
            "status": d.status,
            "tier": tier,
            "managed": True,
            "neighbor_count": 0,
        }

    raw_neighbors: dict[int, list[dict[str, Any]]] = {}
    errors: list[str] = []
    if visible_devices:
        with ThreadPoolExecutor(max_workers=min(8, len(visible_devices))) as pool:
            futs = [pool.submit(_fetch_device_neighbors, d.id, refresh) for d in visible_devices]
            for f in as_completed(futs):
                did, rows, err = f.result()
                raw_neighbors[did] = rows
                if err:
                    errors.append(f"Cihaz #{did}: {err}")

    edges: list[dict[str, Any]] = []
    seen_edges: set[tuple[str, str, str]] = set()
    neighbor_rows_flat: list[dict[str, Any]] = []

    for d in visible_devices:
        src_id = f"dev:{d.id}"
        for n in raw_neighbors.get(d.id, []):
            rem_name = n["remote_device"]
            rem_ip = n["remote_ip"]
            matched = by_hostname.get(rem_name.lower()) or (by_ip.get(rem_ip) if rem_ip else None)
            hidden = None
            if not matched:
                hidden = hidden_by_hostname.get(rem_name.lower()) or (hidden_by_ip.get(rem_ip) if rem_ip else None)

            if hidden:
                slot = hidden_slots.setdefault(hidden.id, f"ext:uplink_{len(hidden_slots) + 1}")
                dst_id = slot
                rem_name, rem_ip = "Uplink", ""
                n = {**n, "remote_interface": "", "remote_short": "", "platform": "", "capabilities": ""}
                if dst_id not in nodes:
                    nodes[dst_id] = {
                        "id": dst_id,
                        "device_id": None,
                        "label": "Uplink",
                        "ip": "-",
                        "model": "Harici Cihaz",
                        "location": "Harici",
                        "status": "external",
                        "tier": "external",
                        "managed": False,
                        "neighbor_count": 0,
                    }
            elif matched:
                dst_id = f"dev:{matched.id}"
            else:
                # If Helpdesk user doesn't have visibility to a core switch, mask or still show external uplink label safely
                ext_slug = re.sub(r"[^a-z0-9_\-]+", "_", rem_name.lower())
                dst_id = f"ext:{ext_slug}"
                if dst_id not in nodes:
                    nodes[dst_id] = {
                        "id": dst_id,
                        "device_id": None,
                        "label": rem_name,
                        "ip": rem_ip or "-",
                        "model": n["platform"] or "Harici Cihaz",
                        "location": d.location or "Harici",
                        "status": "external",
                        "tier": _classify_external_node(rem_name, n["platform"], n["capabilities"]),
                        "managed": False,
                        "neighbor_count": 0,
                    }

            neighbor_rows_flat.append(
                {
                    "source_device_id": d.id,
                    "source_hostname": d.hostname,
                    "local_interface": n["local_interface"],
                    "local_short": n["local_short"],
                    "remote_device": rem_name,
                    "remote_device_id": matched.id if matched else None,
                    "remote_interface": n["remote_interface"],
                    "remote_short": n["remote_short"],
                    "remote_ip": rem_ip or (matched.ip_address if matched else "-"),
                    "platform": n["platform"],
                    "protocol": n["protocol"],
                }
            )

            a, b = sorted([src_id, dst_id])
            port_pair = "|".join(sorted([n["local_short"], n["remote_short"]]))
            edge_key = (a, b, port_pair)
            if edge_key in seen_edges:
                continue
            seen_edges.add(edge_key)

            edges.append(
                {
                    "id": f"{src_id}--{dst_id}--{len(edges)}",
                    "source": src_id,
                    "target": dst_id,
                    "source_label": d.hostname,
                    "target_label": nodes[dst_id]["label"],
                    "source_port": n["local_short"],
                    "target_port": n["remote_short"],
                    "protocol": n["protocol"],
                    "link_type": "uplink"
                    if (hidden or "Te" in n["local_short"] or "Eth1/4" in n["local_short"] or "Eth1/5" in n["local_short"] or nodes[dst_id]["tier"] in ("core", "router", "firewall"))
                    else "access",
                }
            )
            nodes[src_id]["neighbor_count"] += 1
            nodes[dst_id]["neighbor_count"] += 1

    node_list = list(nodes.values())
    return {
        "nodes": node_list,
        "edges": edges,
        "neighbors": neighbor_rows_flat,
        "locations": locations,
        "summary": {
            "managed_devices": len(visible_devices),
            "external_nodes": sum(1 for n in node_list if not n["managed"]),
            "total_links": len(edges),
            "cdp_links": sum(1 for e in edges if e["protocol"] == "CDP"),
            "lldp_links": sum(1 for e in edges if e["protocol"] == "LLDP"),
        },
        "errors": errors,
    }


@router.get("/hardware")
def get_hardware_inventory_all(
    location: str = Query(default=""),
    refresh: bool = Query(default=False),
    current_user: User = Depends(require_permission(Permission.VIEW_DEVICES)),
    db: Session = Depends(get_db),
):
    with scan_guard(current_user, "hardware", refresh) as (effective_refresh, notice):
        result = _build_hardware_inventory(location, effective_refresh, current_user, db)
    if notice:
        result["notice"] = notice
    return result


def _build_hardware_inventory(location: str, refresh: bool, current_user: User, db: Session):
    all_devices = list(db.scalars(select(Device).order_by(Device.hostname)).all())
    visible_devices = filter_visible_devices(db, current_user, all_devices)
    locations = sorted({(d.location or "Genel").strip() for d in visible_devices if (d.location or "").strip()})

    if location:
        visible_devices = [d for d in visible_devices if (d.location or "Genel").strip() == location.strip()]

    items: list[dict[str, Any]] = []
    if visible_devices:
        with ThreadPoolExecutor(max_workers=min(8, len(visible_devices))) as pool:
            futs = [pool.submit(_fetch_device_hardware, d.id, refresh) for d in visible_devices]
            for f in as_completed(futs):
                items.append(f.result())

    items.sort(key=lambda x: str(x.get("hostname", "")))
    return {
        "devices": items,
        "locations": locations,
        "summary": {
            "total_devices": len(items),
            "total_stack_members": sum(int(i.get("stack_count") or 1) for i in items),
            "total_sfps": sum(int(i.get("sfp_count") or 0) for i in items),
            "total_components": sum(len(i.get("components") or []) for i in items),
        },
    }


@router.get("/hardware/export.csv")
def export_hardware_csv(
    location: str = Query(default=""),
    current_user: User = Depends(require_permission(Permission.VIEW_DEVICES)),
    db: Session = Depends(get_db),
):
    data = get_hardware_inventory_all(location=location, refresh=False, current_user=current_user, db=db)
    buf = io.StringIO()
    buf.write("\ufeff")  # UTF-8 BOM for Microsoft Excel
    writer = csv.writer(buf, delimiter=";")
    writer.writerow(["Hostname", "IP Adresi", "Lokasyon", "Model", "IOS Sürümü", "Bileşen Tipi", "Bileşen Adı", "PID", "VID", "Seri Numarası", "Açıklama"])
    for dev in data["devices"]:
        comps = dev.get("components") or []
        if not comps:
            writer.writerow([csv_safe(v) for v in (dev["hostname"], dev["ip_address"], dev["location"], dev["model"], dev["ios_version"], "chassis", dev["hostname"], dev["model"], "-", dev["chassis_serial"])] + [csv_safe(dev.get("error")) or "-"])
        else:
            for c in comps:
                writer.writerow([csv_safe(v) for v in (dev["hostname"], dev["ip_address"], dev["location"], dev["model"], dev["ios_version"], c["component_type"], c["name"], c["pid"], c["vid"], c["serial_number"], c["description"])])

    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="cisco_donanim_envanteri.csv"'},
    )
