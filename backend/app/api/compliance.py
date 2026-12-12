from concurrent.futures import ThreadPoolExecutor, as_completed
import csv
import io
import json
import re
from typing import Any

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.api.deps import get_client_ip, require_permission
from app.core.csv_safe import csv_safe
from app.core.rbac import Permission
from app.core.store import get_state_store
from app.database import SessionLocal, get_db
from app.drivers.factory import get_driver_for_device
from app.models.backup import ConfigBackup
from app.models.device import Device
from app.models.settings import SystemSetting
from app.models.user import User
from app.services.backup_service import read_config_text
from app.services.logging_service import log_audit
from app.services.scope_service import filter_visible_devices, scan_guard

router = APIRouter(prefix="/api/compliance", tags=["Security Compliance & Golden Config"])

_SETTINGS_KEY = "compliance_config"
_MAX_CONFIG_CHARS = 2_000_000  # cap device-returned text before regex evaluation


def _default_rules_meta() -> list[dict[str, Any]]:
    return [
        {
            "id": "ssh_v2_only",
            "title": "SSH v2 Zorunluluğu",
            "category": "Erişim Güvenliği",
            "severity": "critical",
            "description": "Cihazda yalnızca güvenli SSH sürüm 2 (ip ssh version 2) etkin olmalıdır.",
            "enabled": True,
            "remediation": ["ip ssh version 2"],
        },
        {
            "id": "no_telnet_vty",
            "title": "VTY Telnet Yasağı (Yalnızca SSH)",
            "category": "Erişim Güvenliği",
            "severity": "critical",
            "description": "line vty hatlarında şifresiz Telnet kapalı, yalnızca transport input ssh aktif olmalıdır.",
            "enabled": True,
            "remediation": ["line vty 0 15", "transport input ssh", "exit"],
        },
        {
            "id": "no_http_server",
            "title": "Şifresiz HTTP Sunucusu Kapalı",
            "category": "Erişim Güvenliği",
            "severity": "high",
            "description": "Cihaz üzerindeki şifresiz web sunucusu (ip http server) devre dışı bırakılmalıdır.",
            "enabled": True,
            "remediation": ["no ip http server"],
        },
        {
            "id": "service_password_encryption",
            "title": "Parola Şifreleme (service password-encryption)",
            "category": "Erişim Güvenliği",
            "severity": "high",
            "description": "Running-config içindeki düz metin parolalar service password-encryption ile korunmalıdır.",
            "enabled": True,
            "remediation": ["service password-encryption"],
        },
        {
            "id": "aaa_new_model",
            "title": "Merkezi AAA Kimlik Doğrulama (aaa new-model)",
            "category": "Erişim Güvenliği",
            "severity": "high",
            "description": "Merkezi TACACS+/RADIUS kimlik doğrulaması için aaa new-model aktif olmalıdır.",
            "enabled": True,
            "remediation": ["aaa new-model"],
        },
        {
            "id": "ntp_configured",
            "title": "Kurumsal NTP Zaman Senkronizasyonu",
            "category": "Yönetim & Loglama",
            "severity": "medium",
            "description": "Log korelasyonu ve sertifika doğrulaması için en az bir NTP sunucusu tanımlı olmalıdır.",
            "enabled": True,
            "remediation": ["ntp server {ntp_server}"],
        },
        {
            "id": "syslog_configured",
            "title": "Merkezi Syslog & Zaman Damgası",
            "category": "Yönetim & Loglama",
            "severity": "medium",
            "description": "Merkezi SIEM/Syslog sunucusu (logging host) ve milisaniyeli zaman damgası tanımlı olmalıdır.",
            "enabled": True,
            "remediation": ["logging host {syslog_server}", "service timestamps log datetime msec"],
        },
        {
            "id": "banner_motd",
            "title": "Yasal Uyarı Banner'ı (MOTD / Login)",
            "category": "Yönetim & Loglama",
            "severity": "low",
            "description": "Yetkisiz erişimlere karşı yasal uyarı banner'ı (banner motd / login) yapılandırılmalıdır.",
            "enabled": True,
            "remediation": ["banner motd ^C YETKISIZ ERISIM YASAKTIR - TUM ISLEMLER KAYIT ALTINDADIR ^C"],
        },
        {
            "id": "bpduguard_default",
            "title": "Spanning-Tree BPDU Guard Koruması",
            "category": "Katman 2 Koruma",
            "severity": "high",
            "description": "Kenar portlarda STP döngüsü ve sahte root bridge saldırılarına karşı BPDU Guard aktif olmalıdır.",
            "enabled": True,
            "remediation": ["spanning-tree portfast bpduguard default"],
        },
        {
            "id": "errdisable_recovery",
            "title": "Otomatik Err-Disable Kurtarma",
            "category": "Katman 2 Koruma",
            "severity": "medium",
            "description": "Geçici BPDU/port-security ihlallerinden sonra otomatik kurtarma (errdisable recovery) tanımlı olmalıdır.",
            "enabled": True,
            "remediation": ["errdisable recovery cause bpduguard", "errdisable recovery cause psecure-violation", "errdisable recovery interval 300"],
        },
    ]


def _load_compliance_config(db: Session) -> dict[str, Any]:
    row = db.scalar(select(SystemSetting).where(SystemSetting.key == _SETTINGS_KEY))
    defaults = {
        "ntp_server": "10.10.1.10",
        "syslog_server": "10.10.1.20",
        "disabled_rules": [],
    }
    if not row or not row.value_json:
        return defaults
    try:
        parsed = json.loads(row.value_json)
        if isinstance(parsed, dict):
            return {**defaults, **parsed}
    except Exception:
        pass
    return defaults


def _evaluate_rule(rule_id: str, cfg: str, expected_ntp: str, expected_syslog: str) -> tuple[bool, str]:
    low = cfg[:_MAX_CONFIG_CHARS].lower()

    if rule_id == "ssh_v2_only":
        ok = bool(re.search(r"^[ \t]*ip[ \t]+ssh[ \t]+version[ \t]+2\b", low, re.MULTILINE))
        return ok, "ip ssh version 2 aktif." if ok else "ip ssh version 2 bulunamadı."

    if rule_id == "no_telnet_vty":
        has_telnet = bool(re.search(r"transport[ \t]+input[^\n]{0,200}\btelnet\b", low))
        has_ssh = bool(re.search(r"transport[ \t]+input[ \t]+ssh\b", low))
        if has_telnet:
            return False, "VTY satırında Telnet erişimine izin verilmiş."
        if has_ssh:
            return True, "VTY hatlarında yalnızca SSH aktif."
        return False, "line vty altında 'transport input ssh' açıkça tanımlı değil."

    if rule_id == "no_http_server":
        has_no_http = bool(re.search(r"^[ \t]*no[ \t]+ip[ \t]+http[ \t]+server\b", low, re.MULTILINE))
        has_http = bool(re.search(r"^[ \t]*ip[ \t]+http[ \t]+server\b", low, re.MULTILINE))
        if has_http and not has_no_http:
            return False, "Şifresiz 'ip http server' aktif görünüyor."
        if has_no_http:
            return True, "'no ip http server' ile şifresiz HTTP kapalı."
        return False, "'no ip http server' açıkça belirtilmemiş."

    if rule_id == "service_password_encryption":
        ok = bool(re.search(r"^[ \t]*service[ \t]+password-encryption\b", low, re.MULTILINE))
        return ok, "service password-encryption aktif." if ok else "service password-encryption eksik."

    if rule_id == "aaa_new_model":
        ok = bool(re.search(r"^[ \t]*aaa[ \t]+new-model\b", low, re.MULTILINE))
        return ok, "aaa new-model aktif." if ok else "aaa new-model tanımlı değil."

    if rule_id == "ntp_configured":
        matches = re.findall(r"^[ \t]*ntp[ \t]+server[ \t]+(\S+)", low, re.MULTILINE)
        if matches:
            return True, f"NTP sunucu tanımlı ({', '.join(matches[:2])})."
        return False, f"Hiçbir NTP sunucusu tanımlı değil (önerilen: {expected_ntp})."

    if rule_id == "syslog_configured":
        has_host = bool(re.search(r"^[ \t]*logging[ \t]+(host[ \t]+)?\d+\.\d+\.\d+\.\d+", low, re.MULTILINE))
        has_ts = bool(re.search(r"^[ \t]*service[ \t]+timestamps[ \t]+log[ \t]+datetime", low, re.MULTILINE))
        if has_host and has_ts:
            return True, "Syslog sunucusu ve zaman damgası aktif."
        if not has_host:
            return False, f"Merkezi Syslog sunucusu (logging host {expected_syslog}) eksik."
        return False, "service timestamps log datetime msec eksik."

    if rule_id == "banner_motd":
        ok = bool(re.search(r"^[ \t]*banner[ \t]+(motd|login)\b", low, re.MULTILINE))
        return ok, "Yasal uyarı banner'ı tanımlı." if ok else "banner motd veya banner login bulunamadı."

    if rule_id == "bpduguard_default":
        ok = bool(
            re.search(r"spanning-tree[ \t]+portfast([ \t]+edge)?[ \t]+bpduguard[ \t]+default", low)
            or re.search(r"spanning-tree[ \t]+bpduguard[ \t]+enable", low)
        )
        return ok, "BPDU Guard koruması aktif." if ok else "spanning-tree portfast bpduguard default eksik."

    if rule_id == "errdisable_recovery":
        ok = bool(re.search(r"^[ \t]*errdisable[ \t]+recovery[ \t]+cause\b", low, re.MULTILINE))
        return ok, "Otomatik errdisable recovery aktif." if ok else "errdisable recovery cause tanımlı değil."

    return True, "OK"


def _audit_single_device(
    device_id: int,
    rules: list[dict[str, Any]],
    expected_ntp: str,
    expected_syslog: str,
    force_refresh: bool,
) -> dict[str, Any]:
    db = SessionLocal()
    try:
        device = db.get(Device, device_id)
        if not device:
            return {"device_id": device_id, "error": "Cihaz bulunamadı"}

        config_text = ""
        config_source = "live"

        # Prefer live running-config for online devices when refresh=True or mock, else fallback to latest backup
        if device.status != "offline" and (force_refresh or device.driver_mode == "mock"):
            try:
                driver = get_driver_for_device(device)
                config_text = driver.get_running_config()
                config_source = "live"
            except Exception:
                config_text = ""

        if not config_text:
            latest_bk = db.scalar(
                select(ConfigBackup)
                .where(ConfigBackup.device_id == device.id)
                .order_by(desc(ConfigBackup.created_at))
                .limit(1)
            )
            latest_text = read_config_text(latest_bk) if latest_bk else ""
            if latest_text:
                config_text = latest_text
                config_source = "backup"
            elif device.status != "offline":
                try:
                    driver = get_driver_for_device(device)
                    config_text = driver.get_running_config()
                    config_source = "live"
                except Exception as exc:
                    return {
                        "device_id": device.id,
                        "hostname": device.hostname,
                        "ip_address": device.ip_address,
                        "model": device.model or "-",
                        "location": device.location or "Genel",
                        "status": device.status,
                        "score": 0,
                        "passed_count": 0,
                        "failed_count": len(rules),
                        "config_source": "none",
                        "checks": [],
                        "remediation_commands": [],
                        "error": f"Konfigürasyon okunamadı: {exc}",
                    }

        if not config_text:
            return {
                "device_id": device.id,
                "hostname": device.hostname,
                "ip_address": device.ip_address,
                "model": device.model or "-",
                "location": device.location or "Genel",
                "status": device.status,
                "score": 0,
                "passed_count": 0,
                "failed_count": len(rules),
                "config_source": "none",
                "checks": [],
                "remediation_commands": [],
                "error": "Cihaz çevrimdışı ve kayıtlı yedek yok.",
            }

        checks: list[dict[str, Any]] = []
        remediation_cmds: list[str] = []
        passed = 0
        for r in rules:
            ok, detail = _evaluate_rule(r["id"], config_text, expected_ntp, expected_syslog)
            if ok:
                passed += 1
            else:
                for cmd_tpl in r["remediation"]:
                    cmd = cmd_tpl.format(ntp_server=expected_ntp, syslog_server=expected_syslog)
                    if cmd not in remediation_cmds:
                        remediation_cmds.append(cmd)
            checks.append(
                {
                    "rule_id": r["id"],
                    "title": r["title"],
                    "category": r["category"],
                    "severity": r["severity"],
                    "passed": ok,
                    "detail": detail,
                    "remediation": [
                        c.format(ntp_server=expected_ntp, syslog_server=expected_syslog) for c in r["remediation"]
                    ],
                }
            )

        total = len(rules)
        score = round((passed / total) * 100) if total > 0 else 100
        return {
            "device_id": device.id,
            "hostname": device.hostname,
            "ip_address": device.ip_address,
            "model": device.model or "-",
            "location": device.location or "Genel",
            "status": device.status,
            "score": score,
            "passed_count": passed,
            "failed_count": total - passed,
            "config_source": config_source,
            "checks": checks,
            "remediation_commands": remediation_cmds,
            "error": None,
        }
    finally:
        db.close()


@router.get("/rules")
def get_compliance_rules(
    _: User = Depends(require_permission(Permission.VIEW_DEVICES)),
    db: Session = Depends(get_db),
):
    cfg = _load_compliance_config(db)
    disabled = set(cfg.get("disabled_rules") or [])
    rules = []
    for r in _default_rules_meta():
        rules.append({**r, "enabled": r["id"] not in disabled})
    return {
        "ntp_server": cfg["ntp_server"],
        "syslog_server": cfg["syslog_server"],
        "rules": rules,
    }


class ComplianceConfigUpdate(BaseModel):
    ntp_server: str = "10.10.1.10"
    syslog_server: str = "10.10.1.20"
    disabled_rules: list[str] = []


@router.put("/rules")
def update_compliance_rules(
    payload: ComplianceConfigUpdate,
    request: Request,
    current_user: User = Depends(require_permission(Permission.MANAGE_SETTINGS)),
    db: Session = Depends(get_db),
):
    data = {
        "ntp_server": payload.ntp_server.strip() or "10.10.1.10",
        "syslog_server": payload.syslog_server.strip() or "10.10.1.20",
        "disabled_rules": list(dict.fromkeys(payload.disabled_rules)),
    }
    row = db.scalar(select(SystemSetting).where(SystemSetting.key == _SETTINGS_KEY))
    if not row:
        row = SystemSetting(key=_SETTINGS_KEY, value_json=json.dumps(data))
        db.add(row)
    else:
        row.value_json = json.dumps(data)
    db.commit()
    log_audit(
        db,
        user_id=current_user.id,
        username=current_user.username,
        role=current_user.role,
        ip_address=get_client_ip(request),
        action="compliance_rules_update",
        target="compliance_config",
        after_state=data,
        summary=f"Uyumluluk kuralları güncellendi (NTP={data['ntp_server']}, Syslog={data['syslog_server']}, devre dışı kural={len(data['disabled_rules'])}).",
    )
    return {"status": "ok", **data}


@router.get("/audit")
def run_compliance_audit(
    location: str = Query(default=""),
    refresh: bool = Query(default=False),
    current_user: User = Depends(require_permission(Permission.VIEW_DEVICES)),
    db: Session = Depends(get_db),
):
    with scan_guard(current_user, "compliance", refresh) as (effective_refresh, notice):
        result = _run_compliance_audit(location, effective_refresh, current_user, db)
    if notice:
        result["notice"] = notice
    return result


def _run_compliance_audit(location: str, refresh: bool, current_user: User, db: Session):
    cfg = _load_compliance_config(db)
    disabled = set(cfg.get("disabled_rules") or [])
    active_rules = [r for r in _default_rules_meta() if r["id"] not in disabled]

    all_devices = list(db.scalars(select(Device).order_by(Device.hostname)).all())
    visible_devices = filter_visible_devices(db, current_user, all_devices)
    locations = sorted({(d.location or "Genel").strip() for d in visible_devices if (d.location or "").strip()})

    if location:
        visible_devices = [d for d in visible_devices if (d.location or "Genel").strip() == location.strip()]

    results: list[dict[str, Any]] = []
    if visible_devices:
        with ThreadPoolExecutor(max_workers=min(8, len(visible_devices))) as pool:
            futs = [
                pool.submit(_audit_single_device, d.id, active_rules, cfg["ntp_server"], cfg["syslog_server"], refresh)
                for d in visible_devices
            ]
            for f in as_completed(futs):
                results.append(f.result())

    results.sort(key=lambda r: (r.get("score", 0), str(r.get("hostname", ""))))
    evaluated = [r for r in results if not r.get("error")]
    fleet_score = round(sum(r["score"] for r in evaluated) / len(evaluated)) if evaluated else 0
    critical_failures = sum(
        1 for r in evaluated for c in r.get("checks", []) if not c["passed"] and c["severity"] == "critical"
    )
    high_failures = sum(
        1 for r in evaluated for c in r.get("checks", []) if not c["passed"] and c["severity"] == "high"
    )

    # Rule-level breakdown
    rule_summary: list[dict[str, Any]] = []
    for r in active_rules:
        p_cnt = sum(1 for dev in evaluated for c in dev["checks"] if c["rule_id"] == r["id"] and c["passed"])
        f_cnt = sum(1 for dev in evaluated for c in dev["checks"] if c["rule_id"] == r["id"] and not c["passed"])
        rule_summary.append(
            {
                "rule_id": r["id"],
                "title": r["title"],
                "category": r["category"],
                "severity": r["severity"],
                "passed_devices": p_cnt,
                "failed_devices": f_cnt,
            }
        )

    return {
        "fleet_score": fleet_score,
        "total_devices": len(results),
        "evaluated_devices": len(evaluated),
        "compliant_devices": sum(1 for r in evaluated if r["score"] == 100),
        "critical_failures": critical_failures,
        "high_failures": high_failures,
        "locations": locations,
        "rule_summary": rule_summary,
        "devices": results,
        "config": cfg,
    }


@router.get("/export.csv")
def export_compliance_csv(
    location: str = Query(default=""),
    current_user: User = Depends(require_permission(Permission.VIEW_DEVICES)),
    db: Session = Depends(get_db),
):
    report = run_compliance_audit(location=location, refresh=False, current_user=current_user, db=db)
    buf = io.StringIO()
    buf.write("\ufeff")
    writer = csv.writer(buf, delimiter=";")
    writer.writerow(["Hostname", "IP Adresi", "Lokasyon", "Uyum Skoru (%)", "Kural", "Kategori", "Önem", "Durum", "Detay"])
    for dev in report["devices"]:
        base = [csv_safe(dev["hostname"]), csv_safe(dev["ip_address"]), csv_safe(dev["location"]), csv_safe(dev["score"])]
        if not dev.get("checks"):
            writer.writerow(base + ["-", "-", "-", "HATA", csv_safe(dev.get("error")) or "-"])
        else:
            for c in dev["checks"]:
                writer.writerow(
                    base
                    + [
                        csv_safe(c["title"]),
                        csv_safe(c["category"]),
                        csv_safe(c["severity"]),
                        "UYUMLU" if c["passed"] else "EKSİK",
                        csv_safe(c["detail"]),
                    ]
                )
    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="cisco_guvenlik_uyumluluk_raporu.csv"'},
    )
