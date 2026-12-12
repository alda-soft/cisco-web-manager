from datetime import datetime, timedelta, timezone
import hashlib
import json
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.config import get_settings
from app.core.rbac import Role
from app.core.security import encrypt_secret, hash_password
from app.drivers.factory import get_driver_for_device
from app.models.approval import ChangeRequest
from app.models.backup import ConfigBackup
from app.models.device import CredentialProfile, Device, ProtectedPort
from app.models.user import User
from app.services.backup_service import store_config_text
from app.services.logging_service import log_audit


def _seed_demo_backups(db: Session) -> None:
    """Seed realistic historical config backups (with real diffs) if none exist yet."""
    if db.scalar(select(ConfigBackup).limit(1)):
        return

    devices = db.scalars(
        select(Device).options(joinedload(Device.credential_profile)).where(Device.status != "offline")
    ).unique().all()
    now = datetime.now(timezone.utc)

    for dev in devices:
        try:
            current_cfg = get_driver_for_device(dev).get_running_config()
        except Exception:
            continue

        # Create an older baseline config (2 days ago) with realistic differences so Diff viewer shines immediately
        older_cfg = (
            current_cfg.replace("description PC-HELPDESK-TEST", "description ESKI-PC-MUHASEBE-09")
            .replace("description PC-SATIS-08", "description BOS-PORT-SATIS")
            .replace("vlan 100\n name GUEST_WIFI\n!", "")
        )
        old_hash = hashlib.sha256(older_cfg.encode("utf-8")).hexdigest()
        cur_hash = hashlib.sha256(current_cfg.encode("utf-8")).hexdigest()

        db.add(
            ConfigBackup(
                device_id=dev.id,
                device_hostname=dev.hostname,
                trigger_type="scheduled",
                created_by="scheduler",
                note="Gece 02:00 otomatik yedekleme",
                config_text=store_config_text(older_cfg),
                config_hash=old_hash,
                line_count=len(older_cfg.splitlines()),
                size_bytes=len(older_cfg.encode("utf-8")),
                has_changes=True,
                created_at=now - timedelta(days=2),
            )
        )
        db.add(
            ConfigBackup(
                device_id=dev.id,
                device_hostname=dev.hostname,
                trigger_type="scheduled",
                created_by="scheduler",
                note="Gece 02:00 otomatik yedekleme (VLAN 100 & port açıklaması eklendi)",
                config_text=store_config_text(current_cfg),
                config_hash=cur_hash,
                line_count=len(current_cfg.splitlines()),
                size_bytes=len(current_cfg.encode("utf-8")),
                has_changes=(old_hash != cur_hash),
                created_at=now - timedelta(hours=6),
            )
        )
    db.commit()


def seed_initial_data(db: Session) -> None:
    """Create initial Break-Glass Super Admin and (in dev) realistic demo roles, switches, and backups."""
    settings = get_settings()

    existing_admin = db.scalar(select(User).where(User.username == settings.INIT_ADMIN_USERNAME))
    if not existing_admin:
        db.add(
            User(
                username=settings.INIT_ADMIN_USERNAME,
                email=settings.INIT_ADMIN_EMAIL,
                full_name="Sistem Yöneticisi",
                password_hash=hash_password(settings.INIT_ADMIN_PASSWORD),
                role=Role.SUPER_ADMIN.value,
                auth_source="local",
                is_active=True,
                two_factor_enabled=False,
            )
        )
        db.commit()

    if not settings.SEED_DEMO_DATA:
        return

    demo_users = [
        ("neteng", "neteng@corp.local", "Burak Kaya (Network L3)", "NetEng123!", Role.NETWORK_ENGINEER.value, False),
        ("helpdesk", "helpdesk@corp.local", "Selin Demir (Helpdesk L2)", "Helpdesk123!", Role.HELPDESK.value, False),
        ("auditor", "auditor@corp.local", "Emre Aydın (Denetçi)", "Auditor123!", Role.READ_ONLY.value, False),
        ("admin2fa", "admin2fa@corp.local", "2FA Test Yöneticisi", "Admin123!", Role.SUPER_ADMIN.value, True),
    ]
    for uname, email, full_name, pw, role, tfa in demo_users:
        if not db.scalar(select(User).where(User.username == uname)):
            db.add(
                User(
                    username=uname,
                    email=email,
                    full_name=full_name,
                    password_hash=hash_password(pw),
                    role=role,
                    auth_source="local",
                    is_active=True,
                    two_factor_enabled=tfa,
                )
            )
    db.commit()

    profile = db.scalar(select(CredentialProfile).where(CredentialProfile.name == "Kurumsal-Cisco-SSH"))
    if not profile:
        profile = CredentialProfile(
            name="Kurumsal-Cisco-SSH",
            description="Standart Cisco Catalyst / Nexus otomasyon servis hesabı (AES/Fernet şifreli)",
            username="netauto_svc",
            encrypted_password=encrypt_secret("CiscoDemoPass2026!"),
            encrypted_enable_secret=encrypt_secret("CiscoEnableSecret2026!"),
        )
        db.add(profile)
        db.commit()
        db.refresh(profile)

    if not db.scalar(select(Device).limit(1)):
        now = datetime.now(timezone.utc)
        demo_devices = [
            Device(
                hostname="SW-IST-KAT1-01",
                ip_address="10.10.10.11",
                ssh_port=22,
                device_type="cisco_xe",
                driver_mode="mock",
                model="Catalyst 9200L-24P-4X",
                ios_version="17.9.4a",
                location="İstanbul Merkez - Kat 1",
                tags="access,poe,kat1",
                credential_profile_id=profile.id,
                status="online",
                last_checked_at=now - timedelta(minutes=2),
                last_backup_at=now - timedelta(hours=6),
            ),
            Device(
                hostname="SW-IST-KAT2-02",
                ip_address="10.10.10.12",
                ssh_port=22,
                device_type="cisco_xe",
                driver_mode="mock",
                model="Catalyst 9300-48P",
                ios_version="17.9.4a",
                location="İstanbul Merkez - Kat 2",
                tags="access,poe,kat2",
                credential_profile_id=profile.id,
                status="online",
                last_checked_at=now - timedelta(minutes=3),
                last_backup_at=now - timedelta(hours=6),
            ),
            Device(
                hostname="SW-ANK-DC-CORE01",
                ip_address="10.20.1.1",
                ssh_port=22,
                device_type="cisco_nxos",
                driver_mode="mock",
                model="Nexus 93180YC-FX3",
                ios_version="10.3(4a)",
                location="Ankara Veri Merkezi",
                tags="core,datacenter,critical",
                credential_profile_id=profile.id,
                status="online",
                last_checked_at=now - timedelta(minutes=1),
                last_backup_at=now - timedelta(hours=4),
            ),
            Device(
                hostname="SW-IZM-SUBE-OFFLINE",
                ip_address="10.35.10.254",
                ssh_port=22,
                device_type="cisco_ios",
                driver_mode="mock",
                legacy_ssh=True,
                model="Catalyst 2960X-24PS-L",
                ios_version="15.2(7)E8",
                location="İzmir Şube",
                tags="branch,legacy",
                credential_profile_id=profile.id,
                status="offline",
                last_checked_at=now - timedelta(minutes=12),
                last_backup_at=now - timedelta(days=2),
            ),
        ]
        db.add_all(demo_devices)
        db.commit()

        for dev in demo_devices:
            db.refresh(dev)
            protected = [
                ("TenGigabitEthernet1/1/1", "Core Switch Uplink #1"),
                ("TenGigabitEthernet1/1/2", "Core Switch Uplink #2"),
                ("GigabitEthernet1/0/21", "ESXi Host Kritik Sunucu Portu"),
                ("GigabitEthernet1/0/24", "Firewall Yönetim Hattı"),
            ]
            for pname, reason in protected:
                db.add(
                    ProtectedPort(
                        device_id=dev.id,
                        port_name=pname,
                        reason=reason,
                        created_by="system",
                    )
                )
        db.commit()

        log_audit(
            db,
            username="system",
            role="system",
            ip_address="127.0.0.1",
            action="system_bootstrap",
            target="demo_inventory",
            summary="Başlangıç demo envanteri (4 Cisco cihaz, şifreli Vault profili ve Korumalı Portlar) oluşturuldu.",
        )

    _seed_demo_backups(db)

    if not db.scalar(select(ChangeRequest).limit(1)):
        neteng_user = db.scalar(select(User).where(User.username == "neteng"))
        admin_user = db.scalar(select(User).where(User.username == settings.INIT_ADMIN_USERNAME))
        online_devs = list(
            db.scalars(
                select(Device)
                .where(Device.status == "online", Device.driver_mode == "mock")
                .order_by(Device.hostname)
            ).all()
        )
        if neteng_user and online_devs:
            sample_targets = [{"id": d.id, "hostname": d.hostname, "ip_address": d.ip_address} for d in online_devs[:2]]
            now = datetime.now(timezone.utc)
            db.add_all(
                [
                    ChangeRequest(
                        title="İstanbul Merkez Switch'lerde Güvenlik Sıkılaştırma (BPDU Guard & Err-Disable)",
                        change_type="compliance_remediation",
                        risk_level="high",
                        target_device_ids_json=json.dumps([d.id for d in online_devs[:2]]),
                        target_devices_summary_json=json.dumps(sample_targets, ensure_ascii=False),
                        commands_text="spanning-tree portfast bpduguard default\nerrdisable recovery cause bpduguard\nerrdisable recovery interval 300\nno ip http server",
                        save_config=True,
                        justification="CHG-2026-1042: İç denetim bulgusu kapsamında Kat 1 ve Kat 2 kenar switch'lerde L2 koruma standartlarının uygulanması.",
                        status="pending",
                        requested_by_id=neteng_user.id,
                        requested_by_username=neteng_user.username,
                        requested_by_role=neteng_user.role,
                        requested_at=now - timedelta(minutes=35),
                    ),
                    ChangeRequest(
                        title="Kurumsal NTP ve Syslog Zaman Damgası Standardizasyonu",
                        change_type="bulk_cli",
                        risk_level="medium",
                        target_device_ids_json=json.dumps([online_devs[0].id]),
                        target_devices_summary_json=json.dumps(sample_targets[:1], ensure_ascii=False),
                        commands_text="ntp server 10.10.1.10 prefer\nlogging host 10.10.1.20\nservice timestamps log datetime msec",
                        save_config=True,
                        justification="CHG-2026-1018: SIEM korelasyonu için zaman damgası standardı.",
                        status="executed",
                        requested_by_id=neteng_user.id,
                        requested_by_username=neteng_user.username,
                        requested_by_role=neteng_user.role,
                        requested_at=now - timedelta(hours=5),
                        reviewed_by_id=admin_user.id if admin_user else None,
                        reviewed_by_username=admin_user.username if admin_user else "admin",
                        review_comment="Bakım penceresi doğrulandı, onaylandı.",
                        reviewed_at=now - timedelta(hours=4, minutes=45),
                        executed_at=now - timedelta(hours=4, minutes=45),
                        execution_result_json=json.dumps(
                            {
                                "succeeded": 1,
                                "failed": 0,
                                "skipped": 0,
                                "items": [
                                    {
                                        "device_id": online_devs[0].id,
                                        "hostname": online_devs[0].hostname,
                                        "ip": online_devs[0].ip_address,
                                        "status": "success",
                                        "output": f"{online_devs[0].hostname}(config)# ntp server 10.10.1.10 prefer\n{online_devs[0].hostname}(config)# logging host 10.10.1.20\n{online_devs[0].hostname}# write memory\n[OK]",
                                        "duration_ms": 142,
                                    }
                                ],
                            },
                            ensure_ascii=False,
                        ),
                    ),
                ]
            )
            db.commit()
