"""Regression tests: aggregate device scope, config masking, vault, CSV safety, outbound requests."""

import os
import tempfile
import time
import uuid

if "DATABASE_URL" not in os.environ:
    _tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
    _tmp.close()
    os.environ["DATABASE_URL"] = f"sqlite:///{_tmp.name}"
os.environ.setdefault("ENVIRONMENT", "development")
os.environ.setdefault("SEED_DEMO_DATA", "true")

from fastapi.testclient import TestClient  # noqa: E402
import pytest  # noqa: E402

from app.core import security  # noqa: E402
from app.core.csv_safe import csv_safe  # noqa: E402
from app.core.security import mask_cisco_config  # noqa: E402
from app.database import SessionLocal  # noqa: E402
from app.main import app  # noqa: E402
from app.services.logging_service import log_auth  # noqa: E402

GOOD_PW = "Str0ng-Passw0rd!"


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


def _login(client, username, password):
    res = client.post("/api/auth/login", json={"username": username, "password": password, "auth_source": "local"})
    assert res.status_code == 200, res.text
    body = res.json()
    if body.get("requires_2fa"):  # other test modules may enable 2FA on seeded users
        res = client.post("/api/auth/verify-2fa", json={"challenge_token": body["challenge_token"], "code": body["dev_otp_hint"]})
        assert res.status_code == 200, res.text
        body = res.json()
    return {"Authorization": f"Bearer {body['access_token']}"}


def _make_user(client, admin_h, role, restrict=False, device_ids=None):
    name = f"sc{uuid.uuid4().hex[:8]}"
    res = client.post(
        "/api/users",
        headers=admin_h,
        json={
            "username": name,
            "email": f"{name}@corp.local",
            "password": GOOD_PW,
            "role": role,
            "restrict_devices": restrict,
            "allowed_device_ids": device_ids or [],
        },
    )
    assert res.status_code == 201, res.text
    return name, _login(client, name, GOOD_PW)


# ---------------------------------------------------------------- masker

MASK_TABLE = [
    ("enable secret 5 $1$abcd$SECRETHASHVALUE", "SECRETHASHVALUE"),
    ("enable secret level 5 0 LVLSECRET1", "LVLSECRET1"),
    ("enable password MYENABLEPW", "MYENABLEPW"),
    ("enable algorithm-type scrypt secret SCRYPTSECRET", "SCRYPTSECRET"),
    ("username bob privilege 15 secret 9 $9$HASHNINE", "HASHNINE"),
    ("username bob password 0 multi word PWPART2", "PWPART2"),
    ("username admin password 5 $5$NXOSHASH role network-admin", "NXOSHASH"),
    ("snmp-server community PUBLICCOMM RO 10", "PUBLICCOMM"),
    ("snmp-server community 7 0822455D0A16", "0822455D0A16"),
    ("snmp-server host 10.1.1.1 version 2c TRAPCOMM", "TRAPCOMM"),
    ("snmp-server host 10.1.1.1 traps TRAPCOMM2 config", "TRAPCOMM2"),
    ("snmp-server host 10.1.1.1 informs version 2c INFORMCOMM", "INFORMCOMM"),
    ("snmp-server user u1 g1 v3 auth sha AUTHKEYX priv aes 128 PRIVKEYY", "AUTHKEYX"),
    ("snmp-server user u1 g1 v3 auth sha AUTHKEYX priv aes 128 PRIVKEYY", "PRIVKEYY"),
    ("snmp-server user admin network-admin auth md5 0xAABBCCDD priv 0x11223344 localizedkey", "0x11223344"),
    ("snmp mib community-map MAPCOMM context vrf1", "MAPCOMM"),
    ("ntp authentication-key 1 md5 NTPKEYSECRET", "NTPKEYSECRET"),
    ("ntp authentication-key 2 md5 NTPKEY2 7", "NTPKEY2"),
    (" ip ospf message-digest-key 1 md5 OSPFMD5KEY", "OSPFMD5KEY"),
    (" ip ospf message-digest-key 1 md5 7 OSPFMD5HEX", "OSPFMD5HEX"),
    (" area 0 virtual-link 1.1.1.1 message-digest-key 1 md5 AREAMD5KEY", "AREAMD5KEY"),
    (" ip ospf authentication-key OSPFPLAIN", "OSPFPLAIN"),
    ("  key-string 7 KEYSTRHEX1", "KEYSTRHEX1"),
    ("  key-string KEYSTRPLAIN", "KEYSTRPLAIN"),
    (" standby 1 authentication md5 key-string FHRPSECRET", "FHRPSECRET"),
    (" standby 1 authentication FHRPTEXT", "FHRPTEXT"),
    (" vrrp 2 authentication text VRRPTEXT", "VRRPTEXT"),
    (" glbp 3 authentication md5 key-string 7 GLBPKEY", "GLBPKEY"),
    (" authentication text NXVRRPSEC", "NXVRRPSEC"),
    (" wpa-psk ascii 0 WIFIPASSPHRASE", "WIFIPASSPHRASE"),
    (" set-key hex 7 SETKEYHEXVAL", "SETKEYHEXVAL"),
    (" pre-shared-key local 0 PSKLOCAL1", "PSKLOCAL1"),
    (" pre-shared-key address 1.1.1.1 key PSKKEYRING", "PSKKEYRING"),
    (" encryption key 1 size 128bit 7 WEPKEYVALUE", "WEPKEYVALUE"),
    ("key config-key password-encrypt MASTERKEYPW", "MASTERKEYPW"),
    (" ip nhrp authentication NHRPSECRET", "NHRPSECRET"),
    (" ipv6 ospf authentication ipsec spi 256 md5 0123456789abcdef0123456789abcdef", "0123456789abcdef0123456789abcdef"),
    (" secret 5 $1$SUBSECRET", "SUBSECRET"),
    (" digest secret DIGESTSEC", "DIGESTSEC"),
    ("tacacs-server host 10.0.0.5 key 7 TACKEYVAL", "TACKEYVAL"),
    ("radius-server key RADKEYVAL", "RADKEYVAL"),
    (" key 7 SUBMODEKEY", "SUBMODEKEY"),
    (" server-key 7 SRVKEYVAL", "SRVKEYVAL"),
    (" neighbor 10.0.0.2 password 7 BGPPASSWD", "BGPPASSWD"),
    ("vtp password VTPPASSWD", "VTPPASSWD"),
    (" ppp chap password 7 CHAPPASSWD", "CHAPPASSWD"),
    (" ppp pap sent-username u password 0 PAPPASSWD", "PAPPASSWD"),
    (" password 7 LINEPASSWD", "LINEPASSWD"),
    ("crypto isakmp key ISAKMPSECRET address 0.0.0.0", "ISAKMPSECRET"),
    (" tunnel key 987654321", "987654321"),
    ("copy running-config ftp://backup:URLPASSWORD@10.1.1.1/cfg", "URLPASSWORD"),
    ("event manager environment _pw EEMSECRETVAL", "EEMSECRETVAL"),
]

PLAIN_LINES = [
    "interface GigabitEthernet1/0/1",
    " description uplink to core",
    " description password reset desk",
    "key chain KC1",
    " key 1",
    "crypto key generate rsa modulus 2048",
    "hostname SW1",
    "ip ssh version 2",
    "service password-encryption",
    "snmp-server location Istanbul",
    "ntp server 10.1.1.1",
    "ip ospf 1 area 0",
    "!",
]


@pytest.mark.parametrize("line,secret", MASK_TABLE)
def test_masker_hides_secret(line, secret):
    out = mask_cisco_config(line)
    assert secret not in out, out
    assert "********" in out


def test_masker_leaves_plain_lines():
    text = "\n".join(PLAIN_LINES)
    assert mask_cisco_config(text) == text


def test_masker_pem_and_pki_blocks():
    text = "\n".join(
        [
            "hostname SW1",
            "-----BEGIN RSA PRIVATE KEY-----",
            "MIIEowIBAAKCAQEAPRIVATEBODYLINE1",
            "PRIVATEBODYLINE2",
            "-----END RSA PRIVATE KEY-----",
            "crypto pki certificate chain TP-self-signed-1",
            " certificate self-signed 01",
            "  3082032E30820216A0030201020201",
            "  CERTBODYHEX99",
            "        quit",
            "interface Vlan1",
            " ip address 10.0.0.1 255.255.255.0",
        ]
    )
    out = mask_cisco_config(text)
    for leaked in ("PRIVATEBODYLINE", "MIIEowIBAAKCAQEA", "CERTBODYHEX99", "3082032E30820216"):
        assert leaked not in out
    assert "interface Vlan1" in out and "ip address 10.0.0.1 255.255.255.0" in out


def test_masker_unterminated_pem_fails_closed():
    out = mask_cisco_config("-----BEGIN PRIVATE KEY-----\nAAAASECRETBODY\nstill secret")
    assert "SECRETBODY" not in out and "still secret" not in out


def test_masker_long_line_is_fast():
    line = "username a " * 4000  # ~44 KB
    started = time.perf_counter()
    out = mask_cisco_config(line)
    assert time.perf_counter() - started < 1.0
    assert out.strip() == "********"
    nasty = "snmp-server host " + "a " * 20000
    started = time.perf_counter()
    mask_cisco_config(nasty + "\n" + "x" * 3000 + " password " * 300)
    assert time.perf_counter() - started < 1.0


# ---------------------------------------------------------------- logs

def _core_device_id(client, h):
    devs = client.get("/api/devices", headers=h).json()
    return next(d["id"] for d in devs if "CORE" in d["hostname"].upper())


def test_logs_scope_masking_and_canary(client):
    neteng = _login(client, "neteng", "NetEng123!")
    helpdesk = _login(client, "helpdesk", "Helpdesk123!")
    auditor = _login(client, "auditor", "Auditor123!")
    core_id = _core_device_id(client, neteng)

    assert client.get(f"/api/devices/{core_id}/running-config", headers=neteng).status_code == 200
    cli = client.post(
        f"/api/devices/{core_id}/cli/execute",
        headers=neteng,
        json={"command": "enable secret CANARY123", "mode": "config"},
    )
    assert cli.status_code == 200, cli.text

    cmds = client.get("/api/logs/commands?limit=500", headers=helpdesk)
    assert cmds.status_code == 200
    assert all(r["device_id"] != core_id for r in cmds.json())
    assert "CANARY123" not in cmds.text
    audits = client.get("/api/logs/audit?limit=500", headers=helpdesk)
    assert all(r["device_id"] != core_id for r in audits.json())

    for path in (
        "/api/logs/commands?limit=500",
        "/api/logs/audit?limit=500",
        "/api/logs/auth?limit=500",
        "/api/logs/export/commands?fmt=json",
        "/api/logs/export/audit?fmt=json",
        "/api/logs/export/audit",
        "/api/logs/export/auth",
    ):
        res = client.get(path, headers=auditor)
        assert res.status_code == 200, path
        assert "CANARY123" not in res.text, path
    assert "enable secret ********" in client.get("/api/logs/commands?limit=500", headers=auditor).text

    dash = client.get("/api/dashboard/summary", headers=helpdesk)
    assert dash.status_code == 200
    assert all(a["device_id"] != core_id for a in dash.json()["recent_audits"])


def test_export_log_type_validated(client):
    auditor = _login(client, "auditor", "Auditor123!")
    assert client.get("/api/logs/export/bogus", headers=auditor).status_code in (404, 422)


def test_csv_export_neutralises_formulas(client):
    db = SessionLocal()
    try:
        log_auth(db, username="=HYPERLINK(1)", event_type="login_failed", success=False, ip_address="127.0.0.1")
    finally:
        db.close()
    auditor = _login(client, "auditor", "Auditor123!")
    res = client.get("/api/logs/export/auth", headers=auditor)
    assert res.status_code == 200
    assert "'=HYPERLINK(1)" in res.text
    assert ",=HYPERLINK" not in res.text and "\n=HYPERLINK" not in res.text


def test_csv_safe_unit():
    assert csv_safe(None) == ""
    for bad in ("=1", "+1", "-1", "@x", "\tx", "\rx"):
        assert csv_safe(bad) == "'" + bad
    assert csv_safe("ok") == "ok" and csv_safe(5) == "5"


# ---------------------------------------------------------------- devices / vault pairing

def test_test_connection_with_profile_denied_for_engineer(client):
    neteng = _login(client, "neteng", "NetEng123!")
    admin = _login(client, "admin", "Admin123!")
    profiles = client.get("/api/credentials", headers=admin).json()
    assert profiles
    res = client.post(
        "/api/devices/test-connection",
        headers=neteng,
        json={
            "ip_address": "127.0.0.1",
            "ssh_port": 22,
            "driver_mode": "netmiko",
            "device_type": "cisco_ios",
            "credential_profile_id": profiles[0]["id"],
        },
    )
    assert res.status_code == 403, res.text


def test_engineer_cannot_attach_profile_or_repoint(client):
    neteng = _login(client, "neteng", "NetEng123!")
    admin = _login(client, "admin", "Admin123!")
    pid = client.get("/api/credentials", headers=admin).json()[0]["id"]
    res = client.post(
        "/api/devices",
        headers=neteng,
        json={"hostname": f"sc-{uuid.uuid4().hex[:6]}", "ip_address": "10.9.9.9", "driver_mode": "mock", "credential_profile_id": pid},
    )
    assert res.status_code == 403
    devs = client.get("/api/devices", headers=neteng).json()
    with_profile = next(d for d in devs if d["credential_profile_id"])
    res = client.put(f"/api/devices/{with_profile['id']}", headers=neteng, json={"ip_address": "127.0.0.1"})
    assert res.status_code == 403
    res = client.put(f"/api/devices/{with_profile['id']}", headers=neteng, json={"location": with_profile["location"]})
    assert res.status_code == 200


def test_device_schema_rejects_bad_types(client):
    admin = _login(client, "admin", "Admin123!")
    res = client.post(
        "/api/devices",
        headers=admin,
        json={"hostname": "sc-bad-type", "ip_address": "10.9.9.8", "device_type": "linux", "driver_mode": "mock"},
    )
    assert res.status_code == 422
    res = client.post(
        "/api/devices/test-connection",
        headers=admin,
        json={"ip_address": "10.9.9.8", "driver_mode": "telnet"},
    )
    assert res.status_code == 422


def test_csv_import_no_profile_for_engineer_and_validates(client):
    neteng = _login(client, "neteng", "NetEng123!")
    host = f"sc-imp-{uuid.uuid4().hex[:6]}"
    bad = f"sc-bad-{uuid.uuid4().hex[:6]}"
    csv_body = (
        "hostname,ip_address,ssh_port,device_type,driver_mode\n"
        f"{host},10.8.8.8,22,cisco_ios,mock\n"
        f"{bad},10.8.8.9,22,linux,mock\n"
    )
    res = client.post("/api/devices/import/csv", headers=neteng, files={"file": ("d.csv", csv_body, "text/csv")})
    assert res.status_code == 200, res.text
    assert res.json()["created"] == 1 and res.json()["skipped"] == 1
    devs = client.get("/api/devices", headers=neteng).json()
    created = next(d for d in devs if d["hostname"] == host)
    assert created["credential_profile_id"] is None
    assert not any(d["hostname"] == bad for d in devs)


def test_credentials_list_requires_manage_devices(client):
    assert client.get("/api/credentials", headers=_login(client, "auditor", "Auditor123!")).status_code == 403
    assert client.get("/api/credentials", headers=_login(client, "helpdesk", "Helpdesk123!")).status_code == 403
    assert client.get("/api/credentials", headers=_login(client, "neteng", "NetEng123!")).status_code == 200


def test_scoped_user_cannot_create_devices(client):
    admin = _login(client, "admin", "Admin123!")
    dev_id = client.get("/api/devices", headers=admin).json()[0]["id"]
    _, h = _make_user(client, admin, "network_engineer", restrict=True, device_ids=[dev_id])
    res = client.post("/api/devices", headers=h, json={"hostname": "sc-scoped-new", "ip_address": "10.7.7.7", "driver_mode": "mock"})
    assert res.status_code == 403


# ---------------------------------------------------------------- aggregates

def test_run_all_backup_and_scan_health_are_scoped(client):
    admin = _login(client, "admin", "Admin123!")
    online = [d for d in client.get("/api/devices", headers=admin).json() if d["status"] != "offline"]
    target = online[0]["id"]
    _, h = _make_user(client, admin, "network_engineer", restrict=True, device_ids=[target])
    res = client.post("/api/backups/run-all", headers=h)
    assert res.status_code == 200, res.text
    assert res.json()["total"] == 1
    scan = client.post("/api/alerts/scan-health", headers=h)
    assert scan.status_code == 200
    assert {d["device_id"] for d in scan.json()["devices"]} <= {target}
    # a scoped scan must not poison the global cached overview seen by admin
    assert len(client.get("/api/alerts/health-overview", headers=admin).json()["devices"]) > 1


def test_refresh_requires_manage_devices(client):
    helpdesk = _login(client, "helpdesk", "Helpdesk123!")
    for path in ("/api/topology/map?refresh=true", "/api/topology/hardware?refresh=true", "/api/compliance/audit?refresh=true"):
        assert client.get(path, headers=helpdesk).status_code == 403, path
    neteng = _login(client, "neteng", "NetEng123!")
    assert client.get("/api/topology/map?refresh=true", headers=neteng).status_code == 200


def test_topology_hides_invisible_neighbours(client):
    helpdesk = _login(client, "helpdesk", "Helpdesk123!")
    neteng = _login(client, "neteng", "NetEng123!")
    core = next(d for d in client.get("/api/devices", headers=neteng).json() if "CORE" in d["hostname"].upper())
    res = client.get("/api/topology/map", headers=helpdesk)
    assert res.status_code == 200
    text = res.text
    assert core["hostname"] not in text
    assert core["ip_address"] not in text


# ---------------------------------------------------------------- vault

class _FakeSettings:
    def __init__(self, key="", env="development", old=""):
        self.VAULT_MASTER_KEY = key
        self.ENVIRONMENT = env
        self.JWT_SECRET_KEY = "jwt-secret"
        self.VAULT_MASTER_KEY_OLD = old


def test_vault_invalid_key_raises(monkeypatch):
    monkeypatch.setattr(security, "get_settings", lambda: _FakeSettings(key="not-a-fernet-key"))
    with pytest.raises(security.VaultKeyError):
        security._get_fernet()


def test_vault_missing_key_only_allowed_in_development(monkeypatch):
    monkeypatch.setattr(security, "get_settings", lambda: _FakeSettings(key="", env="production"))
    with pytest.raises(security.VaultKeyError):
        security._get_fernet()
    monkeypatch.setattr(security, "get_settings", lambda: _FakeSettings(key="", env=" Development "))
    assert security.decrypt_secret(security.encrypt_secret("x")) == "x"


def test_vault_key_rotation(monkeypatch):
    from cryptography.fernet import Fernet

    old = Fernet.generate_key().decode()
    new = Fernet.generate_key().decode()
    monkeypatch.setattr(security, "get_settings", lambda: _FakeSettings(key=old))
    token = security.encrypt_secret("secret-value")
    monkeypatch.setattr(security, "get_settings", lambda: _FakeSettings(key=new))
    with pytest.raises(ValueError):
        security.decrypt_secret(token)
    monkeypatch.setattr(security, "get_settings", lambda: _FakeSettings(key=new, old=old))
    assert security.decrypt_secret(token) == "secret-value"


# ---------------------------------------------------------------- backups at rest

def test_backup_config_encrypted_at_rest_and_readable(client):
    from app.models.backup import ConfigBackup
    from sqlalchemy import select

    neteng = _login(client, "neteng", "NetEng123!")
    dev = next(d for d in client.get("/api/devices", headers=neteng).json() if d["status"] != "offline")
    res = client.post(f"/api/devices/{dev['id']}/backups", headers=neteng, json={"note": "sec-test"})
    assert res.status_code == 201, res.text
    bid = res.json()["id"]
    db = SessionLocal()
    try:
        stored = db.scalar(select(ConfigBackup).where(ConfigBackup.id == bid)).config_text
    finally:
        db.close()
    assert stored.startswith("enc:v1:")
    detail = client.get(f"/api/backups/{bid}", headers=neteng).json()
    assert detail["config_text"] and not detail["config_text"].startswith("enc:v1:")
    dl = client.get(f"/api/backups/{bid}/download", headers=neteng)
    assert dl.status_code == 200 and 'filename="' in dl.headers["content-disposition"]


# ---------------------------------------------------------------- settings / outbound

def test_smtp_masked_secret_requires_unchanged_target(client):
    admin = _login(client, "admin", "Admin123!")
    res = client.post(
        "/api/settings/test-smtp",
        headers=admin,
        json={"smtp": {"host": "203.0.113.9", "port": 25, "username": "u", "password": "********", "use_tls": False}, "to_email": "a@b.co"},
    )
    assert res.status_code == 400


def test_radius_masked_secret_requires_unchanged_target(client):
    admin = _login(client, "admin", "Admin123!")
    res = client.post(
        "/api/settings/test-radius",
        headers=admin,
        json={"radius": {"server_host": "203.0.113.9", "shared_secret": "********"}, "test_username": "u", "test_password": "p"},
    )
    assert res.status_code == 400


def test_webhook_must_be_https(client):
    from app.services.alert_service import _post_webhook

    assert _post_webhook("http://127.0.0.1:9/x", {})[0] is False
    assert _post_webhook("file:///etc/passwd", {})[0] is False
    admin = _login(client, "admin", "Admin123!")
    cur = client.get("/api/settings", headers=admin).json()
    cur["alerts"]["teams_webhook_url"] = "http://example.invalid/hook"
    assert client.put("/api/settings", headers=admin, json=cur).status_code == 400


def test_ad_verify_cert_defaults_true():
    from app.schemas.settings import AdSettings

    assert AdSettings().verify_cert is True


def test_compliance_rules_update_is_audited(client):
    admin = _login(client, "admin", "Admin123!")
    cur = client.get("/api/compliance/rules", headers=admin).json()
    res = client.put(
        "/api/compliance/rules",
        headers=admin,
        json={"ntp_server": cur["ntp_server"], "syslog_server": cur["syslog_server"], "disabled_rules": [r["id"] for r in cur["rules"] if not r["enabled"]]},
    )
    assert res.status_code == 200
    audits = client.get("/api/logs/audit?action=compliance_rules_update", headers=admin).json()
    assert audits
