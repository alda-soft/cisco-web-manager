"""Regression tests for command-policy / command-building security fixes (H2, H3, M10-M17)."""

import os
import tempfile

if "DATABASE_URL" not in os.environ:
    _tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
    _tmp.close()
    os.environ["DATABASE_URL"] = f"sqlite:///{_tmp.name}"
os.environ.setdefault("ENVIRONMENT", "development")
os.environ.setdefault("SEED_DEMO_DATA", "true")

from fastapi.testclient import TestClient  # noqa: E402
import pytest  # noqa: E402
from sqlalchemy import update  # noqa: E402

from app.database import SessionLocal  # noqa: E402
from app.main import app  # noqa: E402
from app.models.approval import ChangeRequest  # noqa: E402
from app.services.cli_policy import evaluate_cli_command  # noqa: E402
from app.services.command_safety import (  # noqa: E402
    UnsafeCommandError,
    assert_safe_line,
    assert_safe_lines,
    assert_safe_token,
)


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


def _login(client: TestClient, username: str, password: str) -> dict:
    res = client.post(
        "/api/auth/login",
        json={"username": username, "password": password, "auth_source": "local"},
    )
    assert res.status_code == 200, res.text
    body = res.json()
    if body.get("requires_2fa"):  # test_api may have enabled 2FA for seeded users in the shared DB
        res = client.post(
            "/api/auth/verify-2fa",
            json={"challenge_token": body["challenge_token"], "code": body["dev_otp_hint"]},
        )
        assert res.status_code == 200, res.text
        body = res.json()
    return {"Authorization": f"Bearer {body['access_token']}"}


# ---------------- command_safety ---------------- #


@pytest.mark.parametrize("bad", ["a\x15b", "a\nb", "a\rb", "a\tb", "show ?", "ünicode", "x" * 513, "a\x00b", "a\x7fb"])
def test_assert_safe_line_rejects(bad):
    with pytest.raises(UnsafeCommandError):
        assert_safe_line(bad)


def test_assert_safe_line_accepts_and_returns_unchanged():
    for ok in ["show version", "description PC-TEST", "x" * 512, "banner motd ^C hi ^C"]:
        assert assert_safe_line(ok) == ok


def test_assert_safe_lines_and_token():
    assert_safe_lines(["a", "b"])
    with pytest.raises(UnsafeCommandError):
        assert_safe_lines(["a", "b\nc"])
    assert assert_safe_token("Corp_RO-1.x:/") == "Corp_RO-1.x:/"
    for bad in ["", "a b", "a\nb", "a;b", "x" * 65]:
        with pytest.raises(UnsafeCommandError):
            assert_safe_token(bad)


# ---------------- cli_policy: read mode (H2) ---------------- #


@pytest.mark.parametrize(
    "cmd",
    [
        "show clock ; configure terminal ; username evil password x role network-admin ; end",
        "show running-config | redirect tftp://10.0.0.9/x",
        "show\x15relo",
        "show run | append flash:x",
        "show run | tee x",
        "show run > flash:x",
        "ping",
        "ping 10.0.0.1 ; reload",
        "ping evil.example.com",
        "traceroute 10.0.0.1 source Vlan1",
        "show version\nreload",
        "configure terminal",
        "show run | grep x",
        "show ?",
    ],
)
def test_read_mode_rejects(cmd):
    allowed, reason = evaluate_cli_command(cmd, "read")
    assert allowed is False and reason


@pytest.mark.parametrize(
    "cmd",
    [
        "show version",
        "sh run | include vlan",
        "SHOW IP INTERFACE BRIEF",
        "show running-config | section interface",
        "ping 10.0.0.1",
        "traceroute 10.0.0.1",
        "trace 192.168.1.1",
    ],
)
def test_read_mode_accepts(cmd):
    assert evaluate_cli_command(cmd, "read") == (True, None)


# ---------------- cli_policy: config mode (M10, M15) ---------------- #


@pytest.mark.parametrize(
    "cmd",
    [
        "reload",
        "do reload",
        "do relo",
        "do   rel",
        "do\trelo",
        "  DO  RELOAD  ",
        "write erase",
        "wr er",
        "do wr er",
        "erase startup-config",
        "era start",
        "delete flash:x",
        "dele flash:x",
        "format flash:",
        "cry key zer rsa",
        "crypto key zeroize rsa",
        "no usern admin",
        "no username admin",
        "default username admin",
        "no aaa new-model",
        "no enable secret",
        "no ip ssh",
        "no ip ssh version 2",
        "ip ssh version 1",
        "copy running-config tftp:",
        "cop run flash:x",
        "configure replace flash:x",
        "conf repl flash:x",
        "archive download-sw tftp://x",
        "arch downl x",
        "boot system flash:x",
        "config-register 0x2142",
        "license boot level x",
        "tclsh",
        "guestshell enable",
        "event manager applet X",
        "kron policy-list X",
        "debug all",
        "debug ip packet",
        "test crash",
        "install add file x",
        "ip route 0.0.0.0 0.0.0.0 10.0.0.1",
        "no ip route 0.0.0.0 0.0.0.0 10.0.0.1",
        "no ip rout 0.0.0.0 0.0.0.0 Null0",
        "ip route vrf MGMT 0.0.0.0 0.0.0.0 10.0.0.1",
        "ip route 0.0.0.0/0 10.0.0.1",
        "ip route 00.0.0.0 0.0.0.0 10.0.0.1",
        "ipv6 route ::/0 2001:db8::1",
        "description A\x15username evil",
        "description a\x00b",
        "description what?",
    ],
)
def test_config_mode_rejects(cmd):
    allowed, reason = evaluate_cli_command(cmd, "config")
    assert allowed is False and reason, cmd


@pytest.mark.parametrize(
    "cmd",
    [
        "interface Gi1/0/1",
        "description PC-TEST",
        "logging buffered 16384",
        "no ip http server",
        "spanning-tree portfast bpduguard default",
        "ip route 10.0.0.0 255.255.255.0 10.0.0.1",
        "no ip route 10.0.0.0 255.255.255.0 10.0.0.1",
        "switchport access vlan 20",
        "snmp-server location Rack-1",
        "interface Gi1/0/1\ndescription PC-TEST\nno shutdown",
    ],
)
def test_config_mode_accepts(cmd):
    assert evaluate_cli_command(cmd, "config") == (True, None)


# ---------------- API ---------------- #


def _first_device_id(client, headers) -> int:
    devs = client.get("/api/devices", headers=headers).json()
    return next(d["id"] for d in devs if d["status"] == "online")


def test_auditor_read_mode_cannot_chain_commands(client):
    h = _login(client, "auditor", "Auditor123!")
    dev = _first_device_id(client, h)
    r = client.post(
        f"/api/devices/{dev}/cli/execute",
        headers=h,
        json={"command": "show clock ; configure terminal", "mode": "read"},
    )
    assert r.status_code == 200
    assert r.json()["allowed"] is False
    ok = client.post(f"/api/devices/{dev}/cli/execute", headers=h, json={"command": "show version", "mode": "read"})
    assert ok.json()["allowed"] is True


def test_helpdesk_port_description_control_char_rejected(client):
    h = _login(client, "helpdesk", "Helpdesk123!")
    dev = _first_device_id(client, h)
    for desc in ["A\u0015username evil privilege 15 secret Pw1", "line1\nusername evil", "what?"]:
        r = client.patch(
            f"/api/devices/{dev}/ports/GigabitEthernet1/0/13",
            headers=h,
            json={"description": desc},
        )
        assert 400 <= r.status_code < 500, (desc, r.status_code, r.text)
        d = client.post(
            f"/api/devices/{dev}/ports/GigabitEthernet1/0/13/dry-run",
            headers=h,
            json={"description": desc},
        )
        assert 400 <= d.status_code < 500


def test_helpdesk_vlan_guard(client):
    h = _login(client, "helpdesk", "Helpdesk123!")
    dev = _first_device_id(client, h)
    for vlan in (1, 1002, 4000):
        r = client.post(
            f"/api/devices/{dev}/ports/GigabitEthernet1/0/12/dry-run",
            headers=h,
            json={"vlan_id": vlan},
        )
        assert r.status_code == 200
        assert r.json()["allowed"] is False, vlan
        p = client.patch(
            f"/api/devices/{dev}/ports/GigabitEthernet1/0/12",
            headers=h,
            json={"vlan_id": vlan},
        )
        assert p.status_code == 403, (vlan, p.text)


def test_approval_with_abbreviated_dangerous_command_rejected_at_creation(client):
    h = _login(client, "helpdesk", "Helpdesk123!")
    dev = _first_device_id(client, h)
    for cmd in ["do relo", "do wr er", "no usern admin"]:
        r = client.post(
            "/api/approvals",
            headers=h,
            json={"title": "Abbrev test", "device_ids": [dev], "commands": [cmd], "save_config": False},
        )
        assert r.status_code == 400, (cmd, r.text)


def test_helpdesk_approval_on_protected_port_rejected(client):
    h = _login(client, "helpdesk", "Helpdesk123!")
    dev = _first_device_id(client, h)
    r = client.post(
        "/api/approvals",
        headers=h,
        json={
            "title": "Protected port",
            "device_ids": [dev],
            "commands": ["interface GigabitEthernet1/0/21", "shutdown"],
            "save_config": False,
        },
    )
    assert r.status_code == 403, r.text


def test_bulk_custom_config_uses_cli_policy(client):
    n = _login(client, "neteng", "NetEng123!")
    dev = _first_device_id(client, n)
    for cmds in ["do relo", "no ip rout 0.0.0.0 0.0.0.0 Null0", "ip route vrf X 0.0.0.0 0.0.0.0 10.0.0.1", "no usern admin"]:
        dr = client.post(
            "/api/bulk/dry-run",
            headers=n,
            json={"template_type": "custom_config", "device_ids": [dev], "params": {"commands": cmds}},
        )
        assert dr.status_code == 200 and dr.json()["allowed"] is False, cmds
        ex = client.post(
            "/api/bulk/execute",
            headers=n,
            json={"template_type": "custom_config", "device_ids": [dev], "params": {"commands": cmds}},
        )
        assert ex.status_code == 400, cmds


def test_bulk_template_injection_rejected(client):
    n = _login(client, "neteng", "NetEng123!")
    dev = _first_device_id(client, n)
    bad = [
        ("set_ntp", {"primary_ip": "10.0.0.1\nusername evil secret x"}),
        ("set_ntp", {"primary_ip": "10.0.0.1; reload"}),
        ("set_syslog", {"syslog_ip": "10.0.0.1", "trap_level": "debugging\nreload"}),
        ("set_syslog", {"syslog_ip": "1.1.1.1\r\nfoo"}),
        ("set_snmp", {"community": "pub lic"}),
        ("set_snmp", {"community": "public\nusername x"}),
        ("set_snmp", {"location": "Rack\x15x"}),
        ("set_banner", {"banner_text": "hello ^ world"}),
        ("set_banner", {"banner_text": "hello\x15world"}),
    ]
    for tpl, params in bad:
        r = client.post(
            "/api/bulk/dry-run",
            headers=n,
            json={"template_type": tpl, "device_ids": [dev], "params": params},
        )
        assert r.status_code == 400, (tpl, params, r.text)
    good = client.post(
        "/api/bulk/dry-run",
        headers=n,
        json={"template_type": "set_banner", "device_ids": [dev], "params": {"banner_text": "line one\nline two"}},
    )
    assert good.status_code == 200 and good.json()["allowed"] is True
    assert all("\n" not in c for c in good.json()["commands"])


def test_bulk_device_ids_capped(client):
    n = _login(client, "neteng", "NetEng123!")
    r = client.post(
        "/api/bulk/dry-run",
        headers=n,
        json={"template_type": "set_ntp", "device_ids": list(range(1, 202)), "params": {"primary_ip": "10.0.0.1"}},
    )
    assert r.status_code == 422


def test_default_route_add_and_delete_blocked(client):
    n = _login(client, "neteng", "NetEng123!")
    dev = _first_device_id(client, n)
    for body in (
        {"destination": "0.0.0.0", "mask": "0.0.0.0", "next_hop": "10.10.1.254"},
        {"destination": "0.0.0.0", "mask": "0.0.0.0", "next_hop": "10.10.1.254", "save_config": False},
    ):
        d = client.post(f"/api/devices/{dev}/routing/static/delete", headers=n, json=body)
        assert d.status_code == 403, d.text
        a = client.post(f"/api/devices/{dev}/routing/static", headers=n, json=body)
        assert a.status_code == 403, a.text
    dr = client.post(
        f"/api/devices/{dev}/routing/static/dry-run",
        headers=n,
        json={"destination": "0.0.0.0", "mask": "0.0.0.0", "next_hop": "10.10.1.254"},
    )
    assert dr.status_code == 200 and dr.json()["allowed"] is False


def test_ospf_area_injection_rejected(client):
    n = _login(client, "neteng", "NetEng123!")
    dev = _first_device_id(client, n)
    for area in ["0\nusername evil secret x", "abc", "0 ; reload", "1.2.3", ""]:
        for path in ("ospf", "ospf/delete", "ospf/dry-run"):
            r = client.post(
                f"/api/devices/{dev}/routing/{path}",
                headers=n,
                json={"process_id": 1, "network": "10.99.0.0", "wildcard": "0.0.0.255", "area": area},
            )
            assert r.status_code in (400, 422), (path, area, r.status_code)


def test_acl_policy_fields_and_delete_type_validated(client):
    n = _login(client, "neteng", "NetEng123!")
    dev = _first_device_id(client, n)
    r = client.post(
        f"/api/devices/{dev}/policy/acl/delete",
        headers=n,
        json={"acl_name": "X", "acl_type": "extended\nreload", "seq": 10},
    )
    assert r.status_code == 422
    r = client.post(
        f"/api/devices/{dev}/policy/acl/dry-run",
        headers=n,
        json={"acl_name": "X", "action": "permit", "source": "any\nreload"},
    )
    assert 400 <= r.status_code < 500
    r = client.post(
        f"/api/devices/{dev}/policy/acl/dry-run",
        headers=n,
        json={"acl_name": "X", "action": "permit", "source": "10.0.0.0 0.0.0.255"},
    )
    assert r.status_code == 200


def test_double_approve_executes_once(client):
    n = _login(client, "neteng", "NetEng123!")
    a = _login(client, "admin", "Admin123!")
    dev = _first_device_id(client, a)
    req = client.post(
        "/api/approvals",
        headers=n,
        json={"title": "Double approve", "device_ids": [dev], "commands": ["logging buffered 16384"], "save_config": False},
    )
    assert req.status_code == 201, req.text
    rid = req.json()["id"]
    first = client.post(f"/api/approvals/{rid}/approve", headers=a, json={})
    second = client.post(f"/api/approvals/{rid}/approve", headers=a, json={})
    assert first.status_code == 200, first.text
    assert second.status_code in (400, 409)
    assert first.json()["status"] == "executed"
    assert len(first.json()["execution_result"]["items"]) == 1

    # Atomic claim: a second UPDATE ... WHERE status='pending' must not match an executed row
    with SessionLocal() as db:
        res = db.execute(
            update(ChangeRequest)
            .where(ChangeRequest.id == rid, ChangeRequest.status == "pending")
            .values(status="executing")
        )
        assert res.rowcount == 0
        db.rollback()


def test_reject_and_cancel_are_atomic(client):
    n = _login(client, "neteng", "NetEng123!")
    a = _login(client, "admin", "Admin123!")
    dev = _first_device_id(client, a)
    req = client.post(
        "/api/approvals",
        headers=n,
        json={"title": "Reject twice", "device_ids": [dev], "commands": ["logging buffered 16384"], "save_config": False},
    )
    rid = req.json()["id"]
    assert client.post(f"/api/approvals/{rid}/reject", headers=a, json={}).status_code == 200
    assert client.post(f"/api/approvals/{rid}/reject", headers=a, json={}).status_code in (400, 409)
    assert client.post(f"/api/approvals/{rid}/cancel", headers=n).status_code in (400, 409)


def test_approval_caps(client):
    n = _login(client, "neteng", "NetEng123!")
    dev = _first_device_id(client, n)
    too_many = client.post(
        "/api/approvals",
        headers=n,
        json={"title": "Too many", "device_ids": [dev], "commands": [f"description x{i}" for i in range(201)]},
    )
    assert too_many.status_code == 422
    too_long = client.post(
        "/api/approvals",
        headers=n,
        json={"title": "Too long", "device_ids": [dev], "commands": ["description " + "a" * 600]},
    )
    assert too_long.status_code == 422
    many_dev = client.post(
        "/api/approvals",
        headers=n,
        json={"title": "Many devs", "device_ids": list(range(1, 202)), "commands": ["logging buffered 16384"]},
    )
    assert many_dev.status_code == 422


def test_auditor_sees_masked_approvals(client):
    n = _login(client, "neteng", "NetEng123!")
    r = _login(client, "auditor", "Auditor123!")
    dev = _first_device_id(client, n)
    created = client.post(
        "/api/approvals",
        headers=n,
        json={
            "title": "Mask test",
            "device_ids": [dev],
            "commands": ["snmp-server community SuperSecretComm RW"],
            "save_config": False,
        },
    )
    assert created.status_code == 201, created.text
    listing = client.get("/api/approvals", headers=r)
    assert listing.status_code == 200
    mine = [i for i in listing.json()["items"] if i["id"] == created.json()["id"]]
    assert mine and "SuperSecretComm" not in mine[0]["commands_text"]
    client.post(f"/api/approvals/{created.json()['id']}/cancel", headers=n)


def test_protect_port_resolves_canonical_name(client):
    a = _login(client, "admin", "Admin123!")
    dev = _first_device_id(client, a)
    missing = client.put(
        f"/api/devices/{dev}/ports/Gi9/9/9/protect",
        headers=a,
        json={"is_protected": True, "reason": "x"},
    )
    assert missing.status_code == 404
    ports = client.get(f"/api/devices/{dev}/ports", headers=a).json()["ports"]
    target = next(p for p in ports if not p["is_protected"] and p["mode"] == "access")
    on = client.put(
        f"/api/devices/{dev}/ports/{target['short_name']}/protect",
        headers=a,
        json={"is_protected": True, "reason": "canonical test"},
    )
    assert on.status_code == 200, on.text
    assert on.json()["port_name"] == target["name"]
    off = client.put(
        f"/api/devices/{dev}/ports/{target['name']}/protect",
        headers=a,
        json={"is_protected": False, "reason": "x"},
    )
    assert off.status_code == 200
    ports2 = client.get(f"/api/devices/{dev}/ports?refresh=true", headers=a).json()["ports"]
    assert not next(p for p in ports2 if p["name"] == target["name"])["is_protected"]
