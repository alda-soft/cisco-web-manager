import os
import tempfile

# Use isolated temporary SQLite DB for tests
_tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
_tmp.close()
os.environ["DATABASE_URL"] = f"sqlite:///{_tmp.name}"
os.environ["ENVIRONMENT"] = "development"
os.environ["SEED_DEMO_DATA"] = "true"

from fastapi.testclient import TestClient  # noqa: E402
import pytest  # noqa: E402

from app.main import app  # noqa: E402


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


def _login(client: TestClient, username: str, password: str) -> str:
    res = client.post(
        "/api/auth/login",
        json={"username": username, "password": password, "auth_source": "local"},
    )
    assert res.status_code == 200, res.text
    data = res.json()
    assert not data["requires_2fa"]
    return data["access_token"]


def test_health(client: TestClient):
    r = client.get("/api/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"


def test_2fa_email_otp_flow(client: TestClient):
    res = client.post(
        "/api/auth/login",
        json={"username": "admin2fa", "password": "Admin123!", "auth_source": "local"},
    )
    assert res.status_code == 200
    body = res.json()
    assert body["requires_2fa"] is True
    assert body["challenge_token"]
    assert body["dev_otp_hint"] and len(body["dev_otp_hint"]) == 6

    # Wrong OTP fails
    bad = client.post(
        "/api/auth/verify-2fa",
        json={"challenge_token": body["challenge_token"], "code": "000000"},
    )
    assert bad.status_code == 401

    # Valid OTP succeeds
    ok = client.post(
        "/api/auth/verify-2fa",
        json={"challenge_token": body["challenge_token"], "code": body["dev_otp_hint"]},
    )
    assert ok.status_code == 200
    assert ok.json()["access_token"]


def test_rbac_protected_ports_and_dry_run(client: TestClient):
    helpdesk_token = _login(client, "helpdesk", "Helpdesk123!")
    admin_token = _login(client, "admin", "Admin123!")
    auditor_token = _login(client, "auditor", "Auditor123!")

    h_headers = {"Authorization": f"Bearer {helpdesk_token}"}
    a_headers = {"Authorization": f"Bearer {admin_token}"}
    r_headers = {"Authorization": f"Bearer {auditor_token}"}

    # List seeded devices: Helpdesk NEVER sees Core/Nexus/Omurga switches (only edge switches)
    devs = client.get("/api/devices", headers=h_headers).json()
    assert len(devs) >= 3
    assert all("CORE" not in d["hostname"].upper() for d in devs)
    sw = devs[0]

    # Helpdesk CANNOT manage users or settings
    assert client.get("/api/users", headers=h_headers).status_code == 403
    assert client.get("/api/settings", headers=h_headers).status_code == 403

    # Helpdesk Dry-Run on Protected Port (Gi1/0/21) should report allowed=False
    dr_blocked = client.post(
        f"/api/devices/{sw['id']}/ports/GigabitEthernet1/0/21/dry-run",
        headers=h_headers,
        json={"admin_state": "down"},
    )
    assert dr_blocked.status_code == 200
    assert dr_blocked.json()["allowed"] is False

    # Helpdesk attempting to shut Protected Port is BLOCKED (403)
    apply_blocked = client.patch(
        f"/api/devices/{sw['id']}/ports/GigabitEthernet1/0/21",
        headers=h_headers,
        json={"admin_state": "down"},
    )
    assert apply_blocked.status_code == 403

    # Helpdesk CAN preview & update normal access port (Gi1/0/12)
    dr_ok = client.post(
        f"/api/devices/{sw['id']}/ports/GigabitEthernet1/0/12/dry-run",
        headers=h_headers,
        json={"vlan_id": 20, "description": "PC-TEST-UPDATED"},
    )
    assert dr_ok.status_code == 200
    assert dr_ok.json()["allowed"] is True
    assert "switchport access vlan 20" in dr_ok.json()["commands"]

    apply_ok = client.patch(
        f"/api/devices/{sw['id']}/ports/GigabitEthernet1/0/12",
        headers=h_headers,
        json={"vlan_id": 20, "description": "PC-TEST-UPDATED", "save_config": True},
    )
    assert apply_ok.status_code == 200
    assert apply_ok.json()["success"] is True
    assert apply_ok.json()["port"]["vlan"] == "20"
    assert apply_ok.json()["port"]["description"] == "PC-TEST-UPDATED"

    # Read-Only sees MASKED running-config; Admin sees unmasked
    ro_cfg = client.get(f"/api/devices/{sw['id']}/running-config", headers=r_headers).json()
    assert ro_cfg["masked"] is True
    assert "********" in ro_cfg["config"]
    assert "CorpReadOnly2026" not in ro_cfg["config"]

    adm_cfg = client.get(f"/api/devices/{sw['id']}/running-config", headers=a_headers).json()
    assert adm_cfg["masked"] is False
    assert "CorpReadOnly2026" in adm_cfg["config"]

    # Audit logs recorded both blocked attempt and successful port update
    audits = client.get("/api/logs/audit", headers=a_headers).json()
    actions = [a["action"] for a in audits]
    assert "port_update_blocked" in actions
    assert "port_update" in actions


def test_brute_force_lockout_and_admin_unlock(client: TestClient):
    admin_token = _login(client, "admin", "Admin123!")
    a_headers = {"Authorization": f"Bearer {admin_token}"}

    # Create a temp user to test lockout
    u = client.post(
        "/api/users",
        headers=a_headers,
        json={
            "username": "locktest",
            "email": "locktest@corp.local",
            "full_name": "Lock Test",
            "password": "StrongPassword123!",
            "role": "read_only",
        },
    )
    assert u.status_code == 201
    uid = u.json()["id"]

    # 5 failed logins -> 423 Locked
    for idx in range(5):
        r = client.post(
            "/api/auth/login",
            json={"username": "locktest", "password": "WrongPassword!", "auth_source": "local"},
        )
        if idx < 4:
            assert r.status_code == 401
        else:
            assert r.status_code == 423

    # Even right password fails while locked
    r_locked = client.post(
        "/api/auth/login",
        json={"username": "locktest", "password": "StrongPassword123!", "auth_source": "local"},
    )
    assert r_locked.status_code == 423

    # Admin unlocks user -> login works again
    unlock = client.post(f"/api/users/{uid}/unlock", headers=a_headers)
    assert unlock.status_code == 200
    token = _login(client, "locktest", "StrongPassword123!")
    assert token


def test_phase2_config_backup_and_diff(client: TestClient):
    admin_token = _login(client, "admin", "Admin123!")
    auditor_token = _login(client, "auditor", "Auditor123!")
    a_headers = {"Authorization": f"Bearer {admin_token}"}
    r_headers = {"Authorization": f"Bearer {auditor_token}"}

    devs = client.get("/api/devices", headers=a_headers).json()
    sw = devs[0]

    # Seeded backups exist (>= 2)
    bks = client.get(f"/api/devices/{sw['id']}/backups", headers=a_headers).json()
    assert len(bks) >= 2

    # Trigger manual backup
    created = client.post(
        f"/api/devices/{sw['id']}/backups",
        headers=a_headers,
        json={"note": "Pytest manuel yedek"},
    )
    assert created.status_code == 201

    # Diff between oldest and newest shows real changes
    oldest_id = bks[-1]["id"]
    newest_id = bks[0]["id"]
    diff_adm = client.get(
        f"/api/devices/{sw['id']}/backups/diff?left_id={oldest_id}&right_id={newest_id}",
        headers=a_headers,
    )
    assert diff_adm.status_code == 200
    d_body = diff_adm.json()
    assert d_body["identical"] is False
    assert d_body["added_lines"] > 0
    assert d_body["masked"] is False

    # Read-Only Auditor gets masked diff
    diff_ro = client.get(
        f"/api/devices/{sw['id']}/backups/diff?left_id={oldest_id}&right_id={newest_id}",
        headers=r_headers,
    )
    assert diff_ro.status_code == 200
    assert diff_ro.json()["masked"] is True
    assert all("CorpReadOnly2026" not in row["right_text"] for row in diff_ro.json()["rows"])


def test_phase2_smart_port_finder(client: TestClient):
    helpdesk_token = _login(client, "helpdesk", "Helpdesk123!")
    h_headers = {"Authorization": f"Bearer {helpdesk_token}"}

    # Fetch live sample endpoint
    samples = client.get("/api/finder/samples", headers=h_headers).json()["samples"]
    assert len(samples) >= 1
    sample_ip = samples[0]["ip"]
    sample_mac = samples[0]["mac"]

    # Search by IP
    res_ip = client.get(f"/api/finder/search?q={sample_ip}", headers=h_headers)
    assert res_ip.status_code == 200
    body_ip = res_ip.json()
    assert body_ip["total_matches"] >= 1
    assert body_ip["matches"][0]["ip_address"] == sample_ip
    assert body_ip["matches"][0]["is_uplink"] is False

    # Search by Cisco dot-format MAC (aabb.ccdd.eeff)
    hex_mac = sample_mac.replace(":", "")
    cisco_mac = f"{hex_mac[0:4]}.{hex_mac[4:8]}.{hex_mac[8:12]}"
    res_mac = client.get(f"/api/finder/search?q={cisco_mac}", headers=h_headers)
    assert res_mac.status_code == 200
    assert res_mac.json()["total_matches"] >= 1
    assert res_mac.json()["matches"][0]["mac_address"] == sample_mac


def test_phase2_vlan_management_rbac_and_guards(client: TestClient):
    neteng_token = _login(client, "neteng", "NetEng123!")
    helpdesk_token = _login(client, "helpdesk", "Helpdesk123!")
    n_headers = {"Authorization": f"Bearer {neteng_token}"}
    h_headers = {"Authorization": f"Bearer {helpdesk_token}"}

    devs = client.get("/api/devices", headers=n_headers).json()
    sw = devs[0]

    # Helpdesk CANNOT create VLAN
    deny = client.post(
        f"/api/devices/{sw['id']}/vlans",
        headers=h_headers,
        json={"vlan_id": 250, "name": "TEST_VLAN"},
    )
    assert deny.status_code == 403

    # L3 Network Engineer dry-run & create VLAN 250
    dr = client.post(
        f"/api/devices/{sw['id']}/vlans/dry-run",
        headers=n_headers,
        json={"vlan_id": 250, "name": "CCTV_CAMERAS"},
    )
    assert dr.status_code == 200
    assert dr.json()["allowed"] is True
    assert "vlan 250" in dr.json()["commands"]

    cr = client.post(
        f"/api/devices/{sw['id']}/vlans",
        headers=n_headers,
        json={"vlan_id": 250, "name": "CCTV_CAMERAS"},
    )
    assert cr.status_code == 201

    # Cannot delete VLAN 10 (in use on active ports)
    in_use = client.delete(f"/api/devices/{sw['id']}/vlans/10", headers=n_headers)
    assert in_use.status_code == 409

    # Can delete unused VLAN 250
    deleted = client.delete(f"/api/devices/{sw['id']}/vlans/250", headers=n_headers)
    assert deleted.status_code == 200


def test_phase3_bulk_operations_and_safety_guard(client: TestClient):
    neteng_token = _login(client, "neteng", "NetEng123!")
    helpdesk_token = _login(client, "helpdesk", "Helpdesk123!")
    n_headers = {"Authorization": f"Bearer {neteng_token}"}
    h_headers = {"Authorization": f"Bearer {helpdesk_token}"}

    devs = client.get("/api/devices", headers=n_headers).json()
    all_ids = [d["id"] for d in devs]

    # Helpdesk CANNOT run bulk operations
    deny = client.post(
        "/api/bulk/dry-run",
        headers=h_headers,
        json={"template_type": "set_ntp", "device_ids": all_ids, "params": {"primary_ip": "10.10.1.10"}},
    )
    assert deny.status_code == 403

    # Dangerous CLI command blocked in dry-run & execute
    danger_dr = client.post(
        "/api/bulk/dry-run",
        headers=n_headers,
        json={"template_type": "custom_config", "device_ids": all_ids[:2], "params": {"commands": "reload"}},
    )
    assert danger_dr.status_code == 200
    assert danger_dr.json()["allowed"] is False

    # Valid Bulk NTP update across all devices (online succeed, offline skipped)
    dr = client.post(
        "/api/bulk/dry-run",
        headers=n_headers,
        json={
            "template_type": "set_ntp",
            "device_ids": all_ids,
            "params": {"primary_ip": "10.10.1.10", "secondary_ip": "10.10.1.11"},
            "save_config": True,
        },
    )
    assert dr.status_code == 200
    assert dr.json()["allowed"] is True
    assert "ntp server 10.10.1.10 prefer" in dr.json()["commands"]

    exec_res = client.post(
        "/api/bulk/execute",
        headers=n_headers,
        json={
            "template_type": "set_ntp",
            "device_ids": all_ids,
            "params": {"primary_ip": "10.10.1.10"},
            "save_config": True,
        },
    )
    assert exec_res.status_code == 201
    job = exec_res.json()
    assert job["succeeded_count"] >= 3
    assert job["skipped_count"] >= 1
    assert job["failed_count"] == 0

    jobs = client.get("/api/bulk/jobs", headers=n_headers).json()
    assert any(j["id"] == job["id"] for j in jobs)


def test_phase3_health_monitoring_and_alerts(client: TestClient):
    admin_token = _login(client, "admin", "Admin123!")
    a_headers = {"Authorization": f"Bearer {admin_token}"}

    # Scan health & verify threshold alerts were generated (offline + high CPU + high RAM)
    scan = client.post("/api/alerts/scan-health", headers=a_headers)
    assert scan.status_code == 200
    body = scan.json()
    assert len(body["devices"]) >= 4

    alerts = client.get("/api/alerts?only_active=true", headers=a_headers).json()
    assert len(alerts) >= 2
    categories = {a["category"] for a in alerts}
    assert "device_offline" in categories
    assert "high_cpu" in categories or "high_memory" in categories

    # Acknowledge one alert
    first_id = alerts[0]["id"]
    ack = client.post(f"/api/alerts/{first_id}/acknowledge", headers=a_headers)
    assert ack.status_code == 200
    assert ack.json()["is_acknowledged"] is True

    # Test notification channel endpoint
    test_notif = client.post("/api/alerts/test-notification", headers=a_headers)
    assert test_notif.status_code == 200
    assert test_notif.json()["success"] is True


def test_phase4_l3_routing_and_safe_cli(client: TestClient):
    neteng_token = _login(client, "neteng", "NetEng123!")
    helpdesk_token = _login(client, "helpdesk", "Helpdesk123!")
    auditor_token = _login(client, "auditor", "Auditor123!")
    n_headers = {"Authorization": f"Bearer {neteng_token}"}
    h_headers = {"Authorization": f"Bearer {helpdesk_token}"}
    r_headers = {"Authorization": f"Bearer {auditor_token}"}

    devs = client.get("/api/devices", headers=n_headers).json()
    sw = devs[0]

    # Helpdesk CANNOT view/manage routing or use CLI
    assert client.get(f"/api/devices/{sw['id']}/routing", headers=h_headers).status_code == 403
    assert (
        client.post(
            f"/api/devices/{sw['id']}/cli/execute",
            headers=h_headers,
            json={"command": "show version", "mode": "read"},
        ).status_code
        == 403
    )

    # L3 Network Engineer views routing table, dry-runs & adds static route + OSPF network
    ov = client.get(f"/api/devices/{sw['id']}/routing", headers=n_headers).json()
    assert len(ov["routes"]) >= 5
    assert len(ov["ospf_networks"]) >= 2

    dr_def = client.post(
        f"/api/devices/{sw['id']}/routing/static/dry-run",
        headers=n_headers,
        json={"destination": "0.0.0.0", "mask": "0.0.0.0", "next_hop": "10.10.1.254"},
    )
    assert dr_def.status_code == 200
    assert dr_def.json()["warning"] is not None

    add_r = client.post(
        f"/api/devices/{sw['id']}/routing/static",
        headers=n_headers,
        json={"destination": "192.168.77.0", "mask": "255.255.255.0", "next_hop": "10.10.1.50", "name": "TEST_NET"},
    )
    assert add_r.status_code == 201

    add_ospf = client.post(
        f"/api/devices/{sw['id']}/routing/ospf",
        headers=n_headers,
        json={"process_id": 1, "network": "10.77.0.0", "wildcard": "0.0.0.255", "area": "10"},
    )
    assert add_ospf.status_code == 201

    # Safe CLI: Read-Only Auditor can run 'show running-config' (MASKED) but CANNOT use config mode
    cli_ro = client.post(
        f"/api/devices/{sw['id']}/cli/execute",
        headers=r_headers,
        json={"command": "show running-config", "mode": "read"},
    )
    assert cli_ro.status_code == 200
    assert cli_ro.json()["allowed"] is True
    assert cli_ro.json()["masked"] is True
    assert "CorpReadOnly2026" not in cli_ro.json()["output"]

    cli_ro_cfg = client.post(
        f"/api/devices/{sw['id']}/cli/execute",
        headers=r_headers,
        json={"command": "hostname HACKED", "mode": "config"},
    )
    assert cli_ro_cfg.status_code == 403

    # Safe CLI: Even L3/Admin is blocked from 'reload' / 'write erase'
    cli_blocked = client.post(
        f"/api/devices/{sw['id']}/cli/execute",
        headers=n_headers,
        json={"command": "reload", "mode": "config"},
    )
    assert cli_blocked.status_code == 200
    assert cli_blocked.json()["allowed"] is False

    # Safe CLI: L3 can run safe config command
    cli_ok = client.post(
        f"/api/devices/{sw['id']}/cli/execute",
        headers=n_headers,
        json={"command": "logging buffered 16384", "mode": "config"},
    )
    assert cli_ok.status_code == 200
    assert cli_ok.json()["allowed"] is True


def test_phase4_acl_prefix_list_route_map_and_bgp_detection(client: TestClient):
    neteng_token = _login(client, "neteng", "NetEng123!")
    n_headers = {"Authorization": f"Bearer {neteng_token}"}

    devs = client.get("/api/devices", headers=n_headers).json()
    by_host = {d["hostname"]: d for d in devs}
    sw_no_bgp = by_host["SW-IST-KAT1-01"]  # Catalyst 9200L -> BGP NOT supported
    sw_bgp_ready = by_host["SW-IST-KAT2-02"]  # Catalyst 9300 -> BGP supported, inactive
    sw_bgp_active = by_host["SW-ANK-DC-CORE01"]  # Nexus -> BGP supported & active

    # 1. Verify automatic BGP capability detection across all 3 platforms
    p_no = client.get(f"/api/devices/{sw_no_bgp['id']}/policy", headers=n_headers).json()
    assert p_no["bgp"]["supported"] is False
    assert p_no["bgp"]["active"] is False

    p_ready = client.get(f"/api/devices/{sw_bgp_ready['id']}/policy", headers=n_headers).json()
    assert p_ready["bgp"]["supported"] is True
    assert p_ready["bgp"]["active"] is False

    p_active = client.get(f"/api/devices/{sw_bgp_active['id']}/policy", headers=n_headers).json()
    assert p_active["bgp"]["supported"] is True
    assert p_active["bgp"]["active"] is True
    assert p_active["bgp"]["local_as"] == 65100
    assert len(p_active["bgp"]["neighbors"]) >= 2

    # 2. BGP write is BLOCKED on unsupported device (Catalyst 9200L)
    dr_no = client.post(
        f"/api/devices/{sw_no_bgp['id']}/policy/bgp/neighbor/dry-run",
        headers=n_headers,
        json={"local_as": 65200, "neighbor_ip": "10.1.1.1", "remote_as": 65100},
    )
    assert dr_no.status_code == 200
    assert dr_no.json()["allowed"] is False

    add_no = client.post(
        f"/api/devices/{sw_no_bgp['id']}/policy/bgp/neighbor",
        headers=n_headers,
        json={"local_as": 65200, "neighbor_ip": "10.1.1.1", "remote_as": 65100},
    )
    assert add_no.status_code == 400

    # 3. ACL, Prefix-List, Route-Map & BGP Neighbor + Network succeed on supported Nexus
    acl_res = client.post(
        f"/api/devices/{sw_bgp_active['id']}/policy/acl",
        headers=n_headers,
        json={
            "acl_name": "WEB_IN",
            "acl_type": "extended",
            "seq": 10,
            "action": "permit",
            "protocol": "tcp",
            "source": "10.0.0.0 0.255.255.255",
            "destination": "any",
            "port": "eq 443",
        },
    )
    assert acl_res.status_code == 201

    pl_res = client.post(
        f"/api/devices/{sw_bgp_active['id']}/policy/prefix-list",
        headers=n_headers,
        json={"name": "PL_BRANCH", "seq": 10, "action": "permit", "prefix": "10.50.0.0/16", "ge": 20, "le": 24},
    )
    assert pl_res.status_code == 201

    rm_res = client.post(
        f"/api/devices/{sw_bgp_active['id']}/policy/route-map",
        headers=n_headers,
        json={
            "name": "RM_BRANCH_IN",
            "seq": 10,
            "action": "permit",
            "match_prefix_list": "PL_BRANCH",
            "set_local_pref": 250,
        },
    )
    assert rm_res.status_code == 201

    bgp_nb = client.post(
        f"/api/devices/{sw_bgp_active['id']}/policy/bgp/neighbor",
        headers=n_headers,
        json={
            "local_as": 65100,
            "neighbor_ip": "10.20.1.99",
            "remote_as": 65250,
            "description": "BRANCH-ROUTER",
            "route_map_in": "RM_BRANCH_IN",
        },
    )
    assert bgp_nb.status_code == 201

    bgp_net = client.post(
        f"/api/devices/{sw_bgp_active['id']}/policy/bgp/network",
        headers=n_headers,
        json={"local_as": 65100, "network_cidr": "10.55.0.0/16"},
    )
    assert bgp_net.status_code == 201


def test_user_device_scope_isolation(client: TestClient):
    admin_token = _login(client, "admin", "Admin123!")
    helpdesk_token = _login(client, "helpdesk", "Helpdesk123!")
    a_headers = {"Authorization": f"Bearer {admin_token}"}
    h_headers = {"Authorization": f"Bearer {helpdesk_token}"}

    all_devices = client.get("/api/devices", headers=a_headers).json()
    assert len(all_devices) >= 3
    core_sw = next((d for d in all_devices if "CORE" in d["hostname"].upper()), all_devices[0])
    allowed_sws = [d for d in all_devices if d["id"] != core_sw["id"]][:2]
    allowed_ids = [d["id"] for d in allowed_sws]

    users = client.get("/api/users", headers=a_headers).json()
    helpdesk_user = next(u for u in users if u["username"] == "helpdesk")
    admin_user = next(u for u in users if u["username"] == "admin")

    # Cannot restrict Super Admin
    bad_admin = client.put(
        f"/api/users/{admin_user['id']}/device-scope",
        headers=a_headers,
        json={"restrict_devices": True, "allowed_device_ids": allowed_ids},
    )
    assert bad_admin.status_code == 400

    # Restrict helpdesk to allowed_ids only (excluding core_sw)
    res = client.put(
        f"/api/users/{helpdesk_user['id']}/device-scope",
        headers=a_headers,
        json={"restrict_devices": True, "allowed_device_ids": allowed_ids},
    )
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["restrict_devices"] is True
    assert sorted(body["allowed_device_ids"]) == sorted(allowed_ids)

    # Helpdesk device list only contains allowed devices (core_sw is hidden)
    h_devs = client.get("/api/devices", headers=h_headers).json()
    h_dev_ids = {d["id"] for d in h_devs}
    assert h_dev_ids == set(allowed_ids)
    assert core_sw["id"] not in h_dev_ids

    # Helpdesk blocked (403) from direct access to core_sw across all endpoints
    assert client.get(f"/api/devices/{core_sw['id']}", headers=h_headers).status_code == 403
    assert client.get(f"/api/devices/{core_sw['id']}/ports", headers=h_headers).status_code == 403
    assert (
        client.patch(
            f"/api/devices/{core_sw['id']}/ports/GigabitEthernet1/0/12",
            headers=h_headers,
            json={"description": "UNAUTHORIZED"},
        ).status_code
        == 403
    )
    assert client.get(f"/api/devices/{core_sw['id']}/backups", headers=h_headers).status_code == 403
    assert (
        client.post(
            f"/api/devices/{core_sw['id']}/cli/execute",
            headers=h_headers,
            json={"command": "show version", "mode": "read"},
        ).status_code
        == 403
    )

    # Helpdesk CAN still access allowed device normally
    assert client.get(f"/api/devices/{allowed_ids[0]}/ports", headers=h_headers).status_code == 200

    # Dashboard KPIs and health devices respect scope
    dash = client.get("/api/dashboard/summary", headers=h_headers).json()
    assert dash["kpis"]["total_devices"] == len(allowed_ids)
    assert all(d["device_id"] in allowed_ids for d in dash["health_devices"])

    # Lifting restriction restores access to all EDGE switches, while Core/BB remains permanently blocked for Helpdesk
    unrestrict = client.put(
        f"/api/users/{helpdesk_user['id']}/device-scope",
        headers=a_headers,
        json={"restrict_devices": False, "allowed_device_ids": []},
    )
    assert unrestrict.status_code == 200
    assert unrestrict.json()["restrict_devices"] is False
    unrestricted_helpdesk_devs = client.get("/api/devices", headers=h_headers).json()
    assert all(d["id"] != core_sw["id"] for d in unrestricted_helpdesk_devs)
    assert client.get(f"/api/devices/{core_sw['id']}/ports", headers=h_headers).status_code == 403

    # Verify -BB (Backbone) naming is also automatically blocked for Helpdesk
    bb_created = client.post(
        "/api/devices",
        headers=a_headers,
        json={
            "hostname": "BRANCH-BB",
            "ip_address": "10.10.255.253",
            "device_type": "cisco_xe",
            "driver_mode": "mock",
            "model": "C9300L-24P-4G",
            "ios_version": "17.9.4a",
            "location": "Bursa Şube",
        },
    )
    assert bb_created.status_code == 201
    bb_id = bb_created.json()["id"]
    assert all(d["id"] != bb_id for d in client.get("/api/devices", headers=h_headers).json())
    assert client.get(f"/api/devices/{bb_id}/ports", headers=h_headers).status_code == 403
    client.delete(f"/api/devices/{bb_id}", headers=a_headers)

    # Verify strict AD group check rejects users not in any mapped RBAC group
    from app.core.ldap_auth import _map_groups_to_role

    assert _map_groups_to_role(["CN=Domain Users,DC=corp,DC=local"], {"SG_Helpdesk": "helpdesk"}) is None
    assert (
        _map_groups_to_role(["CN=SG_Helpdesk,OU=Groups,DC=corp,DC=local"], {"SG_Helpdesk": "helpdesk"}).value
        == "helpdesk"
    )


def test_managed_device_locations(client: TestClient):
    admin_token = _login(client, "admin", "Admin123!")
    a_headers = {"Authorization": f"Bearer {admin_token}"}

    # Existing device locations are auto-synced into managed catalog
    locs = client.get("/api/locations", headers=a_headers).json()
    assert len(locs) >= 2
    assert any(loc["device_count"] > 0 for loc in locs)

    # Create a new location/group
    created = client.post(
        "/api/locations",
        headers=a_headers,
        json={"name": "Omurga / Core DC", "description": "Veri merkezi omurga switchleri"},
    )
    assert created.status_code == 201, created.text
    loc_id = created.json()["id"]
    assert created.json()["device_count"] == 0

    # Duplicate location name rejected (case-insensitive)
    dup = client.post(
        "/api/locations",
        headers=a_headers,
        json={"name": "omurga / core dc"},
    )
    assert dup.status_code == 400

    # Cannot delete a location that has devices assigned
    used_loc = next(loc for loc in locs if loc["device_count"] > 0)
    del_used = client.delete(f"/api/locations/{used_loc['id']}", headers=a_headers)
    assert del_used.status_code == 400

    # Can delete empty location cleanly
    del_ok = client.delete(f"/api/locations/{loc_id}", headers=a_headers)
    assert del_ok.status_code == 200


def test_refresh_all_devices_status(client: TestClient):
    admin_token = _login(client, "admin", "Admin123!")
    a_headers = {"Authorization": f"Bearer {admin_token}"}

    res = client.post("/api/devices/refresh-all", headers=a_headers)
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["total"] >= 4
    assert body["online"] >= 3
    assert body["offline"] >= 1
    assert body["online"] + body["offline"] == body["total"]


def test_admin_exempt_global_2fa_and_bulk_enable(client: TestClient):
    admin_token = _login(client, "admin", "Admin123!")
    a_headers = {"Authorization": f"Bearer {admin_token}"}

    # Enable Global 2FA with local admin exemption
    cfg = client.get("/api/settings", headers=a_headers).json()
    cfg["security"]["enforce_2fa_globally"] = True
    cfg["security"]["exempt_local_admin_from_2fa"] = True
    cfg["security"]["auto_enable_2fa_for_ad"] = True
    saved = client.put("/api/settings", headers=a_headers, json=cfg)
    assert saved.status_code == 200, saved.text

    # Local admin bypasses global 2FA
    adm_login = client.post(
        "/api/auth/login",
        json={"username": "admin", "password": "Admin123!", "auth_source": "local"},
    )
    assert adm_login.status_code == 200
    assert adm_login.json()["requires_2fa"] is False

    # Helpdesk is forced into Email 2FA by global policy
    h_login = client.post(
        "/api/auth/login",
        json={"username": "helpdesk", "password": "Helpdesk123!", "auth_source": "local"},
    )
    assert h_login.status_code == 200
    assert h_login.json()["requires_2fa"] is True
    assert h_login.json()["challenge_type"] == "email"

    # Users list accurately reports global_2fa_enforced and global_2fa_exempt
    users = client.get("/api/users", headers=a_headers).json()
    u_admin = next(u for u in users if u["username"] == "admin")
    u_help = next(u for u in users if u["username"] == "helpdesk")
    assert u_admin["global_2fa_exempt"] is True
    assert u_admin["global_2fa_enforced"] is False
    assert u_help["global_2fa_enforced"] is True
    assert u_help["effective_2fa"] is True

    # Disable global 2FA, test bulk-enable-2fa (skips local admin)
    cfg["security"]["enforce_2fa_globally"] = False
    client.put("/api/settings", headers=a_headers, json=cfg)
    bulk_res = client.post("/api/users/bulk-enable-2fa", headers=a_headers)
    assert bulk_res.status_code == 200
    users_after = client.get("/api/users", headers=a_headers).json()
    assert next(u for u in users_after if u["username"] == "admin")["two_factor_enabled"] is False
    assert next(u for u in users_after if u["username"] == "helpdesk")["two_factor_enabled"] is True

    # Restore helpdesk 2FA off for clean state
    client.put(f"/api/users/{u_help['id']}", headers=a_headers, json={"two_factor_enabled": False})


def test_radius_auth_access_challenge_2fa_and_zero_trust(client: TestClient):
    import hashlib
    import socket
    import struct
    import threading

    from app.core.radius_auth import (
        ATTR_FILTER_ID,
        ATTR_REPLY_MESSAGE,
        ATTR_STATE,
        ATTR_USER_PASSWORD,
        CODE_ACCESS_ACCEPT,
        CODE_ACCESS_CHALLENGE,
        CODE_ACCESS_REJECT,
        _pack_attr,
    )

    secret = b"CorpRadiusSecret2026"
    state_token = b"STATE_OTP_CHALLENGE_1"
    expected_otp = "654321"

    def _decode_pap(enc: bytes, req_auth: bytes) -> str:
        out = bytearray()
        prev = req_auth
        for off in range(0, len(enc), 16):
            blk = enc[off : off + 16]
            pad = hashlib.md5(secret + prev).digest()
            out.extend(bytes(a ^ b for a, b in zip(blk, pad)))
            prev = blk
        return out.rstrip(b"\x00").decode("utf-8", errors="ignore")

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    rad_port = sock.getsockname()[1]
    sock.settimeout(0.5)
    stop_evt = threading.Event()

    def _serve_radius():
        while not stop_evt.is_set():
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            _, pid, plen, req_auth = struct.unpack("!BBH16s", data[:20])
            attrs = data[20:plen]
            pos = 0
            pw_plain = ""
            has_state = False
            while pos + 2 <= len(attrs):
                at, al = struct.unpack("!BB", attrs[pos : pos + 2])
                av = attrs[pos + 2 : pos + al]
                pos += al
                if at == ATTR_USER_PASSWORD:
                    pw_plain = _decode_pap(av, req_auth)
                elif at == ATTR_STATE and av == state_token:
                    has_state = True

            if not has_state and pw_plain == "RadPass123!":
                resp_code = CODE_ACCESS_CHALLENGE
                resp_attrs = _pack_attr(ATTR_REPLY_MESSAGE, b"FortiToken OTP kodunu giriniz") + _pack_attr(
                    ATTR_STATE, state_token
                )
            elif has_state and pw_plain == expected_otp:
                resp_code = CODE_ACCESS_ACCEPT
                resp_attrs = _pack_attr(ATTR_REPLY_MESSAGE, b"Welcome") + _pack_attr(ATTR_FILTER_ID, b"SG_Helpdesk")
            else:
                resp_code = CODE_ACCESS_REJECT
                resp_attrs = _pack_attr(ATTR_REPLY_MESSAGE, b"Invalid credentials or OTP")

            rlen = 20 + len(resp_attrs)
            rauth = hashlib.md5(struct.pack("!BBH", resp_code, pid, rlen) + req_auth + resp_attrs + secret).digest()
            sock.sendto(struct.pack("!BBH16s", resp_code, pid, rlen, rauth) + resp_attrs, addr)

    t = threading.Thread(target=_serve_radius, daemon=True)
    t.start()

    try:
        admin_token = _login(client, "admin", "Admin123!")
        a_headers = {"Authorization": f"Bearer {admin_token}"}

        cfg = client.get("/api/settings", headers=a_headers).json()
        cfg["radius"]["enabled"] = True
        cfg["radius"]["server_host"] = "127.0.0.1"
        cfg["radius"]["server_port"] = rad_port
        cfg["radius"]["shared_secret"] = secret.decode()
        cfg["radius"]["group_role_mapping"] = {"SG_Helpdesk": "helpdesk"}
        cfg["security"]["default_login_method"] = "radius"
        assert client.put("/api/settings", headers=a_headers, json=cfg).status_code == 200

        # Public auth methods reflect RADIUS active & default
        methods = client.get("/api/auth/methods").json()
        assert methods["radius"] is True
        assert methods["default_method"] == "radius"

        # Step 1: RADIUS Login triggers Access-Challenge 2FA
        step1 = client.post(
            "/api/auth/login",
            json={"username": "rad_helpdesk", "password": "RadPass123!", "auth_source": "radius"},
        )
        assert step1.status_code == 200, step1.text
        s1 = step1.json()
        assert s1["requires_2fa"] is True
        assert s1["challenge_type"] == "radius"
        assert "FortiToken" in s1["message"]

        # Step 2: Wrong OTP rejected
        bad_otp = client.post(
            "/api/auth/verify-2fa",
            json={"challenge_token": s1["challenge_token"], "code": "000000"},
        )
        assert bad_otp.status_code == 401

        # Step 3: Correct OTP succeeds, provisions Helpdesk with Zero-Trust 0 devices!
        step2 = client.post(
            "/api/auth/verify-2fa",
            json={"challenge_token": s1["challenge_token"], "code": expected_otp},
        )
        assert step2.status_code == 200, step2.text
        s2 = step2.json()
        assert s2["access_token"]
        assert s2["user"]["auth_source"] == "radius"
        assert s2["user"]["role"] == "helpdesk"

        rad_headers = {"Authorization": f"Bearer {s2['access_token']}"}
        assert client.get("/api/devices", headers=rad_headers).json() == []

        # Live Settings RADIUS test endpoint (Challenge -> Accept)
        t1 = client.post(
            "/api/settings/test-radius",
            headers=a_headers,
            json={"radius": cfg["radius"], "test_username": "rad_helpdesk", "test_password": "RadPass123!"},
        ).json()
        assert t1["status"] == "challenge" and t1["challenge_state"]

        t2 = client.post(
            "/api/settings/test-radius",
            headers=a_headers,
            json={
                "radius": cfg["radius"],
                "test_username": "rad_helpdesk",
                "test_password": expected_otp,
                "challenge_state": t1["challenge_state"],
            },
        ).json()
        assert t2["status"] == "accept"
        assert "SG_Helpdesk" in t2["attributes"]
        assert t2["matched_role"] and "helpdesk" in t2["matched_role"]

        # Restore settings
        cfg["radius"]["enabled"] = False
        cfg["security"]["default_login_method"] = "local"
        client.put("/api/settings", headers=a_headers, json=cfg)
    finally:
        stop_evt.set()
        sock.close()


def test_topology_compliance_and_4eyes_approval(client: TestClient):
    admin_token = _login(client, "admin", "Admin123!")
    a_headers = {"Authorization": f"Bearer {admin_token}"}
    # Ensure neteng 2FA is off (previous test bulk-enabled 2FA on non-admin users)
    users = client.get("/api/users", headers=a_headers).json()
    neteng_u = next(u for u in users if u["username"] == "neteng")
    client.put(f"/api/users/{neteng_u['id']}", headers=a_headers, json={"two_factor_enabled": False})

    neteng_token = _login(client, "neteng", "NetEng123!")
    n_headers = {"Authorization": f"Bearer {neteng_token}"}

    # 1. Topology Map & Hardware Inventory
    topo = client.get("/api/topology/map", headers=a_headers)
    assert topo.status_code == 200, topo.text
    tdata = topo.json()
    assert len(tdata["nodes"]) >= 4
    assert len(tdata["edges"]) >= 2

    hw = client.get("/api/topology/hardware", headers=a_headers)
    assert hw.status_code == 200, hw.text
    hdata = hw.json()
    assert hdata["summary"]["total_devices"] >= 3
    assert hdata["summary"]["total_components"] >= 6

    csv_hw = client.get("/api/topology/hardware/export.csv", headers=a_headers)
    assert csv_hw.status_code == 200
    assert "Seri Numaras" in csv_hw.text

    # 2. Compliance Audit
    comp = client.get("/api/compliance/audit", headers=a_headers)
    assert comp.status_code == 200, comp.text
    cdata = comp.json()
    assert cdata["evaluated_devices"] >= 2
    assert len(cdata["rule_summary"]) >= 8

    # 3. 4-Eyes Change Approval
    online_dev = next(d for d in cdata["devices"] if d["status"] == "online")

    # 3a. Admin creates a request -> self-approval must be blocked (403)
    self_req = client.post(
        "/api/approvals",
        headers=a_headers,
        json={
            "title": "Self approval test",
            "change_type": "config_change",
            "risk_level": "medium",
            "device_ids": [online_dev["device_id"]],
            "commands": ["no ip http server"],
            "save_config": False,
        },
    )
    assert self_req.status_code == 201, self_req.text
    self_id = self_req.json()["id"]
    bad_approve = client.post(f"/api/approvals/{self_id}/approve", headers=a_headers, json={"comment": "self"})
    assert bad_approve.status_code == 403
    assert "4-Göz" in bad_approve.json()["detail"]

    # 3b. Network Engineer creates a compliance remediation request -> Admin approves & executes
    ne_req = client.post(
        "/api/approvals",
        headers=n_headers,
        json={
            "title": "Uyumluluk düzeltmesi (4-Göz)",
            "change_type": "compliance_remediation",
            "risk_level": "high",
            "device_ids": [online_dev["device_id"]],
            "commands": ["no ip http server", "spanning-tree portfast bpduguard default"],
            "save_config": True,
            "justification": "CHG-TEST-001",
        },
    )
    assert ne_req.status_code == 201, ne_req.text
    ne_id = ne_req.json()["id"]

    # Network Engineer cannot approve
    assert client.post(f"/api/approvals/{ne_id}/approve", headers=n_headers, json={}).status_code == 403

    # Super Admin approves -> executes cleanly
    ok_approve = client.post(
        f"/api/approvals/{ne_id}/approve",
        headers=a_headers,
        json={"comment": "4-Göz onaylandı."},
    )
    assert ok_approve.status_code == 200, ok_approve.text
    approved_body = ok_approve.json()
    assert approved_body["status"] == "executed"
    assert approved_body["execution_result"]["succeeded"] == 1


def test_ad_optional_starttls_and_turkish_char_message(client: TestClient, monkeypatch):
    import ldap3

    from app.core.ldap_auth import authenticate_ad_user
    from app.services.command_safety import TURKISH_CHAR_ERROR, UnsafeCommandError, assert_safe_line

    seen_modes: list[object] = []

    class FakeConn:
        entries = []

        def __init__(self, *a, **k):
            seen_modes.append(k.get("auto_bind"))

        def search(self, **kw):
            pass

        def unbind(self):
            pass

    monkeypatch.setattr(ldap3, "Connection", FakeConn)
    base_cfg = {"enabled": True, "server_url": "ldap://10.10.1.10:389", "base_dn": "DC=corp,DC=local", "domain": "corp.local"}
    authenticate_ad_user("testuser", "pw", {**base_cfg, "require_starttls": True})
    authenticate_ad_user("testuser", "pw", {**base_cfg, "require_starttls": False})
    assert seen_modes[0] == ldap3.AUTO_BIND_TLS_BEFORE_BIND
    assert seen_modes[1] is True

    with pytest.raises(UnsafeCommandError) as exc_info:
        assert_safe_line("description PC-MÜDÜR")
    assert str(exc_info.value) == TURKISH_CHAR_ERROR

    admin_token = _login(client, "admin", "Admin123!")
    a_headers = {"Authorization": f"Bearer {admin_token}"}
    devs = client.get("/api/devices", headers=a_headers).json()
    sw_id = next(d["id"] for d in devs if d["status"] == "online")
    bad_port = client.post(
        f"/api/devices/{sw_id}/ports/GigabitEthernet1/0/12/dry-run",
        headers=a_headers,
        json={"description": "PC-MÜDÜR"},
    )
    assert bad_port.status_code == 422
    assert TURKISH_CHAR_ERROR in bad_port.text










