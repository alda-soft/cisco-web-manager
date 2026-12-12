import os
import socket
import tempfile
import threading
import time
import uuid

if "DATABASE_URL" not in os.environ:
    _tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
    _tmp.close()
    os.environ["DATABASE_URL"] = f"sqlite:///{_tmp.name}"
os.environ.setdefault("ENVIRONMENT", "development")
os.environ.setdefault("SEED_DEMO_DATA", "true")

import paramiko  # noqa: E402
import pytest  # noqa: E402
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.store import InMemoryStateStore
from app.drivers import netmiko_driver
from app.drivers.base import DeviceCredentials, cap_output
from app.drivers.factory import get_driver_for_test
from app.drivers.mock_driver import MockCiscoDriver
from app.drivers.netmiko_driver import NetmikoCiscoDriver, parse_switchport_admin_modes
from app.services import host_key_service
from app.services.command_safety import UnsafeCommandError


def _creds(device_type="cisco_ios", host="127.0.0.1", port=22):
    return DeviceCredentials(host=host, port=port, device_type=device_type, username="u", password="p")


# ---- command safety at the driver boundary -------------------------------------------------


@pytest.mark.parametrize("bad", ["show version\x15", "show version\nreload", "show ?", "show ünicode"])
def test_mock_driver_rejects_unsafe_lines(bad):
    d = MockCiscoDriver(_creds(), hostname="SW1")
    with pytest.raises(UnsafeCommandError):
        d.run_cli_show(bad)
    with pytest.raises(UnsafeCommandError):
        d.execute_config_commands(["interface Gi1/0/1", bad])
    with pytest.raises(UnsafeCommandError):
        d.apply_port_commands("Gi1/0/1", [bad])


def test_mock_driver_accepts_banner_and_normal_lines():
    d = MockCiscoDriver(_creds(), hostname="SW1")
    assert d.run_cli_show("show version").success
    assert d.execute_config_commands(["banner motd ^C AUTHORISED USE ONLY ^C"]).success


def test_netmiko_driver_rejects_unsafe_before_connecting(monkeypatch):
    def boom(*a, **k):
        raise AssertionError("must not connect")

    monkeypatch.setattr(netmiko_driver, "_pinned_connection_class", boom)
    d = NetmikoCiscoDriver(_creds())
    for call in (
        lambda: d.run_cli_show("show run\x15"),
        lambda: d.execute_config_commands(["a\nb"]),
        lambda: d.apply_port_commands("Gi1", ["x?"]),
        lambda: d.create_vlan(10, "bad\nname"),
    ):
        with pytest.raises(UnsafeCommandError):
            call()


# ---- device type ---------------------------------------------------------------------------


def test_telnet_device_type_refused():
    with pytest.raises(ValueError):
        get_driver_for_test("netmiko", _creds("cisco_ios_telnet"))
    assert get_driver_for_test("netmiko", _creds("cisco_xe")) is not None
    res = NetmikoCiscoDriver(_creds("cisco_ios_telnet")).test_connection()
    assert not res.success and "device_type" in res.message


# ---- _ensure_enable ------------------------------------------------------------------------


def test_ensure_enable_is_bounded():
    class Conn:
        calls = 0

        def check_enable_mode(self):
            Conn.calls += 1
            raise RuntimeError("boom")

    with pytest.raises(RuntimeError):
        NetmikoCiscoDriver(_creds())._ensure_enable(Conn())
    assert Conn.calls == 2


def test_ensure_enable_retry_succeeds():
    class Conn:
        n = 0

        def check_enable_mode(self):
            Conn.n += 1
            if Conn.n == 1:
                raise RuntimeError("transient")
            return True

    NetmikoCiscoDriver(_creds())._ensure_enable(Conn())
    assert Conn.n == 2


def test_send_config_passes_error_pattern():
    seen = {}

    class Conn:
        def send_config_set(self, commands, **kw):
            seen.update(kw)
            return "ok"

    NetmikoCiscoDriver(_creds())._send_config(Conn(), ["vlan 10"])
    assert "Invalid" in seen["error_pattern"]


def test_cap_output():
    assert cap_output("abc") == "abc"
    big = "x" * (3 * 1024 * 1024)
    out = cap_output(big)
    assert len(out) < len(big) and "kesildi" in out


# ---- lock ownership / incr -----------------------------------------------------------------


def test_lock_release_after_expiry_does_not_remove_other_owner():
    store = InMemoryStateStore()
    results = {}

    def a():
        results["a_acq"] = store.acquire_lock("k", ttl_seconds=0)  # expires immediately

    t = threading.Thread(target=a)
    t.start()
    t.join()
    got_b = {}

    def b():
        got_b["acq"] = store.acquire_lock("k", ttl_seconds=60)
        ev_b_has.set()
        ev_a_released.wait(5)
        got_b["still_locked"] = not store.acquire_lock("k", ttl_seconds=60)
        store.release_lock("k")

    ev_b_has, ev_a_released = threading.Event(), threading.Event()
    tb = threading.Thread(target=b)
    tb.start()
    ev_b_has.wait(5)

    def a_release():
        store.release_lock("k")  # different thread than B -> no token -> no-op
        ev_a_released.set()

    # A's own release (thread of A has exited, so emulate with A's token on a fresh thread is impossible);
    # the invariant: a release by a non-owner must not remove B's lock.
    ta = threading.Thread(target=a_release)
    ta.start()
    ta.join()
    tb.join()
    assert results["a_acq"] and got_b["acq"] and got_b["still_locked"]
    assert store.acquire_lock("k")  # B released its own lock


def test_lock_same_thread_roundtrip_and_stale_release():
    store = InMemoryStateStore()
    assert store.acquire_lock("x")
    assert not store.acquire_lock("x")
    store.release_lock("x")
    assert store.acquire_lock("x")
    store.release_lock("x")
    # stale: this thread's lock expires, another thread takes it, our release must not free it
    assert store.acquire_lock("y", ttl_seconds=0)
    other = {}

    def take():
        other["ok"] = store.acquire_lock("y", ttl_seconds=60)

    th = threading.Thread(target=take)
    th.start()
    th.join()
    store.release_lock("y")
    assert other["ok"] and not store.acquire_lock("y")


def test_default_lock_ttl_is_120():
    import inspect

    assert inspect.signature(InMemoryStateStore.acquire_lock).parameters["ttl_seconds"].default == 120


def test_incr_atomic_under_threads():
    store = InMemoryStateStore()
    n_threads, per = 8, 250

    def work():
        for _ in range(per):
            store.incr("c", 60)

    ts = [threading.Thread(target=work) for _ in range(n_threads)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert store.incr("c", 60) == n_threads * per + 1


# ---- trunk parser --------------------------------------------------------------------------

SWITCHPORT_SAMPLE = """\
Name: Gi1/0/1
Switchport: Enabled
Administrative Mode: trunk
Operational Mode: down
Administrative Trunking Encapsulation: dot1q
Negotiation of Trunking: On

Name: Gi1/0/2
Switchport: Enabled
Administrative Mode: static access
Operational Mode: static access

Name: Gi1/0/3
Switchport: Enabled
Administrative Mode: dynamic auto
Operational Mode: trunk

Name: Gi1/0/4
Switchport: Disabled
"""


def test_parse_switchport_admin_modes():
    m = parse_switchport_admin_modes(SWITCHPORT_SAMPLE)
    assert m["Gi1/0/1"] == "trunk"
    assert m["Gi1/0/2"] == "static access"
    assert m["Gi1/0/3"] == "dynamic auto"
    assert "Gi1/0/4" not in m
    long = parse_switchport_admin_modes("Name: GigabitEthernet1/0/9\nAdministrative Mode: trunk\n")
    assert long["Gi1/0/9"] == "trunk" and long["GigabitEthernet1/0/9"] == "trunk"


def test_down_trunk_reported_as_trunk():
    class Conn:
        def send_command(self, cmd, **kw):
            if cmd == "show interfaces status":
                return [
                    {"port": "Gi1/0/1", "name": "uplink", "status": "notconnect", "vlan_id": "1",
                     "duplex": "auto", "speed": "auto", "type": "10/100/1000BaseTX"},
                    {"port": "Gi1/0/2", "name": "", "status": "connected", "vlan_id": "10",
                     "duplex": "a-full", "speed": "a-1000", "type": "10/100/1000BaseTX"},
                ]
            if cmd == "show interfaces switchport":
                return SWITCHPORT_SAMPLE
            return []

    ports = NetmikoCiscoDriver(_creds())._parse_ports_from_conn(Conn())
    by = {p.short_name: p for p in ports}
    assert by["Gi1/0/1"].mode == "trunk" and by["Gi1/0/1"].vlan == "trunk"
    assert by["Gi1/0/2"].mode == "access"


# ---- host key TOFU against loopback paramiko servers -------------------------------------------


class _FakeServer(paramiko.ServerInterface):
    def __init__(self, owner):
        self.owner = owner

    def check_auth_password(self, username, password):
        self.owner.auth_attempts.append(username)
        return paramiko.AUTH_FAILED

    def get_allowed_auths(self, username):
        return "password"


class FakeSSH:
    def __init__(self, port=0):
        self.key = paramiko.RSAKey.generate(2048)
        self.auth_attempts: list[str] = []
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", port))
        self.sock.listen(5)
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.running = True
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def _loop(self):
        while self.running:
            try:
                c, _ = self.sock.accept()
            except OSError:
                continue
            threading.Thread(target=self._handle, args=(c,), daemon=True).start()

    def _handle(self, c):
        try:
            t = paramiko.Transport(c)
            t.add_server_key(self.key)
            t.start_server(server=_FakeServer(self))
            time.sleep(1.5)
            t.close()
        except Exception:
            pass

    def stop(self):
        self.running = False
        self.thread.join(2)
        self.sock.close()


@pytest.fixture()
def hk_db(monkeypatch):
    from app.models.host_key import SshHostKey

    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
    SshHostKey.__table__.create(bind=engine)
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    monkeypatch.setattr(host_key_service, "_default_factory", lambda: factory())
    monkeypatch.delenv("SSH_HOST_KEY_POLICY", raising=False)
    return factory


def _pin_check(port, legacy_ssh=False):
    """Connect like the driver does (pinning policy on the authenticating transport); returns auth outcome."""
    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(host_key_service.PinningPolicy("127.0.0.1", port))
    kw = {"disabled_algorithms": {}} if legacy_ssh else {}
    try:
        c.connect("127.0.0.1", port=port, username="u", password="p", look_for_keys=False, allow_agent=False,
                  timeout=8, banner_timeout=8, auth_timeout=8, **kw)
    except paramiko.AuthenticationException:
        return "auth"  # key accepted, the (fake) server rejected the login
    finally:
        c.close()
    return "connected"


def test_host_key_tofu_then_change_refused_before_credentials(hk_db):
    s1 = FakeSSH()
    port = s1.port
    d = NetmikoCiscoDriver(_creds(port=port))
    try:
        assert _pin_check(port) == "auth"  # TOFU records
        assert _pin_check(port) == "auth"  # same key -> ok
        res = d.test_connection()  # key matches: proceeds to auth (which the fake rejects)
        assert not res.success and "değişmiş" not in res.message
        assert s1.auth_attempts  # credentials were sent to the pinned server
    finally:
        s1.stop()

    s2 = FakeSSH(port=port)  # different key, same host:port
    try:
        res = d.test_connection()
        assert not res.success
        assert "SSH host key değişmiş" in res.message
        time.sleep(0.3)
        assert s2.auth_attempts == []  # no credentials were ever sent
    finally:
        s2.stop()

    # legitimate replacement: forget, then the new key is learned
    assert host_key_service.forget_host_key("127.0.0.1", port)
    s3 = FakeSSH(port=port)
    try:
        assert _pin_check(port) == "auth"
        assert not host_key_service.forget_host_key("127.0.0.1", 1)
    finally:
        s3.stop()


def test_host_key_strict_and_off_policies(hk_db, monkeypatch):
    s = FakeSSH()
    try:
        monkeypatch.setenv("SSH_HOST_KEY_POLICY", "strict")
        with pytest.raises(host_key_service.HostKeyError):
            _pin_check(s.port)
        monkeypatch.setenv("SSH_HOST_KEY_POLICY", "off")
        assert _pin_check(s.port) == "auth"  # accepted, nothing recorded
        monkeypatch.setenv("SSH_HOST_KEY_POLICY", "strict")
        with pytest.raises(host_key_service.HostKeyError):
            _pin_check(s.port)
        monkeypatch.setenv("SSH_HOST_KEY_POLICY", "tofu")
        assert _pin_check(s.port, legacy_ssh=True) == "auth"
        monkeypatch.setenv("SSH_HOST_KEY_POLICY", "strict")
        assert _pin_check(s.port) == "auth"  # now known
    finally:
        s.stop()


class AlternatingSSH:
    """Man-in-the-middle stand-in: presents host key A on even connections and key B on odd ones."""

    def __init__(self, alternate=True):
        self.keys = [paramiko.RSAKey.generate(2048), paramiko.RSAKey.generate(2048)]
        self.alternate = alternate
        self.passwords: list[tuple[int, str]] = []  # (connection index, password) that reached auth
        self.conns = 0
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(10)
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.running = True
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def _loop(self):
        while self.running:
            try:
                c, _ = self.sock.accept()
            except OSError:
                continue
            idx = self.conns
            self.conns += 1
            threading.Thread(target=self._handle, args=(c, idx), daemon=True).start()

    def _handle(self, c, idx):
        outer = self

        class Srv(paramiko.ServerInterface):
            def check_auth_password(self, username, password):
                outer.passwords.append((idx, password))
                return paramiko.AUTH_FAILED

            def get_allowed_auths(self, username):
                return "password"

        try:
            t = paramiko.Transport(c)
            t.add_server_key(self.keys[idx % 2] if self.alternate else self.keys[0])
            t.start_server(server=Srv())
            time.sleep(1.5)
            t.close()
        except Exception:
            pass

    def stop(self):
        self.running = False
        self.thread.join(2)
        self.sock.close()


def test_host_key_pinned_on_the_authenticating_connection(hk_db):
    """A MITM showing different keys on successive connections never receives the password."""
    s = AlternatingSSH(alternate=True)
    d = NetmikoCiscoDriver(DeviceCredentials(host="127.0.0.1", port=s.port, device_type="cisco_ios",
                                             username="u", password="s3cret-pw"))
    try:
        r1 = d.test_connection()  # conn#0 key A: first contact, pinned, password sent (fake rejects)
        assert "değişmiş" not in r1.message
        r2 = d.test_connection()  # conn#1 key B: must be refused before authentication
        assert not r2.success and "SSH host key değişmiş" in r2.message
        r3 = d.test_connection()  # conn#2 key A again: accepted
        assert "değişmiş" not in r3.message
        time.sleep(0.3)
        assert [i for i, _ in s.passwords if i == 1] == []  # nothing reached the key-B connection
        assert {i for i, _ in s.passwords} == {0, 2}
    finally:
        s.stop()


def test_host_key_stable_server_authenticates_every_time(hk_db):
    s = AlternatingSSH(alternate=False)
    try:
        for _ in range(3):
            assert _pin_check(s.port) == "auth"
        assert len(s.passwords) == 3
    finally:
        s.stop()


def test_host_key_first_contact_is_race_safe(tmp_path, monkeypatch):
    """Parallel first contacts (file-backed SQLite, real unique constraint): no IntegrityError escapes."""
    from app.models.host_key import SshHostKey

    engine = create_engine(f"sqlite:///{tmp_path / 'hk.db'}", connect_args={"check_same_thread": False, "timeout": 30})
    SshHostKey.__table__.create(bind=engine)
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    monkeypatch.delenv("SSH_HOST_KEY_POLICY", raising=False)
    key = paramiko.RSAKey.generate(2048)
    barrier = threading.Barrier(6)
    errors: list[str] = []

    def worker():
        try:
            barrier.wait(10)
            host_key_service.check_server_key("10.9.9.9", 22, key, session_factory=factory)
        except Exception as exc:
            errors.append(repr(exc))

    threads = [threading.Thread(target=worker) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    assert errors == []
    assert factory().query(SshHostKey).count() == 1


def test_host_key_integrity_error_with_different_key_is_mismatch(hk_db, monkeypatch):
    """Loser of the first-contact race presenting a different key than the stored one is refused."""
    from sqlalchemy.exc import IntegrityError
    from app.models.host_key import SshHostKey

    key_a, key_b = paramiko.RSAKey.generate(2048), paramiko.RSAKey.generate(2048)
    db = hk_db()
    db.add(SshHostKey(host="127.0.0.1", port=2222, key_type=key_a.get_name(),
                      fingerprint_sha256=host_key_service.fingerprint_sha256(key_a)))
    db.commit()
    db.close()

    class RacySession:
        """First lookup sees no row (the other writer is not committed yet), then the insert collides."""

        def __init__(self, real):
            self.real, self.first = real, True

        def query(self, *a):
            if self.first:
                self.first = False

                class Empty:
                    def filter(self, *x):
                        return self

                    def first(self):
                        return None

                return Empty()
            return self.real.query(*a)

        def add(self, obj):
            self._obj = obj

        def commit(self):
            raise IntegrityError("insert", {}, Exception("UNIQUE"))

        def rollback(self):
            self.real.rollback()

        def get_bind(self):
            return self.real.get_bind()

        def close(self):
            self.real.close()

    with pytest.raises(host_key_service.HostKeyError):
        host_key_service.check_server_key("127.0.0.1", 2222, key_b, session_factory=lambda: RacySession(hk_db()))
    host_key_service.check_server_key("127.0.0.1", 2222, key_a, session_factory=lambda: RacySession(hk_db()))


# ---- API: custom-credential guard, shared host-key pins, health, HostKeyError mapping ------------


@pytest.fixture(scope="module")
def api():
    from fastapi.testclient import TestClient
    from app.main import app

    with TestClient(app) as c:
        yield c


def _api_login(api, username, password):
    res = api.post("/api/auth/login", json={"username": username, "password": password, "auth_source": "local"})
    assert res.status_code == 200, res.text
    body = res.json()
    if body.get("requires_2fa"):
        res = api.post("/api/auth/verify-2fa", json={"challenge_token": body["challenge_token"], "code": body["dev_otp_hint"]})
        assert res.status_code == 200, res.text
        body = res.json()
    return {"Authorization": f"Bearer {body['access_token']}"}


def _new_device(api, headers, ip, **extra):
    body = {"hostname": f"hk-{uuid.uuid4().hex[:8]}", "ip_address": ip, "driver_mode": "mock", **extra}
    res = api.post("/api/devices", headers=headers, json=body)
    assert res.status_code == 201, res.text
    return res.json()


def test_custom_credential_device_endpoint_change_needs_credential_rights(api):
    admin = _api_login(api, "admin", "Admin123!")
    neteng = _api_login(api, "neteng", "NetEng123!")
    creds = {"custom_username": "svc", "custom_password": "Old-Pw-1", "custom_enable_secret": "Old-En-1"}
    dev = _new_device(api, admin, "10.88.0.1", **creds)
    url = f"/api/devices/{dev['id']}"

    for change in ({"ip_address": "10.88.0.99"}, {"ssh_port": 2222}, {"legacy_ssh": True},
                   {"device_type": "cisco_xe"}, {"driver_mode": "netmiko"}):
        assert api.put(url, headers=neteng, json=change).status_code == 403, change
    # new password alone is not enough while an old enable secret would still be replayed
    assert api.put(url, headers=neteng, json={"ip_address": "10.88.0.99", "custom_password": "New-Pw-1"}).status_code == 403
    assert api.put(url, headers=neteng, json={"location": dev["location"]}).status_code == 200  # harmless edit
    res = api.put(url, headers=neteng, json={"ip_address": "10.88.0.99", "custom_password": "New-Pw-1",
                                             "custom_enable_secret": "New-En-1"})
    assert res.status_code == 200, res.text
    assert api.put(url, headers=admin, json={"ssh_port": 2200}).status_code == 200  # credential managers unaffected

    only_pw = _new_device(api, admin, "10.88.0.2", custom_username="svc", custom_password="Old-Pw-2")
    url2 = f"/api/devices/{only_pw['id']}"
    assert api.put(url2, headers=neteng, json={"ip_address": "10.88.0.98"}).status_code == 403
    assert api.put(url2, headers=neteng, json={"ip_address": "10.88.0.98", "custom_password": "New-Pw-2"}).status_code == 200


def test_device_without_stored_secrets_can_be_repointed(api):
    admin = _api_login(api, "admin", "Admin123!")
    neteng = _api_login(api, "neteng", "NetEng123!")
    dev = _new_device(api, admin, "10.88.1.1")
    assert api.put(f"/api/devices/{dev['id']}", headers=neteng, json={"ip_address": "10.88.1.2"}).status_code == 200


def _pin(host, port):
    from app.database import SessionLocal
    from app.models.host_key import SshHostKey

    db = SessionLocal()
    try:
        host_key_service._ensure_table(db)
        db.add(SshHostKey(host=host, port=port, key_type="ssh-rsa", fingerprint_sha256="SHA256:test"))
        db.commit()
    finally:
        db.close()


def _pinned(host, port):
    from app.database import SessionLocal
    from app.models.host_key import SshHostKey

    db = SessionLocal()
    try:
        host_key_service._ensure_table(db)
        return db.query(SshHostKey).filter(SshHostKey.host == host, SshHostKey.port == port).count() == 1
    finally:
        db.close()


def test_delete_dummy_device_does_not_erase_real_devices_pin(api):
    admin = _api_login(api, "admin", "Admin123!")
    neteng = _api_login(api, "neteng", "NetEng123!")
    real = _new_device(api, admin, "10.88.2.1")
    _pin("10.88.2.1", 22)
    dummy = _new_device(api, neteng, "10.88.2.1")
    assert api.delete(f"/api/devices/{dummy['id']}", headers=neteng).status_code == 200
    assert _pinned("10.88.2.1", 22)  # real device still owns the address
    assert api.delete(f"/api/devices/{real['id']}", headers=admin).status_code == 200
    assert not _pinned("10.88.2.1", 22)  # last device gone: pin forgotten


def test_repointing_forgets_old_pin_only_when_unshared(api):
    admin = _api_login(api, "admin", "Admin123!")
    a = _new_device(api, admin, "10.88.3.1")
    b = _new_device(api, admin, "10.88.3.1")
    _pin("10.88.3.1", 22)
    assert api.put(f"/api/devices/{a['id']}", headers=admin, json={"ip_address": "10.88.3.2"}).status_code == 200
    assert _pinned("10.88.3.1", 22)  # b still uses it
    assert api.put(f"/api/devices/{b['id']}", headers=admin, json={"ip_address": "10.88.3.3"}).status_code == 200
    assert not _pinned("10.88.3.1", 22)


def test_health_503_when_redis_unreachable(api, monkeypatch):
    from app import main as main_mod

    class _Client:
        def __init__(self, fail):
            self.fail = fail

        def ping(self):
            if self.fail:
                raise ConnectionError("redis down")
            return True

    class _Store:
        def __init__(self, fail):
            self._client = _Client(fail)

    monkeypatch.setattr(main_mod, "get_state_store", lambda: _Store(True))
    res = api.get("/api/health")
    assert res.status_code == 503
    monkeypatch.setattr(main_mod, "get_state_store", lambda: _Store(False))
    assert api.get("/api/health").status_code == 200
    monkeypatch.setattr(main_mod, "get_state_store", lambda: InMemoryStateStore())
    assert api.get("/api/health").status_code == 200


def test_host_key_error_maps_to_502_without_key_material(api):
    from app.main import app

    async def boom():
        raise host_key_service.HostKeyError("SSH host key değişti SHA256:SECRETFINGERPRINT")

    app.add_api_route("/api/_t_hostkey", boom)
    try:
        res = api.get("/api/_t_hostkey")
    finally:
        app.router.routes.pop()
    assert res.status_code == 502
    assert "SECRETFINGERPRINT" not in res.text and "host key" in res.json()["detail"]
