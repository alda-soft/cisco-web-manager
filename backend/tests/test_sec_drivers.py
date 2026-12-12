import socket
import threading
import time

import paramiko
import pytest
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

    monkeypatch.setattr(netmiko_driver, "ConnectHandler", boom)
    monkeypatch.setattr(netmiko_driver, "verify_host_key", boom)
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


def test_host_key_tofu_then_change_refused_before_credentials(hk_db):
    s1 = FakeSSH()
    port = s1.port
    d = NetmikoCiscoDriver(_creds(port=port))
    try:
        host_key_service.verify_host_key("127.0.0.1", port)  # TOFU records
        host_key_service.verify_host_key("127.0.0.1", port)  # same key -> ok
        res = d.test_connection()  # key matches: proceeds to auth (which the fake rejects)
        assert not res.success and "değişti" not in res.message
        assert s1.auth_attempts  # credentials were sent to the pinned server
    finally:
        s1.stop()

    s2 = FakeSSH(port=port)  # different key, same host:port
    try:
        res = d.test_connection()
        assert not res.success
        assert "SSH host key değişti" in res.message
        time.sleep(0.3)
        assert s2.auth_attempts == []  # no credentials were ever sent
    finally:
        s2.stop()

    # legitimate replacement: forget, then the new key is learned
    assert host_key_service.forget_host_key("127.0.0.1", port)
    s3 = FakeSSH(port=port)
    try:
        host_key_service.verify_host_key("127.0.0.1", port)
        assert not host_key_service.forget_host_key("127.0.0.1", 1)
    finally:
        s3.stop()


def test_host_key_strict_and_off_policies(hk_db, monkeypatch):
    s = FakeSSH()
    try:
        monkeypatch.setenv("SSH_HOST_KEY_POLICY", "strict")
        with pytest.raises(host_key_service.HostKeyError):
            host_key_service.verify_host_key("127.0.0.1", s.port)
        monkeypatch.setenv("SSH_HOST_KEY_POLICY", "off")
        host_key_service.verify_host_key("127.0.0.1", s.port)  # no connect, no record
        monkeypatch.setenv("SSH_HOST_KEY_POLICY", "tofu")
        host_key_service.verify_host_key("127.0.0.1", s.port, legacy_ssh=True)
        monkeypatch.setenv("SSH_HOST_KEY_POLICY", "strict")
        host_key_service.verify_host_key("127.0.0.1", s.port)  # now known
    finally:
        s.stop()
