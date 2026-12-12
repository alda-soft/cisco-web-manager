import ipaddress
import re
import time
from typing import Any

from app.services.host_key_service import HostKeyError, PinningPolicy

# Çağırana fingerprint dönmez; ayrıntı yalnızca sunucu tarafında kalır.
HOST_KEY_ERROR_TEXT = "SSH host key değişmiş veya bilinmiyor; bağlantı reddedildi. Cihaz bilerek değiştirildiyse yetkili bir kullanıcı SSH host key'i sıfırlamalıdır."

from app.drivers.base import (
    AclRuleEntry,
    ArpEntry,
    BaseCiscoDriver,
    cap_output,
    BgpNeighborEntry,
    BgpSummaryData,
    CommandExecResult,
    ConnectionTestResult,
    DeviceCapabilities,
    DeviceCredentials,
    DeviceHealthData,
    HardwareComponent,
    HardwareInventoryData,
    MacEntry,
    NeighborEntry,
    OspfNetworkEntry,
    PortData,
    PrefixListEntry,
    RouteEntry,
    RouteMapEntry,
    StackMemberInfo,
    VlanData,
    normalize_mac,
)


def _shorten_port_name(name: str) -> str:
    replacements = [
        ("TenGigabitEthernet", "Te"),
        ("TwentyFiveGigE", "Twe"),
        ("GigabitEthernet", "Gi"),
        ("FastEthernet", "Fa"),
        ("Ethernet", "Eth"),
    ]
    for full, short in replacements:
        if name.startswith(full):
            return short + name[len(full) :]
    return name


def parse_switchport_admin_modes(output: str) -> dict[str, str]:
    """Parse `show interfaces switchport` into {port name: administrative mode (lowercase)}.

    Ports without an "Administrative Mode" line (e.g. routed, "Switchport: Disabled") are omitted.
    Keys are stored under both the raw and the shortened interface name.
    """
    modes: dict[str, str] = {}
    current = ""
    for line in output.splitlines():
        m = re.match(r"^\s*Name:\s*(\S+)", line)
        if m:
            current = m.group(1)
            continue
        m = re.match(r"^\s*Administrative Mode:\s*(.+?)\s*$", line, re.IGNORECASE)
        if m and current:
            mode = m.group(1).lower()
            modes[current] = mode
            modes[_shorten_port_name(current)] = mode
    return modes


ALLOWED_DEVICE_TYPES = ("cisco_ios", "cisco_xe", "cisco_nxos")
CONFIG_ERROR_PATTERN = r"% ?(Invalid|Incomplete|Ambiguous)"


def validate_device_type(device_type: str) -> str:
    """Only SSH device types are allowed; netmiko's *_telnet variants would send credentials in clear text."""
    if device_type not in ALLOWED_DEVICE_TYPES:
        raise ValueError(
            f"Desteklenmeyen device_type '{device_type}'. İzin verilenler: {', '.join(ALLOWED_DEVICE_TYPES)}"
        )
    return device_type


class _CappedConnection:
    """Thin proxy over a netmiko connection that caps oversized command output."""

    def __init__(self, conn: Any) -> None:
        self._conn = conn

    def __getattr__(self, name: str) -> Any:
        return getattr(self._conn, name)

    def __enter__(self) -> "_CappedConnection":
        return self

    def __exit__(self, *exc: Any) -> Any:
        return self._conn.__exit__(*exc)

    def send_command(self, *args: Any, **kwargs: Any) -> Any:
        out = self._conn.send_command(*args, **kwargs)
        return cap_output(out) if isinstance(out, str) else out

    def send_config_set(self, *args: Any, **kwargs: Any) -> Any:
        out = self._conn.send_config_set(*args, **kwargs)
        return cap_output(out) if isinstance(out, str) else out


_PINNED_CLASSES: dict[type, type] = {}


def _pinned_connection_class(device_type: str) -> type:
    """Netmiko connection class whose paramiko client checks the pinned host key before authentication."""
    from netmiko.ssh_dispatcher import ssh_dispatcher

    base = ssh_dispatcher(device_type)
    cls = _PINNED_CLASSES.get(base)
    if cls is None:

        class _Pinned(base):  # type: ignore[valid-type, misc]
            def __init__(self, *args: Any, pin_policy: Any = None, **kwargs: Any) -> None:
                self._pin_policy = pin_policy  # must exist before netmiko connects inside __init__
                super().__init__(*args, **kwargs)

            def _build_ssh_client(self) -> Any:
                client = super()._build_ssh_client()  # empty host-key store (no system/alt keys loaded)
                client.set_missing_host_key_policy(self._pin_policy)
                return client

        cls = _PINNED_CLASSES[base] = _Pinned
    return cls


class NetmikoCiscoDriver(BaseCiscoDriver):
    """Production Cisco IOS / IOS-XE / NX-OS driver using Netmiko + TextFSM (with regex fallbacks)."""

    def __init__(self, creds: DeviceCredentials) -> None:
        self.creds = creds

    def _conn_params(self) -> dict[str, Any]:
        params: dict[str, Any] = {
            "device_type": self.creds.device_type,
            "host": self.creds.host,
            "port": self.creds.port,
            "username": self.creds.username,
            "password": self.creds.password,
            "secret": self.creds.enable_secret or self.creds.password,
            "conn_timeout": 12,
            "auth_timeout": 12,
            "banner_timeout": 12,
            "use_keys": False,
            "allow_agent": False,
        }
        if self.creds.legacy_ssh:
            params["disabled_algorithms"] = {}
        return params

    def _connect(self) -> _CappedConnection:
        """Validate device type, then connect; the SSH host key is pinned on this very transport."""
        validate_device_type(self.creds.device_type)
        cls = _pinned_connection_class(self.creds.device_type)
        return _CappedConnection(cls(**self._conn_params(), pin_policy=PinningPolicy(self.creds.host, self.creds.port)))

    def _send_config(self, conn: Any, commands: list[str]) -> Any:
        self._check_lines(commands)
        return conn.send_config_set(commands, error_pattern=CONFIG_ERROR_PATTERN)

    def _ensure_enable(self, conn: Any) -> None:
        last_exc: Exception | None = None
        for _ in range(2):  # one attempt + at most one retry
            try:
                if not conn.check_enable_mode():
                    conn.enable()
                return
            except Exception as exc:
                last_exc = exc
        assert last_exc is not None
        raise last_exc

    def test_connection(self) -> ConnectionTestResult:
        start = time.perf_counter()
        try:
            with self._connect() as conn:
                self._ensure_enable(conn)
                prompt = conn.find_prompt().rstrip("#>")
                version_out = conn.send_command("show version", use_textfsm=True)
                model = None
                ios_version = None
                if isinstance(version_out, list) and version_out:
                    info = version_out[0]
                    hw = info.get("hardware")
                    model = hw[0] if isinstance(hw, list) and hw else (str(hw) if hw else None)
                    ios_version = info.get("version") or info.get("os")
                return ConnectionTestResult(
                    success=True,
                    message="SSH bağlantısı başarıyla doğrulandı.",
                    hostname=prompt,
                    model=model,
                    ios_version=ios_version,
                    latency_ms=int((time.perf_counter() - start) * 1000),
                )
        except Exception as exc:
            return ConnectionTestResult(
                success=False,
                message=f"SSH bağlantı hatası: {HOST_KEY_ERROR_TEXT if isinstance(exc, HostKeyError) else exc}",
                latency_ms=int((time.perf_counter() - start) * 1000),
            )

    def _parse_ports_from_conn(self, conn: Any) -> list[PortData]:
        status_data = conn.send_command("show interfaces status", use_textfsm=True)
        poe_map: dict[str, tuple[str, float]] = {}
        try:
            poe_data = conn.send_command("show power inline", use_textfsm=True)
            if isinstance(poe_data, list):
                for row in poe_data:
                    iface = row.get("interface", "")
                    oper = str(row.get("operational_status") or row.get("oper") or "off").lower()
                    try:
                        watts = float(row.get("power") or 0.0)
                    except ValueError:
                        watts = 0.0
                    poe_map[iface] = ("on" if oper == "on" else "off", watts)
        except Exception:
            pass

        admin_modes: dict[str, str] = {}
        try:
            admin_modes = parse_switchport_admin_modes(str(conn.send_command("show interfaces switchport")))
        except Exception:
            pass

        mac_by_port: dict[str, list[str]] = {}
        try:
            mac_data = conn.send_command("show mac address-table", use_textfsm=True)
            if isinstance(mac_data, list):
                for row in mac_data:
                    mac = row.get("destination_address") or row.get("mac") or ""
                    p_val = row.get("destination_port") or row.get("ports") or ""
                    if isinstance(p_val, list):
                        p_val = p_val[0] if p_val else ""
                    p_str = str(p_val).strip()
                    if mac and p_str and p_str.upper() != "CPU":
                        nmac = normalize_mac(str(mac))
                        short_p = _shorten_port_name(p_str)
                        bucket = mac_by_port.setdefault(short_p, [])
                        if nmac not in bucket:
                            bucket.append(nmac)
        except Exception:
            pass

        ports: list[PortData] = []
        if isinstance(status_data, list):
            for row in status_data:
                raw_name = row.get("port") or row.get("interface") or ""
                if not raw_name:
                    continue
                short_name = _shorten_port_name(raw_name)
                vlan = str(row.get("vlan_id") or row.get("vlan") or "1")
                status = (row.get("status") or "notconnect").lower()
                mode = "trunk" if vlan.lower() == "trunk" else ("routed" if vlan.lower() == "routed" else "access")
                # Administrative mode keeps a down/disabled trunk reported as trunk (operational Vlan column
                # only says "trunk" while the link is up). Falls back to the column when unavailable.
                if admin_modes.get(raw_name, admin_modes.get(short_name)) == "trunk":
                    mode = "trunk"
                    vlan = "trunk"
                admin_status = "down" if status == "disabled" else "up"
                type_str = str(row.get("type", "")).lower()

                if short_name in ("Fa0", "Gi0/0", "Mgmt0") or short_name.lower().startswith("mgmt"):
                    media = "mgmt"
                elif short_name.startswith(("Po", "Vl", "Ap", "Lo", "Tu")):
                    media = "logical"
                else:
                    port_num_m = re.search(r"/(\d+)$", short_name)
                    port_num = int(port_num_m.group(1)) if port_num_m else 0
                    is_empty_sfp = "not present" in type_str or "sfp" in type_str
                    if (
                        is_empty_sfp
                        or "10gbase" in type_str
                        or ("1000base" in type_str and "tx" not in type_str)
                        or short_name.startswith(("Te", "Twe", "Hu", "Fo"))
                        or re.match(r"^Gi\d+/1/\d+$", short_name)
                        or port_num >= 49
                    ):
                        media = "sfp"
                    else:
                        media = "rj45"

                poe_entry = poe_map.get(short_name) or poe_map.get(raw_name)
                poe_supported = poe_entry is not None
                poe_status = poe_entry[0] if poe_entry else "n/a"
                poe_watts = poe_entry[1] if poe_entry else 0.0
                port_macs = mac_by_port.get(short_name) or mac_by_port.get(raw_name) or []

                ports.append(
                    PortData(
                        name=raw_name,
                        short_name=short_name,
                        description=str(row.get("name") or "").strip(),
                        status=status,
                        admin_status=admin_status,
                        vlan=vlan,
                        mode=mode,
                        duplex=str(row.get("duplex") or "auto"),
                        speed=str(row.get("speed") or "auto"),
                        media_type=media,
                        poe_supported=poe_supported,
                        poe_status=poe_status,
                        poe_watts=poe_watts,
                        connected_macs=port_macs[:10],
                    )
                )
        return ports

    def _parse_vlans_from_conn(self, conn: Any) -> list[VlanData]:
        vlan_data = conn.send_command("show vlan brief", use_textfsm=True)
        vlans: list[VlanData] = []
        if isinstance(vlan_data, list):
            for row in vlan_data:
                try:
                    vid = int(row.get("vlan_id") or 0)
                except ValueError:
                    continue
                if vid > 0:
                    vlans.append(
                        VlanData(
                            vlan_id=vid,
                            name=str(row.get("vlan_name") or row.get("name") or f"VLAN{vid}"),
                            status=str(row.get("status") or "active"),
                        )
                    )
        elif isinstance(vlan_data, str):
            for line in vlan_data.splitlines():
                m = re.match(r"^(\d+)\s+(\S+)\s+(\S+)", line.strip())
                if m:
                    vlans.append(VlanData(int(m.group(1)), m.group(2), m.group(3)))
        return vlans

    def get_ports(self) -> list[PortData]:
        with self._connect() as conn:
            self._ensure_enable(conn)
            return self._parse_ports_from_conn(conn)

    def get_vlans(self) -> list[VlanData]:
        with self._connect() as conn:
            self._ensure_enable(conn)
            return self._parse_vlans_from_conn(conn)

    def get_ports_and_vlans(self) -> tuple[list[PortData], list[VlanData]]:
        """Read ports, PoE, MACs, and VLANs in ONE single SSH connection."""
        with self._connect() as conn:
            self._ensure_enable(conn)
            ports = self._parse_ports_from_conn(conn)
            vlans = self._parse_vlans_from_conn(conn)
            return ports, vlans

    def get_mac_table(self) -> list[MacEntry]:
        entries: list[MacEntry] = []
        with self._connect() as conn:
            self._ensure_enable(conn)
            data = conn.send_command("show mac address-table", use_textfsm=True)
            if isinstance(data, list):
                for row in data:
                    mac = row.get("destination_address") or row.get("mac") or ""
                    port_val = row.get("destination_port") or row.get("ports") or ""
                    if isinstance(port_val, list):
                        port_val = port_val[0] if port_val else ""
                    if mac and port_val and str(port_val).upper() != "CPU":
                        entries.append(
                            MacEntry(
                                mac_address=normalize_mac(str(mac)),
                                vlan=str(row.get("vlan_id") or row.get("vlan") or "1"),
                                port_name=str(port_val),
                                entry_type=str(row.get("type") or "DYNAMIC"),
                            )
                        )
        return entries

    def get_arp_table(self) -> list[ArpEntry]:
        entries: list[ArpEntry] = []
        with self._connect() as conn:
            self._ensure_enable(conn)
            data = conn.send_command("show ip arp", use_textfsm=True)
            if isinstance(data, list):
                for row in data:
                    ip = row.get("ip_address") or row.get("address") or ""
                    mac = row.get("mac_address") or row.get("mac") or ""
                    if ip and mac and "incomplete" not in str(mac).lower():
                        entries.append(
                            ArpEntry(
                                ip_address=str(ip),
                                mac_address=normalize_mac(str(mac)),
                                interface=str(row.get("interface") or ""),
                            )
                        )
        return entries

    def get_running_config(self) -> str:
        with self._connect() as conn:
            self._ensure_enable(conn)
            return str(conn.send_command("show running-config"))

    def apply_port_commands(
        self,
        port_name: str,
        commands: list[str],
        *,
        description: str | None = None,
        vlan_id: int | None = None,
        admin_state: str | None = None,
    ) -> CommandExecResult:
        self._check_lines(commands)
        start = time.perf_counter()
        try:
            with self._connect() as conn:
                self._ensure_enable(conn)
                output = self._send_config(conn, commands)
            return CommandExecResult(
                success=True,
                commands=commands,
                output=str(output),
                duration_ms=int((time.perf_counter() - start) * 1000),
            )
        except Exception as exc:
            return CommandExecResult(
                success=False,
                commands=commands,
                output=f"Komut yürütme hatası: {exc}",
                duration_ms=int((time.perf_counter() - start) * 1000),
            )

    def create_vlan(self, vlan_id: int, name: str) -> CommandExecResult:
        commands = [f"vlan {vlan_id}", f"name {name}", "exit"]
        self._check_lines(commands)
        start = time.perf_counter()
        try:
            with self._connect() as conn:
                self._ensure_enable(conn)
                output = self._send_config(conn, commands)
            return CommandExecResult(True, commands, str(output), int((time.perf_counter() - start) * 1000))
        except Exception as exc:
            return CommandExecResult(False, commands, f"VLAN oluşturma hatası: {exc}", int((time.perf_counter() - start) * 1000))

    def delete_vlan(self, vlan_id: int) -> CommandExecResult:
        commands = [f"no vlan {vlan_id}"]
        self._check_lines(commands)
        start = time.perf_counter()
        try:
            with self._connect() as conn:
                self._ensure_enable(conn)
                output = self._send_config(conn, commands)
            return CommandExecResult(True, commands, str(output), int((time.perf_counter() - start) * 1000))
        except Exception as exc:
            return CommandExecResult(False, commands, f"VLAN silme hatası: {exc}", int((time.perf_counter() - start) * 1000))

    def reset_poe(self, port_name: str) -> CommandExecResult:
        commands = [f"interface {port_name}", "power inline never", "power inline auto"]
        self._check_lines(commands)
        start = time.perf_counter()
        try:
            with self._connect() as conn:
                self._ensure_enable(conn)
                out1 = self._send_config(conn, [f"interface {port_name}", "power inline never"])
                time.sleep(2)
                out2 = self._send_config(conn, [f"interface {port_name}", "power inline auto"])
            return CommandExecResult(
                success=True,
                commands=commands,
                output=f"{out1}\n{out2}",
                duration_ms=int((time.perf_counter() - start) * 1000),
            )
        except Exception as exc:
            return CommandExecResult(
                success=False,
                commands=commands,
                output=f"PoE reset hatası: {exc}",
                duration_ms=int((time.perf_counter() - start) * 1000),
            )

    def save_config(self) -> CommandExecResult:
        start = time.perf_counter()
        try:
            with self._connect() as conn:
                self._ensure_enable(conn)
                output = conn.save_config()
            return CommandExecResult(
                success=True,
                commands=["write memory"],
                output=str(output),
                duration_ms=int((time.perf_counter() - start) * 1000),
            )
        except Exception as exc:
            return CommandExecResult(
                success=False,
                commands=["write memory"],
                output=f"Config kaydetme hatası: {exc}",
                duration_ms=int((time.perf_counter() - start) * 1000),
            )

    def execute_config_commands(self, commands: list[str]) -> CommandExecResult:
        self._check_lines(commands)
        start = time.perf_counter()
        try:
            with self._connect() as conn:
                self._ensure_enable(conn)
                output = self._send_config(conn, commands)
            return CommandExecResult(
                success=True,
                commands=commands,
                output=str(output),
                duration_ms=int((time.perf_counter() - start) * 1000),
            )
        except Exception as exc:
            return CommandExecResult(
                success=False,
                commands=commands,
                output=f"Toplu komut hatası: {exc}",
                duration_ms=int((time.perf_counter() - start) * 1000),
            )

    def get_health(self) -> DeviceHealthData:
        cpu = 0
        mem = 0
        temp = 0
        uptime = "Bilinmiyor"
        up_count = 0
        total_count = 0
        poe_used = 0.0
        with self._connect() as conn:
            self._ensure_enable(conn)
            cpu_out = str(conn.send_command("show processes cpu | include CPU utilization"))
            m_cpu = re.search(r"five minutes:\s*(\d+)%", cpu_out, re.IGNORECASE)
            if not m_cpu:
                m_cpu = re.search(r"five seconds:\s*(\d+)%", cpu_out, re.IGNORECASE)
            if m_cpu:
                cpu = int(m_cpu.group(1))

            # IOS-XE (Catalyst 9200/9300) format first, then classic IOS (Catalyst 2960X)
            mem_out = str(conn.send_command("show processes memory sorted | include Processor Pool"))
            m_xe = re.search(r"Total:\s*(\d+)\s+Used:\s*(\d+)", mem_out, re.IGNORECASE)
            if m_xe:
                total_m, used_m = int(m_xe.group(1)), int(m_xe.group(2))
                if total_m > 0:
                    mem = min(100, int((used_m / total_m) * 100))
            else:
                mem_ios = str(conn.send_command("show memory statistics | include Processor"))
                m_mem = re.search(r"Processor\s+\S+\s+(\d+)\s+(\d+)", mem_ios)
                if m_mem:
                    total_m, used_m = int(m_mem.group(1)), int(m_mem.group(2))
                    if total_m > 0:
                        mem = min(100, int((used_m / total_m) * 100))

            try:
                temp_out = str(conn.send_command("show environment temperature | include Value|Inlet|Hotspot"))
                m_temp = re.search(r"(\d+)\s*(?:C|Celsius)", temp_out, re.IGNORECASE)
                if m_temp:
                    temp = int(m_temp.group(1))
            except Exception:
                pass

            ver_out = str(conn.send_command("show version | include uptime"))
            m_up = re.search(r"uptime is\s+(.+)", ver_out, re.IGNORECASE)
            if m_up:
                uptime = m_up.group(1).strip()

            st_data = conn.send_command("show interfaces status", use_textfsm=True)
            if isinstance(st_data, list):
                total_count = len(st_data)
                up_count = sum(1 for r in st_data if str(r.get("status", "")).lower() == "connected")

            try:
                poe_data = conn.send_command("show power inline", use_textfsm=True)
                if isinstance(poe_data, list):
                    for row in poe_data:
                        try:
                            poe_used += float(row.get("power") or 0.0)
                        except ValueError:
                            pass
            except Exception:
                pass

        return DeviceHealthData(
            cpu_percent=cpu,
            memory_percent=mem,
            temperature_c=temp,
            uptime=uptime,
            interfaces_up=up_count,
            interfaces_total=total_count,
            poe_used_watts=round(poe_used, 1),
        )

    def get_routing_table(self) -> list[RouteEntry]:
        routes: list[RouteEntry] = []
        with self._connect() as conn:
            self._ensure_enable(conn)
            data = conn.send_command("show ip route", use_textfsm=True)
            if isinstance(data, list):
                for row in data:
                    net = row.get("network") or ""
                    mask_len = row.get("prefix_length") or row.get("mask") or "32"
                    if not net:
                        continue
                    try:
                        net_obj = ipaddress.IPv4Network(f"{net}/{mask_len}", strict=False)
                        mask_str = str(net_obj.netmask)
                        cidr = f"{net}/{mask_len}"
                    except Exception:
                        mask_str = "255.255.255.0"
                        cidr = f"{net}/{mask_len}"
                    routes.append(
                        RouteEntry(
                            protocol=str(row.get("protocol") or "S"),
                            network=cidr,
                            mask=mask_str,
                            next_hop=str(row.get("nexthop_ip") or "directly connected"),
                            interface=str(row.get("nexthop_if") or ""),
                            admin_distance=int(row.get("distance") or 0),
                            metric=int(row.get("metric") or 0),
                        )
                    )
        return routes

    def get_ospf_networks(self) -> list[OspfNetworkEntry]:
        entries: list[OspfNetworkEntry] = []
        with self._connect() as conn:
            self._ensure_enable(conn)
            out = str(conn.send_command("show running-config | section router ospf"))
            pid = 1
            rid = self.creds.host
            for line in out.splitlines():
                s = line.strip()
                m_p = re.match(r"^router\s+ospf\s+(\d+)", s, re.IGNORECASE)
                if m_p:
                    pid = int(m_p.group(1))
                    continue
                m_r = re.match(r"^router-id\s+(\S+)", s, re.IGNORECASE)
                if m_r:
                    rid = m_r.group(1)
                    continue
                m_n = re.match(r"^network\s+(\S+)\s+(\S+)\s+area\s+(\S+)", s, re.IGNORECASE)
                if m_n:
                    entries.append(OspfNetworkEntry(pid, rid, m_n.group(1), m_n.group(2), m_n.group(3)))
        return entries

    def add_static_route(
        self,
        destination: str,
        mask: str,
        next_hop: str,
        admin_distance: int = 1,
        name: str = "",
    ) -> CommandExecResult:
        cmd = f"ip route {destination} {mask} {next_hop}"
        if admin_distance != 1:
            cmd += f" {admin_distance}"
        if name:
            cmd += f" name {name}"
        return self.execute_config_commands([cmd])

    def delete_static_route(self, destination: str, mask: str, next_hop: str) -> CommandExecResult:
        cmd = f"no ip route {destination} {mask} {next_hop}"
        return self.execute_config_commands([cmd])

    def add_ospf_network(self, process_id: int, network: str, wildcard: str, area: str) -> CommandExecResult:
        cmds = [f"router ospf {process_id}", f"network {network} {wildcard} area {area}", "exit"]
        return self.execute_config_commands(cmds)

    def delete_ospf_network(self, process_id: int, network: str, wildcard: str, area: str) -> CommandExecResult:
        cmds = [f"router ospf {process_id}", f"no network {network} {wildcard} area {area}", "exit"]
        return self.execute_config_commands(cmds)

    def run_cli_show(self, command: str) -> CommandExecResult:
        self._check_line(command)
        start = time.perf_counter()
        try:
            with self._connect() as conn:
                self._ensure_enable(conn)
                output = str(conn.send_command(command))
            return CommandExecResult(True, [command], output, int((time.perf_counter() - start) * 1000))
        except Exception as exc:
            return CommandExecResult(False, [command], f"CLI hatası: {HOST_KEY_ERROR_TEXT if isinstance(exc, HostKeyError) else exc}", int((time.perf_counter() - start) * 1000))

    def get_capabilities(self) -> DeviceCapabilities:
        """Real multi-layer BGP capability probe for IOS, IOS-XE, and NX-OS."""
        with self._connect() as conn:
            self._ensure_enable(conn)

            if self.creds.device_type == "cisco_nxos":
                feat = str(conn.send_command("show feature | include bgp"))
                if "enabled" in feat.lower():
                    return DeviceCapabilities("NX-OS", True, True, "NX-OS BGP özelliği aktif (feature bgp enabled).")
                if "disabled" in feat.lower():
                    return DeviceCapabilities("NX-OS", True, False, "NX-OS BGP destekli, ancak 'feature bgp' henüz etkinleştirilmemiş.")
                return DeviceCapabilities("NX-OS", False, False, "Bu NX-OS cihazında BGP özelliği bulunamadı.")

            # IOS / IOS-XE probe
            bgp_out = str(conn.send_command("show ip bgp summary"))
            low = bgp_out.lower()
            if "invalid input" in low or "ambiguous command" in low or "unrecognized" in low:
                return DeviceCapabilities(
                    "LAN Base / Network Essentials",
                    False,
                    False,
                    "IOS/IOS-XE imajı veya lisansı BGP komutlarını desteklemiyor (% Invalid input detected).",
                )
            if "bgp not active" in low or "bgp is not running" in low:
                return DeviceCapabilities(
                    "IOS / IOS-XE (IP Services / Network Advantage)",
                    True,
                    False,
                    "Cihaz BGP destekliyor, ancak aktif bir BGP süreci yapılandırılmamış (% BGP not active).",
                )
            return DeviceCapabilities(
                "IOS / IOS-XE (IP Services / Network Advantage)",
                True,
                True,
                "BGP destekleniyor ve aktif.",
            )

    def get_acls(self) -> list[AclRuleEntry]:
        entries: list[AclRuleEntry] = []
        with self._connect() as conn:
            self._ensure_enable(conn)
            out = str(conn.send_command("show access-lists"))
            cur_name = ""
            cur_type = "extended"
            for line in out.splitlines():
                m_hdr = re.match(r"^(Extended|Standard)\s+IP\s+access\s+list\s+(\S+)", line.strip(), re.IGNORECASE)
                if m_hdr:
                    cur_type = m_hdr.group(1).lower()
                    cur_name = m_hdr.group(2)
                    continue
                m_rule = re.match(r"^(\d+)\s+(permit|deny)\s+(\S+)\s+(.+)$", line.strip(), re.IGNORECASE)
                if m_rule and cur_name:
                    seq = int(m_rule.group(1))
                    action = m_rule.group(2).lower()
                    rest = m_rule.group(4)
                    hits_m = re.search(r"\((\d+)\s+matches?\)", rest)
                    hits = int(hits_m.group(1)) if hits_m else 0
                    rest_clean = re.sub(r"\(\d+\s+matches?\)", "", rest).strip()
                    entries.append(
                        AclRuleEntry(cur_name, cur_type, seq, action, m_rule.group(3).lower(), rest_clean, "", "", hits)
                    )
        return entries

    def add_acl_rule(
        self,
        acl_name: str,
        acl_type: str,
        seq: int,
        action: str,
        protocol: str,
        source: str,
        destination: str,
        port: str = "",
    ) -> CommandExecResult:
        rule_cmd = (
            f"{seq} {action} {source}"
            if acl_type == "standard"
            else f"{seq} {action} {protocol} {source} {destination}" + (f" {port}" if port else "")
        )
        return self.execute_config_commands([f"ip access-list {acl_type} {acl_name}", rule_cmd, "exit"])

    def delete_acl_rule(self, acl_name: str, acl_type: str, seq: int) -> CommandExecResult:
        return self.execute_config_commands([f"ip access-list {acl_type} {acl_name}", f"no {seq}", "exit"])

    def get_prefix_lists(self) -> list[PrefixListEntry]:
        entries: list[PrefixListEntry] = []
        with self._connect() as conn:
            self._ensure_enable(conn)
            out = str(conn.send_command("show running-config | include ^ip prefix-list"))
            for line in out.splitlines():
                m = re.match(
                    r"^ip\s+prefix-list\s+(\S+)\s+seq\s+(\d+)\s+(permit|deny)\s+(\S+)(?:\s+ge\s+(\d+))?(?:\s+le\s+(\d+))?",
                    line.strip(),
                    re.IGNORECASE,
                )
                if m:
                    entries.append(
                        PrefixListEntry(
                            m.group(1),
                            int(m.group(2)),
                            m.group(3).lower(),
                            m.group(4),
                            int(m.group(5)) if m.group(5) else None,
                            int(m.group(6)) if m.group(6) else None,
                        )
                    )
        return entries

    def add_prefix_list_entry(
        self,
        name: str,
        seq: int,
        action: str,
        prefix: str,
        ge: int | None = None,
        le: int | None = None,
    ) -> CommandExecResult:
        cmd = f"ip prefix-list {name} seq {seq} {action} {prefix}"
        if ge is not None:
            cmd += f" ge {ge}"
        if le is not None:
            cmd += f" le {le}"
        return self.execute_config_commands([cmd])

    def delete_prefix_list_entry(self, name: str, seq: int) -> CommandExecResult:
        return self.execute_config_commands([f"no ip prefix-list {name} seq {seq}"])

    def get_route_maps(self) -> list[RouteMapEntry]:
        entries: list[RouteMapEntry] = []
        with self._connect() as conn:
            self._ensure_enable(conn)
            out = str(conn.send_command("show running-config | section ^route-map"))
            cur: RouteMapEntry | None = None
            for line in out.splitlines():
                s = line.strip()
                m_hdr = re.match(r"^route-map\s+(\S+)\s+(permit|deny)\s+(\d+)", s, re.IGNORECASE)
                if m_hdr:
                    cur = RouteMapEntry(m_hdr.group(1), int(m_hdr.group(3)), m_hdr.group(2).lower())
                    entries.append(cur)
                    continue
                if not cur:
                    continue
                if s.lower().startswith("match ip address prefix-list "):
                    cur.match_prefix_list = s.split("prefix-list", 1)[1].strip()
                elif s.lower().startswith("match ip address "):
                    cur.match_acl = s.split("address", 1)[1].strip()
                elif s.lower().startswith("set local-preference "):
                    try:
                        cur.set_local_pref = int(s.split()[-1])
                    except ValueError:
                        pass
                elif s.lower().startswith("set metric "):
                    try:
                        cur.set_metric = int(s.split()[-1])
                    except ValueError:
                        pass
                elif s.lower().startswith("set as-path prepend "):
                    cur.set_as_path_prepend = s.split("prepend", 1)[1].strip()
        return entries

    def add_route_map_entry(
        self,
        name: str,
        seq: int,
        action: str,
        match_prefix_list: str = "",
        match_acl: str = "",
        set_local_pref: int | None = None,
        set_metric: int | None = None,
        set_as_path_prepend: str = "",
    ) -> CommandExecResult:
        cmds = [f"route-map {name} {action} {seq}"]
        if match_prefix_list:
            cmds.append(f"match ip address prefix-list {match_prefix_list}")
        if match_acl:
            cmds.append(f"match ip address {match_acl}")
        if set_local_pref is not None:
            cmds.append(f"set local-preference {set_local_pref}")
        if set_metric is not None:
            cmds.append(f"set metric {set_metric}")
        if set_as_path_prepend:
            cmds.append(f"set as-path prepend {set_as_path_prepend}")
        cmds.append("exit")
        return self.execute_config_commands(cmds)

    def delete_route_map_entry(self, name: str, seq: int) -> CommandExecResult:
        return self.execute_config_commands([f"no route-map {name} permit {seq}"])

    def get_bgp_summary(self) -> BgpSummaryData:
        caps = self.get_capabilities()
        if not caps.bgp_supported or not caps.bgp_active:
            return BgpSummaryData(capabilities=caps)
        local_as: int | None = None
        router_id = ""
        neighbors: list[BgpNeighborEntry] = []
        networks: list[str] = []
        with self._connect() as conn:
            self._ensure_enable(conn)
            out = str(conn.send_command("show ip bgp summary"))
            m_as = re.search(r"router identifier\s+(\S+),\s+local AS number\s+(\d+)", out, re.IGNORECASE)
            if m_as:
                router_id = m_as.group(1)
                local_as = int(m_as.group(2))
            for line in out.splitlines():
                m_n = re.match(r"^(\d+\.\d+\.\d+\.\d+)\s+\d+\s+(\d+)\s+\d+\s+\d+\s+\d+\s+\d+\s+\d+\s+(\S+)\s+(\S+)", line.strip())
                if m_n:
                    st_val = m_n.group(4)
                    is_est = st_val.isdigit()
                    neighbors.append(
                        BgpNeighborEntry(
                            neighbor_ip=m_n.group(1),
                            remote_as=int(m_n.group(2)),
                            state="Established" if is_est else st_val,
                            prefixes_received=int(st_val) if is_est else 0,
                            uptime=m_n.group(3),
                        )
                    )
        return BgpSummaryData(capabilities=caps, local_as=local_as, router_id=router_id, neighbors=neighbors, networks=networks)

    def add_bgp_neighbor(
        self,
        local_as: int,
        neighbor_ip: str,
        remote_as: int,
        description: str = "",
        route_map_in: str = "",
        route_map_out: str = "",
    ) -> CommandExecResult:
        cmds: list[str] = []
        if self.creds.device_type == "cisco_nxos":
            cmds.append("feature bgp")
        cmds.extend([f"router bgp {local_as}", f"neighbor {neighbor_ip} remote-as {remote_as}"])
        if description:
            cmds.append(f"neighbor {neighbor_ip} description {description}")
        if route_map_in:
            cmds.append(f"neighbor {neighbor_ip} route-map {route_map_in} in")
        if route_map_out:
            cmds.append(f"neighbor {neighbor_ip} route-map {route_map_out} out")
        cmds.append("exit")
        return self.execute_config_commands(cmds)

    def delete_bgp_neighbor(self, local_as: int, neighbor_ip: str) -> CommandExecResult:
        return self.execute_config_commands([f"router bgp {local_as}", f"no neighbor {neighbor_ip}", "exit"])

    def add_bgp_network(self, local_as: int, network_cidr: str) -> CommandExecResult:
        net = ipaddress.IPv4Network(network_cidr, strict=False)
        return self.execute_config_commands([f"router bgp {local_as}", f"network {net.network_address} mask {net.netmask}", "exit"])

    def delete_bgp_network(self, local_as: int, network_cidr: str) -> CommandExecResult:
        net = ipaddress.IPv4Network(network_cidr, strict=False)
        return self.execute_config_commands([f"router bgp {local_as}", f"no network {net.network_address} mask {net.netmask}", "exit"])

    def get_neighbors(self) -> list[NeighborEntry]:
        neighbors: list[NeighborEntry] = []
        seen: set[tuple[str, str]] = set()
        with self._connect() as conn:
            self._ensure_enable(conn)
            cdp_out = str(conn.send_command("show cdp neighbors detail"))
            blocks = re.split(r"-{10,}", cdp_out)
            for blk in blocks:
                m_dev = re.search(r"Device ID:\s*(\S+)", blk)
                if not m_dev:
                    continue
                remote_dev = m_dev.group(1).split(".")[0].strip()
                m_ip = re.search(r"(?:IP|IPv4)\s+[Aa]ddress:\s*(\d+\.\d+\.\d+\.\d+)", blk)
                m_plat = re.search(r"Platform:\s*([^,\n]+)", blk)
                m_cap = re.search(r"Capabilities:\s*([^\n]+)", blk)
                m_intf = re.search(r"Interface:\s*(\S+),\s*Port ID\s*\(outgoing port\):\s*(\S+)", blk)
                if not m_intf:
                    continue
                local_if = m_intf.group(1).rstrip(",")
                remote_if = m_intf.group(2).rstrip(",")
                key = (local_if.lower(), remote_dev.lower())
                if key in seen:
                    continue
                seen.add(key)
                neighbors.append(
                    NeighborEntry(
                        local_interface=local_if,
                        remote_device=remote_dev,
                        remote_interface=remote_if,
                        remote_ip=m_ip.group(1) if m_ip else "",
                        platform=m_plat.group(1).strip() if m_plat else "",
                        protocol="CDP",
                        capabilities=m_cap.group(1).strip() if m_cap else "",
                    )
                )

            # LLDP fallback/supplement for non-Cisco neighbors (FortiGate, APs, servers)
            try:
                lldp_out = str(conn.send_command("show lldp neighbors detail"))
                if "Invalid input" not in lldp_out and "LLDP is not enabled" not in lldp_out:
                    for blk in re.split(r"-{10,}", lldp_out):
                        m_sys = re.search(r"System Name:\s*(\S+)", blk)
                        m_loc = re.search(r"Local Intf:\s*(\S+)", blk)
                        m_rem = re.search(r"Port id:\s*(\S+)", blk)
                        if not (m_sys and m_loc):
                            continue
                        remote_dev = m_sys.group(1).split(".")[0].strip()
                        local_if = m_loc.group(1).strip()
                        key = (local_if.lower(), remote_dev.lower())
                        if key in seen:
                            continue
                        seen.add(key)
                        m_ip = re.search(r"IP:\s*(\d+\.\d+\.\d+\.\d+)", blk)
                        m_desc = re.search(r"System Description:\s*\n?\s*([^\n]+)", blk)
                        m_cap = re.search(r"Enabled Capabilities:\s*([^\n]+)", blk)
                        neighbors.append(
                            NeighborEntry(
                                local_interface=local_if,
                                remote_device=remote_dev,
                                remote_interface=m_rem.group(1).strip() if m_rem else "",
                                remote_ip=m_ip.group(1) if m_ip else "",
                                platform=(m_desc.group(1).strip()[:48] if m_desc else ""),
                                protocol="LLDP",
                                capabilities=m_cap.group(1).strip() if m_cap else "",
                            )
                        )
            except Exception:
                pass
        return neighbors

    def get_hardware_inventory(self) -> HardwareInventoryData:
        components: list[HardwareComponent] = []
        stack_members: list[StackMemberInfo] = []
        chassis_serial = ""
        psu_ok = 0
        psu_total = 0
        fan_summary = "OK"

        with self._connect() as conn:
            self._ensure_enable(conn)
            inv_out = str(conn.send_command("show inventory"))
            pattern = re.compile(
                r'NAME:\s*"([^"]+)",\s*DESCR:\s*"([^"]+)"\s*\r?\n\s*PID:\s*([^,\r\n]*),\s*VID:\s*([^,\r\n]*),\s*SN:\s*([^\r\n]*)',
                re.IGNORECASE,
            )
            for m in pattern.finditer(inv_out):
                name = m.group(1).strip()
                descr = m.group(2).strip()
                pid = m.group(3).strip()
                vid = m.group(4).strip()
                sn = m.group(5).strip()
                low = f"{name} {descr} {pid}".lower()
                if "power supply" in low or "pwr-" in low or "psu" in low:
                    ctype = "psu"
                    psu_total += 1
                    psu_ok += 1
                elif "fan" in low:
                    ctype = "fan"
                elif any(k in low for k in ("sfp", "transceiver", "qsfp", "10gbase", "1000base", "tengig", "twentifive")):
                    ctype = "sfp"
                elif re.match(r"^(switch\s*\d+|chassis|\d+)$", name.lower()):
                    ctype = "chassis" if not chassis_serial else "stack_member"
                    if not chassis_serial and sn:
                        chassis_serial = sn
                else:
                    ctype = "module"
                components.append(
                    HardwareComponent(
                        name=name,
                        description=descr,
                        pid=pid or "-",
                        vid=vid or "-",
                        serial_number=sn or "-",
                        component_type=ctype,
                    )
                )

            if not chassis_serial and components:
                chassis_serial = components[0].serial_number

            # Stack members (Catalyst IOS / IOS-XE)
            if self.creds.device_type in ("cisco_ios", "cisco_xe"):
                try:
                    sw_out = str(conn.send_command("show switch"))
                    for line in sw_out.splitlines():
                        ms = re.match(
                            r"^\*?\s*(\d+)\s+(Active|Standby|Master|Member)\s+([0-9a-f\.]+)\s+(\d+)\s+\S+\s+(\S+)",
                            line.strip(),
                            re.IGNORECASE,
                        )
                        if ms:
                            sw_num = int(ms.group(1))
                            sn_match = next(
                                (c.serial_number for c in components if c.name.lower() in (f"switch {sw_num}", str(sw_num))),
                                chassis_serial if sw_num == 1 else "",
                            )
                            pid_match = next(
                                (c.pid for c in components if c.name.lower() in (f"switch {sw_num}", str(sw_num))),
                                "",
                            )
                            stack_members.append(
                                StackMemberInfo(
                                    switch_num=sw_num,
                                    role=ms.group(2),
                                    mac_address=normalize_mac(ms.group(3)),
                                    priority=int(ms.group(4)),
                                    state=ms.group(5),
                                    model=pid_match,
                                    serial_number=sn_match,
                                )
                            )
                except Exception:
                    pass

        psu_summary = f"{psu_ok} / {psu_total} Modül" if psu_total > 0 else "Dahili PSU"
        return HardwareInventoryData(
            chassis_serial=chassis_serial or "-",
            stack_count=max(1, len(stack_members)),
            psu_summary=psu_summary,
            fan_summary=fan_summary,
            components=components,
            stack_members=stack_members,
        )
