import copy
import hashlib
import ipaddress
import threading
import time

from app.drivers.base import (
    AclRuleEntry,
    ArpEntry,
    BaseCiscoDriver,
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

# Stateful in-memory simulator keyed by device_key (host:port) so UI changes persist during runtime
_MOCK_LOCK = threading.RLock()
_MOCK_STORE: dict[str, dict] = {}


def _device_octet(host: str) -> int:
    # Deterministic per-switch octet so each mock switch has unique MACs & IPs for Port Finder!
    h = int(hashlib.md5(host.encode("utf-8")).hexdigest()[:2], 16)
    return 10 + (h % 80)


def _build_default_switch_state(
    hostname: str,
    host: str,
    model: str,
    ios_version: str,
    port_count: int = 24,
) -> dict:
    oct_id = _device_octet(host)
    hex_id = f"{oct_id:02x}"

    vlans = [
        VlanData(1, "default"),
        VlanData(10, "CORP_USERS"),
        VlanData(20, "VOIP_PHONES"),
        VlanData(30, "WIFI_AP_MGMT"),
        VlanData(40, "SERVERS_PROD"),
        VlanData(50, "PRINTERS_IOT"),
        VlanData(99, "MGMT_NET"),
        VlanData(100, "GUEST_WIFI"),
    ]

    sample_descriptions = {
        1: ("AP-KAT1-KUZEY", "30", "connected", True, "on", 14.2, [f"a4:53:0e:{hex_id}:22:01"]),
        2: ("AP-KAT1-GUNEY", "30", "connected", True, "on", 13.8, [f"a4:53:0e:{hex_id}:22:02"]),
        3: ("IP-PHONE-MUHASEBE-01", "20", "connected", True, "on", 6.4, [f"00:1e:f7:{hex_id}:01:03"]),
        4: ("IP-PHONE-IK-02", "20", "connected", True, "on", 5.9, [f"00:1e:f7:{hex_id}:01:04"]),
        5: ("PC-AHMET-YILMAZ", "10", "connected", True, "off", 0.0, [f"3c:7c:3f:{hex_id}:12:05"]),
        6: ("PC-ZEYNEP-KAYA", "10", "connected", True, "off", 0.0, [f"3c:7c:3f:{hex_id}:12:06"]),
        7: ("PRINTER-HP-KAT1", "50", "connected", True, "off", 0.0, [f"b4:b5:2f:{hex_id}:00:07"]),
        8: ("PC-MEHMET-DEMIR", "10", "connected", True, "off", 0.0, [f"3c:7c:3f:{hex_id}:12:08"]),
        9: ("TOPLANTI-ODASI-TV", "50", "notconnect", True, "off", 0.0, []),
        10: ("PC-FINANS-04", "10", "connected", True, "off", 0.0, [f"3c:7c:3f:{hex_id}:12:10"]),
        11: ("IP-CAM-GIRIS-01", "50", "connected", True, "on", 8.7, [f"d8:eb:97:{hex_id}:01:11"]),
        12: ("PC-HELPDESK-TEST", "10", "connected", True, "off", 0.0, [f"3c:7c:3f:{hex_id}:12:12"]),
        13: ("BOS-PORT", "10", "notconnect", True, "off", 0.0, []),
        14: ("ESKI-YAZICI-KAPALI", "50", "disabled", True, "off", 0.0, []),
        15: ("LOOP-TESPIT-ERR", "10", "err-disabled", True, "off", 0.0, []),
        16: ("PC-SATIS-08", "10", "connected", True, "off", 0.0, [f"3c:7c:3f:{hex_id}:12:16"]),
        17: ("IP-PHONE-RESEPSIYON", "20", "connected", True, "on", 7.1, [f"00:1e:f7:{hex_id}:01:17"]),
        18: ("PC-RESEPSIYON", "10", "connected", True, "off", 0.0, [f"3c:7c:3f:{hex_id}:12:18"]),
        19: ("BOS-PORT", "10", "notconnect", True, "off", 0.0, []),
        20: ("BOS-PORT", "10", "notconnect", True, "off", 0.0, []),
        21: ("ESXI-HOST-01-NIC1", "40", "connected", False, "off", 0.0, [f"00:50:56:{hex_id}:01:21", f"00:50:56:{hex_id}:01:22"]),
        22: ("STORAGE-NAS-01", "40", "connected", False, "off", 0.0, [f"00:11:32:{hex_id}:22:22"]),
        23: ("BACKUP-SERVER-01", "40", "connected", False, "off", 0.0, [f"ec:f4:bb:{hex_id}:23:01"]),
        24: ("FIREWALL-MGMT-LINK", "99", "connected", False, "off", 0.0, [f"00:09:0f:{hex_id}:00:24"]),
    }

    ports: list[PortData] = []
    arp_table: list[ArpEntry] = []

    for i in range(1, port_count + 1):
        preset = sample_descriptions.get(i)
        if preset:
            desc, vlan, st, poe_sup, poe_st, watts, macs = preset
        else:
            is_up = i % 3 != 0
            desc = f"USER-PORT-{i:02d}" if is_up else ""
            vlan = "10" if i % 4 != 0 else "20"
            st = "connected" if is_up else "notconnect"
            poe_sup = True
            poe_st = "on" if (is_up and vlan == "20") else "off"
            watts = 6.2 if poe_st == "on" else 0.0
            macs = [f"3c:7c:3f:{hex_id}:20:{i:02x}"] if is_up else []

        admin_st = "down" if st == "disabled" else "up"
        speed = "a-1000" if st == "connected" else "auto"
        duplex = "a-full" if st == "connected" else "auto"
        ports.append(
            PortData(
                name=f"GigabitEthernet1/0/{i}",
                short_name=f"Gi1/0/{i}",
                description=desc,
                status=st,
                admin_status=admin_st,
                vlan=vlan,
                mode="access",
                duplex=duplex,
                speed=speed,
                media_type="rj45",
                poe_supported=poe_sup,
                poe_status=poe_st,
                poe_watts=watts,
                connected_macs=macs,
            )
        )
        # Generate realistic IP <-> MAC ARP entries for connected endpoints
        for idx, mac in enumerate(macs):
            ip = f"10.{vlan}.{oct_id}.{100 + i + idx}"
            arp_table.append(ArpEntry(ip_address=ip, mac_address=normalize_mac(mac), interface=f"Vlan{vlan}"))

    # 4 SFP+ 10G Uplink ports
    uplinks = [
        ("TenGigabitEthernet1/1/1", "Te1/1/1", "UPLINK-CORE-SW01", "connected", "up", "trunk", "trunk", "10G", [f"c0:62:6b:{hex_id}:01:01"]),
        ("TenGigabitEthernet1/1/2", "Te1/1/2", "UPLINK-CORE-SW02", "connected", "up", "trunk", "trunk", "10G", [f"c0:62:6b:{hex_id}:01:02"]),
        ("TenGigabitEthernet1/1/3", "Te1/1/3", "TRUNK-DIST-BLOK-B", "notconnect", "up", "trunk", "trunk", "auto", []),
        ("TenGigabitEthernet1/1/4", "Te1/1/4", "SPARE-SFP-UPLINK", "disabled", "down", "1", "access", "auto", []),
    ]
    for full_n, short_n, desc, st, adm, vlan, mode, spd, macs in uplinks:
        ports.append(
            PortData(
                name=full_n,
                short_name=short_n,
                description=desc,
                status=st,
                admin_status=adm,
                vlan=vlan,
                mode=mode,
                duplex="full" if st == "connected" else "auto",
                speed=spd,
                media_type="sfp",
                poe_supported=False,
                poe_status="n/a",
                poe_watts=0.0,
                connected_macs=macs,
            )
        )

    routes = [
        RouteEntry("S*", "0.0.0.0/0", "0.0.0.0", "10.10.1.1", "Vlan99", 1, 0, "DEFAULT_GATEWAY"),
        RouteEntry("C", f"10.10.{oct_id}.0/24", "255.255.255.0", "directly connected", "Vlan10", 0, 0),
        RouteEntry("C", f"10.20.{oct_id}.0/24", "255.255.255.0", "directly connected", "Vlan20", 0, 0),
        RouteEntry("C", f"10.99.{oct_id}.0/24", "255.255.255.0", "directly connected", "Vlan99", 0, 0),
        RouteEntry("O", "10.200.0.0/16", "255.255.0.0", "10.10.1.254", "TenGigabitEthernet1/1/1", 110, 20),
        RouteEntry("O IA", "172.16.50.0/24", "255.255.255.0", "10.10.1.254", "TenGigabitEthernet1/1/1", 110, 35),
        RouteEntry("S", "192.168.100.0/24", "255.255.255.0", "10.10.1.50", "Vlan99", 1, 0, "BRANCH_VPN_TUNNEL"),
    ]
    ospf_networks = [
        OspfNetworkEntry(1, host, f"10.10.{oct_id}.0", "0.0.0.255", "0"),
        OspfNetworkEntry(1, host, f"10.20.{oct_id}.0", "0.0.0.255", "0"),
        OspfNetworkEntry(1, host, f"10.99.{oct_id}.0", "0.0.0.255", "0"),
    ]

    acls = [
        AclRuleEntry("CORP_MGMT_IN", "extended", 10, "permit", "tcp", "10.99.0.0 0.0.255.255", "any", "eq 22", 1420),
        AclRuleEntry("CORP_MGMT_IN", "extended", 20, "permit", "icmp", "10.0.0.0 0.255.255.255", "any", "", 538),
        AclRuleEntry("CORP_MGMT_IN", "extended", 30, "deny", "ip", "any", "any", "", 19),
        AclRuleEntry("GUEST_FILTER", "extended", 10, "deny", "ip", "10.100.0.0 0.0.255.255", "10.0.0.0 0.255.255.255", "", 84),
        AclRuleEntry("GUEST_FILTER", "extended", 20, "permit", "ip", "10.100.0.0 0.0.255.255", "any", "", 4192),
    ]
    prefix_lists = [
        PrefixListEntry("PL_CORP_OUT", 10, "permit", f"10.10.{oct_id}.0/24", None, None),
        PrefixListEntry("PL_CORP_OUT", 20, "permit", "10.200.0.0/16", 20, 24),
        PrefixListEntry("PL_ISP_IN", 10, "deny", "0.0.0.0/0", None, None),
        PrefixListEntry("PL_ISP_IN", 20, "permit", "0.0.0.0/0", 8, 24),
    ]
    route_maps = [
        RouteMapEntry("RM_ISP_PRIMARY_IN", 10, "permit", match_prefix_list="PL_ISP_IN", set_local_pref=200),
        RouteMapEntry("RM_ISP_PRIMARY_OUT", 10, "permit", match_prefix_list="PL_CORP_OUT", set_metric=50),
        RouteMapEntry("RM_ISP_BACKUP_OUT", 10, "permit", match_prefix_list="PL_CORP_OUT", set_as_path_prepend="65100 65100"),
    ]

    # Realistic platform/license BGP capability detection across the demo fleet:
    # - Nexus / Core DC -> BGP Supported & Active
    # - Catalyst 9300 (Network Advantage) -> BGP Supported, Not Yet Configured
    # - Catalyst 9200L / 2960X (Network Essentials / LAN Base) -> BGP NOT Supported
    model_low = model.lower()
    if "nexus" in model_low or "9500" in model_low or "isr" in model_low or "asr" in model_low:
        bgp_supported = True
        bgp_active = True
        license_tier = "NX-OS Enterprise Services (LAN + BGP)"
        bgp_reason = "BGP destekleniyor ve aktif (feature bgp enabled)."
        bgp_local_as: int | None = 65100
        bgp_neighbors = [
            BgpNeighborEntry("195.142.10.1", 9121, "ISP-TURKTELEKOM-PRIMARY", "Established", 1420, "48d12h", "RM_ISP_PRIMARY_IN", "RM_ISP_PRIMARY_OUT"),
            BgpNeighborEntry("176.235.20.1", 34984, "ISP-SUPERONLINE-BACKUP", "Established", 1418, "21d04h", "RM_ISP_PRIMARY_IN", "RM_ISP_BACKUP_OUT"),
            BgpNeighborEntry("10.20.1.2", 65100, "IBGP-DC-CORE02", "Established", 64, "142d06h", "", ""),
        ]
        bgp_networks = ["10.20.0.0/16", "10.200.0.0/16"]
    elif "9300" in model_low or "3850" in model_low or "3650" in model_low:
        bgp_supported = True
        bgp_active = False
        license_tier = "IOS-XE Network Advantage"
        bgp_reason = "Cihaz BGP destekliyor (Network Advantage), ancak henüz aktif bir BGP süreci yapılandırılmamış (% BGP not active)."
        bgp_local_as = None
        bgp_neighbors = []
        bgp_networks = []
    else:
        bgp_supported = False
        bgp_active = False
        license_tier = "LAN Base / Network Essentials"
        bgp_reason = f"{model} ({license_tier}) donanım/lisansı BGP protokolünü desteklemiyor (% Invalid input detected: show ip bgp summary)."
        bgp_local_as = None
        bgp_neighbors = []
        bgp_networks = []

    return {
        "hostname": hostname,
        "model": model,
        "ios_version": ios_version,
        "vlans": vlans,
        "ports": ports,
        "arp_table": arp_table,
        "routes": routes,
        "ospf_networks": ospf_networks,
        "acls": acls,
        "prefix_lists": prefix_lists,
        "route_maps": route_maps,
        "license_tier": license_tier,
        "bgp_supported": bgp_supported,
        "bgp_active": bgp_active,
        "bgp_reason": bgp_reason,
        "bgp_local_as": bgp_local_as,
        "bgp_neighbors": bgp_neighbors,
        "bgp_networks": bgp_networks,
        "extra_config": [],
        "dirty": False,
    }


class MockCiscoDriver(BaseCiscoDriver):
    """Realistic stateful Cisco IOS-XE switch simulator for safe local development & demos."""

    def __init__(
        self,
        creds: DeviceCredentials,
        hostname: str = "SW-MOCK-01",
        model: str = "Catalyst 9200L-24P-4X",
        ios_version: str = "17.9.4a",
    ) -> None:
        self.creds = creds
        self.hostname = hostname
        self.model = model
        self.ios_version = ios_version
        self.key = f"{creds.host}:{creds.port}"
        self._ensure_state()

    def _ensure_state(self) -> None:
        with _MOCK_LOCK:
            if self.key not in _MOCK_STORE:
                port_count = 48 if "48" in self.model else 24
                _MOCK_STORE[self.key] = _build_default_switch_state(
                    self.hostname, self.creds.host, self.model, self.ios_version, port_count=port_count
                )

    def _get_state(self) -> dict:
        self._ensure_state()
        return _MOCK_STORE[self.key]

    def test_connection(self) -> ConnectionTestResult:
        start = time.perf_counter()
        if "offline" in self.hostname.lower() or self.creds.host.endswith(".254"):
            return ConnectionTestResult(
                success=False,
                message=f"SSH bağlantısı zaman aşımına uğradı ({self.creds.host}:{self.creds.port}). Cihaz erişilemiyor.",
                latency_ms=int((time.perf_counter() - start) * 1000) + 120,
            )
        st = self._get_state()
        return ConnectionTestResult(
            success=True,
            message=f"SSH bağlantısı başarılı (Simülasyon: {self.creds.device_type}).",
            hostname=st["hostname"],
            model=st["model"],
            ios_version=st["ios_version"],
            latency_ms=int((time.perf_counter() - start) * 1000) + 18,
        )

    def get_ports(self) -> list[PortData]:
        with _MOCK_LOCK:
            st = self._get_state()
            return copy.deepcopy(st["ports"])

    def get_vlans(self) -> list[VlanData]:
        with _MOCK_LOCK:
            st = self._get_state()
            return copy.deepcopy(st["vlans"])

    def get_mac_table(self) -> list[MacEntry]:
        with _MOCK_LOCK:
            st = self._get_state()
            entries: list[MacEntry] = []
            for p in st["ports"]:
                if p.status != "connected":
                    continue
                for mac in p.connected_macs:
                    entries.append(
                        MacEntry(
                            mac_address=normalize_mac(mac),
                            vlan=p.vlan,
                            port_name=p.name,
                            entry_type="DYNAMIC",
                        )
                    )
            return entries

    def get_arp_table(self) -> list[ArpEntry]:
        with _MOCK_LOCK:
            st = self._get_state()
            return copy.deepcopy(st["arp_table"])

    def get_running_config(self) -> str:
        with _MOCK_LOCK:
            st = self._get_state()
            lines = [
                "Building configuration...",
                "",
                "Current configuration : 4820 bytes",
                "!",
                f"version {st['ios_version']}",
                "service timestamps debug datetime msec",
                "service timestamps log datetime msec",
                "service password-encryption",
                "!",
                f"hostname {st['hostname']}",
                "!",
                "enable secret 9 $9$MockSecretHashExample1234567890",
                "username netadmin privilege 15 secret 9 $9$MockAdminHash987654321",
                "!",
                "aaa new-model",
                "tacacs server CORP-ISE-01",
                " address ipv4 10.10.1.50",
                " key 7 0822455D0A165543",
                "!",
            ]
            for v in sorted(st["vlans"], key=lambda x: x.vlan_id):
                if v.vlan_id != 1:
                    lines.extend([f"vlan {v.vlan_id}", f" name {v.name}", "!"])

            for p in st["ports"]:
                lines.append(f"interface {p.name}")
                if p.description:
                    lines.append(f" description {p.description}")
                if p.mode == "trunk":
                    lines.append(" switchport mode trunk")
                    lines.append(" switchport trunk allowed vlan 10,20,30,40,50,99,100")
                else:
                    lines.append(f" switchport access vlan {p.vlan}")
                    lines.append(" switchport mode access")
                    lines.append(" spanning-tree portfast")
                if p.admin_status == "down":
                    lines.append(" shutdown")
                lines.append("!")

            lines.extend(
                [
                    "snmp-server community CorpReadOnly2026 RO",
                    "snmp-server location " + self.hostname,
                    "!",
                ]
            )
            for extra in st.get("extra_config", []):
                lines.append(extra)
            if st.get("extra_config"):
                lines.append("!")
            lines.extend(
                [
                    "line vty 0 15",
                    " transport input ssh",
                    "!",
                    "end",
                ]
            )
            return "\n".join(lines)

    def apply_port_commands(
        self,
        port_name: str,
        commands: list[str],
        *,
        description: str | None = None,
        vlan_id: int | None = None,
        admin_state: str | None = None,
    ) -> CommandExecResult:
        self._check_lines([f"interface {port_name}", *commands])
        start = time.perf_counter()
        with _MOCK_LOCK:
            st = self._get_state()
            port = next((p for p in st["ports"] if p.name == port_name or p.short_name == port_name), None)
            if not port:
                return CommandExecResult(
                    success=False,
                    commands=commands,
                    output=f"% Invalid input detected: Interface {port_name} not found.",
                    duration_ms=12,
                )

            if description is not None:
                port.description = description.strip()

            if vlan_id is not None:
                if not any(v.vlan_id == vlan_id for v in st["vlans"]):
                    st["vlans"].append(VlanData(vlan_id, f"VLAN_{vlan_id:04d}"))
                port.vlan = str(vlan_id)
                port.mode = "access"

            if admin_state == "down":
                port.admin_status = "down"
                port.status = "disabled"
                port.speed = "auto"
                port.duplex = "auto"
                if port.poe_supported:
                    port.poe_status = "off"
                    port.poe_watts = 0.0
            elif admin_state == "up":
                port.admin_status = "up"
                if port.status in ("disabled", "err-disabled"):
                    port.status = "connected" if (port.connected_macs or port.description) else "notconnect"
                if port.status == "connected":
                    port.speed = "10G" if port.media_type == "sfp" else "a-1000"
                    port.duplex = "a-full"

            st["dirty"] = True

        out_lines = [
            f"{self.hostname}#configure terminal",
            "Enter configuration commands, one per line.  End with CNTL/Z.",
        ]
        for cmd in commands:
            out_lines.append(f"{self.hostname}(config-if)# {cmd}")
        out_lines.append(f"{self.hostname}(config-if)# end")
        out_lines.append(f"%SYS-5-CONFIG_I: Configured from console by {self.creds.username} on vty0 (127.0.0.1)")
        duration = max(25, int((time.perf_counter() - start) * 1000) + 35)
        return CommandExecResult(success=True, commands=commands, output="\n".join(out_lines), duration_ms=duration)

    def create_vlan(self, vlan_id: int, name: str) -> CommandExecResult:
        commands = [f"vlan {vlan_id}", f"name {name}", "exit"]
        self._check_lines(commands)
        with _MOCK_LOCK:
            st = self._get_state()
            existing = next((v for v in st["vlans"] if v.vlan_id == vlan_id), None)
            if existing:
                existing.name = name
            else:
                st["vlans"].append(VlanData(vlan_id=vlan_id, name=name, status="active"))
            st["dirty"] = True
        output = (
            f"{self.hostname}(config)# vlan {vlan_id}\n"
            f"{self.hostname}(config-vlan)# name {name}\n"
            f"{self.hostname}(config-vlan)# exit\n"
            f"%SYS-5-CONFIG_I: VLAN {vlan_id} ({name}) applied."
        )
        return CommandExecResult(success=True, commands=commands, output=output, duration_ms=42)

    def delete_vlan(self, vlan_id: int) -> CommandExecResult:
        commands = [f"no vlan {vlan_id}"]
        with _MOCK_LOCK:
            st = self._get_state()
            st["vlans"] = [v for v in st["vlans"] if v.vlan_id != vlan_id]
            st["dirty"] = True
        output = f"{self.hostname}(config)# no vlan {vlan_id}\n%SYS-5-CONFIG_I: VLAN {vlan_id} removed."
        return CommandExecResult(success=True, commands=commands, output=output, duration_ms=38)

    def reset_poe(self, port_name: str) -> CommandExecResult:
        commands = [
            f"interface {port_name}",
            "power inline never",
            "power inline auto",
        ]
        self._check_lines(commands)
        with _MOCK_LOCK:
            st = self._get_state()
            port = next((p for p in st["ports"] if p.name == port_name or p.short_name == port_name), None)
            if not port:
                return CommandExecResult(False, commands, f"% Interface {port_name} not found.", 15)
            if not port.poe_supported:
                return CommandExecResult(
                    False,
                    commands,
                    f"% Port {port_name} does not support PoE (inline power).",
                    18,
                )
            if port.admin_status == "up" and port.status == "connected":
                port.poe_status = "on"
                if port.poe_watts <= 0:
                    port.poe_watts = 7.4

        output = (
            f"{self.hostname}(config-if)# power inline never\n"
            f"%ILPOWER-5-IEEE_DISCONNECT: Interface {port_name}: PD removed\n"
            f"{self.hostname}(config-if)# power inline auto\n"
            f"%ILPOWER-7-DETECT: Interface {port_name}: Power Device detected: IEEE PD\n"
            f"%ILPOWER-5-POWER_GRANTED: Interface {port_name}: Power granted"
        )
        return CommandExecResult(success=True, commands=commands, output=output, duration_ms=140)

    def save_config(self) -> CommandExecResult:
        with _MOCK_LOCK:
            st = self._get_state()
            st["dirty"] = False
        return CommandExecResult(
            success=True,
            commands=["write memory"],
            output="Building configuration...\n[OK]",
            duration_ms=210,
        )

    def execute_config_commands(self, commands: list[str]) -> CommandExecResult:
        self._check_lines(commands)
        start = time.perf_counter()
        with _MOCK_LOCK:
            st = self._get_state()
            extra = st.setdefault("extra_config", [])
            i = 0
            while i < len(commands):
                cmd = commands[i].strip()
                if cmd.lower().startswith("vlan "):
                    try:
                        vid = int(cmd.split()[1])
                        vname = f"VLAN_{vid:04d}"
                        if i + 1 < len(commands) and commands[i + 1].strip().lower().startswith("name "):
                            vname = commands[i + 1].strip().split(None, 1)[1]
                            i += 1
                        existing = next((v for v in st["vlans"] if v.vlan_id == vid), None)
                        if existing:
                            existing.name = vname
                        else:
                            st["vlans"].append(VlanData(vlan_id=vid, name=vname, status="active"))
                    except Exception:
                        pass
                elif cmd and cmd.lower() not in ("exit", "end", "write memory", "configure terminal"):
                    if cmd not in extra:
                        extra.append(cmd)
                i += 1
            st["dirty"] = True

        out_lines = [f"{self.hostname}#configure terminal"]
        for c in commands:
            out_lines.append(f"{self.hostname}(config)# {c}")
        out_lines.append(f"{self.hostname}(config)# end")
        out_lines.append(f"%SYS-5-CONFIG_I: Bulk config applied by {self.creds.username}")
        return CommandExecResult(
            success=True,
            commands=commands,
            output="\n".join(out_lines),
            duration_ms=max(35, int((time.perf_counter() - start) * 1000) + 45),
        )

    def get_health(self) -> DeviceHealthData:
        with _MOCK_LOCK:
            st = self._get_state()
            ports: list[PortData] = st["ports"]
            up = sum(1 for p in ports if p.status == "connected")
            poe_used = round(sum(p.poe_watts for p in ports), 1)
            poe_budget = 740.0 if len(ports) > 30 else 370.0

        # Deterministic realistic metrics; make Core DC switch show elevated CPU/RAM for Alerting demo!
        host_lower = self.hostname.lower()
        if "core" in host_lower or "dc" in host_lower:
            cpu, mem, temp, uptime = 84, 78, 52, "142 gün, 6 saat"
        elif "kat2" in host_lower:
            cpu, mem, temp, uptime = 46, 88, 45, "89 gün, 14 saat"
        else:
            cpu, mem, temp, uptime = 24, 51, 39, "64 gün, 11 saat"

        return DeviceHealthData(
            cpu_percent=cpu,
            memory_percent=mem,
            temperature_c=temp,
            uptime=uptime,
            interfaces_up=up,
            interfaces_total=len(ports),
            poe_used_watts=poe_used,
            poe_budget_watts=poe_budget,
        )

    def get_routing_table(self) -> list[RouteEntry]:
        with _MOCK_LOCK:
            st = self._get_state()
            return copy.deepcopy(st["routes"])

    def get_ospf_networks(self) -> list[OspfNetworkEntry]:
        with _MOCK_LOCK:
            st = self._get_state()
            return copy.deepcopy(st["ospf_networks"])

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

        prefix_len = ipaddress.IPv4Network(f"0.0.0.0/{mask}").prefixlen
        cidr = f"{destination}/{prefix_len}"
        proto = "S*" if cidr == "0.0.0.0/0" else "S"

        with _MOCK_LOCK:
            st = self._get_state()
            st["routes"] = [
                r
                for r in st["routes"]
                if not (r.network == cidr and r.next_hop == next_hop and r.protocol.startswith("S"))
            ]
            st["routes"].append(
                RouteEntry(
                    protocol=proto,
                    network=cidr,
                    mask=mask,
                    next_hop=next_hop,
                    interface="Vlan99",
                    admin_distance=admin_distance,
                    metric=0,
                    name=name,
                )
            )
            st["dirty"] = True

        out = f"{self.hostname}(config)# {cmd}\n%SYS-5-CONFIG_I: Static route {cidr} via {next_hop} added."
        return CommandExecResult(True, [cmd], out, 38)

    def delete_static_route(self, destination: str, mask: str, next_hop: str) -> CommandExecResult:
        cmd = f"no ip route {destination} {mask} {next_hop}"
        prefix_len = ipaddress.IPv4Network(f"0.0.0.0/{mask}").prefixlen
        cidr = f"{destination}/{prefix_len}"
        with _MOCK_LOCK:
            st = self._get_state()
            st["routes"] = [
                r
                for r in st["routes"]
                if not (r.network == cidr and r.next_hop == next_hop and r.protocol.startswith("S"))
            ]
            st["dirty"] = True
        out = f"{self.hostname}(config)# {cmd}\n%SYS-5-CONFIG_I: Static route {cidr} via {next_hop} removed."
        return CommandExecResult(True, [cmd], out, 35)

    def add_ospf_network(self, process_id: int, network: str, wildcard: str, area: str) -> CommandExecResult:
        cmds = [f"router ospf {process_id}", f"network {network} {wildcard} area {area}", "exit"]
        with _MOCK_LOCK:
            st = self._get_state()
            exists = any(
                n.process_id == process_id and n.network == network and n.wildcard == wildcard and n.area == area
                for n in st["ospf_networks"]
            )
            if not exists:
                st["ospf_networks"].append(
                    OspfNetworkEntry(
                        process_id=process_id,
                        router_id=self.creds.host,
                        network=network,
                        wildcard=wildcard,
                        area=area,
                    )
                )
            st["dirty"] = True
        out = (
            f"{self.hostname}(config)# router ospf {process_id}\n"
            f"{self.hostname}(config-router)# network {network} {wildcard} area {area}\n"
            f"%OSPF-5-ADJCHG: Process {process_id}, Network {network} advertised in Area {area}."
        )
        return CommandExecResult(True, cmds, out, 46)

    def delete_ospf_network(self, process_id: int, network: str, wildcard: str, area: str) -> CommandExecResult:
        cmds = [f"router ospf {process_id}", f"no network {network} {wildcard} area {area}", "exit"]
        with _MOCK_LOCK:
            st = self._get_state()
            st["ospf_networks"] = [
                n
                for n in st["ospf_networks"]
                if not (n.process_id == process_id and n.network == network and n.wildcard == wildcard and n.area == area)
            ]
            st["dirty"] = True
        out = f"{self.hostname}(config-router)# no network {network} {wildcard} area {area}\n%OSPF-5-ADJCHG: Network removed."
        return CommandExecResult(True, cmds, out, 40)

    def run_cli_show(self, command: str) -> CommandExecResult:
        self._check_line(command)
        cmd = command.strip()
        low = cmd.lower()
        with _MOCK_LOCK:
            st = self._get_state()
            if low.startswith("show version"):
                out = (
                    f"Cisco IOS XE Software, Version {st['ios_version']}\n"
                    f"Cisco Catalyst {st['model']} (Mock Simulator)\n"
                    f"{st['hostname']} uptime is 89 days, 14 hours, 22 minutes\n"
                    f"System image file is \"flash:packages.conf\"\n"
                    f"Base Ethernet MAC Address : c0:62:6b:aa:bb:cc"
                )
            elif low.startswith("show ip interface brief") or low.startswith("sh ip int br"):
                lines = ["Interface                  IP-Address      OK? Method Status                Protocol"]
                lines.append(f"Vlan99                     {self.creds.host:<15} YES NVRAM  up                    up")
                for p in st["ports"][:12]:
                    st_txt = "up" if p.status == "connected" else ("administratively down" if p.admin_status == "down" else "down")
                    proto = "up" if p.status == "connected" else "down"
                    lines.append(f"{p.name:<26} unassigned      YES unset  {st_txt:<21} {proto}")
                out = "\n".join(lines)
            elif low.startswith("show ip route") or low.startswith("sh ip route"):
                lines = ["Codes: L - local, C - connected, S - static, O - OSPF, IA - OSPF inter area", ""]
                for r in st["routes"]:
                    if r.next_hop == "directly connected":
                        lines.append(f"{r.protocol:<4} {r.network:<20} is directly connected, {r.interface}")
                    else:
                        lines.append(f"{r.protocol:<4} {r.network:<20} [{r.admin_distance}/{r.metric}] via {r.next_hop}, {r.interface}")
                out = "\n".join(lines)
            elif low.startswith("show ip ospf neighbor") or low.startswith("sh ip ospf nei"):
                out = (
                    "Neighbor ID     Pri   State           Dead Time   Address         Interface\n"
                    "10.10.1.254       1   FULL/DR         00:00:34    10.10.1.254     TenGigabitEthernet1/1/1\n"
                    "10.10.1.253       1   FULL/BDR        00:00:37    10.10.1.253     TenGigabitEthernet1/1/2"
                )
            elif low.startswith("show cdp neighbors") or low.startswith("sh cdp nei"):
                out = (
                    "Device ID        Local Intrfce     Holdtme    Capability  Platform  Port ID\n"
                    "CORE-SW-01       Ten 1/1/1         142        R S I       C9500-48Y Ten 1/0/1\n"
                    "CORE-SW-02       Ten 1/1/2         158        R S I       C9500-48Y Ten 1/0/2\n"
                    "AP-KAT1-KUZEY    Gig 1/0/1         121        T B I       C9120AXI  Gig 0"
                )
            elif low.startswith("show mac address-table") or low.startswith("sh mac"):
                lines = ["Vlan    Mac Address       Type        Ports", "----    -----------       --------    -----"]
                for p in st["ports"]:
                    for mac in p.connected_macs:
                        lines.append(f"{p.vlan:<7} {mac:<17} DYNAMIC     {p.short_name}")
                out = "\n".join(lines)
            elif low.startswith("show power inline") or low.startswith("sh power"):
                lines = ["Interface Admin  Oper       Power   Device              Class Max", "                            (Watts)"]
                for p in st["ports"]:
                    if p.poe_supported and p.poe_status == "on":
                        lines.append(f"{p.short_name:<9} auto   on         {p.poe_watts:<7.1f} IEEE PD             3     30.0")
                out = "\n".join(lines)
            elif low.startswith("show running-config") or low.startswith("sh run"):
                out = self.get_running_config()
            elif low.startswith("show logging") or low.startswith("sh log"):
                out = (
                    "Syslog logging: enabled (0 messages dropped)\n"
                    f"*Dec 07 18:10:02.114: %LINEPROTO-5-UPDOWN: Line protocol on Interface GigabitEthernet1/0/5, changed state to up\n"
                    f"*Dec 07 18:44:19.882: %SYS-5-CONFIG_I: Configured from console by {self.creds.username} on vty0\n"
                    f"*Dec 07 19:02:11.005: %OSPF-5-ADJCHG: Process 1, Nbr 10.10.1.254 on Te1/1/1 from LOADING to FULL"
                )
            elif low.startswith("ping "):
                target = cmd.split()[1] if len(cmd.split()) > 1 else "10.10.1.1"
                out = (
                    f"Type escape sequence to abort.\n"
                    f"Sending 5, 100-byte ICMP Echos to {target}, timeout is 2 seconds:\n"
                    f"!!!!!\n"
                    f"Success rate is 100 percent (5/5), round-trip min/avg/max = 1/2/4 ms"
                )
            elif low.startswith("traceroute "):
                target = cmd.split()[1] if len(cmd.split()) > 1 else "10.10.1.1"
                out = (
                    f"Tracing the route to {target}\n"
                    f"  1 10.10.1.254 1 msec 1 msec 1 msec\n"
                    f"  2 {target} 2 msec 2 msec 3 msec"
                )
            else:
                out = f"{self.hostname}# {cmd}\n(Simülatör çıktısı: komut başarıyla işlendi.)"
        return CommandExecResult(True, [cmd], out, 28)

    def get_capabilities(self) -> DeviceCapabilities:
        with _MOCK_LOCK:
            st = self._get_state()
            return DeviceCapabilities(
                license_tier=st["license_tier"],
                bgp_supported=st["bgp_supported"],
                bgp_active=st["bgp_active"],
                bgp_reason=st["bgp_reason"],
                acl_supported=True,
                prefix_list_supported=True,
                route_map_supported=True,
            )

    def get_acls(self) -> list[AclRuleEntry]:
        with _MOCK_LOCK:
            return copy.deepcopy(self._get_state()["acls"])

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
        if acl_type == "standard":
            rule_cmd = f"{seq} {action} {source}"
        else:
            rule_cmd = f"{seq} {action} {protocol} {source} {destination}" + (f" {port}" if port else "")
        cmds = [f"ip access-list {acl_type} {acl_name}", rule_cmd, "exit"]
        with _MOCK_LOCK:
            st = self._get_state()
            st["acls"] = [a for a in st["acls"] if not (a.acl_name == acl_name and a.seq == seq)]
            st["acls"].append(
                AclRuleEntry(acl_name, acl_type, seq, action, protocol, source, destination, port, 0)
            )
            st["acls"].sort(key=lambda x: (x.acl_name, x.seq))
            st["dirty"] = True
        return CommandExecResult(True, cmds, f"{self.hostname}(config-ext-nacl)# {rule_cmd}\n%SYS-5-CONFIG_I: ACL updated.", 32)

    def delete_acl_rule(self, acl_name: str, acl_type: str, seq: int) -> CommandExecResult:
        cmds = [f"ip access-list {acl_type} {acl_name}", f"no {seq}", "exit"]
        with _MOCK_LOCK:
            st = self._get_state()
            st["acls"] = [a for a in st["acls"] if not (a.acl_name == acl_name and a.seq == seq)]
            st["dirty"] = True
        return CommandExecResult(True, cmds, f"{self.hostname}(config-ext-nacl)# no {seq}\n%SYS-5-CONFIG_I: ACL entry removed.", 30)

    def get_prefix_lists(self) -> list[PrefixListEntry]:
        with _MOCK_LOCK:
            return copy.deepcopy(self._get_state()["prefix_lists"])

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
        with _MOCK_LOCK:
            st = self._get_state()
            st["prefix_lists"] = [p for p in st["prefix_lists"] if not (p.name == name and p.seq == seq)]
            st["prefix_lists"].append(PrefixListEntry(name, seq, action, prefix, ge, le))
            st["prefix_lists"].sort(key=lambda x: (x.name, x.seq))
            st["dirty"] = True
        return CommandExecResult(True, [cmd], f"{self.hostname}(config)# {cmd}\n%SYS-5-CONFIG_I: Prefix-list updated.", 30)

    def delete_prefix_list_entry(self, name: str, seq: int) -> CommandExecResult:
        cmd = f"no ip prefix-list {name} seq {seq}"
        with _MOCK_LOCK:
            st = self._get_state()
            st["prefix_lists"] = [p for p in st["prefix_lists"] if not (p.name == name and p.seq == seq)]
            st["dirty"] = True
        return CommandExecResult(True, [cmd], f"{self.hostname}(config)# {cmd}\n%SYS-5-CONFIG_I: Prefix-list entry removed.", 28)

    def get_route_maps(self) -> list[RouteMapEntry]:
        with _MOCK_LOCK:
            return copy.deepcopy(self._get_state()["route_maps"])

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

        with _MOCK_LOCK:
            st = self._get_state()
            st["route_maps"] = [rm for rm in st["route_maps"] if not (rm.name == name and rm.seq == seq)]
            st["route_maps"].append(
                RouteMapEntry(name, seq, action, match_prefix_list, match_acl, set_local_pref, set_metric, set_as_path_prepend)
            )
            st["route_maps"].sort(key=lambda x: (x.name, x.seq))
            st["dirty"] = True
        return CommandExecResult(True, cmds, "\n".join(f"{self.hostname}(config-route-map)# {c}" for c in cmds), 35)

    def delete_route_map_entry(self, name: str, seq: int) -> CommandExecResult:
        cmd = f"no route-map {name} permit {seq}"
        with _MOCK_LOCK:
            st = self._get_state()
            st["route_maps"] = [rm for rm in st["route_maps"] if not (rm.name == name and rm.seq == seq)]
            st["dirty"] = True
        return CommandExecResult(True, [cmd], f"{self.hostname}(config)# {cmd}\n%SYS-5-CONFIG_I: Route-map removed.", 28)

    def get_bgp_summary(self) -> BgpSummaryData:
        with _MOCK_LOCK:
            st = self._get_state()
            caps = self.get_capabilities()
            return BgpSummaryData(
                capabilities=caps,
                local_as=st["bgp_local_as"],
                router_id=self.creds.host if st["bgp_active"] else "",
                neighbors=copy.deepcopy(st["bgp_neighbors"]),
                networks=list(st["bgp_networks"]),
            )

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

        with _MOCK_LOCK:
            st = self._get_state()
            st["bgp_active"] = True
            st["bgp_local_as"] = local_as
            st["bgp_reason"] = f"BGP aktif (Local AS {local_as})."
            st["bgp_neighbors"] = [n for n in st["bgp_neighbors"] if n.neighbor_ip != neighbor_ip]
            st["bgp_neighbors"].append(
                BgpNeighborEntry(neighbor_ip, remote_as, description, "Established", 12, "00:00:05", route_map_in, route_map_out)
            )
            st["dirty"] = True
        out = "\n".join(f"{self.hostname}(config-router)# {c}" for c in cmds) + f"\n%BGP-5-ADJCHANGE: neighbor {neighbor_ip} Up"
        return CommandExecResult(True, cmds, out, 52)

    def delete_bgp_neighbor(self, local_as: int, neighbor_ip: str) -> CommandExecResult:
        cmds = [f"router bgp {local_as}", f"no neighbor {neighbor_ip}", "exit"]
        with _MOCK_LOCK:
            st = self._get_state()
            st["bgp_neighbors"] = [n for n in st["bgp_neighbors"] if n.neighbor_ip != neighbor_ip]
            st["dirty"] = True
        return CommandExecResult(True, cmds, f"{self.hostname}(config-router)# no neighbor {neighbor_ip}\n%BGP-5-ADJCHANGE: neighbor {neighbor_ip} Down", 40)

    def add_bgp_network(self, local_as: int, network_cidr: str) -> CommandExecResult:
        net = ipaddress.IPv4Network(network_cidr, strict=False)
        cmds = [f"router bgp {local_as}", f"network {net.network_address} mask {net.netmask}", "exit"]
        with _MOCK_LOCK:
            st = self._get_state()
            st["bgp_active"] = True
            st["bgp_local_as"] = local_as
            if str(net) not in st["bgp_networks"]:
                st["bgp_networks"].append(str(net))
            st["dirty"] = True
        return CommandExecResult(True, cmds, f"{self.hostname}(config-router)# network {net.network_address} mask {net.netmask}", 36)

    def delete_bgp_network(self, local_as: int, network_cidr: str) -> CommandExecResult:
        net = ipaddress.IPv4Network(network_cidr, strict=False)
        cmds = [f"router bgp {local_as}", f"no network {net.network_address} mask {net.netmask}", "exit"]
        with _MOCK_LOCK:
            st = self._get_state()
            st["bgp_networks"] = [n for n in st["bgp_networks"] if n != str(net)]
            st["dirty"] = True
        return CommandExecResult(True, cmds, f"{self.hostname}(config-router)# no network {net.network_address} mask {net.netmask}", 34)

    def get_neighbors(self) -> list[NeighborEntry]:
        if "offline" in self.hostname.lower() or self.creds.host.endswith(".254"):
            return []
        hn = self.hostname.upper()
        if "CORE" in hn or "NX" in hn or self.creds.device_type == "cisco_nxos":
            return [
                NeighborEntry("Ethernet1/49", "SW-IST-KAT1-01", "TenGigabitEthernet1/1/1", "10.10.10.11", "cisco C9200L-24P-4X", "CDP", "Switch IGMP"),
                NeighborEntry("Ethernet1/50", "SW-IST-KAT2-02", "TenGigabitEthernet1/1/1", "10.10.10.12", "cisco C9300-48P", "CDP", "Switch IGMP"),
                NeighborEntry("Ethernet1/48", "FW-FORTIGATE-01", "port1", "10.10.99.1", "FortiGate-200F", "LLDP", "Router Firewall"),
                NeighborEntry("Ethernet1/47", "ISP-METRO-RTR", "GigabitEthernet0/0/0", "195.175.1.1", "Cisco ASR1001-X", "CDP", "Router"),
            ]
        if "KAT1" in hn:
            return [
                NeighborEntry("TenGigabitEthernet1/1/1", "SW-ANK-DC-CORE01", "Ethernet1/49", "10.20.1.1", "N9K-C93180YC-FX3", "CDP", "Router Switch"),
                NeighborEntry("TenGigabitEthernet1/1/2", "SW-IST-KAT2-02", "TenGigabitEthernet1/1/2", "10.10.10.12", "cisco C9300-48P", "CDP", "Switch IGMP"),
                NeighborEntry("GigabitEthernet1/0/1", "AP-KAT1-KUZEY", "GigabitEthernet0", "10.10.30.11", "cisco AIR-AP2802I-E-K9", "CDP", "Trans-Bridge"),
                NeighborEntry("GigabitEthernet1/0/2", "AP-KAT1-GUNEY", "GigabitEthernet0", "10.10.30.12", "cisco AIR-AP2802I-E-K9", "CDP", "Trans-Bridge"),
            ]
        if "KAT2" in hn:
            return [
                NeighborEntry("TenGigabitEthernet1/1/1", "SW-ANK-DC-CORE01", "Ethernet1/50", "10.20.1.1", "N9K-C93180YC-FX3", "CDP", "Router Switch"),
                NeighborEntry("TenGigabitEthernet1/1/2", "SW-IST-KAT1-01", "TenGigabitEthernet1/1/2", "10.10.10.11", "cisco C9200L-24P-4X", "CDP", "Switch IGMP"),
                NeighborEntry("GigabitEthernet1/0/1", "AP-KAT2-MERKEZ", "GigabitEthernet0", "10.10.30.21", "cisco C9120AXI-E", "CDP", "Trans-Bridge"),
                NeighborEntry("GigabitEthernet1/0/24", "FW-FORTIGATE-01", "port2", "10.10.99.1", "FortiGate-200F", "LLDP", "Router Firewall"),
            ]
        return [
            NeighborEntry("TenGigabitEthernet1/1/1", "SW-ANK-DC-CORE01", "Ethernet1/51", "10.20.1.1", "N9K-C93180YC-FX3", "CDP", "Router Switch"),
            NeighborEntry("GigabitEthernet1/0/1", f"AP-{self.hostname}-01", "GigabitEthernet0", f"10.10.30.{_device_octet(self.creds.host)}", "cisco C9120AXI-E", "CDP", "Trans-Bridge"),
        ]

    def get_hardware_inventory(self) -> HardwareInventoryData:
        digest = hashlib.md5(f"{self.hostname}:{self.creds.host}".encode("utf-8")).hexdigest().upper()
        sn_base = f"FCW26{digest[:6]}"
        model_pid = (self.model or "C9200L-24P-4X").replace("Catalyst ", "").replace("Nexus ", "N9K-")
        is_stack = "9300" in model_pid or "KAT2" in self.hostname.upper()
        is_nexus = self.creds.device_type == "cisco_nxos" or "N9K" in model_pid

        components: list[HardwareComponent] = [
            HardwareComponent(
                name="Switch 1" if not is_nexus else "Chassis",
                description=self.model or model_pid,
                pid=model_pid,
                vid="V02",
                serial_number=sn_base,
                component_type="chassis",
            ),
            HardwareComponent(
                name="Switch 1 - Power Supply A",
                description="Cisco 715W AC Config 1 Power Supply",
                pid="PWR-C1-715WAC-P" if not is_nexus else "NXA-PAC-650W-PI",
                vid="V01",
                serial_number=f"DCC25{digest[6:12]}",
                component_type="psu",
            ),
            HardwareComponent(
                name="Switch 1 - Power Supply B",
                description="Cisco 715W AC Redundant Power Supply",
                pid="PWR-C1-715WAC-P" if not is_nexus else "NXA-PAC-650W-PI",
                vid="V01",
                serial_number=f"DCC25{digest[12:18]}",
                component_type="psu",
            ),
            HardwareComponent(
                name="Switch 1 - Fan Tray 1",
                description="System Cooling Fan Module",
                pid="FAN-T2" if not is_nexus else "NXA-FAN-30CFM-F",
                vid="V01",
                serial_number=f"FDO25{digest[18:24]}",
                component_type="fan",
            ),
            HardwareComponent(
                name="TenGigabitEthernet1/1/1" if not is_nexus else "Ethernet1/49",
                description="10GBASE-SR SFP+ Transceiver",
                pid="SFP-10G-SR",
                vid="V03",
                serial_number=f"AGM24{digest[2:8]}",
                component_type="sfp",
            ),
            HardwareComponent(
                name="TenGigabitEthernet1/1/2" if not is_nexus else "Ethernet1/50",
                description="10GBASE-SR SFP+ Transceiver",
                pid="SFP-10G-SR",
                vid="V03",
                serial_number=f"AGM24{digest[8:14]}",
                component_type="sfp",
            ),
        ]

        stack_members = [
            StackMemberInfo(
                switch_num=1,
                role="Active",
                mac_address=f"00:1e:be:{digest[0:2].lower()}:{digest[2:4].lower()}:01",
                priority=15,
                state="Ready",
                model=model_pid,
                serial_number=sn_base,
            )
        ]

        if is_stack:
            sn2 = f"FCW26{digest[10:16]}"
            components.insert(
                1,
                HardwareComponent(
                    name="Switch 2",
                    description=f"{self.model or model_pid} (Stack Member)",
                    pid=model_pid,
                    vid="V02",
                    serial_number=sn2,
                    component_type="stack_member",
                ),
            )
            stack_members.append(
                StackMemberInfo(
                    switch_num=2,
                    role="Standby",
                    mac_address=f"00:1e:be:{digest[0:2].lower()}:{digest[2:4].lower()}:02",
                    priority=10,
                    state="Ready",
                    model=model_pid,
                    serial_number=sn2,
                )
            )

        return HardwareInventoryData(
            chassis_serial=sn_base,
            stack_count=len(stack_members),
            psu_summary="2 / 2 Aktif (Yedekli)",
            fan_summary="OK (Normal)",
            components=components,
            stack_members=stack_members,
        )
