from abc import ABC, abstractmethod
from dataclasses import dataclass, field


@dataclass
class DeviceCredentials:
    host: str
    port: int
    device_type: str  # cisco_ios | cisco_xe | cisco_nxos
    username: str
    password: str
    enable_secret: str = ""
    legacy_ssh: bool = False


@dataclass
class PortData:
    name: str
    short_name: str
    description: str
    status: str  # connected | notconnect | disabled | err-disabled
    admin_status: str  # up | down
    vlan: str  # "10" | "trunk" | "routed"
    mode: str  # access | trunk | routed
    duplex: str = "a-full"
    speed: str = "a-1000"
    media_type: str = "rj45"  # rj45 | sfp
    poe_supported: bool = True
    poe_status: str = "off"  # on | off | n/a
    poe_watts: float = 0.0
    connected_macs: list[str] = field(default_factory=list)


@dataclass
class VlanData:
    vlan_id: int
    name: str
    status: str = "active"


@dataclass
class MacEntry:
    mac_address: str  # normalized lowercase aa:bb:cc:dd:ee:ff
    vlan: str
    port_name: str
    entry_type: str = "DYNAMIC"


@dataclass
class ArpEntry:
    ip_address: str
    mac_address: str  # normalized lowercase aa:bb:cc:dd:ee:ff
    interface: str = ""


@dataclass
class ConnectionTestResult:
    success: bool
    message: str
    hostname: str | None = None
    model: str | None = None
    ios_version: str | None = None
    latency_ms: int = 0


@dataclass
class CommandExecResult:
    success: bool
    commands: list[str]
    output: str
    duration_ms: int = 0


@dataclass
class DeviceHealthData:
    cpu_percent: int
    memory_percent: int
    temperature_c: int
    uptime: str
    interfaces_up: int
    interfaces_total: int
    poe_used_watts: float = 0.0
    poe_budget_watts: float = 370.0


@dataclass
class RouteEntry:
    protocol: str  # C | L | S | S* | O | O IA | B | D
    network: str  # e.g. 0.0.0.0/0 or 10.10.10.0/24
    mask: str  # e.g. 255.255.255.0
    next_hop: str  # e.g. 10.10.1.1 or directly connected
    interface: str  # e.g. Vlan10, GigabitEthernet1/0/24
    admin_distance: int = 1
    metric: int = 0
    name: str = ""


@dataclass
class OspfNetworkEntry:
    process_id: int
    router_id: str
    network: str
    wildcard: str
    area: str


@dataclass
class DeviceCapabilities:
    license_tier: str
    bgp_supported: bool
    bgp_active: bool
    bgp_reason: str
    acl_supported: bool = True
    prefix_list_supported: bool = True
    route_map_supported: bool = True


@dataclass
class AclRuleEntry:
    acl_name: str
    acl_type: str  # extended | standard
    seq: int
    action: str  # permit | deny
    protocol: str  # ip | tcp | udp | icmp
    source: str
    destination: str
    port: str = ""
    hits: int = 0


@dataclass
class PrefixListEntry:
    name: str
    seq: int
    action: str  # permit | deny
    prefix: str  # e.g. 10.10.0.0/16
    ge: int | None = None
    le: int | None = None


@dataclass
class RouteMapEntry:
    name: str
    seq: int
    action: str  # permit | deny
    match_prefix_list: str = ""
    match_acl: str = ""
    set_local_pref: int | None = None
    set_metric: int | None = None
    set_as_path_prepend: str = ""


@dataclass
class BgpNeighborEntry:
    neighbor_ip: str
    remote_as: int
    description: str = ""
    state: str = "Established"
    prefixes_received: int = 0
    uptime: str = "00:00:00"
    route_map_in: str = ""
    route_map_out: str = ""


@dataclass
class BgpSummaryData:
    capabilities: DeviceCapabilities
    local_as: int | None = None
    router_id: str = ""
    neighbors: list[BgpNeighborEntry] = field(default_factory=list)
    networks: list[str] = field(default_factory=list)


@dataclass
class NeighborEntry:
    local_interface: str
    remote_device: str
    remote_interface: str
    remote_ip: str = ""
    platform: str = ""
    protocol: str = "CDP"  # CDP | LLDP
    capabilities: str = ""


@dataclass
class HardwareComponent:
    name: str
    description: str
    pid: str
    vid: str = ""
    serial_number: str = ""
    component_type: str = "chassis"  # chassis | module | psu | fan | sfp | stack_member


@dataclass
class StackMemberInfo:
    switch_num: int
    role: str  # Active | Standby | Member
    mac_address: str = ""
    priority: int = 1
    state: str = "Ready"
    model: str = ""
    serial_number: str = ""


@dataclass
class HardwareInventoryData:
    chassis_serial: str = ""
    stack_count: int = 1
    psu_summary: str = "OK"
    fan_summary: str = "OK"
    components: list[HardwareComponent] = field(default_factory=list)
    stack_members: list[StackMemberInfo] = field(default_factory=list)


def normalize_mac(raw: str) -> str:
    """Normalize Cisco (aabb.ccdd.eeff), Windows (AA-BB-CC-DD-EE-FF), or colon MAC into lowercase aa:bb:cc:dd:ee:ff."""
    cleaned = "".join(ch for ch in raw.lower() if ch in "0123456789abcdef")
    if len(cleaned) != 12:
        return raw.strip().lower()
    return ":".join(cleaned[i : i + 2] for i in range(0, 12, 2))


MAX_OUTPUT_CHARS = 2 * 1024 * 1024
_TRUNCATION_MARKER = "\n... [çıktı {n} karakter üzerinde kesildi] ..."


def cap_output(text: str, limit: int = MAX_OUTPUT_CHARS) -> str:
    """Truncate oversized device output (protects parsers/regexes and API responses)."""
    if isinstance(text, str) and len(text) > limit:
        return text[:limit] + _TRUNCATION_MARKER.format(n=limit)
    return text


class BaseCiscoDriver(ABC):
    @staticmethod
    def _check_lines(lines: list[str]) -> None:
        """Driver-boundary guard: every command sent to a device must be single-line printable ASCII.

        Raises UnsafeCommandError (a ValueError) which callers must let propagate.
        Banner commands are single-line (`banner motd ^C text ^C`), so they pass unchanged.
        """
        from app.services.command_safety import assert_safe_lines

        assert_safe_lines(list(lines))

    @classmethod
    def _check_line(cls, line: str) -> None:
        cls._check_lines([line])

    @abstractmethod
    def test_connection(self) -> ConnectionTestResult:
        pass

    @abstractmethod
    def get_ports(self) -> list[PortData]:
        pass

    @abstractmethod
    def get_vlans(self) -> list[VlanData]:
        pass

    def get_ports_and_vlans(self) -> tuple[list[PortData], list[VlanData]]:
        """Fetch ports and VLANs together (overridden by Netmiko to reuse a single SSH session)."""
        return self.get_ports(), self.get_vlans()

    @abstractmethod
    def get_running_config(self) -> str:
        pass

    @abstractmethod
    def get_mac_table(self) -> list[MacEntry]:
        pass

    @abstractmethod
    def get_arp_table(self) -> list[ArpEntry]:
        pass

    @abstractmethod
    def apply_port_commands(
        self,
        port_name: str,
        commands: list[str],
        *,
        description: str | None = None,
        vlan_id: int | None = None,
        admin_state: str | None = None,
    ) -> CommandExecResult:
        pass

    @abstractmethod
    def create_vlan(self, vlan_id: int, name: str) -> CommandExecResult:
        pass

    @abstractmethod
    def delete_vlan(self, vlan_id: int) -> CommandExecResult:
        pass

    @abstractmethod
    def reset_poe(self, port_name: str) -> CommandExecResult:
        pass

    @abstractmethod
    def save_config(self) -> CommandExecResult:
        pass

    @abstractmethod
    def execute_config_commands(self, commands: list[str]) -> CommandExecResult:
        pass

    @abstractmethod
    def get_health(self) -> DeviceHealthData:
        pass

    @abstractmethod
    def get_routing_table(self) -> list[RouteEntry]:
        pass

    @abstractmethod
    def get_ospf_networks(self) -> list[OspfNetworkEntry]:
        pass

    @abstractmethod
    def add_static_route(
        self,
        destination: str,
        mask: str,
        next_hop: str,
        admin_distance: int = 1,
        name: str = "",
    ) -> CommandExecResult:
        pass

    @abstractmethod
    def delete_static_route(self, destination: str, mask: str, next_hop: str) -> CommandExecResult:
        pass

    @abstractmethod
    def add_ospf_network(self, process_id: int, network: str, wildcard: str, area: str) -> CommandExecResult:
        pass

    @abstractmethod
    def delete_ospf_network(self, process_id: int, network: str, wildcard: str, area: str) -> CommandExecResult:
        pass

    @abstractmethod
    def run_cli_show(self, command: str) -> CommandExecResult:
        pass

    @abstractmethod
    def get_capabilities(self) -> DeviceCapabilities:
        pass

    @abstractmethod
    def get_acls(self) -> list[AclRuleEntry]:
        pass

    @abstractmethod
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
        pass

    @abstractmethod
    def delete_acl_rule(self, acl_name: str, acl_type: str, seq: int) -> CommandExecResult:
        pass

    @abstractmethod
    def get_prefix_lists(self) -> list[PrefixListEntry]:
        pass

    @abstractmethod
    def add_prefix_list_entry(
        self,
        name: str,
        seq: int,
        action: str,
        prefix: str,
        ge: int | None = None,
        le: int | None = None,
    ) -> CommandExecResult:
        pass

    @abstractmethod
    def delete_prefix_list_entry(self, name: str, seq: int) -> CommandExecResult:
        pass

    @abstractmethod
    def get_route_maps(self) -> list[RouteMapEntry]:
        pass

    @abstractmethod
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
        pass

    @abstractmethod
    def delete_route_map_entry(self, name: str, seq: int) -> CommandExecResult:
        pass

    @abstractmethod
    def get_bgp_summary(self) -> BgpSummaryData:
        pass

    @abstractmethod
    def add_bgp_neighbor(
        self,
        local_as: int,
        neighbor_ip: str,
        remote_as: int,
        description: str = "",
        route_map_in: str = "",
        route_map_out: str = "",
    ) -> CommandExecResult:
        pass

    @abstractmethod
    def delete_bgp_neighbor(self, local_as: int, neighbor_ip: str) -> CommandExecResult:
        pass

    @abstractmethod
    def add_bgp_network(self, local_as: int, network_cidr: str) -> CommandExecResult:
        pass

    @abstractmethod
    def delete_bgp_network(self, local_as: int, network_cidr: str) -> CommandExecResult:
        pass

    def get_neighbors(self) -> list[NeighborEntry]:
        return []

    def get_hardware_inventory(self) -> HardwareInventoryData:
        return HardwareInventoryData()
