from pydantic import BaseModel, Field, field_validator

from app.services.command_safety import TURKISH_CHAR_ERROR, UnsafeCommandError, assert_safe_line


class PortOut(BaseModel):
    name: str
    short_name: str
    description: str
    status: str  # connected | notconnect | disabled | err-disabled
    admin_status: str  # up | down
    vlan: str  # e.g. "10" or "trunk"
    mode: str  # access | trunk | routed
    duplex: str
    speed: str
    media_type: str  # rj45 | sfp
    poe_supported: bool = False
    poe_status: str = "off"  # on | off | n/a
    poe_watts: float = 0.0
    mac_count: int = 0
    connected_macs: list[str] = Field(default_factory=list)
    is_protected: bool = False
    protected_reason: str | None = None


class VlanOut(BaseModel):
    vlan_id: int
    name: str
    status: str = "active"
    port_count: int = 0


class DevicePortsResponse(BaseModel):
    device_id: int
    hostname: str
    model: str
    driver_mode: str
    ports: list[PortOut]
    vlans: list[VlanOut]


class PortChangeRequest(BaseModel):
    description: str | None = Field(default=None, max_length=200)
    vlan_id: int | None = Field(default=None, ge=1, le=4094)
    admin_state: str | None = Field(default=None, pattern="^(up|down)$")
    save_config: bool | None = None  # None -> follow system auto_write_memory setting

    @field_validator("description")
    @classmethod
    def _description_is_safe_line(cls, v: str | None) -> str | None:
        if v is None:
            return v
        try:
            assert_safe_line(v.strip())
        except UnsafeCommandError as exc:
            if str(exc) == TURKISH_CHAR_ERROR:
                raise ValueError(TURKISH_CHAR_ERROR)
            raise ValueError(f"Geçersiz açıklama: {exc}")
        return v


class DryRunResponse(BaseModel):
    device_id: int
    hostname: str
    port_name: str
    allowed: bool
    blocked_reason: str | None = None
    commands: list[str]
    summary: str
    before: dict
    after: dict


class PortActionResult(BaseModel):
    success: bool
    message: str
    commands: list[str]
    output: str
    saved_config: bool = False
    port: PortOut | None = None


class ProtectedPortToggleRequest(BaseModel):
    is_protected: bool
    reason: str = Field(default="Uplink / Kritik Port", max_length=255)
