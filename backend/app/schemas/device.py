from datetime import datetime
from pydantic import BaseModel, Field


class DeviceLocationCreate(BaseModel):
    name: str = Field(..., min_length=2, max_length=150)
    description: str = Field(default="", max_length=300)


class DeviceLocationOut(BaseModel):
    id: int
    name: str
    description: str
    device_count: int = 0
    created_at: datetime


class CredentialProfileCreate(BaseModel):
    name: str = Field(..., min_length=2, max_length=120)
    description: str = Field(default="", max_length=300)
    username: str = Field(..., min_length=1, max_length=120)
    password: str = Field(..., min_length=1, max_length=200)
    enable_secret: str = Field(default="", max_length=200)


class CredentialProfileUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=120)
    description: str | None = Field(default=None, max_length=300)
    username: str | None = Field(default=None, min_length=1, max_length=120)
    password: str | None = Field(default=None, min_length=1, max_length=200)
    enable_secret: str | None = Field(default=None, max_length=200)


class CredentialProfileOut(BaseModel):
    id: int
    name: str
    description: str
    username: str
    has_enable_secret: bool
    device_count: int = 0
    created_at: datetime


class DeviceCreate(BaseModel):
    hostname: str = Field(..., min_length=2, max_length=150)
    ip_address: str = Field(..., min_length=3, max_length=255)
    ssh_port: int = Field(default=22, ge=1, le=65535)
    device_type: str = Field(default="cisco_ios", pattern="^(cisco_ios|cisco_xe|cisco_nxos)$")
    driver_mode: str = Field(default="netmiko", pattern="^(mock|netmiko)$")
    legacy_ssh: bool = False
    model: str = Field(default="Catalyst 9200L-24P-4G", max_length=120)
    ios_version: str = Field(default="17.9.4a", max_length=120)
    location: str = Field(default="Merkez", max_length=150)
    tags: str = Field(default="", max_length=300)
    credential_profile_id: int | None = None
    custom_username: str = Field(default="", max_length=120)
    custom_password: str = Field(default="", max_length=200)
    custom_enable_secret: str = Field(default="", max_length=200)


class DeviceUpdate(BaseModel):
    hostname: str | None = Field(default=None, min_length=2, max_length=150)
    ip_address: str | None = Field(default=None, min_length=3, max_length=255)
    ssh_port: int | None = Field(default=None, ge=1, le=65535)
    device_type: str | None = Field(default=None, pattern="^(cisco_ios|cisco_xe|cisco_nxos)$")
    driver_mode: str | None = Field(default=None, pattern="^(mock|netmiko)$")
    legacy_ssh: bool | None = None
    model: str | None = Field(default=None, max_length=120)
    ios_version: str | None = Field(default=None, max_length=120)
    location: str | None = Field(default=None, max_length=150)
    tags: str | None = Field(default=None, max_length=300)
    credential_profile_id: int | None = None
    custom_username: str | None = None
    custom_password: str | None = None
    custom_enable_secret: str | None = None


class DeviceConnectionTestRequest(BaseModel):
    ip_address: str
    ssh_port: int = Field(default=22, ge=1, le=65535)
    device_type: str = Field(default="cisco_ios", pattern="^(cisco_ios|cisco_xe|cisco_nxos)$")
    driver_mode: str = Field(default="netmiko", pattern="^(mock|netmiko)$")
    legacy_ssh: bool = False
    credential_profile_id: int | None = None
    custom_username: str = ""
    custom_password: str = ""
    custom_enable_secret: str = ""


class DeviceConnectionTestResponse(BaseModel):
    success: bool
    message: str
    hostname: str | None = None
    model: str | None = None
    ios_version: str | None = None
    latency_ms: int = 0


class DeviceOut(BaseModel):
    id: int
    hostname: str
    ip_address: str
    ssh_port: int
    device_type: str
    driver_mode: str
    legacy_ssh: bool
    model: str
    ios_version: str
    location: str
    tags: str
    credential_profile_id: int | None = None
    credential_profile_name: str | None = None
    has_custom_credentials: bool = False
    status: str
    protected_port_count: int = 0
    last_checked_at: datetime | None = None
    last_backup_at: datetime | None = None
    created_at: datetime


class RunningConfigOut(BaseModel):
    device_id: int
    hostname: str
    masked: bool
    config: str
