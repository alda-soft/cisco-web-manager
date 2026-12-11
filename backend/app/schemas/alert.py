from datetime import datetime
from pydantic import BaseModel


class AlertEventOut(BaseModel):
    id: int
    severity: str
    category: str
    device_id: int | None
    device_hostname: str
    title: str
    message: str
    notified_channels: str
    is_acknowledged: bool
    acknowledged_by: str
    acknowledged_at: datetime | None
    created_at: datetime

    model_config = {"from_attributes": True}


class DeviceHealthItem(BaseModel):
    device_id: int
    hostname: str
    ip_address: str
    location: str
    model: str
    status: str
    cpu_percent: int
    memory_percent: int
    temperature_c: int
    uptime: str
    interfaces_up: int
    interfaces_total: int
    poe_used_watts: float
    poe_budget_watts: float
    config_drift: bool = False
    cpu_alert: bool = False
    memory_alert: bool = False


class HealthOverviewResponse(BaseModel):
    cpu_threshold: int
    memory_threshold: int
    checked_at: datetime
    devices: list[DeviceHealthItem]
    new_alerts_created: int = 0


class TestNotificationResponse(BaseModel):
    success: bool
    channels_tested: list[str]
    details: list[str]
