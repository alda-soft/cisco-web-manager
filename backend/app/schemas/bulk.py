from datetime import datetime
from typing import Any
import json

from pydantic import BaseModel, Field, field_validator


class BulkOperationRequest(BaseModel):
    template_type: str = Field(
        ...,
        pattern="^(create_vlan|set_ntp|set_syslog|set_banner|set_snmp|custom_config)$",
    )
    device_ids: list[int] = Field(..., min_length=1, max_length=200)
    params: dict[str, Any] = Field(default_factory=dict)
    save_config: bool = True

    @field_validator("params")
    @classmethod
    def _params_size(cls, v: dict[str, Any]) -> dict[str, Any]:
        if len(v) > 20 or len(json.dumps(v, default=str)) > 65536:
            raise ValueError("params çok büyük (en fazla 64 KB / 20 anahtar).")
        return v


class BulkDryRunTarget(BaseModel):
    device_id: int
    hostname: str
    ip_address: str
    status: str
    will_skip: bool
    skip_reason: str | None = None


class BulkDryRunResponse(BaseModel):
    allowed: bool
    blocked_reason: str | None = None
    title: str
    commands: list[str]
    targets: list[BulkDryRunTarget]


class BulkJobItemOut(BaseModel):
    id: int
    device_id: int | None
    device_hostname: str
    device_ip: str
    status: str
    output: str
    duration_ms: int

    model_config = {"from_attributes": True}


class BulkJobOut(BaseModel):
    id: int
    template_type: str
    title: str
    commands_text: str
    created_by: str
    save_config: bool
    total_devices: int
    succeeded_count: int
    failed_count: int
    skipped_count: int
    status: str
    created_at: datetime
    items: list[BulkJobItemOut] = Field(default_factory=list)

    model_config = {"from_attributes": True}
