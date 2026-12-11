from datetime import datetime
from pydantic import BaseModel


class AuditLogOut(BaseModel):
    id: int
    user_id: int | None
    username: str
    role: str
    ip_address: str
    device_id: int | None
    device_hostname: str
    action: str
    target: str
    before_state: str
    after_state: str
    summary: str
    status: str
    created_at: datetime

    model_config = {"from_attributes": True}


class AuthLogOut(BaseModel):
    id: int
    username: str
    auth_source: str
    ip_address: str
    event_type: str
    details: str
    success: bool
    created_at: datetime

    model_config = {"from_attributes": True}


class CommandLogOut(BaseModel):
    id: int
    user_id: int | None
    username: str
    device_id: int | None
    device_hostname: str
    commands: str
    output: str
    dry_run: bool
    success: bool
    duration_ms: int
    created_at: datetime

    model_config = {"from_attributes": True}
