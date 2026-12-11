from datetime import datetime
from pydantic import BaseModel, Field


class CreateBackupRequest(BaseModel):
    note: str = Field(default="", max_length=300)


class ConfigBackupOut(BaseModel):
    id: int
    device_id: int
    device_hostname: str
    trigger_type: str
    created_by: str
    note: str
    config_hash: str
    line_count: int
    size_bytes: int
    has_changes: bool
    created_at: datetime

    model_config = {"from_attributes": True}


class ConfigBackupDetailOut(ConfigBackupOut):
    masked: bool
    config_text: str


class DiffRow(BaseModel):
    kind: str  # equal | added | removed | changed
    left_line_no: int | None = None
    right_line_no: int | None = None
    left_text: str = ""
    right_text: str = ""


class ConfigDiffResponse(BaseModel):
    device_id: int
    hostname: str
    masked: bool
    left_backup: ConfigBackupOut
    right_backup: ConfigBackupOut
    identical: bool
    added_lines: int
    removed_lines: int
    rows: list[DiffRow]
