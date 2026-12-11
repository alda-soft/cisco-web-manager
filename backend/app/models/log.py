from datetime import datetime, timezone
from sqlalchemy import Boolean, DateTime, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    user_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    username: Mapped[str] = mapped_column(String(100), index=True, nullable=False)
    role: Mapped[str] = mapped_column(String(50), default="", nullable=False)
    ip_address: Mapped[str] = mapped_column(String(64), default="", nullable=False)

    device_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    device_hostname: Mapped[str] = mapped_column(String(150), default="", index=True, nullable=False)

    action: Mapped[str] = mapped_column(String(100), index=True, nullable=False)
    target: Mapped[str] = mapped_column(String(150), default="", nullable=False)
    before_state: Mapped[str] = mapped_column(Text, default="", nullable=False)
    after_state: Mapped[str] = mapped_column(Text, default="", nullable=False)
    summary: Mapped[str] = mapped_column(String(500), default="", nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="success", nullable=False)  # success | failed | blocked

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True, nullable=False)


class AuthLog(Base):
    __tablename__ = "auth_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    username: Mapped[str] = mapped_column(String(100), index=True, nullable=False)
    auth_source: Mapped[str] = mapped_column(String(20), default="local", nullable=False)
    ip_address: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    event_type: Mapped[str] = mapped_column(String(50), index=True, nullable=False)
    details: Mapped[str] = mapped_column(String(500), default="", nullable=False)
    success: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True, nullable=False)


class CommandLog(Base):
    __tablename__ = "command_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    user_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    username: Mapped[str] = mapped_column(String(100), index=True, nullable=False)
    device_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    device_hostname: Mapped[str] = mapped_column(String(150), default="", index=True, nullable=False)

    commands: Mapped[str] = mapped_column(Text, nullable=False)
    output: Mapped[str] = mapped_column(Text, default="", nullable=False)
    dry_run: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    success: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    duration_ms: Mapped[int] = mapped_column(Integer, default=0, nullable=False)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True, nullable=False)
