from datetime import datetime, timezone
from sqlalchemy import Boolean, DateTime, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class AlertEvent(Base):
    __tablename__ = "alert_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    severity: Mapped[str] = mapped_column(String(20), default="warning", index=True, nullable=False)  # critical | warning | info
    category: Mapped[str] = mapped_column(String(40), index=True, nullable=False)  # device_offline | high_cpu | high_memory | config_drift
    device_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    device_hostname: Mapped[str] = mapped_column(String(150), default="", index=True, nullable=False)

    title: Mapped[str] = mapped_column(String(200), nullable=False)
    message: Mapped[str] = mapped_column(Text, default="", nullable=False)
    notified_channels: Mapped[str] = mapped_column(String(200), default="", nullable=False)  # e.g. "teams,slack,email"

    is_acknowledged: Mapped[bool] = mapped_column(Boolean, default=False, index=True, nullable=False)
    acknowledged_by: Mapped[str] = mapped_column(String(100), default="", nullable=False)
    acknowledged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True, nullable=False)
