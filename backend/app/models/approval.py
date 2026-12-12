from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


class ChangeRequest(Base):
    """4-Eyes (Four-Eyes Principle) Change Approval Queue."""

    __tablename__ = "change_requests"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    change_type: Mapped[str] = mapped_column(
        String(40), default="config_change", nullable=False
    )  # bulk_cli | compliance_remediation | config_change | port_change
    risk_level: Mapped[str] = mapped_column(
        String(20), default="medium", nullable=False
    )  # low | medium | high | critical
    target_device_ids_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    target_devices_summary_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    commands_text: Mapped[str] = mapped_column(Text, nullable=False)
    save_config: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    justification: Mapped[str] = mapped_column(Text, default="", nullable=False)

    status: Mapped[str] = mapped_column(
        String(24), default="pending", index=True, nullable=False
    )  # pending | executing | approved | rejected | executed | failed | cancelled

    requested_by_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    requested_by_username: Mapped[str] = mapped_column(String(64), nullable=False)
    requested_by_role: Mapped[str] = mapped_column(String(32), default="network_engineer", nullable=False)
    requested_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), index=True
    )

    reviewed_by_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    reviewed_by_username: Mapped[str | None] = mapped_column(String(64), nullable=True)
    review_comment: Mapped[str | None] = mapped_column(Text, nullable=True)
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    execution_result_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    executed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
