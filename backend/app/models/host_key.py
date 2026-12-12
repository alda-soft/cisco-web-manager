from datetime import datetime, timezone

from sqlalchemy import DateTime, Integer, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class SshHostKey(Base):
    """Pinned SSH host key per device host/port (trust-on-first-use)."""

    __tablename__ = "ssh_host_keys"
    __table_args__ = (UniqueConstraint("host", "port", name="uq_ssh_host_keys_host_port"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    host: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    port: Mapped[int] = mapped_column(Integer, nullable=False, default=22)
    key_type: Mapped[str] = mapped_column(String(40), nullable=False)
    fingerprint_sha256: Mapped[str] = mapped_column(String(100), nullable=False)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
