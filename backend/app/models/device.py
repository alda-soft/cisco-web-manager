from datetime import datetime, timezone
from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class DeviceLocation(Base):
    """Managed Location / Group catalog (separate table for zero-migration live DB upgrades)."""

    __tablename__ = "device_locations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    name: Mapped[str] = mapped_column(String(150), unique=True, index=True, nullable=False)
    description: Mapped[str] = mapped_column(String(300), default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class CredentialProfile(Base):
    __tablename__ = "credential_profiles"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    name: Mapped[str] = mapped_column(String(120), unique=True, nullable=False)
    description: Mapped[str] = mapped_column(String(300), default="", nullable=False)
    username: Mapped[str] = mapped_column(String(120), nullable=False)
    encrypted_password: Mapped[str] = mapped_column(Text, nullable=False)
    encrypted_enable_secret: Mapped[str] = mapped_column(Text, default="", nullable=False)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )

    devices: Mapped[list["Device"]] = relationship("Device", back_populates="credential_profile")


class Device(Base):
    __tablename__ = "devices"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    hostname: Mapped[str] = mapped_column(String(150), unique=True, index=True, nullable=False)
    ip_address: Mapped[str] = mapped_column(String(255), index=True, nullable=False)
    ssh_port: Mapped[int] = mapped_column(Integer, default=22, nullable=False)
    device_type: Mapped[str] = mapped_column(String(40), default="cisco_ios", nullable=False)  # cisco_ios | cisco_xe | cisco_nxos
    driver_mode: Mapped[str] = mapped_column(String(20), default="netmiko", nullable=False)  # mock | netmiko
    legacy_ssh: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    model: Mapped[str] = mapped_column(String(120), default="Unknown", nullable=False)
    ios_version: Mapped[str] = mapped_column(String(120), default="Unknown", nullable=False)
    location: Mapped[str] = mapped_column(String(150), default="Merkez", index=True, nullable=False)
    tags: Mapped[str] = mapped_column(String(300), default="", nullable=False)  # comma-separated tags

    credential_profile_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("credential_profiles.id", ondelete="SET NULL"), nullable=True
    )
    custom_username: Mapped[str] = mapped_column(String(120), default="", nullable=False)
    encrypted_custom_password: Mapped[str] = mapped_column(Text, default="", nullable=False)
    encrypted_custom_enable_secret: Mapped[str] = mapped_column(Text, default="", nullable=False)

    status: Mapped[str] = mapped_column(String(20), default="unknown", nullable=False)  # online | offline | unknown
    last_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_backup_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )

    credential_profile: Mapped[CredentialProfile | None] = relationship(
        "CredentialProfile", back_populates="devices"
    )
    protected_ports: Mapped[list["ProtectedPort"]] = relationship(
        "ProtectedPort", back_populates="device", cascade="all, delete-orphan"
    )


class ProtectedPort(Base):
    __tablename__ = "protected_ports"
    __table_args__ = (UniqueConstraint("device_id", "port_name", name="uq_device_protected_port"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    device_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("devices.id", ondelete="CASCADE"), index=True, nullable=False
    )
    port_name: Mapped[str] = mapped_column(String(64), nullable=False)
    reason: Mapped[str] = mapped_column(String(255), default="Uplink / Kritik Port", nullable=False)
    created_by: Mapped[str] = mapped_column(String(100), default="system", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    device: Mapped[Device] = relationship("Device", back_populates="protected_ports")
