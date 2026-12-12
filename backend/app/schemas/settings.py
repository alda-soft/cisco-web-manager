from pydantic import BaseModel, Field


class AdSettings(BaseModel):
    enabled: bool = False
    server_url: str = "ldaps://ad.corp.local:636"
    domain: str = "corp.local"
    base_dn: str = "DC=corp,DC=local"
    use_ssl: bool = True
    verify_cert: bool = True
    require_starttls: bool = True
    group_role_mapping: dict[str, str] = Field(
        default_factory=lambda: {
            "SG_NetAdmins": "super_admin",
            "SG_NetworkL3": "network_engineer",
            "SG_Helpdesk": "helpdesk",
            "SG_Auditors": "read_only",
        }
    )


class RadiusSettings(BaseModel):
    enabled: bool = False
    server_host: str = ""
    server_port: int = Field(default=1812, ge=1, le=65535)
    secondary_host: str = ""
    secondary_port: int = Field(default=1812, ge=1, le=65535)
    shared_secret: str = ""
    nas_identifier: str = "cisco-web-manager"
    timeout_seconds: int = Field(default=5, ge=2, le=30)
    role_source: str = Field(default="attribute_or_existing", pattern="^(attribute_only|attribute_or_existing)$")
    group_role_mapping: dict[str, str] = Field(
        default_factory=lambda: {
            "SG_NetAdmins": "super_admin",
            "SG_NetworkL3": "network_engineer",
            "SG_Helpdesk": "helpdesk",
            "SG_Auditors": "read_only",
        }
    )


class SmtpSettings(BaseModel):
    enabled: bool = False
    host: str = ""
    port: int = 587
    username: str = ""
    password: str = ""
    from_email: str = "noreply@corp.local"
    use_tls: bool = True


class SecuritySettings(BaseModel):
    enforce_2fa_globally: bool = False
    exempt_local_admin_from_2fa: bool = True
    auto_enable_2fa_for_ad: bool = False
    default_login_method: str = Field(default="local", pattern="^(local|ad|radius)$")
    idle_timeout_minutes: int = Field(default=30, ge=5, le=240)
    max_failed_logins: int = Field(default=5, ge=3, le=20)
    lockout_minutes: int = Field(default=15, ge=1, le=120)
    auto_write_memory: bool = True


class BackupSettings(BaseModel):
    scheduled_enabled: bool = True
    schedule_time: str = Field(default="02:00", pattern=r"^\d{2}:\d{2}$")
    retention_days: int = Field(default=90, ge=7, le=3650)
    pre_change_snapshot: bool = True


class AlertSettings(BaseModel):
    enabled: bool = True
    cpu_threshold: int = Field(default=80, ge=50, le=99)
    memory_threshold: int = Field(default=85, ge=50, le=99)
    detect_config_drift: bool = True
    email_enabled: bool = False
    email_recipients: str = ""  # comma-separated emails
    teams_webhook_url: str = ""
    slack_webhook_url: str = ""


class SyslogSettings(BaseModel):
    enabled: bool = False
    host: str = ""
    port: int = 514
    protocol: str = Field(default="udp", pattern="^(udp|tcp)$")


class AllSystemSettings(BaseModel):
    ad: AdSettings = Field(default_factory=AdSettings)
    radius: RadiusSettings = Field(default_factory=RadiusSettings)
    smtp: SmtpSettings = Field(default_factory=SmtpSettings)
    security: SecuritySettings = Field(default_factory=SecuritySettings)
    backup: BackupSettings = Field(default_factory=BackupSettings)
    alerts: AlertSettings = Field(default_factory=AlertSettings)
    syslog: SyslogSettings = Field(default_factory=SyslogSettings)
