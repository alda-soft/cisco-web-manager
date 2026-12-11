from enum import StrEnum


class Role(StrEnum):
    SUPER_ADMIN = "super_admin"
    NETWORK_ENGINEER = "network_engineer"
    HELPDESK = "helpdesk"
    READ_ONLY = "read_only"


class Permission(StrEnum):
    # System & Users
    MANAGE_USERS = "manage_users"
    MANAGE_SETTINGS = "manage_settings"
    MANAGE_CREDENTIALS = "manage_credentials"

    # Devices & Backups
    VIEW_DEVICES = "view_devices"
    MANAGE_DEVICES = "manage_devices"
    VIEW_RUNNING_CONFIG = "view_running_config"
    VIEW_UNMASKED_CONFIG = "view_unmasked_config"
    SAVE_CONFIG = "save_config"
    VIEW_BACKUPS = "view_backups"
    MANAGE_BACKUPS = "manage_backups"

    # Ports, VLANs, Routing, Bulk & CLI
    VIEW_PORTS = "view_ports"
    EDIT_ACCESS_PORTS = "edit_access_ports"
    EDIT_PROTECTED_PORTS = "edit_protected_ports"
    MANAGE_PROTECTED_PORTS = "manage_protected_ports"
    RESET_POE = "reset_poe"
    MANAGE_VLANS = "manage_vlans"
    VIEW_ROUTING = "view_routing"
    MANAGE_ROUTING = "manage_routing"
    USE_CLI_READ = "use_cli_read"
    USE_CLI_CONFIG = "use_cli_config"
    RUN_BULK_OPERATIONS = "run_bulk_operations"

    # Health & Alerts
    VIEW_ALERTS = "view_alerts"
    MANAGE_ALERTS = "manage_alerts"

    # Logs
    VIEW_LOGS = "view_logs"
    EXPORT_LOGS = "export_logs"


ROLE_PERMISSIONS: dict[Role, set[Permission]] = {
    Role.SUPER_ADMIN: set(Permission),
    Role.NETWORK_ENGINEER: {
        Permission.VIEW_DEVICES,
        Permission.MANAGE_DEVICES,
        Permission.VIEW_RUNNING_CONFIG,
        Permission.VIEW_UNMASKED_CONFIG,
        Permission.SAVE_CONFIG,
        Permission.VIEW_BACKUPS,
        Permission.MANAGE_BACKUPS,
        Permission.VIEW_PORTS,
        Permission.EDIT_ACCESS_PORTS,
        Permission.EDIT_PROTECTED_PORTS,
        Permission.MANAGE_PROTECTED_PORTS,
        Permission.RESET_POE,
        Permission.MANAGE_VLANS,
        Permission.VIEW_ROUTING,
        Permission.MANAGE_ROUTING,
        Permission.USE_CLI_READ,
        Permission.USE_CLI_CONFIG,
        Permission.RUN_BULK_OPERATIONS,
        Permission.VIEW_ALERTS,
        Permission.MANAGE_ALERTS,
        Permission.VIEW_LOGS,
        Permission.EXPORT_LOGS,
    },
    Role.HELPDESK: {
        Permission.VIEW_DEVICES,
        Permission.VIEW_PORTS,
        Permission.EDIT_ACCESS_PORTS,
        Permission.RESET_POE,
        Permission.SAVE_CONFIG,
        Permission.VIEW_ALERTS,
        Permission.VIEW_LOGS,
    },
    Role.READ_ONLY: {
        Permission.VIEW_DEVICES,
        Permission.VIEW_RUNNING_CONFIG,
        Permission.VIEW_BACKUPS,
        Permission.VIEW_PORTS,
        Permission.VIEW_ROUTING,
        Permission.USE_CLI_READ,
        Permission.VIEW_ALERTS,
        Permission.VIEW_LOGS,
        Permission.EXPORT_LOGS,
    },
}


ROLE_LABELS: dict[Role, str] = {
    Role.SUPER_ADMIN: "Super Admin",
    Role.NETWORK_ENGINEER: "Network Engineer (L3)",
    Role.HELPDESK: "Helpdesk / L2 Operator",
    Role.READ_ONLY: "Read-Only / Auditor",
}


def has_permission(role: str | Role, permission: Permission) -> bool:
    try:
        role_enum = role if isinstance(role, Role) else Role(role)
    except ValueError:
        return False
    return permission in ROLE_PERMISSIONS.get(role_enum, set())
