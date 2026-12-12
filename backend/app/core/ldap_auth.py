from dataclasses import dataclass
import logging
import ssl
from typing import Any

from app.core.rbac import Role

logger = logging.getLogger("cisco_web_manager.ldap")


@dataclass
class LdapAuthResult:
    success: bool
    username: str = ""
    email: str = ""
    full_name: str = ""
    mapped_role: Role = Role.READ_ONLY
    groups: list[str] | None = None
    error: str | None = None
    internal_error: str | None = None  # server-side diagnostics only; never return to unauthenticated callers


def authenticate_ad_user(
    username: str,
    password: str,
    ad_config: dict[str, Any],
) -> LdapAuthResult:
    """Authenticate a user against Active Directory via LDAP/LDAPS and map security groups to RBAC roles."""
    if not ad_config.get("enabled"):
        return LdapAuthResult(success=False, error="Active Directory entegrasyonu aktif değil.")

    server_url = (ad_config.get("server_url") or "").strip()
    base_dn = (ad_config.get("base_dn") or "").strip()
    domain = (ad_config.get("domain") or "").strip()

    if not server_url or not base_dn:
        return LdapAuthResult(success=False, error="AD sunucu adresi veya Base DN yapılandırılmamış.")

    try:
        from ldap3 import ALL, AUTO_BIND_TLS_BEFORE_BIND, Connection, Server, Tls
        from ldap3.utils.conv import escape_filter_chars

        url_lower = server_url.lower()
        if url_lower.startswith("ldap://"):
            use_ssl = False
        elif url_lower.startswith("ldaps://"):
            use_ssl = True
        else:
            use_ssl = bool(ad_config.get("use_ssl", False))

        if ad_config.get("verify_cert", False):
            tls = Tls(validate=ssl.CERT_REQUIRED)
        else:
            tls = Tls(validate=ssl.CERT_NONE)

        server = Server(server_url, use_ssl=use_ssl, tls=tls, get_info=ALL, connect_timeout=5)

        bind_user = username if ("\\" in username or "@" in username) else (f"{username}@{domain}" if domain else username)
        require_starttls = bool(ad_config.get("require_starttls", True))
        auto_bind_mode = True if (use_ssl or not require_starttls) else AUTO_BIND_TLS_BEFORE_BIND
        # Plain ldap:// upgrades with StartTLS before bind unless administrator explicitly allows non-TLS internal bind
        conn = Connection(
            server,
            user=bind_user,
            password=password,
            auto_bind=auto_bind_mode,
            receive_timeout=5,
        )

        # Search user attributes and memberOf groups
        sam_name = username.split("\\")[-1].split("@")[0]
        search_filter = (
            f"(|(sAMAccountName={escape_filter_chars(sam_name)})"
            f"(userPrincipalName={escape_filter_chars(username)}))"
        )
        conn.search(
            search_base=base_dn,
            search_filter=search_filter,
            attributes=["mail", "displayName", "memberOf", "sAMAccountName"],
        )

        email = f"{sam_name}@{domain}" if domain else f"{sam_name}@corp.local"
        full_name = sam_name
        groups: list[str] = []

        if conn.entries:
            entry = conn.entries[0]
            if hasattr(entry, "sAMAccountName") and entry.sAMAccountName.value:
                sam_name = str(entry.sAMAccountName.value)
            if hasattr(entry, "mail") and entry.mail.value:
                email = str(entry.mail.value)
            if hasattr(entry, "displayName") and entry.displayName.value:
                full_name = str(entry.displayName.value)
            if hasattr(entry, "memberOf") and entry.memberOf.values:
                groups = [str(g) for g in entry.memberOf.values]

        conn.unbind()

        mapped_role = _map_groups_to_role(groups, ad_config.get("group_role_mapping") or {})
        if mapped_role is None:
            return LdapAuthResult(
                success=False,
                username=sam_name,
                email=email,
                full_name=full_name,
                groups=groups,
                error="Bu uygulamaya erişim için yetkili bir Active Directory güvenlik grubuna üye olmanız gerekmektedir.",
            )
        return LdapAuthResult(
            success=True,
            username=sam_name,
            email=email,
            full_name=full_name,
            mapped_role=mapped_role,
            groups=groups,
        )
    except Exception as exc:
        logger.warning("AD authentication error: %s: %s", type(exc).__name__, exc)
        return LdapAuthResult(
            success=False,
            error="Active Directory kimlik doğrulaması başarısız.",
            internal_error=f"{type(exc).__name__}: {exc}",
        )


def _map_groups_to_role(groups: list[str], mapping: dict[str, str]) -> Role | None:
    """Resolve highest-privilege RBAC role matching AD group names (CN or full DN). Returns None if unmatched."""
    priority = [Role.SUPER_ADMIN, Role.NETWORK_ENGINEER, Role.HELPDESK, Role.READ_ONLY]
    normalized_groups = [g.lower() for g in groups]

    matched_roles: set[Role] = set()
    for group_name, role_str in mapping.items():
        if not group_name:
            continue
        target = group_name.strip().lower()
        for g in normalized_groups:
            if target == g or f"cn={target}," in g:
                try:
                    matched_roles.add(Role(role_str))
                except ValueError:
                    pass

    for r in priority:
        if r in matched_roles:
            return r
    return None
