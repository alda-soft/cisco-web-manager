import re

# Hard-blocked dangerous commands in ANY mode (even Super Admin via web CLI)
_HARD_BLOCKLIST: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\breload\b", re.IGNORECASE), "Cihaz yeniden başlatma (reload) Web CLI üzerinden yasaktır."),
    (re.compile(r"\berase\b", re.IGNORECASE), "Startup/flash silme (erase) komutu engellendi."),
    (re.compile(r"\bformat\b", re.IGNORECASE), "Disk/flash biçimlendirme (format) komutu engellendi."),
    (re.compile(r"\bdelete\s+", re.IGNORECASE), "Dosya silme (delete) komutu engellendi."),
    (re.compile(r"\bcrypto\s+key\s+zeroize\b", re.IGNORECASE), "SSH anahtarlarını silme (crypto key zeroize) engellendi."),
    (re.compile(r"\bno\s+(aaa|enable|username|ip\s+ssh)\b", re.IGNORECASE), "Erişim/kimlik doğrulama kilitleme riski nedeniyle engellendi."),
    (re.compile(r"\b(tclsh|guestshell|license|archive\s+download)\b", re.IGNORECASE), "Sistem kabuğu veya yazılım yükleme komutu Web CLI'da yasaktır."),
    (re.compile(r"\bdebug\s+all\b", re.IGNORECASE), "'debug all' CPU kilitleme riski nedeniyle engellendi."),
]

# Allowed read-only diagnostic command prefixes
_READ_ONLY_WHITELIST = re.compile(
    r"^(show|sh|ping|traceroute|trace)\b",
    re.IGNORECASE,
)


def evaluate_cli_command(command: str, mode: str) -> tuple[bool, str | None]:
    """
    Validate a CLI command against hard safety policies and mode rules.
    mode: 'read' (diagnostic show/ping/traceroute only) | 'config' (configure terminal)
    Returns (allowed, reason_if_blocked).
    """
    cleaned = command.strip()
    if not cleaned:
        return False, "Komut boş olamaz."
    if len(cleaned) > 500:
        return False, "Komut çok uzun (maksimum 500 karakter)."

    lines = [ln.strip() for ln in cleaned.splitlines() if ln.strip()]
    for ln in lines:
        for pat, reason in _HARD_BLOCKLIST:
            if pat.search(ln):
                return False, f"Güvenlik Politikası Engeli: {reason}"

    if mode == "read":
        if len(lines) > 1:
            return False, "Salt Okunur (Diagnostic) modda tek seferde yalnızca bir komut çalıştırılabilir."
        if not _READ_ONLY_WHITELIST.match(lines[0]):
            return (
                False,
                "Salt Okunur modda yalnızca 'show', 'ping' ve 'traceroute' komutlarına izin verilir. "
                "Konfigürasyon değişikliği için Config Moduna (L3/Admin) geçiniz.",
            )

    return True, None


CLI_DIAGNOSTIC_PRESETS = [
    {"label": "show version", "command": "show version"},
    {"label": "show ip int brief", "command": "show ip interface brief"},
    {"label": "show ip route", "command": "show ip route"},
    {"label": "show ip ospf neighbor", "command": "show ip ospf neighbor"},
    {"label": "show cdp neighbors", "command": "show cdp neighbors"},
    {"label": "show mac address-table", "command": "show mac address-table"},
    {"label": "show power inline", "command": "show power inline"},
    {"label": "show logging", "command": "show logging"},
]
