import ipaddress
import re

from app.services.command_safety import UnsafeCommandError, assert_safe_line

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

# Read mode: full-line allowlist (show ... [| filter ...]) plus fixed ping/traceroute forms
_READ_ONLY_SHOW = re.compile(
    r"^(show|sh) [A-Za-z0-9 _.:/-]+( \| (include|exclude|begin|section|count) [A-Za-z0-9 _.:/-]+)?$",
    re.IGNORECASE,
)
_READ_ONLY_PROBE = re.compile(r"^(ping|traceroute|trace) (\S+)$", re.IGNORECASE)

# Config mode: dangerous command prefixes that survive IOS abbreviation.
# Each entry is a sequence of full words; a line matches when its leading tokens are
# prefixes of those words (first token needs at least the given number of characters).
_DANGEROUS_SEQUENCES: list[tuple[int, tuple[str, ...], str]] = [
    (2, ("reload",), "Cihaz yeniden başlatma (reload) yasaktır."),
    (2, ("erase",), "Startup/flash silme (erase) komutu engellendi."),
    (2, ("delete",), "Dosya silme (delete) komutu engellendi."),
    (2, ("format",), "Disk/flash biçimlendirme (format) komutu engellendi."),
    (2, ("write", "erase"), "Startup konfigürasyonu silme (write erase) engellendi."),
    (2, ("copy",), "Dosya/konfigürasyon kopyalama (copy) komutu engellendi."),
    (3, ("configure", "replace"), "Konfigürasyon değiştirme (configure replace) engellendi."),
    (3, ("archive", "download-sw"), "Yazılım yükleme (archive download-sw) engellendi."),
    (2, ("boot",), "Boot ayarı değişikliği engellendi."),
    (7, ("config-register",), "config-register değişikliği engellendi."),
    (2, ("license",), "Lisans komutu engellendi."),
    (2, ("tclsh",), "Sistem kabuğu (tclsh) engellendi."),
    (2, ("guestshell",), "Sistem kabuğu (guestshell) engellendi."),
    (2, ("event", "manager"), "Event manager (EEM) engellendi."),
    (2, ("kron",), "Kron zamanlayıcı engellendi."),
    (2, ("crypto", "key", "zeroize"), "SSH anahtarlarını silme (crypto key zeroize) engellendi."),
    (2, ("no", "username"), "Erişim/kimlik doğrulama kilitleme riski nedeniyle engellendi."),
    (3, ("default", "username"), "Erişim/kimlik doğrulama kilitleme riski nedeniyle engellendi."),
    (2, ("no", "aaa"), "Erişim/kimlik doğrulama kilitleme riski nedeniyle engellendi."),
    (2, ("no", "enable"), "Erişim/kimlik doğrulama kilitleme riski nedeniyle engellendi."),
    (2, ("no", "ip", "ssh"), "SSH erişimini kapatma riski nedeniyle engellendi."),
    (2, ("ip", "ssh", "version", "1"), "SSH sürüm 1 yapılandırması engellendi."),
    (2, ("debug",), "Debug komutları CPU kilitleme riski nedeniyle engellendi."),
    (2, ("test", "crash"), "Cihaz çökertme testi engellendi."),
    (3, ("install",), "Yazılım kurulum (install) komutu engellendi."),
]

_ZERO_ADDR_RE = re.compile(r"^0+(\.0+){3}$")
_DEFAULT_ROUTE_MSG = (
    "Varsayılan rota (0.0.0.0/0) ekleme/silme Web CLI ve toplu işlemlerde yasaktır; "
    "yalnızca Static Route ekranından değiştirilebilir."
)


def _is_prefix_of(tok: str, word: str, min_len: int) -> bool:
    return len(tok) >= min(min_len, len(word)) and word.startswith(tok)


def _tokens(line: str) -> list[str]:
    toks = line.lower().split()
    while toks and toks[0] == "do":
        toks = toks[1:]
    return toks


def _check_dangerous_tokens(toks: list[str]) -> str | None:
    if not toks:
        return None
    for min_first, words, reason in _DANGEROUS_SEQUENCES:
        if len(toks) < len(words):
            continue
        if not _is_prefix_of(toks[0], words[0], min_first):
            continue
        if all(_is_prefix_of(toks[i], words[i], 1) for i in range(1, len(words))):
            return reason
    return None


def _is_default_route_line(toks: list[str]) -> bool:
    """ip route 0.0.0.0 0.0.0.0 ... / ip route 0.0.0.0/0 ... (optionally 'no', 'vrf X', abbreviated)."""
    i = 0
    if toks and toks[0] == "no":
        i = 1
    if len(toks) <= i + 2:
        return False
    if toks[i] == "ipv6" or _is_prefix_of(toks[i], "ipv6", 4):
        if _is_prefix_of(toks[i + 1], "route", 2) and toks[i + 2:]:
            return toks[i + 2] in ("::/0", "0::/0", "::0/0")
        return False
    if not _is_prefix_of(toks[i], "ip", 2) or not _is_prefix_of(toks[i + 1], "route", 2):
        return False
    j = i + 2
    if j < len(toks) and _is_prefix_of(toks[j], "vrf", 1) and toks[j] != "0.0.0.0":
        j += 2
    if j >= len(toks):
        return False
    dest = toks[j]
    if "/" in dest:
        addr, _, plen = dest.partition("/")
        return bool(_ZERO_ADDR_RE.match(addr)) and plen.strip("0") == "" and plen != ""
    return bool(_ZERO_ADDR_RE.match(dest)) and j + 1 < len(toks) and bool(_ZERO_ADDR_RE.match(toks[j + 1]))


def check_config_line(line: str) -> str | None:
    """Single config-mode line; returns a block reason or None. Shared by CLI, bulk and approvals."""
    collapsed = " ".join(line.split())
    for pat, reason in _HARD_BLOCKLIST:
        if pat.search(collapsed):
            return f"Güvenlik Politikası Engeli: {reason}"
    toks = _tokens(collapsed)
    reason = _check_dangerous_tokens(toks)
    if reason:
        return f"Güvenlik Politikası Engeli: {reason}"
    if _is_default_route_line(toks):
        return f"Güvenlik Politikası Engeli: {_DEFAULT_ROUTE_MSG}"
    try:
        assert_safe_line(line)
    except UnsafeCommandError as exc:
        return f"Güvenlik Politikası Engeli: {exc}"
    return None


def evaluate_config_commands(commands: list[str]) -> str | None:
    """Evaluate an explicit list of config lines (one line each); returns block reason or None."""
    for ln in commands:
        reason = check_config_line(ln)
        if reason:
            return reason
    return None


def _check_read_line(line: str) -> str | None:
    try:
        assert_safe_line(line)
    except UnsafeCommandError as exc:
        return str(exc)
    if re.search(r"(?i)(;|>|\b(redirect|append|tee)\b)", line):
        return "Salt Okunur modda yönlendirme/komut ayırıcı (;, >, redirect, append, tee) kullanılamaz."
    if _READ_ONLY_SHOW.match(line):
        return None
    m = _READ_ONLY_PROBE.match(line)
    if m:
        try:
            ipaddress.IPv4Address(m.group(2))
            return None
        except ValueError:
            return "ping/traceroute yalnızca tek bir IPv4 adresi ile kullanılabilir."
    return (
        "Salt Okunur modda yalnızca 'show <...>' (isteğe bağlı '| include/exclude/begin/section/count ...'), "
        "'ping <IPv4>' ve 'traceroute <IPv4>' komutlarına izin verilir. "
        "Konfigürasyon değişikliği için Config Moduna (L3/Admin) geçiniz."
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
        if len(lines) > 1 or len(cleaned.splitlines()) > 1:
            return False, "Salt Okunur (Diagnostic) modda tek seferde yalnızca bir komut çalıştırılabilir."
        reason = _check_read_line(cleaned)
        if reason:
            return False, reason
        return True, None

    reason = evaluate_config_commands(lines)
    if reason:
        return False, reason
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
