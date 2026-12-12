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

# Read mode: full-line allowlist: `show <args>` plus at most ONE pipe whose keyword is matched
# positively as a prefix of include/exclude/begin/section/count; ping/traceroute in fixed forms.
_PIPE_KEYWORDS = ("include", "exclude", "begin", "section", "count")
_READ_ONLY_SHOW = re.compile(
    r"^(?:show|sh)\s+(?P<args>[A-Za-z0-9][A-Za-z0-9 _.:/,-]*?)"
    r"(?:\s*\|\s*(?P<kw>[A-Za-z]+)\s+(?P<arg>[^\s;>].*))?$",
    re.IGNORECASE,
)
_PING_RE = re.compile(
    r"^ping(?:\s+vrf\s+[A-Za-z0-9_.-]+)?\s+(?P<target>\S+)"
    r"(?P<opts>(?:\s+(?:repeat|size|timeout)\s+\d{1,5}|\s+source\s+[A-Za-z0-9/._-]+)*)$",
    re.IGNORECASE,
)
_PING_LIMITS = {"repeat": 100, "size": 9216, "timeout": 10}
_TRACE_RE = re.compile(r"^(?:traceroute|trace)(?:\s+vrf\s+[A-Za-z0-9_.-]+)?\s+[A-Za-z0-9._-]+$", re.IGNORECASE)

# `show` sub-commands whose output prints secrets in forms mask_cisco_config cannot recognise.
# Each entry: (minimum prefix length, full word) per token after `show`.
_SECRET_SHOWS: list[tuple[tuple[int, str], ...]] = [
    ((2, "snmp"),),  # every `show snmp ...` (community, host, user, group, bare)
    ((2, "vtp"), (1, "password")),
    ((2, "standby"),),
    ((2, "crypto"), (2, "isakmp"), (1, "key")),
    ((2, "key"), (1, "chain")),
    ((2, "archive"),),
    ((2, "ntp"), (1, "authentication-keys")),
    ((2, "history"), (1, "all")),
    ((3, "tech-support"),),  # dumps the full config plus tables the masker cannot parse
]
# `linenum` output defeats the line-oriented masker: any `linenum` token on a show run/start line.
_LINENUM_HEADS = ((2, "running-config"), (2, "startup-config"))
_SECRET_SHOW_MSG = (
    "Bu 'show' komutunun çıktısı gizli bilgi (community/parola/anahtar) içerebilir; "
    "maskelenemediği için yalnızca maskesiz görüntüleme yetkisi olan roller çalıştırabilir."
)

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
    (2, ("alias",), "Alias tanımı (alias) engellendi."),
    (3, ("archive",), "Archive komutları engellendi."),
    (3, ("factory-reset",), "Fabrika ayarlarına dönme (factory-reset) engellendi."),
    (3, ("redundancy",), "Redundancy/stack komutları engellendi."),
    (2, ("hw-module",), "Donanım modülü (hw-module) komutu engellendi."),
    (3, ("configure",), "Konfigürasyon modu komutu (configure) engellendi."),
    (2, ("python",), "Sistem kabuğu (python) engellendi."),
    (2, ("run",), "Sistem kabuğu (run) engellendi."),
    (3, ("telnet",), "Giden telnet oturumu engellendi."),
    (2, ("ssh",), "Giden ssh oturumu engellendi."),
    (3, ("rollback",), "Konfigürasyon geri alma (rollback) engellendi."),
    # Exec-only commands: NX-OS accepts them in config mode without `do`. Minimum prefixes are chosen so
    # legitimate config keywords never collide (rmon, mode/monitor/mtu, match, load-interval, tacacs, track,
    # target-group, class/clock, switchport, source-interface ...). Exact-token rules use the full word length.
    (3, ("rmdir",), "Dosya sistemi komutu (rmdir) engellendi."),
    (3, ("move",), "Dosya taşıma (move) komutu engellendi."),
    (4, ("load",), "Dosya yükleme (load) komutu engellendi."),
    (4, ("echo",), "Exec komutu (echo) engellendi."),
    (3, ("tar",), "Arşiv komutu (tar) engellendi."),
    (3, ("gunzip",), "Arşiv komutu (gunzip) engellendi."),
    (5, ("checkpoint",), "Checkpoint/rollback komutu engellendi."),
    (3, ("more",), "Dosya görüntüleme (more) komutu engellendi."),
    (3, ("rename",), "Dosya yeniden adlandırma (rename) komutu engellendi."),
    (3, ("test",), "Test (exec) komutu engellendi."),
    (3, ("request",), "Exec komutu (request) engellendi."),
    (4, ("connect",), "Exec komutu (connect) engellendi."),
    (3, ("monitor", "capture"), "Paket yakalama (monitor capture) engellendi."),
    (2, ("write", "network"), "Konfigürasyonu ağa yazma (write network) engellendi."),
    (2, ("clear",), "Exec komutu (clear) konfigürasyon modunda çalıştırılamaz."),
    (3, ("cli", "alias"), "Alias tanımı (cli alias) engellendi."),
    (4, ("bash",), "Sistem kabuğu (bash) engellendi."),
    (3, ("tclsh",), "Sistem kabuğu (tclsh) engellendi."),
    (3, ("app-hosting",), "Uygulama barındırma (app-hosting) komutu engellendi."),
    (4, ("software",), "Yazılım yönetimi (software) komutu engellendi."),
    (3, ("squeeze",), "Dosya sistemi komutu (squeeze) engellendi."),
    (3, ("fsck",), "Dosya sistemi komutu (fsck) engellendi."),
    (3, ("upgrade",), "Yazılım yükseltme (upgrade) komutu engellendi."),
    (4, ("issu",), "Yazılım yükseltme (issu) komutu engellendi."),
    (3, ("system", "switchover"), "Supervisor switchover komutu engellendi."),
    (3, ("vsh",), "Sistem kabuğu (vsh) engellendi."),
    (4, ("feature", "bash-shell"), "Sistem kabuğu (feature bash-shell) engellendi."),
]
_NESTED_OPENERS = ("class", "key", "address-family")  # open a level below an already open sub-mode


_SOURCE_IFACE = re.compile(
    r"^(?:eth|ethernet|po|port-channel|lo|loopback|vlan|mgmt|fa|fastethernet|gi|gigabitethernet|te|tengigabitethernet"
    r"|twe|fo|fortygigabitethernet|hu|hundredgige)\d[\d/.,-]*$"
)
_SOURCE_ARG = re.compile(r"^[\d./:,a-f-]+$")  # vlan ids / lists, IPv4, IPv6


def _is_script_source(toks: list[str]) -> bool:
    """NX-OS `source <script>` runs a file. Allowlist: only sub-mode config forms pass
    (`source Vlan10`, `source interface Gi1/0/1 [both]`, `source vlan 10`, `source ip 10.0.0.1`)."""
    if not toks or not (len(toks[0]) >= 3 and "source".startswith(toks[0])):
        return False
    if len(toks) >= 2 and _SOURCE_IFACE.match(toks[1]):
        return False
    if len(toks) >= 3 and toks[1] == "interface" and _SOURCE_IFACE.match(toks[2]):
        return False
    if len(toks) >= 3 and toks[1] in ("vlan", "ip", "ipv6") and _SOURCE_ARG.match(toks[2]):
        return False
    return True


_END_WORDS = ("end", "abort", "quit")  # leave config mode: the rest of a body would run in privileged exec

# Sub-mode tracking for multi-line bodies. `exit` at global level leaves config mode and would run the
# rest of the body in privileged exec, so `exit` is accepted only while a sub-mode opened earlier in the
# same body is still open. Fail-closed by construction: only lines KNOWN to open a sub-mode count
# (under-counting rejects a legitimate `exit`; over-counting would let one through, so ambiguous
# forms such as `crypto ...`, `monitor session`, `track`, `ip vrf forwarding` are deliberately not listed).
def _enters_submode(toks: list[str]) -> bool:
    n = len(toks)
    if not n:
        return False
    t0 = toks[0]
    if _is_prefix_of(t0, "interface", 2):
        return n >= 2
    if _is_prefix_of(t0, "line", 3) or _is_prefix_of(t0, "router", 3):
        return n >= 2
    if _is_prefix_of(t0, "vlan", 3):
        return n == 2 and toks[1][:1].isdigit()
    if t0 in ("route-map", "class-map", "policy-map") or _is_prefix_of(t0, "route-map", 3):
        return n >= 2
    if t0 == "class":
        return n == 2
    if t0 == "key":
        return n == 3 and _is_prefix_of(toks[1], "chain", 1) or (n == 2 and toks[1].isdigit())
    if t0 == "address-family":
        return n >= 2
    if t0 == "control-plane":
        return n <= 2
    if _is_prefix_of(t0, "radius", 3) or _is_prefix_of(t0, "tacacs", 3):
        return n >= 3 and _is_prefix_of(toks[1], "server", 3)
    if _is_prefix_of(t0, "aaa", 3):
        return n >= 3 and _is_prefix_of(toks[1], "group", 3) and _is_prefix_of(toks[2], "server", 3)
    if t0 == "vrf":
        return n == 3 and toks[1] in ("definition", "context")
    if _is_prefix_of(t0, "spanning-tree", 3):
        return n == 3 and _is_prefix_of(toks[1], "mst", 3) and _is_prefix_of(toks[2], "configuration", 4)
    if t0 == "flow":
        return n == 3 and toks[1] in ("exporter", "monitor", "record")
    if t0 == "mac":
        return n >= 3 and _is_prefix_of(toks[1], "access-list", 3)
    if _is_prefix_of(t0, "ipv6", 4):
        return n == 3 and _is_prefix_of(toks[1], "access-list", 3)
    if _is_prefix_of(t0, "ip", 2) and n >= 3:
        if _is_prefix_of(toks[1], "access-list", 3):
            return toks[2] in ("standard", "extended") and n >= 4 or (n == 3 and toks[2] not in _IP_ACL_GLOBALS)
        if toks[1] == "vrf":
            return n == 3 and toks[2] not in ("forwarding", "receive", "sitemap")
        if toks[1] == "dhcp":
            return n == 4 and toks[2] == "pool"
        if toks[1] == "sla":
            return n == 3 and toks[2].isdigit()
    return False


_IP_ACL_GLOBALS = ("logging", "resequence", "log-update", "persistent", "include-comment-in-acl")


def _is_exit(toks: list[str]) -> bool:
    return len(toks) == 1 and _is_prefix_of(toks[0], "exit", 2)


_ZERO_ADDR_RE = re.compile(r"^0+(\.0+){3}$")
_DEFAULT_ROUTE_MSG = (
    "Varsayılan rota (0.0.0.0/0) bu uygulama üzerinden (Web CLI, toplu işlemler, onay talepleri, "
    "Static Route ekranı) eklenemez veya silinemez (varsayılan rota kilidi); "
    "gerekirse cihaz konsolundan değiştirin."
)


def _is_prefix_of(tok: str, word: str, min_len: int) -> bool:
    return len(tok) >= min(min_len, len(word)) and word.startswith(tok)


def _tokens(line: str) -> list[str]:
    toks = line.lower().split()
    while toks and toks[0] == "do":
        toks = toks[1:]
    return toks


def _match_dangerous(toks: list[str]) -> str | None:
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


def _check_dangerous_tokens(toks: list[str]) -> str | None:
    reason = _match_dangerous(toks)
    if reason or len(toks) < 2:
        return reason
    if _is_prefix_of(toks[0], "default", 3):  # `default X` undoes X exactly like `no X`
        return _match_dangerous(["no", *toks[1:]])
    return None


def _v4_int(tok: str) -> int | None:
    if tok.isascii() and tok.isdigit() and len(tok) <= 10:
        return int(tok) if int(tok) <= 0xFFFFFFFF else None  # `ip route 0 0 x` short form: fail closed
    parts = tok.split(".")
    if len(parts) != 4 or not all(p.isdigit() and len(p) <= 3 for p in parts):
        return None
    vals = [int(p) for p in parts]
    if any(v > 255 for v in vals):
        return None
    return (vals[0] << 24) | (vals[1] << 16) | (vals[2] << 8) | vals[3]


def _is_default_route_line(toks: list[str]) -> bool:
    """ip/ipv6 route default (0.0.0.0/0, ::/0, `*`), optionally 'no'/'default', 'vrf X', abbreviated."""
    i = 0
    if toks and (toks[0] == "no" or _is_prefix_of(toks[0], "default", 3)):
        i = 1
    if len(toks) >= i + 2 and _is_prefix_of(toks[i], "ip", 2) and any(
        _is_prefix_of(toks[i + 1], w, 3) for w in ("default-gateway", "default-network")
    ):
        return True  # `ip default-gateway|default-network` (also with no/default)
    if len(toks) <= i + 2:
        return False
    if _is_prefix_of(toks[i], "ipv6", 3):
        if not _is_prefix_of(toks[i + 1], "route", 2):
            return False
        j = i + 2
        if _is_prefix_of(toks[j], "vrf", 1):
            j += 2
        if j >= len(toks):
            return False
        if toks[j] == "*":
            return True
        try:
            net = ipaddress.ip_network(toks[j], strict=False)
        except ValueError:
            return False
        return net.version == 6 and net.prefixlen <= 1  # ::/0 and the half-default pair ::/1, 8000::/1
    if not _is_prefix_of(toks[i], "ip", 2) or not _is_prefix_of(toks[i + 1], "route", 2):
        return False
    j = i + 2
    if j < len(toks) and _is_prefix_of(toks[j], "vrf", 1) and toks[j] != "0.0.0.0":
        j += 2
    if j >= len(toks):
        return False
    dest = toks[j]
    if dest == "*":
        return True
    if "/" in dest:
        addr, _, plen = dest.partition("/")
        if plen.isdigit() and int(plen) <= 1:  # /0 and the half-default pair /1
            return _v4_int(addr) is not None
        return bool(_ZERO_ADDR_RE.match(addr)) and plen.strip("0") == "" and plen != ""
    if j + 1 >= len(toks):
        return False
    d, m = _v4_int(dest), _v4_int(toks[j + 1])
    # mask 0.0.0.0 or 128.0.0.0 is /0 or /1: default route or half of it, whatever the destination
    return d is not None and m is not None and (m & 0x7FFFFFFF) == 0


def _filter_error(kw: str, arg: str) -> str | None:
    """Pipe keyword must be a prefix of include/exclude/begin/section/count; no output sink after a 2nd pipe."""
    kw = kw.lower()
    if not kw or not any(w.startswith(kw) for w in _PIPE_KEYWORDS):
        return "Pipe filtresi yalnızca include/exclude/begin/section/count olabilir (redirect/tee/append yasaktır)."
    if not arg.strip():
        return "Pipe filtresi için bir argüman gereklidir."
    # A `|` inside the argument is only regex alternation ((Gi|Te), a|b): no whitespace on either side.
    # NX-OS chains pipes (`| cut`, `| sscp`, `| vsh`, `| tee` ...), so any spaced pipe is refused.
    if re.search(r"\s\||\|\s|\|$|^\|", arg):
        return "Pipe filtresinde ikinci bir '|' (zincirleme pipe) kullanılamaz; regex alternatifi için boşluksuz 'a|b' yazın."
    # Unspaced sinks: abbreviations of redirect/tee/append and the NX-OS sinks. IOS reads the whole
    # argument as one regex; NX-OS may split unspaced pipes, so refuse them everywhere.
    if re.search(r"\|(?:re|red[a-z]*|t|te|tee|a|ap|app[a-z]*)(?:\s|:|$)|\|(?:sscp|vsh|email|sed)\b", arg, re.IGNORECASE):
        return "Pipe filtresinde redirect/tee/append kullanılamaz."
    return None


def _config_pipe_error(line: str) -> str | None:
    """Any config-mode line holding a pipe must carry a valid filter keyword + argument."""
    if "|" not in line:
        return None
    m = re.match(r"\s*([A-Za-z]+)\s+(\S.*)$", line.partition("|")[2])
    if not m:
        return "Pipe filtresi yalnızca include/exclude/begin/section/count olabilir (redirect/tee/append yasaktır)."
    return _filter_error(m.group(1), m.group(2))


def _check_do_exec(collapsed: str, line: str, can_unmask: bool) -> tuple[bool, str | None]:
    """`do <exec>` line. Returns (fully_handled, reason): only `do show ...` (read rules) and `do write [memory]`."""
    toks = collapsed.lower().split()
    if not toks or toks[0] != "do":
        return False, None
    rest = toks[1:]
    if not rest:
        return True, "'do' komutunun ardından bir komut gerekir."
    if rest[0] in ("show", "sh"):
        return True, _check_read_line(line.strip()[2:].strip(), can_unmask)
    if _is_prefix_of(rest[0], "write", 2) and (len(rest) == 1 or (len(rest) == 2 and "memory".startswith(rest[1]))):
        return False, None  # allowed save form; regular checks still run
    return True, "Konfigürasyon modunda 'do' ile yalnızca 'show ...' ve 'write memory' çalıştırılabilir."


_REDIRECT_RE = re.compile(
    r"\s>\s*\S|>\s*(?:bootflash|flash|tftp|ftp|scp|sftp|http|https|nvram|volatile|usb\d*):", re.IGNORECASE
)
_FREE_TEXT_WORDS = (("description", 3), ("remark", 3))


def _is_free_text_line(toks: list[str]) -> bool:
    """description/remark/name/snmp location|contact lines: `>` is plain text there."""
    if not toks:
        return False
    t0 = toks[0]
    if any(_is_prefix_of(t0, w, n) for w, n in _FREE_TEXT_WORDS) or t0 == "name":
        return True
    if _is_prefix_of(t0, "snmp-server", 4):
        return len(toks) > 1 and any(_is_prefix_of(toks[1], w, 3) for w in ("location", "contact"))
    # `access-list 10 remark ...`, `neighbor X description ...`, `10 remark ...`
    if t0 in ("access-list", "neighbor") or t0.isdigit():
        return any(_is_prefix_of(t, w, n) for t in toks[1:3] for w, n in _FREE_TEXT_WORDS)
    return False


def _redirect_error(collapsed: str, toks: list[str]) -> str | None:
    """NX-OS accepts `<exec> > file` / `>> file` in config mode; free-text lines keep their `>`."""
    if _is_free_text_line(toks):
        return None
    if ">" in collapsed and _REDIRECT_RE.search(collapsed):
        return "Çıktı yönlendirme ('>' / '>>') konfigürasyon satırlarında kullanılamaz."
    for m in re.finditer(r"\s\|\s*([A-Za-z]+)", collapsed):  # exec-style `| redirect/tee/append` sink
        if any(sink.startswith(m.group(1).lower()) for sink in ("redirect", "tee", "append")):
            return "Pipe ile çıktı yönlendirme (redirect/tee/append) konfigürasyon satırlarında kullanılamaz."
    return None


def check_config_line(line: str, can_unmask: bool = False) -> str | None:
    """Single config-mode line; returns a block reason or None. Shared by CLI, bulk and approvals."""
    try:
        assert_safe_line(line)
    except UnsafeCommandError as exc:
        return f"Güvenlik Politikası Engeli: {exc}"
    collapsed = " ".join(line.split())
    handled, do_reason = _check_do_exec(collapsed, line, can_unmask)
    if handled:
        return f"Güvenlik Politikası Engeli: {do_reason}" if do_reason else None
    first = collapsed.lower().split()[0] if collapsed else ""
    if _is_prefix_of(first, "show", 2):
        # NX-OS runs exec `show` without `do`: apply the same read rules as `do show ...`
        rest = collapsed.split(None, 1)
        reason = _check_read_line("show " + (rest[1] if len(rest) > 1 else ""), can_unmask)
        return f"Güvenlik Politikası Engeli: {reason}" if reason else None
    # Pipe yalnızca exec ('do ...') satırlarında çıktı yönlendirir; config satırlarında
    # (description, as-path regex) düz metindir.
    pipe_reason = _config_pipe_error(collapsed) if collapsed.lower().startswith("do ") else None
    if pipe_reason:
        return f"Güvenlik Politikası Engeli: {pipe_reason}"
    for pat, reason in _HARD_BLOCKLIST:
        if pat.search(collapsed):
            return f"Güvenlik Politikası Engeli: {reason}"
    toks = _tokens(collapsed)
    if len(toks) == 1 and toks[0] in _END_WORDS:
        return (
            "Güvenlik Politikası Engeli: Config modundan çıkış komutları (end/abort/quit) kullanılamaz. "
            "Bu satırı silin; sistem gövde bitince config modundan kendisi çıkar."
        )
    if _is_script_source(toks):
        return "Güvenlik Politikası Engeli: Betik çalıştırma (source <dosya>) komutu engellendi."
    if len(toks) >= 3 and _is_prefix_of(toks[0], "switch", 2) and _is_prefix_of(toks[2], "renumber", 3):
        return "Güvenlik Politikası Engeli: Stack üye numarası değiştirme (switch N renumber) engellendi."
    redirect = _redirect_error(collapsed, toks)
    if redirect:
        return f"Güvenlik Politikası Engeli: {redirect}"
    reason = _check_dangerous_tokens(toks)
    if reason:
        return f"Güvenlik Politikası Engeli: {reason}"
    if _is_default_route_line(toks):
        return f"Güvenlik Politikası Engeli: {_DEFAULT_ROUTE_MSG}"
    return None


# Text mode is entered only for forms every supported platform parses the same way: the exact
# keywords motd/login/exec and a single punctuation delimiter. Anything else (typeless banners,
# abbreviations, image-specific types such as config-save) leaves the following lines policy-checked.
_BANNER_TYPES = ("motd", "login", "exec")
_BANNER_MAX_LINES = 40
_BANNER_MAX_LINE_LEN = 200


def _banner_delimiter(line: str) -> str | None:
    """`banner motd|login|exec <delim>...` opening a multi-line body: returns the delimiter, else None."""
    parts = line.strip().split(None, 2)
    if len(parts) < 3 or parts[0].lower() != "banner" or parts[1].lower() not in _BANNER_TYPES:
        return None
    delim, rest = parts[2][0], parts[2][1:]
    if delim.isalnum() or delim in "\"%":
        return None
    return None if delim in rest else delim


def evaluate_config_commands(commands: list[str], can_unmask: bool = False) -> str | None:
    """Evaluate an explicit list of config lines (one line each); returns block reason or None."""
    depth = 0  # sub-modes opened and not yet exited within this body
    banner_delim: str | None = None
    banner_lines = 0
    for ln in commands:
        if banner_delim is not None:
            # Banner body is text on the device, not commands: only the character-level check applies.
            try:
                assert_safe_line(ln)
            except UnsafeCommandError as exc:
                return f"Güvenlik Politikası Engeli: {exc}"
            banner_lines += 1
            if banner_lines > _BANNER_MAX_LINES or len(ln) > _BANNER_MAX_LINE_LEN:
                return (
                    f"Güvenlik Politikası Engeli: Banner metni en fazla {_BANNER_MAX_LINES} satır ve satır başına "
                    f"{_BANNER_MAX_LINE_LEN} karakter olabilir."
                )
            if banner_delim in ln:
                # The device closes at the first delimiter; nothing but the literal `^C` idiom may follow it.
                if ln.partition(banner_delim)[2].strip() not in ("", "C"):
                    return "Güvenlik Politikası Engeli: Banner kapatma karakterinden sonra metin olamaz."
                banner_delim = None
            continue
        reason = check_config_line(ln, can_unmask)
        if reason:
            return reason
        banner_delim = _banner_delimiter(ln)
        if banner_delim is not None:
            depth = 0
            banner_lines = 0
            continue
        toks = ln.lower().split()
        if _is_exit(toks):
            if depth <= 0:
                return (
                    "Güvenlik Politikası Engeli: Bu gövdede açık bir alt mod (interface/vlan/router ...) yokken "
                    "'exit' config modundan çıkarır; sonraki satırlar ayrıcalıklı exec'te çalışırdı. "
                    "Bu 'exit' satırını silin; alt moddan çıkmak için gerekli değildir."
                )
            depth -= 1
        elif _enters_submode(toks):
            # A top-level opener replaces whatever sub-mode was open (IOS walks back up by itself);
            # only class / key N / address-family nest one level below an open sub-mode.
            depth = min(depth + 1, 2) if (toks[0] in _NESTED_OPENERS and depth >= 1) else 1
    if banner_delim is not None:
        return "Güvenlik Politikası Engeli: Banner metni kapatma karakteriyle bitirilmelidir."
    return None


def _check_read_line(line: str, can_unmask: bool = False) -> str | None:
    try:
        assert_safe_line(line)
    except UnsafeCommandError as exc:
        return str(exc)
    if ";" in line or ">" in line:
        return "Salt Okunur modda komut ayırıcı/yönlendirme karakterleri (;, >) kullanılamaz."
    m = _READ_ONLY_SHOW.match(line)
    if m:
        if m.group("kw") is not None:
            reason = _filter_error(m.group("kw"), m.group("arg"))
            if reason:
                return reason
        toks = m.group("args").lower().split()
        if "://" in m.group("args"):
            return "'show' argümanında URL ('://') kullanılamaz."
        if toks and _is_prefix_of(toks[0], "file", 2):
            return "'show file ...' cihazın uzak URL'e erişmesine yol açabileceği için engellendi."
        if not can_unmask:
            for seq in _SECRET_SHOWS:
                if len(toks) >= len(seq) and all(_is_prefix_of(toks[i], w, n) for i, (n, w) in enumerate(seq)):
                    return _SECRET_SHOW_MSG
            if toks and any(_is_prefix_of(toks[0], w, n) for n, w in _LINENUM_HEADS) and any(
                _is_prefix_of(t, "linenum", 2) for t in toks[1:]
            ):
                return _SECRET_SHOW_MSG
        return None
    m = _PING_RE.match(line)
    if m:
        try:
            ipaddress.IPv4Address(m.group("target"))
        except ValueError:
            return "ping yalnızca IPv4 adresi ile kullanılabilir."
        for opt, val in re.findall(r"\b(repeat|size|timeout)\s+(\d+)", m.group("opts"), re.IGNORECASE):
            if int(val) > _PING_LIMITS[opt.lower()]:
                return f"ping '{opt.lower()}' değeri en fazla {_PING_LIMITS[opt.lower()]} olabilir."
        return None
    if _TRACE_RE.match(line):
        return None
    return (
        "Salt Okunur modda yalnızca 'show <...>' (isteğe bağlı tek '| include/exclude/begin/section/count ...'), "
        "'ping <IPv4> [repeat|size|timeout N] [source IF]' ve 'traceroute <host>' komutlarına izin verilir. "
        "Konfigürasyon değişikliği için Config Moduna (L3/Admin) geçiniz."
    )


def evaluate_cli_command(command: str, mode: str, can_unmask: bool = False) -> tuple[bool, str | None]:
    """
    Validate a CLI command against hard safety policies and mode rules.
    mode: 'read' (diagnostic show/ping/traceroute only) | 'config' (configure terminal)
    can_unmask: caller may see unmasked output; without it secret-printing `show` forms are refused.
    Returns (allowed, reason_if_blocked).
    """
    cleaned = command.strip()
    if not cleaned:
        return False, "Komut boş olamaz."
    if len(cleaned) > 500:
        return False, "Komut çok uzun (maksimum 500 karakter)."

    lines = [ln.strip() for ln in cleaned.splitlines() if ln.strip()]

    if mode == "read":
        if len(lines) > 1 or len(cleaned.splitlines()) > 1:
            return False, "Salt Okunur (Diagnostic) modda tek seferde yalnızca bir komut çalıştırılabilir."
        try:
            assert_safe_line(command.strip(" \n"))  # control chars (\r, \x15 ...) must not hide behind strip()
        except UnsafeCommandError as exc:
            return False, str(exc)
        reason = _check_read_line(cleaned, can_unmask)
        if reason:
            return False, reason
        return True, None

    reason = evaluate_config_commands(lines, can_unmask)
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
