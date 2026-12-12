"""CSV formula-injection neutralisation (OWASP CSV injection)."""

_DANGEROUS_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def csv_safe(value) -> str:
    """Return a CSV-cell-safe string: None -> "", leading formula characters get a `'` prefix."""
    if value is None:
        return ""
    text = str(value)
    if text.startswith(_DANGEROUS_PREFIXES):
        return "'" + text
    return text
