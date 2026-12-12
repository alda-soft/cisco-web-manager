from datetime import datetime
import re
import unicodedata

from pydantic import BaseModel, Field, field_validator

EMAIL_PATTERN = r"^[^@\s]+@[^@\s]+\.[^@\s]+$"


def validate_password_strength(value: str | None) -> str | None:
    """New passwords: at least 10 characters with 3 of 4 classes (lower, upper, digit, symbol)."""
    if value is None:
        return value
    if len(value) < 10:
        raise ValueError("Şifre en az 10 karakter olmalıdır.")
    classes = sum(
        bool(re.search(pattern, value)) for pattern in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]")
    )
    if classes < 3:
        raise ValueError("Şifre; küçük harf, büyük harf, rakam ve sembolden en az 3 türü içermelidir.")
    return value


# Control, format (zero-width, bidi override, soft hyphen), surrogate, private-use, unassigned, line/paragraph separators.
_FORBIDDEN_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"})


def normalize_username(value: str) -> str:
    """Canonical form for case-insensitive username comparison (NFKC + casefold; identical on every DB dialect)."""
    return unicodedata.normalize("NFKC", value.strip()).casefold()


def fold_username_tr(value: str) -> str:
    """Looser key on top of normalize_username: Turkish İ/I/ı/i collapse onto "i".

    "İ".casefold() is "i" + U+0307 and "I" folds to "i", never to "ı". Used ONLY to refuse look-alike
    names at creation and as a local-login fallback; never to resolve AD/RADIUS identities, where
    "aydın" and "aydin" can be two different people.
    """
    return normalize_username(value).replace("\u0307", "").replace("ı", "i")


def validate_username(value: str) -> str:
    """Usernames: 2-100 characters, any Unicode letters/punctuation, no control characters, no edge whitespace."""
    if value != value.strip():
        raise ValueError("Kullanıcı adının başında/sonunda boşluk olamaz.")
    if any(unicodedata.category(ch) in _FORBIDDEN_CATEGORIES for ch in value):
        raise ValueError("Kullanıcı adı kontrol veya görünmez biçimlendirme karakteri içeremez.")
    if not 2 <= len(value) <= 100:
        raise ValueError("Kullanıcı adı 2-100 karakter olmalıdır.")
    return value


class UserCreate(BaseModel):
    username: str = Field(..., min_length=2, max_length=100)
    email: str = Field(..., min_length=5, max_length=255, pattern=EMAIL_PATTERN)
    full_name: str = Field(default="", max_length=200)
    password: str = Field(..., max_length=128)
    role: str = Field(default="read_only")
    two_factor_enabled: bool = False
    restrict_devices: bool = False
    allowed_device_ids: list[int] = Field(default_factory=list)

    _check_username = field_validator("username")(validate_username)
    _check_password = field_validator("password")(validate_password_strength)


class UserUpdate(BaseModel):
    email: str | None = Field(default=None, min_length=5, max_length=255, pattern=EMAIL_PATTERN)
    full_name: str | None = Field(default=None, max_length=200)
    role: str | None = None
    is_active: bool | None = None
    two_factor_enabled: bool | None = None
    password: str | None = Field(default=None, max_length=128)
    restrict_devices: bool | None = None
    allowed_device_ids: list[int] | None = None

    _check_password = field_validator("password")(validate_password_strength)


class UserDeviceScopeUpdate(BaseModel):
    restrict_devices: bool
    allowed_device_ids: list[int] = Field(default_factory=list)


class UserOut(BaseModel):
    id: int
    username: str
    email: str
    full_name: str
    role: str
    role_label: str
    auth_source: str
    is_active: bool
    two_factor_enabled: bool
    effective_2fa: bool = False
    global_2fa_enforced: bool = False
    global_2fa_exempt: bool = False
    failed_login_attempts: int
    locked_until: datetime | None = None
    last_login_at: datetime | None = None
    created_at: datetime
    restrict_devices: bool = False
    allowed_device_ids: list[int] = Field(default_factory=list)
    allowed_device_hostnames: list[str] = Field(default_factory=list)

    model_config = {"from_attributes": True}
