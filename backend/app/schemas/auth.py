from datetime import datetime
from pydantic import BaseModel, Field, field_validator

from app.schemas.user import validate_password_strength, validate_username


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=2, max_length=100)
    password: str = Field(..., min_length=1, max_length=200)
    auth_source: str = Field(default="local", pattern="^(local|ad|radius)$")

    _check_username = field_validator("username")(validate_username)


class Verify2FARequest(BaseModel):
    challenge_token: str = Field(..., min_length=8)
    code: str = Field(..., min_length=4, max_length=32)


class UserProfile(BaseModel):
    id: int
    username: str
    email: str
    full_name: str
    role: str
    role_label: str
    auth_source: str
    is_active: bool
    two_factor_enabled: bool
    permissions: list[str]
    last_login_at: datetime | None = None


class LoginResponse(BaseModel):
    requires_2fa: bool = False
    challenge_type: str = "email"  # "email" | "radius"
    challenge_token: str | None = None
    access_token: str | None = None
    token_type: str = "bearer"
    idle_timeout_minutes: int = 30
    user: UserProfile | None = None
    message: str = ""
    dev_otp_hint: str | None = None


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(..., min_length=1)
    new_password: str = Field(..., min_length=10, max_length=128)

    _check_password = field_validator("new_password")(validate_password_strength)
