from collections.abc import Callable
from time import time

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
import jwt
from sqlalchemy.orm import Session

from app.core.rbac import Permission, has_permission
from app.core.security import decode_access_token
from app.core.store import get_state_store
from app.database import get_db
from app.models.user import User
from app.services.scope_service import assert_device_access
from app.services.settings_service import get_security_settings

bearer_scheme = HTTPBearer(auto_error=False)


def get_client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "127.0.0.1"


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    if not credentials or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Oturum açmanız gerekiyor.",
        )

    try:
        payload = decode_access_token(credentials.credentials)
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Oturum süresi doldu. Lütfen tekrar giriş yapın.",
        )
    except jwt.InvalidTokenError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Geçersiz oturum anahtarı.",
        )

    user_id = payload.get("uid")
    sid = payload.get("sid")
    if not user_id or not sid:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Geçersiz token içeriği.")

    # Verify active session & idle timeout
    store = get_state_store()
    sec_settings = get_security_settings(db)
    session_key = f"session:{sid}"
    session_data = store.get_json(session_key)
    if not session_data:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Oturum zaman aşımına uğradı veya sonlandırıldı. Lütfen tekrar giriş yapın.",
        )

    # Refresh sliding idle window
    store.set_json(
        session_key,
        {"uid": user_id, "last_seen": int(time())},
        ttl_seconds=sec_settings.idle_timeout_minutes * 60,
    )

    user = db.get(User, user_id)
    if not user or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Kullanıcı hesabı pasif veya bulunamadı.",
        )
    return user


def require_permission(permission: Permission) -> Callable[[User], User]:
    def dependency(current_user: User = Depends(get_current_user)) -> User:
        if not has_permission(current_user.role, permission):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Bu işlem için yetkiniz bulunmuyor ({permission.value}).",
            )
        return current_user

    return dependency


def require_device_access(
    device_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> None:
    """Router-level dependency enforcing per-user allowed device scope."""
    assert_device_access(db, current_user, device_id)
