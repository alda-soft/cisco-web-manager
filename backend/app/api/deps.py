from collections.abc import Callable, Iterator
from contextlib import contextmanager
import ipaddress
from time import sleep, time

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
import jwt
from sqlalchemy.orm import Session

from app.config import get_settings
from app.core.rbac import Permission, has_permission
from app.core.security import decode_access_token
from app.core.store import get_state_store
from app.database import get_db
from app.models.user import User
from app.services.scope_service import assert_device_access
from app.services.settings_service import get_security_settings

bearer_scheme = HTTPBearer(auto_error=False)


def get_client_ip(request: Request) -> str:
    """Peer address, or the LAST X-Forwarded-For hop (appended by our own reverse proxy) when the peer is local/private."""
    peer = request.client.host if request.client else "127.0.0.1"
    result = peer
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        try:
            peer_ip = ipaddress.ip_address(peer)
            trusted_proxy = peer_ip.is_loopback or peer_ip.is_private
        except ValueError:
            trusted_proxy = False
        if trusted_proxy:
            try:
                result = str(ipaddress.ip_address(forwarded.split(",")[-1].strip()))
            except ValueError:
                result = peer
    return result[:45]


@contextmanager
def store_lock(name: str, ttl_seconds: int = 15, wait_seconds: float = 3.0) -> Iterator[None]:
    """Serialise a read-modify-write on the state store; fails closed (503) when the lock cannot be taken."""
    store = get_state_store()
    key = f"auth:{name}"
    deadline = time() + wait_seconds
    while not store.acquire_lock(key, ttl_seconds=ttl_seconds):
        if time() >= deadline:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Sistem meşgul. Lütfen tekrar deneyin.",
            )
        sleep(0.02)
    try:
        yield
    finally:
        store.release_lock(key)


def register_session(user_id: int, sid: str) -> None:
    """Record a session id in the per-user index so every session of a user can be revoked."""
    store = get_state_store()
    with store_lock(f"sessions:{user_id}"):
        index_key = f"user_sessions:{user_id}"
        current = (store.get_json(index_key) or {}).get("sids", [])
        live = [s for s in current if store.get_json(f"session:{s}")]
        live.append(sid)
        for old in live[:-50]:
            store.delete(f"session:{old}")
        store.set_json(
            index_key,
            {"sids": live[-50:]},
            ttl_seconds=get_settings().ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        )


def revoke_user_sessions(user_id: int, keep_sid: str | None = None) -> None:
    """Delete all stored sessions of a user (optionally keeping one)."""
    store = get_state_store()
    with store_lock(f"sessions:{user_id}"):
        index_key = f"user_sessions:{user_id}"
        current = (store.get_json(index_key) or {}).get("sids", [])
        for sid in current:
            if sid != keep_sid:
                store.delete(f"session:{sid}")
        if keep_sid and keep_sid in current:
            store.set_json(
                index_key,
                {"sids": [keep_sid]},
                ttl_seconds=get_settings().ACCESS_TOKEN_EXPIRE_MINUTES * 60,
            )
        else:
            store.delete(index_key)


def throttle_check(scope: str, key: str, limit: int) -> None:
    """Raise 429 when the windowed failure counter for scope/key has reached its limit."""
    entry = get_state_store().get_json(f"throttle:{scope}:{key}")
    if entry and int(entry.get("n", 0)) >= limit:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Çok fazla başarısız deneme. Lütfen birkaç dakika sonra tekrar deneyin.",
            headers={"Retry-After": str(max(1, int(entry.get("start", 0) + entry.get("window", 300) - time())))},
        )


def throttle_hit(scope: str, key: str, window_seconds: int = 300) -> None:
    """Count one failure in a fixed window (TTL is not extended by later failures)."""
    store = get_state_store()
    with store_lock(f"throttle:{scope}:{key}"):
        k = f"throttle:{scope}:{key}"
        entry = store.get_json(k)
        now = time()
        if not entry or entry.get("start", 0) + entry.get("window", window_seconds) <= now:
            entry = {"n": 0, "start": now, "window": window_seconds}
        entry["n"] = int(entry["n"]) + 1
        remaining = max(1, int(entry["start"] + entry["window"] - now))
        store.set_json(k, entry, ttl_seconds=remaining)


def throttle_clear(scope: str, key: str) -> None:
    get_state_store().delete(f"throttle:{scope}:{key}")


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

    if session_data.get("uid") != user_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Geçersiz oturum anahtarı.",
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
