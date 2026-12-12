import json
import secrets
import threading
import time
from abc import ABC, abstractmethod
from typing import Any

from app.config import get_settings


DEFAULT_LOCK_TTL_SECONDS = 120


class BaseStateStore(ABC):
    @abstractmethod
    def set_json(self, key: str, value: dict[str, Any], ttl_seconds: int) -> None:
        pass

    @abstractmethod
    def get_json(self, key: str) -> dict[str, Any] | None:
        pass

    @abstractmethod
    def set_json_if_exists(self, key: str, value: dict[str, Any], ttl_seconds: int) -> bool:
        """Atomically overwrite an EXISTING key (refreshing its TTL); returns False, writing nothing, if it is gone."""

    @abstractmethod
    def delete(self, key: str) -> None:
        pass

    @abstractmethod
    def acquire_lock(self, lock_key: str, ttl_seconds: int = DEFAULT_LOCK_TTL_SECONDS) -> bool:
        """Acquire; the ownership token is remembered per thread so release_lock only frees our own lock."""

    @abstractmethod
    def release_lock(self, lock_key: str) -> None:
        pass

    @abstractmethod
    def incr(self, key: str, ttl_seconds: int) -> int:
        """Atomically increment a counter; the TTL is set when the counter is created."""


def _thread_tokens(local: threading.local) -> dict[str, str]:
    tokens = getattr(local, "tokens", None)
    if tokens is None:
        tokens = local.tokens = {}
    return tokens


_RELEASE_LUA = """
if redis.call('get', KEYS[1]) == ARGV[1] then
    return redis.call('del', KEYS[1])
end
return 0
"""

_INCR_LUA = """
local v = redis.call('incr', KEYS[1])
if v == 1 then
    redis.call('expire', KEYS[1], tonumber(ARGV[1]))
end
return v
"""


class InMemoryStateStore(BaseStateStore):
    def __init__(self) -> None:
        self._data: dict[str, tuple[float, str]] = {}
        self._locks: dict[str, tuple[float, str]] = {}
        self._counters: dict[str, tuple[float, int]] = {}
        self._mu = threading.Lock()
        self._tokens = threading.local()

    def _purge_expired(self) -> None:
        now = time.time()
        expired_keys = [k for k, (exp, _) in self._data.items() if exp <= now]
        for k in expired_keys:
            self._data.pop(k, None)
        expired_locks = [k for k, (exp, _) in self._locks.items() if exp <= now]
        for k in expired_locks:
            self._locks.pop(k, None)
        for k in [k for k, (exp, _) in self._counters.items() if exp <= now]:
            self._counters.pop(k, None)

    def set_json(self, key: str, value: dict[str, Any], ttl_seconds: int) -> None:
        with self._mu:
            self._purge_expired()
            self._data[key] = (time.time() + ttl_seconds, json.dumps(value))

    def get_json(self, key: str) -> dict[str, Any] | None:
        with self._mu:
            self._purge_expired()
            entry = self._data.get(key)
            if not entry:
                return None
            return json.loads(entry[1])

    def set_json_if_exists(self, key: str, value: dict[str, Any], ttl_seconds: int) -> bool:
        with self._mu:
            self._purge_expired()
            if key not in self._data:
                return False
            self._data[key] = (time.time() + ttl_seconds, json.dumps(value))
            return True

    def delete(self, key: str) -> None:
        with self._mu:
            self._data.pop(key, None)

    def acquire_lock(self, lock_key: str, ttl_seconds: int = DEFAULT_LOCK_TTL_SECONDS) -> bool:
        with self._mu:
            self._purge_expired()
            if lock_key in self._locks:
                return False
            token = secrets.token_hex(16)
            self._locks[lock_key] = (time.time() + ttl_seconds, token)
            _thread_tokens(self._tokens)[lock_key] = token
            return True

    def release_lock(self, lock_key: str) -> None:
        token = _thread_tokens(self._tokens).pop(lock_key, None)
        with self._mu:
            self._purge_expired()
            entry = self._locks.get(lock_key)
            if entry is not None and token is not None and entry[1] == token:
                self._locks.pop(lock_key, None)

    def incr(self, key: str, ttl_seconds: int) -> int:
        with self._mu:
            self._purge_expired()
            exp, value = self._counters.get(key, (time.time() + ttl_seconds, 0))
            value += 1
            self._counters[key] = (exp, value)
            return value


class RedisStateStore(BaseStateStore):
    def __init__(self, redis_url: str) -> None:
        import redis

        self._client = redis.Redis.from_url(redis_url, decode_responses=True)
        self._tokens = threading.local()

    def set_json(self, key: str, value: dict[str, Any], ttl_seconds: int) -> None:
        self._client.setex(key, ttl_seconds, json.dumps(value))

    def get_json(self, key: str) -> dict[str, Any] | None:
        raw = self._client.get(key)
        if not raw:
            return None
        return json.loads(raw)

    def set_json_if_exists(self, key: str, value: dict[str, Any], ttl_seconds: int) -> bool:
        # SET ... XX EX: only writes when the key exists; redis-py returns True on success, None when skipped
        return bool(self._client.set(key, json.dumps(value), ex=ttl_seconds, xx=True))

    def delete(self, key: str) -> None:
        self._client.delete(key)

    def acquire_lock(self, lock_key: str, ttl_seconds: int = DEFAULT_LOCK_TTL_SECONDS) -> bool:
        token = secrets.token_hex(16)
        if self._client.set(f"lock:{lock_key}", token, nx=True, ex=ttl_seconds):
            _thread_tokens(self._tokens)[lock_key] = token
            return True
        return False

    def release_lock(self, lock_key: str) -> None:
        token = _thread_tokens(self._tokens).pop(lock_key, None)
        if token is not None:
            self._client.eval(_RELEASE_LUA, 1, f"lock:{lock_key}", token)

    def incr(self, key: str, ttl_seconds: int) -> int:
        return int(self._client.eval(_INCR_LUA, 1, f"counter:{key}", ttl_seconds))


_store_instance: BaseStateStore | None = None


def get_state_store() -> BaseStateStore:
    global _store_instance
    if _store_instance is None:
        settings = get_settings()
        if settings.REDIS_URL.strip():
            _store_instance = RedisStateStore(settings.REDIS_URL.strip())
        else:
            _store_instance = InMemoryStateStore()
    return _store_instance
