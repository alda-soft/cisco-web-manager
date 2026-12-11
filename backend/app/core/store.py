import json
import threading
import time
from abc import ABC, abstractmethod
from typing import Any

from app.config import get_settings


class BaseStateStore(ABC):
    @abstractmethod
    def set_json(self, key: str, value: dict[str, Any], ttl_seconds: int) -> None:
        pass

    @abstractmethod
    def get_json(self, key: str) -> dict[str, Any] | None:
        pass

    @abstractmethod
    def delete(self, key: str) -> None:
        pass

    @abstractmethod
    def acquire_lock(self, lock_key: str, ttl_seconds: int = 30) -> bool:
        pass

    @abstractmethod
    def release_lock(self, lock_key: str) -> None:
        pass


class InMemoryStateStore(BaseStateStore):
    def __init__(self) -> None:
        self._data: dict[str, tuple[float, str]] = {}
        self._locks: dict[str, float] = {}
        self._mu = threading.Lock()

    def _purge_expired(self) -> None:
        now = time.time()
        expired_keys = [k for k, (exp, _) in self._data.items() if exp <= now]
        for k in expired_keys:
            self._data.pop(k, None)
        expired_locks = [k for k, exp in self._locks.items() if exp <= now]
        for k in expired_locks:
            self._locks.pop(k, None)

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

    def delete(self, key: str) -> None:
        with self._mu:
            self._data.pop(key, None)

    def acquire_lock(self, lock_key: str, ttl_seconds: int = 30) -> bool:
        with self._mu:
            self._purge_expired()
            if lock_key in self._locks:
                return False
            self._locks[lock_key] = time.time() + ttl_seconds
            return True

    def release_lock(self, lock_key: str) -> None:
        with self._mu:
            self._locks.pop(lock_key, None)


class RedisStateStore(BaseStateStore):
    def __init__(self, redis_url: str) -> None:
        import redis

        self._client = redis.Redis.from_url(redis_url, decode_responses=True)

    def set_json(self, key: str, value: dict[str, Any], ttl_seconds: int) -> None:
        self._client.setex(key, ttl_seconds, json.dumps(value))

    def get_json(self, key: str) -> dict[str, Any] | None:
        raw = self._client.get(key)
        if not raw:
            return None
        return json.loads(raw)

    def delete(self, key: str) -> None:
        self._client.delete(key)

    def acquire_lock(self, lock_key: str, ttl_seconds: int = 30) -> bool:
        return bool(self._client.set(f"lock:{lock_key}", "1", nx=True, ex=ttl_seconds))

    def release_lock(self, lock_key: str) -> None:
        self._client.delete(f"lock:{lock_key}")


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
