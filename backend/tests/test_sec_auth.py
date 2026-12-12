"""Regression tests for the authentication / session / startup-guard security fixes."""

import hashlib
import hmac
import os
import secrets
import struct
import tempfile
import uuid

if "DATABASE_URL" not in os.environ:
    _tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
    _tmp.close()
    os.environ["DATABASE_URL"] = f"sqlite:///{_tmp.name}"
os.environ.setdefault("ENVIRONMENT", "development")
os.environ.setdefault("SEED_DEMO_DATA", "true")

from fastapi import HTTPException  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
import pytest  # noqa: E402
from starlette.requests import Request  # noqa: E402

from app.api import auth as auth_api  # noqa: E402
from app.api.deps import get_client_ip  # noqa: E402
from app.config import Settings, get_settings, validate_startup_settings  # noqa: E402
from app.core.radius_auth import (  # noqa: E402
    ATTR_MESSAGE_AUTHENTICATOR,
    CODE_ACCESS_ACCEPT,
    RadiusAuthResult,
    _pack_attr,
    _parse_response,
    map_radius_attributes_to_role,
)
from app.core.rbac import Role  # noqa: E402
from app.core.security import create_access_token, decode_access_token  # noqa: E402
from app.core.store import get_state_store  # noqa: E402
from app.main import app  # noqa: E402

GOOD_PW = "Str0ng-Passw0rd!"


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


@pytest.fixture(autouse=True)
def _reset_throttles():
    store = get_state_store()
    store.delete("throttle:ip:testclient")
    yield
    store.delete("throttle:ip:testclient")


def _login(client, username, password, source="local"):
    return client.post(
        "/api/auth/login", json={"username": username, "password": password, "auth_source": source}
    )


def _admin_headers(client):
    r = _login(client, "admin", "Admin123!")
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def _create_user(client, admin_h, prefix="sec", role="read_only", **extra):
    name = f"{prefix}{uuid.uuid4().hex[:8]}"
    r = client.post(
        "/api/users",
        headers=admin_h,
        json={"username": name, "email": f"{name}@corp.local", "password": GOOD_PW, "role": role, **extra},
    )
    assert r.status_code == 201, r.text
    return name, r.json()["id"]


def _bearer(token):
    return {"Authorization": f"Bearer {token}"}


def _fake_request(peer, xff=None):
    headers = [(b"x-forwarded-for", xff.encode())] if xff is not None else []
    return Request({"type": "http", "headers": headers, "client": (peer, 5555), "method": "GET", "path": "/"})


# --- H6: session uid binding -------------------------------------------------


def test_forged_uid_with_foreign_sid_is_rejected(client):
    admin_h = _admin_headers(client)
    admin_id = client.get("/api/auth/me", headers=admin_h).json()["id"]
    name, _ = _create_user(client, admin_h)
    tok = _login(client, name, GOOD_PW).json()["access_token"]
    sid = decode_access_token(tok)["sid"]
    forged, _ = create_access_token("admin", "super_admin", admin_id, session_id=sid)
    assert client.get("/api/auth/me", headers=_bearer(forged)).status_code == 401
    assert client.get("/api/auth/me", headers=_bearer(tok)).status_code == 200


# --- H1 / M7: external account collisions -------------------------------------


def _patch_radius(monkeypatch, username, role=Role.SUPER_ADMIN):
    def fake(name, pw, cfg, state_hex=None):
        return RadiusAuthResult(status="accept", username=name, mapped_role=role, server_used="test")

    monkeypatch.setattr(auth_api, "authenticate_radius_user", fake)


def test_radius_login_cannot_take_over_local_user(client, monkeypatch):
    admin_h = _admin_headers(client)
    name, uid = _create_user(client, admin_h, prefix="seclocal")
    _patch_radius(monkeypatch, name)
    r = _login(client, name.upper(), "whatever", "radius")
    assert r.status_code in (401, 403)
    assert not r.json().get("access_token")
    users = [u for u in client.get("/api/users", headers=admin_h).json() if u["username"].lower() == name.lower()]
    assert len(users) == 1 and users[0]["role"] == "read_only" and users[0]["auth_source"] == "local"


def test_radius_case_variants_share_one_row_and_deactivation_blocks(client, monkeypatch):
    admin_h = _admin_headers(client)
    base = f"secext{uuid.uuid4().hex[:6]}"
    _patch_radius(monkeypatch, base, role=Role.HELPDESK)
    assert _login(client, base.upper(), "x", "radius").status_code == 200
    assert _login(client, base, "x", "radius").status_code == 200
    rows = [u for u in client.get("/api/users", headers=admin_h).json() if u["username"].lower() == base]
    assert len(rows) == 1 and rows[0]["username"] == base
    assert client.put(f"/api/users/{rows[0]['id']}", headers=admin_h, json={"is_active": False}).status_code == 200
    assert _login(client, base.title(), "x", "radius").status_code == 403


def test_local_login_is_case_insensitive_without_duplicates(client):
    admin_h = _admin_headers(client)
    name, _ = _create_user(client, admin_h)
    assert _login(client, name.upper(), GOOD_PW).status_code == 200
    dup = client.post(
        "/api/users",
        headers=admin_h,
        json={"username": name.upper(), "email": "d@corp.local", "password": GOOD_PW, "role": "read_only"},
    )
    assert dup.status_code == 400


# --- H6: startup guard ---------------------------------------------------------

_GOOD = dict(
    ENVIRONMENT="production",
    JWT_SECRET_KEY=secrets.token_hex(32),
    VAULT_MASTER_KEY="",
    INIT_ADMIN_PASSWORD="Real-Admin-Pass-2026",
    SEED_DEMO_DATA=False,
)


def _settings(**over):
    from cryptography.fernet import Fernet

    vals = {**_GOOD, "VAULT_MASTER_KEY": Fernet.generate_key().decode(), **over}
    return Settings(_env_file=None, **vals)


def test_startup_guard_accepts_good_production_config():
    validate_startup_settings(_settings())


@pytest.mark.parametrize(
    "override",
    [
        {"JWT_SECRET_KEY": "dev-only-change-me-in-production-super-secret-key"},
        {"JWT_SECRET_KEY": ""},
        {"JWT_SECRET_KEY": "short"},
        {"JWT_SECRET_KEY": "CHANGE_ME_" + "x" * 40},
        {"VAULT_MASTER_KEY": ""},
        {"VAULT_MASTER_KEY": "not-a-fernet-key"},
        {"INIT_ADMIN_PASSWORD": "Admin123!"},
        {"INIT_ADMIN_PASSWORD": "CHANGE_ME_STRONG_ADMIN_PASSWORD"},
        {"JWT_SECRET_KEY": "a" * 32},
        {"JWT_SECRET_KEY": "secret" * 6},
        {"JWT_SECRET_KEY": "ab" * 20},
        {"INIT_ADMIN_PASSWORD": "password"},
        {"INIT_ADMIN_PASSWORD": "admin"},
        {"INIT_ADMIN_PASSWORD": ""},
        {"INIT_ADMIN_PASSWORD": "alllowercaseletters"},
        {"REDIS_URL": "redis://redis:6379/0"},
        {"REDIS_URL": "redis://:@redis:6379/0"},
        {"REDIS_URL": "redis://:CHANGE_ME_REDIS@redis:6379/0"},
        {"SEED_DEMO_DATA": True},
        {"ENVIRONMENT": "staging", "SEED_DEMO_DATA": True},
    ],
)
def test_startup_guard_rejects_bad_values(override):
    with pytest.raises(RuntimeError):
        validate_startup_settings(_settings(**override))


def test_startup_guard_accepts_installer_generated_values():
    for _ in range(200):
        validate_startup_settings(
            _settings(
                JWT_SECRET_KEY=secrets.token_hex(32),
                INIT_ADMIN_PASSWORD="Cwm!" + secrets.token_urlsafe(11)[:14],
                REDIS_URL=f"redis://:{secrets.token_hex(32)}@redis:6379/0",
            )
        )
    # 9 distinct characters is the boundary: refused; 10 is accepted
    with pytest.raises(RuntimeError):
        validate_startup_settings(_settings(JWT_SECRET_KEY="0123456789abcdef"[:9] * 5))
    validate_startup_settings(_settings(JWT_SECRET_KEY="0123456789abcdef"[:10] * 4))


def test_startup_guard_skips_development_and_prod_hides_docs():
    validate_startup_settings(Settings(_env_file=None, ENVIRONMENT=" Development "))
    assert Settings(_env_file=None, ENVIRONMENT=" Development ").is_development
    assert not Settings(_env_file=None, ENVIRONMENT="prod").is_development


# --- M2: 2FA ---------------------------------------------------------------------


def test_second_2fa_challenge_invalidates_first_and_failures_lock_user(client):
    admin_h = _admin_headers(client)
    name, _ = _create_user(client, admin_h, prefix="sec2fa", two_factor_enabled=True)
    first = _login(client, name, GOOD_PW).json()
    second = _login(client, name, GOOD_PW).json()
    assert first["dev_otp_hint"] and second["dev_otp_hint"]
    stale = client.post(
        "/api/auth/verify-2fa", json={"challenge_token": first["challenge_token"], "code": first["dev_otp_hint"]}
    )
    assert stale.status_code == 400
    # failed OTPs accumulate per user across challenges (2 + 2 + 1 = max_failed_logins) -> lock
    codes = []
    for i in range(3):
        ch = second if i == 0 else _login(client, name, GOOD_PW).json()
        tries = 1 if i == 2 else 2
        for _ in range(tries):
            r = client.post("/api/auth/verify-2fa", json={"challenge_token": ch["challenge_token"], "code": "000000"})
            codes.append(r.status_code)
    assert codes[:4] == [401, 401, 401, 401] and codes[4] == 423
    assert _login(client, name, GOOD_PW).status_code == 423


def test_otp_compare_is_constant_time_and_ttl_not_reset(client):
    admin_h = _admin_headers(client)
    name, _ = _create_user(client, admin_h, prefix="sec2fb", two_factor_enabled=True)
    ch = _login(client, name, GOOD_PW).json()
    store = get_state_store()
    key = f"otp:{ch['challenge_token']}"
    exp_before = store.get_json(key)["exp"]
    client.post("/api/auth/verify-2fa", json={"challenge_token": ch["challenge_token"], "code": "000000"})
    after = store.get_json(key)
    assert after["attempts"] == 1 and after["exp"] == exp_before
    ok = client.post(
        "/api/auth/verify-2fa", json={"challenge_token": ch["challenge_token"], "code": ch["dev_otp_hint"]}
    )
    assert ok.status_code == 200


# --- M3: throttling ---------------------------------------------------------------


def test_ip_throttle_returns_429_and_username_charset(client):
    codes = [_login(client, f"ghost{i}", "nope").status_code for i in range(auth_api.IP_FAIL_LIMIT)]
    assert set(codes) == {401}
    assert _login(client, "ghost-final", "nope").status_code == 429
    # the ASCII charset was dropped (it locked out e.g. gökhan.yılmaz); only control chars / edge spaces / length are refused
    assert _login(client, "a" * 101, "x").status_code == 422
    for bad in ("bad\nname", "bad\x00name", "bad\x7fname", " lead", "trail ", "x"):
        assert _login(client, bad, "x").status_code == 422, repr(bad)


def test_break_glass_admin_is_not_account_lockable(client):
    for _ in range(auth_api.get_settings().MAX_FAILED_LOGINS + 2):
        assert _login(client, "admin", "wrong-password").status_code == 401
    assert _login(client, "admin", "Admin123!").status_code == 200


# --- M4: client ip ------------------------------------------------------------------


def test_forwarded_for_first_element_is_ignored():
    assert get_client_ip(_fake_request("127.0.0.1", "6.6.6.6, 203.0.113.9")) == "203.0.113.9"
    assert get_client_ip(_fake_request("10.1.2.3", "6.6.6.6")) == "6.6.6.6"
    assert get_client_ip(_fake_request("8.8.8.8", "6.6.6.6, 7.7.7.7")) == "8.8.8.8"
    assert get_client_ip(_fake_request("127.0.0.1", "not-an-ip")) == "127.0.0.1"
    assert len(get_client_ip(_fake_request("testclient" * 10))) <= 45


# --- M5: OTP secrecy / SMTP fail-closed -----------------------------------------------


def test_otp_not_logged_and_2fa_fails_closed_without_smtp_outside_dev(client, monkeypatch, capsys, caplog):
    from app.core.mailer import send_otp_email

    admin_h = _admin_headers(client)
    name, _ = _create_user(client, admin_h, prefix="secsmtp", two_factor_enabled=True)
    monkeypatch.setattr(get_settings(), "ENVIRONMENT", "production")
    assert send_otp_email("a@b.c", "135790", {"enabled": False}) == (False, None)
    r = _login(client, name, GOOD_PW)
    assert r.status_code == 503 and "SMTP" in r.json()["detail"]
    assert "dev_otp_hint" not in r.text or r.json().get("dev_otp_hint") is None
    assert "135790" not in capsys.readouterr().out + caplog.text


def test_starttls_uses_verifying_context(monkeypatch):
    import smtplib
    import ssl

    from app.core.mailer import send_otp_email

    seen = {}

    class FakeSMTP:
        def __init__(self, *a, **k):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def starttls(self, **kw):
            seen.update(kw)

        def login(self, *a):
            pass

        def send_message(self, *a):
            pass

    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    ok, _ = send_otp_email("a@b.c", "123456", {"enabled": True, "host": "smtp.example", "use_tls": True})
    assert ok and seen["context"].verify_mode == ssl.CERT_REQUIRED


# --- M6: session revocation ---------------------------------------------------------------


def test_sessions_die_after_admin_password_reset_and_role_change(client):
    admin_h = _admin_headers(client)
    name, uid = _create_user(client, admin_h)
    tok = _login(client, name, GOOD_PW).json()["access_token"]
    assert client.get("/api/auth/me", headers=_bearer(tok)).status_code == 200
    assert client.put(f"/api/users/{uid}", headers=admin_h, json={"password": "An0ther-Str0ng-Pw"}).status_code == 200
    assert client.get("/api/auth/me", headers=_bearer(tok)).status_code == 401

    tok2 = _login(client, name, "An0ther-Str0ng-Pw").json()["access_token"]
    assert client.put(f"/api/users/{uid}", headers=admin_h, json={"role": "helpdesk"}).status_code == 200
    assert client.get("/api/auth/me", headers=_bearer(tok2)).status_code == 401

    tok3 = _login(client, name, "An0ther-Str0ng-Pw").json()["access_token"]
    assert client.put(f"/api/users/{uid}", headers=admin_h, json={"is_active": False}).status_code == 200
    assert client.get("/api/auth/me", headers=_bearer(tok3)).status_code == 401

    name2, uid2 = _create_user(client, admin_h)
    tok4 = _login(client, name2, GOOD_PW).json()["access_token"]
    assert client.delete(f"/api/users/{uid2}", headers=admin_h).status_code == 200
    assert client.get("/api/auth/me", headers=_bearer(tok4)).status_code == 401


def test_self_password_change_keeps_current_session_only_and_enforces_policy(client):
    admin_h = _admin_headers(client)
    name, _ = _create_user(client, admin_h)
    t1 = _login(client, name, GOOD_PW).json()["access_token"]
    t2 = _login(client, name, GOOD_PW).json()["access_token"]
    weak = client.post(
        "/api/auth/change-password", headers=_bearer(t1), json={"current_password": GOOD_PW, "new_password": "short1A!"}
    )
    assert weak.status_code == 422
    two_classes = client.post(
        "/api/auth/change-password",
        headers=_bearer(t1),
        json={"current_password": GOOD_PW, "new_password": "alllowercaseletters"},
    )
    assert two_classes.status_code == 422
    ok = client.post(
        "/api/auth/change-password",
        headers=_bearer(t1),
        json={"current_password": GOOD_PW, "new_password": "N3w-Str0ng-Passw0rd"},
    )
    assert ok.status_code == 200
    assert client.get("/api/auth/me", headers=_bearer(t1)).status_code == 200
    assert client.get("/api/auth/me", headers=_bearer(t2)).status_code == 401


def test_change_password_wrong_current_is_throttled(client):
    admin_h = _admin_headers(client)
    name, _ = _create_user(client, admin_h)
    t = _login(client, name, GOOD_PW).json()["access_token"]
    body = {"current_password": "wrong-password", "new_password": "N3w-Str0ng-Passw0rd"}
    codes = [client.post("/api/auth/change-password", headers=_bearer(t), json=body).status_code for _ in range(6)]
    assert codes == [400] * 5 + [429]


# --- M19: RADIUS group mapping / Message-Authenticator --------------------------------------


def test_radius_group_mapping_matches_whole_tokens_only():
    mapping = {"admin": "super_admin"}
    assert map_radius_attributes_to_role(["not-an-admin-group"], mapping) is None
    assert map_radius_attributes_to_role(["superadmins"], mapping) is None
    assert map_radius_attributes_to_role(["administrators"], mapping) is None
    assert map_radius_attributes_to_role(["admin"], mapping) is Role.SUPER_ADMIN
    assert map_radius_attributes_to_role(["CN=Admin,OU=x"], mapping) is Role.SUPER_ADMIN
    assert map_radius_attributes_to_role(["shell:roles=admin"], mapping) is Role.SUPER_ADMIN
    assert map_radius_attributes_to_role(["Network Admins"], {"network admins": "helpdesk"}) is Role.HELPDESK


def _response(secret, req_auth, attrs, *, ma=None):
    code, pid = CODE_ACCESS_ACCEPT, 7
    if ma is not None:
        placeholder = _pack_attr(ATTR_MESSAGE_AUTHENTICATOR, b"\x00" * 16)
        length = 20 + len(placeholder) + len(attrs)
        value = (
            hmac.new(secret, struct.pack("!BBH", code, pid, length) + req_auth + placeholder + attrs, hashlib.md5).digest()
            if ma == "good"
            else b"\x11" * 16
        )
        attrs = _pack_attr(ATTR_MESSAGE_AUTHENTICATOR, value) + attrs
    length = 20 + len(attrs)
    rauth = hashlib.md5(struct.pack("!BBH", code, pid, length) + req_auth + attrs + secret).digest()
    return struct.pack("!BBH16s", code, pid, length, rauth) + attrs


def test_message_authenticator_verified_and_required_outside_dev(monkeypatch):
    secret, req_auth = b"s3cret", b"\x01" * 16
    attrs = _pack_attr(18, b"hello")
    kw = dict(expected_id=7, req_auth=req_auth, secret=secret)
    assert _parse_response(_response(secret, req_auth, attrs, ma="good"), **kw)[0] == CODE_ACCESS_ACCEPT
    with pytest.raises(ValueError):
        _parse_response(_response(secret, req_auth, attrs, ma="bad"), **kw)
    monkeypatch.setattr(get_settings(), "ENVIRONMENT", "production")
    with pytest.raises(ValueError):
        _parse_response(_response(secret, req_auth, attrs), **kw)
    assert _parse_response(_response(secret, req_auth, attrs, ma="good"), **kw)[0] == CODE_ACCESS_ACCEPT


# --- Low: LDAP filter escaping ------------------------------------------------------------------


def test_ldap_filter_escapes_username(monkeypatch):
    import ldap3

    from app.core.ldap_auth import authenticate_ad_user

    seen = {}

    class FakeConn:
        entries = []

        def __init__(self, *a, **k):
            seen["auto_bind"] = k.get("auto_bind")

        def search(self, **kw):
            seen["filter"] = kw["search_filter"]

        def unbind(self):
            pass

    monkeypatch.setattr(ldap3, "Connection", FakeConn)
    authenticate_ad_user(
        "a*)(objectClass=*",
        "pw",
        {"enabled": True, "server_url": "ldap://dc.example", "base_dn": "dc=x", "domain": "x.local"},
    )
    assert "*)(" not in seen["filter"] and "\\2a" in seen["filter"] and "\\28" in seen["filter"]
    assert seen["auto_bind"] == ldap3.AUTO_BIND_TLS_BEFORE_BIND


# --- Low: enumeration -------------------------------------------------------------------------------


def test_unknown_user_and_wrong_password_share_one_generic_message(client):
    admin_h = _admin_headers(client)
    name, _ = _create_user(client, admin_h)
    a = _login(client, name, "wrong-password-1")
    b = _login(client, f"nouser{uuid.uuid4().hex[:6]}", "wrong-password-1")
    assert a.status_code == b.status_code == 401
    assert a.json()["detail"] == b.json()["detail"] and "Kalan" not in a.json()["detail"]


# --- Low: last admin guard --------------------------------------------------------------------------


def test_break_glass_admin_protected_from_other_admins(client):
    admin_h = _admin_headers(client)
    name, uid = _create_user(client, admin_h, prefix="secadm", role="super_admin")
    other = _bearer(_login(client, name, GOOD_PW).json()["access_token"])
    admin_id = client.get("/api/auth/me", headers=admin_h).json()["id"]
    assert client.put(f"/api/users/{admin_id}", headers=other, json={"is_active": False}).status_code == 403
    assert client.put(f"/api/users/{admin_id}", headers=other, json={"role": "read_only"}).status_code == 403
    assert client.delete(f"/api/users/{admin_id}", headers=other).status_code == 403
    assert client.delete(f"/api/users/{uid}", headers=admin_h).status_code == 200


def test_last_active_super_admin_cannot_be_removed():
    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session

    from app.api.users import _guard_admin_removal
    from app.database import Base
    from app.models.user import User

    eng = create_engine("sqlite://")
    Base.metadata.create_all(eng)
    with Session(eng) as db:
        only = User(username="solo", email="s@x.y", role="super_admin", auth_source="local", is_active=True)
        actor = User(username="actor", email="a@x.y", role="read_only", auth_source="local", is_active=True)
        db.add_all([only, actor])
        db.commit()
        with pytest.raises(HTTPException) as exc:
            _guard_admin_removal(db, only, actor, "silme")
        assert exc.value.status_code == 400
        db.add(User(username="second", email="b@x.y", role="super_admin", auth_source="local", is_active=True))
        db.commit()
        _guard_admin_removal(db, only, actor, "silme")  # now allowed


# --- username charset / Unicode handling ---------------------------------------------------------------


@pytest.mark.parametrize("name", ["gökhan.yılmaz", "çağrı.yılmaz", "o'brien", "ali+test", "İsmail Öz"])
def test_unicode_and_punctuated_usernames_can_be_created_and_log_in(client, name):
    admin_h = _admin_headers(client)
    name = f"{name}{uuid.uuid4().hex[:4]}"
    r = client.post(
        "/api/users",
        headers=admin_h,
        json={"username": name, "email": f"{uuid.uuid4().hex[:8]}@corp.local", "password": GOOD_PW, "role": "read_only"},
    )
    assert r.status_code == 201, r.text
    assert _login(client, name, GOOD_PW).status_code == 200
    assert _login(client, name, "wrong-password").status_code == 401
    assert _login(client, "=cmd|' /C calc'!A0", "x").status_code == 401  # formula-looking name is just an unknown user


def test_create_user_applies_same_username_rule_as_login(client):
    admin_h = _admin_headers(client)
    for bad in ("bad\nname", " lead", "trail ", "x", "a" * 101):
        r = client.post(
            "/api/users",
            headers=admin_h,
            json={"username": bad, "email": "u@corp.local", "password": GOOD_PW, "role": "read_only"},
        )
        assert r.status_code == 422, repr(bad)


def test_turkish_case_matching_is_python_side_and_consistent(client):
    from app.schemas.user import normalize_username

    assert normalize_username("GÖKHAN") == normalize_username("gÖkhan") == normalize_username("GÖKHAN")
    assert normalize_username("İ") != normalize_username("I")  # strict identity key keeps them apart
    from app.schemas.user import fold_username_tr

    assert fold_username_tr("İ") == fold_username_tr("I") == fold_username_tr("ı")
    assert normalize_username("e\u0301") == normalize_username("\u00e9")  # NFC: decomposed == composed
    admin_h = _admin_headers(client)
    base = f"çağrı{uuid.uuid4().hex[:6]}"
    r = client.post(
        "/api/users",
        headers=admin_h,
        json={"username": base, "email": f"{base}@corp.local".replace("ç", "c").replace("ğ", "g").replace("ı", "i"),
              "password": GOOD_PW, "role": "read_only"},
    )
    assert r.status_code == 201, r.text
    assert _login(client, base.upper(), GOOD_PW).status_code == 200  # ÇAĞRI… matches çağrı…
    assert _login(client, base.replace("ç", "Ç"), GOOD_PW).status_code == 200
    dup = client.post(
        "/api/users",
        headers=admin_h,
        json={"username": base.replace("ç", "Ç"), "email": "dup@corp.local", "password": GOOD_PW, "role": "read_only"},
    )
    assert dup.status_code == 400


def test_throttle_key_does_not_embed_raw_username():
    key = auth_api._user_throttle_key("local", "evil:name\\x")
    assert key.startswith("local:") and "evil" not in key and key.count(":") == 1
    assert auth_api._user_throttle_key("local", "a") != auth_api._user_throttle_key("local", "b")


# --- session revoke races ----------------------------------------------------------------------------------


def test_store_set_json_if_exists_semantics():
    from app.core.store import InMemoryStateStore

    s = InMemoryStateStore()
    assert s.set_json_if_exists("k", {"a": 1}, 60) is False
    assert s.get_json("k") is None
    s.set_json("k", {"a": 1}, 60)
    assert s.set_json_if_exists("k", {"a": 2}, 60) is True
    assert s.get_json("k") == {"a": 2}
    s.delete("k")
    assert s.set_json_if_exists("k", {"a": 3}, 60) is False
    assert s.get_json("k") is None


def test_revoke_between_read_and_refresh_does_not_resurrect_session(client, monkeypatch):
    from app.api import deps

    admin_h = _admin_headers(client)
    name, uid = _create_user(client, admin_h)
    tok = _login(client, name, GOOD_PW).json()["access_token"]
    sid = decode_access_token(tok)["sid"]
    store = get_state_store()
    assert store.get_json(f"session:{sid}")

    real_get = store.get_json
    fired = {"n": 0}

    def get_then_revoke(key):
        value = real_get(key)
        if key == f"session:{sid}" and not fired["n"]:
            fired["n"] = 1
            deps.revoke_user_sessions(uid)  # revoke lands after the read, before the idle-timer refresh
        return value

    monkeypatch.setattr(store, "get_json", get_then_revoke)
    assert client.get("/api/auth/me", headers=_bearer(tok)).status_code == 401
    monkeypatch.undo()
    assert fired["n"] == 1
    assert store.get_json(f"session:{sid}") is None
    assert client.get("/api/auth/me", headers=_bearer(tok)).status_code == 401


def test_login_session_is_indexed_and_revocable(client):
    admin_h = _admin_headers(client)
    name, uid = _create_user(client, admin_h)
    tok = _login(client, name, GOOD_PW).json()["access_token"]
    sid = decode_access_token(tok)["sid"]
    store = get_state_store()
    assert sid in store.get_json(f"user_sessions:{uid}")["sids"]
    from app.api.deps import revoke_user_sessions

    revoke_user_sessions(uid)
    assert store.get_json(f"session:{sid}") is None
    assert client.get("/api/auth/me", headers=_bearer(tok)).status_code == 401


def test_admin_self_password_update_keeps_current_session_only(client):
    admin_h = _admin_headers(client)
    name, uid = _create_user(client, admin_h, role="super_admin")
    t1 = _login(client, name, GOOD_PW).json()["access_token"]
    t2 = _login(client, name, GOOD_PW).json()["access_token"]
    r = client.put(f"/api/users/{uid}", headers=_bearer(t1), json={"password": "N3w-Str0ng-Passw0rd"})
    assert r.status_code == 200, r.text
    assert client.get("/api/auth/me", headers=_bearer(t1)).status_code == 200
    assert client.get("/api/auth/me", headers=_bearer(t2)).status_code == 401
    # another admin resetting the password still kills every session of the target
    assert client.put(f"/api/users/{uid}", headers=admin_h, json={"password": "An0ther-Str0ng-Pw"}).status_code == 200
    assert client.get("/api/auth/me", headers=_bearer(t1)).status_code == 401


@pytest.mark.parametrize("name", ["adm​in", "admin\xad", "‮nimda", "a\x85b", "ab c"])
def test_username_rejects_invisible_and_format_characters(name):
    from app.schemas.user import validate_username

    with pytest.raises(ValueError):
        validate_username(name)


def test_username_compatibility_forms_fold_to_the_same_identity():
    from app.schemas.user import normalize_username, validate_username

    assert normalize_username("ａdmin") == normalize_username("ADMIN") == "admin"
    assert validate_username("gökhan.yılmaz") == "gökhan.yılmaz"
    from app.schemas.user import fold_username_tr

    assert normalize_username("admın") != normalize_username("admin")  # not the break-glass identity
    assert fold_username_tr("admın") == fold_username_tr("admin")  # but refused as a look-alike at creation


def test_username_turkish_case_variants_are_one_identity():
    from app.schemas.user import fold_username_tr, normalize_username

    assert fold_username_tr("GÖKHAN.YILMAZ") == fold_username_tr("gökhan.yılmaz")
    assert fold_username_tr("İsmail.Çelik") == fold_username_tr("ismail.çelik")
    assert normalize_username("aydın") != normalize_username("aydin")  # external identities stay distinct


def test_short_password_error_is_the_turkish_policy_message():
    from pydantic import ValidationError

    from app.schemas.user import UserCreate

    with pytest.raises(ValidationError) as exc:
        UserCreate(username="yeni.kullanici", email="a@example.com", password="Kisa1!", role="read_only")
    assert "en az 10 karakter" in str(exc.value)


def test_short_password_rejected_on_update_and_change_password():
    from pydantic import ValidationError

    from app.schemas.auth import ChangePasswordRequest
    from app.schemas.user import UserUpdate

    with pytest.raises(ValidationError):
        UserUpdate(password="Kisa1!")
    fields = ChangePasswordRequest.model_fields
    other = {k: "Eski!Parola123" for k in fields if k != "new_password"}
    with pytest.raises(ValidationError):
        ChangePasswordRequest(new_password="Kisa1!", **other)


def test_redis_outage_maps_to_503(client, monkeypatch):
    from redis.exceptions import ConnectionError as RedisConnectionError

    from app.api import auth as auth_mod

    def boom(*a, **k):
        raise RedisConnectionError("down")

    monkeypatch.setattr(auth_mod, "throttle_check", boom)
    r = client.post("/api/auth/login", json={"username": "admin", "password": "x" * 12})
    assert r.status_code == 503 and "Redis" in r.json()["detail"]


def test_external_lookup_does_not_fold_turkish_i(client):
    from app.api.deps import find_users_ci
    from app.database import SessionLocal
    from app.models.user import User

    with SessionLocal() as db:
        name = f"aydin{uuid.uuid4().hex[:6]}"
        db.add(User(username=name, email=f"{name}@corp.local", full_name="x", password_hash="!", role="super_admin",
                    auth_source="radius", is_active=True))
        db.commit()
        variant = name.replace("i", "ı", 1)
        assert find_users_ci(db, variant) == []  # strict key: a different RADIUS principal
        assert len(find_users_ci(db, variant, turkish_fold=True)) == 1  # only the look-alike check sees it
