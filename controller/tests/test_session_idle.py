"""
A console sign-in that goes unused for session_idle_minutes ends, even
inside its 12 hours (app/auth.py's _session_user).

The test database is shared by the whole run, so every test here puts
the setting back to its default before it finishes.
"""
from datetime import datetime, timedelta

import pytest

from app import models
from app.auth import SESSION_COOKIE_NAME, purge_expired_sessions
from app.security import hash_secret
from app.settings_store import set_setting


@pytest.fixture(autouse=True)
def _default_idle(db):
    set_setting(db, "session_idle_minutes", "60")
    yield
    set_setting(db, "session_idle_minutes", "60")


def _session(db, client):
    db.expire_all()
    token = client.cookies.get(SESSION_COOKIE_NAME)
    return db.query(models.Session).filter(models.Session.token == hash_secret(token)).first()


def _idle_for(db, client, minutes):
    sess = _session(db, client)
    sess.last_seen_at = datetime.utcnow() - timedelta(minutes=minutes)
    db.commit()


def test_a_session_idle_past_the_limit_is_signed_out(db, client, logged_in):
    logged_in(role="operator")
    assert client.get("/auth/me").status_code == 200
    _idle_for(db, client, 61)
    resp = client.get("/auth/me")
    assert resp.status_code == 401 and resp.json()["detail"] == "Signed out after being idle"
    assert _session(db, client) is None  # gone, so the cookie can't be replayed later


def test_use_keeps_a_session_open(db, client, logged_in):
    logged_in(role="operator")
    _idle_for(db, client, 59)
    assert client.get("/auth/me").status_code == 200
    seen = _session(db, client).last_seen_at
    assert datetime.utcnow() - seen < timedelta(minutes=1)


def test_last_seen_is_written_at_most_once_a_minute(db, client, logged_in):
    logged_in(role="operator")
    client.get("/auth/me")
    sess = _session(db, client)
    stamp = datetime.utcnow() - timedelta(seconds=20)
    sess.last_seen_at = stamp
    db.commit()
    client.get("/auth/me")
    assert _session(db, client).last_seen_at == stamp


def test_a_session_never_used_since_sign_in_counts_from_its_creation(db, client, logged_in):
    logged_in(role="operator")
    sess = _session(db, client)
    sess.last_seen_at = None
    sess.created_at = datetime.utcnow() - timedelta(minutes=90)
    db.commit()
    assert client.get("/auth/me").status_code == 401


def test_zero_turns_the_idle_limit_off(db, client, logged_in):
    set_setting(db, "session_idle_minutes", "0")
    logged_in(role="operator")
    _idle_for(db, client, 600)
    assert client.get("/auth/me").status_code == 200


def test_the_limit_follows_the_setting(db, client, logged_in):
    set_setting(db, "session_idle_minutes", "15")
    logged_in(role="operator")
    _idle_for(db, client, 16)
    assert client.get("/auth/me").status_code == 401


def test_the_12_hour_limit_still_holds(db, client, logged_in):
    set_setting(db, "session_idle_minutes", "0")
    logged_in(role="operator")
    sess = _session(db, client)
    sess.expires_at = datetime.utcnow() - timedelta(seconds=1)
    db.commit()
    resp = client.get("/auth/me")
    assert resp.status_code == 401 and resp.json()["detail"] == "Session expired"


def test_api_tokens_are_not_affected(db, client, logged_in):
    logged_in(role="operator")
    minted = client.post("/tokens", json={"name": "script", "scope": "read", "expires_in_days": 30})
    assert minted.status_code in (200, 201), minted.text
    raw = minted.json()["token"]
    _idle_for(db, client, 600)
    assert client.get("/auth/me", headers={"Authorization": f"Bearer {raw}"}).status_code == 200


def test_the_background_purge_removes_idle_sessions(db, client, logged_in):
    logged_in(role="operator")
    _idle_for(db, client, 120)
    assert purge_expired_sessions(db) >= 1
    assert _session(db, client) is None


def test_the_setting_takes_whole_minutes_up_to_twelve_hours(client, logged_in):
    logged_in(role="admin")
    for bad in ("-1", "abc", "721", "1.5"):
        assert client.put("/settings/session_idle_minutes", json={"value": bad}).status_code == 400
    assert client.put("/settings/session_idle_minutes", json={"value": "30"}).status_code == 200
    assert client.put("/settings/session_idle_minutes", json={"value": "60"}).status_code == 200
