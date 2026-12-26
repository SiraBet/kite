"""
GET/DELETE /auth/sessions and POST /auth/sessions/sign-out-others: a
user's own console sign-ins. POST /users/{id}/sign-out: an admin ends
someone else's.
"""
from fastapi.testclient import TestClient

from app import models
from app.main import app
from conftest import make_user


def _sign_in(username, password, agent="Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0"):
    c = TestClient(app)
    assert c.post("/auth/login", json={"username": username, "password": password},
                  headers={"User-Agent": agent}).status_code == 200
    return c


def test_the_list_shows_my_sign_ins_and_marks_this_one(db):
    make_user(db, "sess-amy", "operator", password="amy-password-123")
    laptop = _sign_in("sess-amy", "amy-password-123")
    _sign_in("sess-amy", "amy-password-123", agent="curl/8.5.0")
    rows = laptop.get("/auth/sessions").json()
    assert len(rows) == 2
    mine = [r for r in rows if r["current"]]
    assert len(mine) == 1 and "Firefox" in mine[0]["user_agent"]
    assert {r["user_agent"] for r in rows if not r["current"]} == {"curl/8.5.0"}
    assert all(r["client_ip"] for r in rows)


def test_i_never_see_another_accounts_sign_ins(db):
    make_user(db, "sess-ben", "operator", password="ben-password-123")
    make_user(db, "sess-cat", "operator", password="cat-password-123")
    ben = _sign_in("sess-ben", "ben-password-123")
    cat = _sign_in("sess-cat", "cat-password-123")
    cat_id = cat.get("/auth/sessions").json()[0]["id"]
    assert all(r["id"] != cat_id for r in ben.get("/auth/sessions").json())
    assert ben.delete(f"/auth/sessions/{cat_id}").status_code == 404
    assert cat.get("/auth/me").status_code == 200


def test_ending_another_of_my_sign_ins_signs_that_browser_out(db):
    make_user(db, "sess-dan", "operator", password="dan-password-123")
    here = _sign_in("sess-dan", "dan-password-123")
    there = _sign_in("sess-dan", "dan-password-123")
    other = [r for r in here.get("/auth/sessions").json() if not r["current"]][0]
    r = here.delete(f"/auth/sessions/{other['id']}")
    assert r.status_code == 200 and r.json()["current"] is False
    assert there.get("/auth/me").status_code == 401
    assert here.get("/auth/me").status_code == 200


def test_ending_this_sign_in_signs_me_out(db):
    make_user(db, "sess-eve", "operator", password="eve-password-123")
    here = _sign_in("sess-eve", "eve-password-123")
    me = here.get("/auth/sessions").json()[0]
    assert here.delete(f"/auth/sessions/{me['id']}").json()["current"] is True
    assert here.get("/auth/me").status_code == 401


def test_sign_out_everywhere_else_keeps_this_browser(db):
    make_user(db, "sess-fay", "viewer", password="fay-password-123")  # a viewer may manage their own sign-ins
    here = _sign_in("sess-fay", "fay-password-123")
    others = [_sign_in("sess-fay", "fay-password-123") for _ in range(2)]
    r = here.post("/auth/sessions/sign-out-others")
    assert r.status_code == 200 and r.json()["removed"] == 2
    assert here.get("/auth/me").status_code == 200
    assert all(o.get("/auth/me").status_code == 401 for o in others)
    assert db.query(models.AuditLog).filter(models.AuditLog.action == "session_signed_out",
                                            models.AuditLog.actor == "sess-fay").count() == 1


def test_an_api_token_cannot_list_or_end_sign_ins(db):
    make_user(db, "sess-gil", "operator", password="gil-password-123")
    here = _sign_in("sess-gil", "gil-password-123")
    raw = here.post("/tokens", json={"name": "script", "scope": "read", "expires_in_days": 30}).json()["token"]
    bearer = TestClient(app)
    auth = {"Authorization": f"Bearer {raw}"}
    assert bearer.get("/auth/sessions", headers=auth).status_code == 403
    assert bearer.post("/auth/sessions/sign-out-others", headers=auth).status_code == 403


def test_an_admin_signs_someone_out_without_touching_their_password(db):
    make_user(db, "sess-hal", "operator", password="hal-password-123")
    make_user(db, "sess-admin", "admin", password="admin-password-12")
    hal = _sign_in("sess-hal", "hal-password-123")
    admin = _sign_in("sess-admin", "admin-password-12")
    hal_id = db.query(models.User).filter(models.User.username == "sess-hal").first().id
    r = admin.post(f"/users/{hal_id}/sign-out")
    assert r.status_code == 200 and r.json()["removed"] == 1
    assert hal.get("/auth/me").status_code == 401
    assert _sign_in("sess-hal", "hal-password-123").get("/auth/me").status_code == 200
    admin_id = db.query(models.User).filter(models.User.username == "sess-admin").first().id
    assert admin.post(f"/users/{admin_id}/sign-out").status_code == 400


def test_only_an_admin_signs_others_out(db):
    make_user(db, "sess-ivy", "lead", password="ivy-password-123")
    make_user(db, "sess-jon", "operator", password="jon-password-123")
    ivy = _sign_in("sess-ivy", "ivy-password-123")
    jon_id = db.query(models.User).filter(models.User.username == "sess-jon").first().id
    assert ivy.post(f"/users/{jon_id}/sign-out").status_code == 403


def test_a_long_user_agent_is_cut_short(db):
    make_user(db, "sess-kai", "operator", password="kai-password-123")
    here = _sign_in("sess-kai", "kai-password-123", agent="x" * 5000)
    assert len(here.get("/auth/sessions").json()[0]["user_agent"]) == 300
