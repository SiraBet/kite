"""
GET /audit/export: the whole kept activity log as CSV, safe to open in
a spreadsheet.
"""
import csv
import io
from datetime import datetime, timedelta

from app import audit, models
from app.routers import audit_router


def _csv(resp):
    assert resp.status_code == 200, resp.text
    assert resp.headers["content-type"].startswith("text/csv")
    assert "attachment" in resp.headers["content-disposition"]
    return list(csv.reader(io.StringIO(resp.text)))


def test_export_has_every_event_not_just_the_latest_200(client, db, logged_in):
    logged_in("operator")
    for i in range(250):
        db.add(models.AuditLog(actor="exp-bulk", role="operator", action="bulk_event",
                               detail=f"event {i}", tone="neutral"))
    db.commit()
    rows = _csv(client.get("/audit/export"))
    assert rows[0] == list(audit_router.EXPORT_COLUMNS)
    mine = [r for r in rows[1:] if r[1] == "exp-bulk"]
    assert len(mine) == 250
    assert [r[4] for r in mine] == [f"event {i}" for i in range(250)]  # oldest first


def test_export_streams_across_batches(client, db, logged_in, monkeypatch):
    monkeypatch.setattr(audit_router, "EXPORT_BATCH", 7)
    logged_in("operator")
    for i in range(30):
        db.add(models.AuditLog(actor="exp-batch", role="", action="a", detail=str(i)))
    db.commit()
    rows = _csv(client.get("/audit/export"))
    assert [r[4] for r in rows if r[1] == "exp-batch"] == [str(i) for i in range(30)]
    total = db.query(models.AuditLog).count()
    assert len(rows) - 1 == total - 1  # everything but the export's own line


def test_formula_cells_are_made_plain_text(client, db, logged_in):
    logged_in("operator")
    for bad in ("=HYPERLINK(\"http://example.com\",\"x\")", "+1+1", "-2", "@SUM(A1)", "\tcmd"):
        audit.log(db, bad, "", "login_refused", bad, "warning")
    rows = _csv(client.get("/audit/export"))
    refused = [r for r in rows if r[3] == "login_refused"]
    assert refused and all(r[1].startswith("'") and r[4].startswith("'") for r in refused[-5:])
    assert audit_router.spreadsheet_safe("web-01") == "web-01"
    assert audit_router.spreadsheet_safe(None) == ""


def test_days_and_tone_narrow_the_export(client, db, logged_in):
    logged_in("operator")
    old = models.AuditLog(actor="exp-old", action="a", detail="old", tone="danger",
                          ts=datetime.utcnow() - timedelta(days=40))
    new = models.AuditLog(actor="exp-new", action="a", detail="new", tone="danger")
    calm = models.AuditLog(actor="exp-calm", action="a", detail="calm", tone="success")
    db.add_all([old, new, calm])
    db.commit()
    actors = {r[1] for r in _csv(client.get("/audit/export?days=30&tone=danger"))[1:]}
    assert "exp-new" in actors and "exp-old" not in actors and "exp-calm" not in actors
    assert client.get("/audit/export?tone=purple").status_code == 422
    assert client.get("/audit/export?days=-1").status_code == 422


def test_export_is_audited_and_needs_a_sign_in(client, db, logged_in):
    assert client.get("/audit/export").status_code == 401
    user = logged_in("viewer")
    _csv(client.get("/audit/export"))
    entry = (db.query(models.AuditLog).filter_by(action="audit_exported")
             .order_by(models.AuditLog.id.desc()).first())
    assert entry and entry.actor == user.username and "everything kept" in entry.detail
