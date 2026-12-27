from app import models
from app.bootstrap import bootstrap_checklist, _DEFAULT_CHECKLIST_ITEMS


def test_bootstrap_seeds_default_items_once(db):
    bootstrap_checklist(db)
    items = db.query(models.ChecklistItem).order_by(models.ChecklistItem.id).all()
    assert [i.text for i in items] == _DEFAULT_CHECKLIST_ITEMS

    bootstrap_checklist(db)  # must not double-seed on a second call
    assert db.query(models.ChecklistItem).count() == len(_DEFAULT_CHECKLIST_ITEMS)


def test_list_checklist_items_requires_login(client):
    resp = client.get("/checklist-items")
    assert resp.status_code == 401


def test_add_checklist_item_requires_admin(client, logged_in):
    logged_in(role="lead", username="cl-lead-1")
    resp = client.post("/checklist-items", json={"text": "New item"})
    assert resp.status_code == 403


def test_add_and_list_checklist_item(client, logged_in):
    logged_in(role="admin", username="cl-admin-1")
    resp = client.post("/checklist-items", json={"text": "Rollback plan documented"})
    assert resp.status_code == 200
    assert resp.json()["text"] == "Rollback plan documented"

    listing = client.get("/checklist-items").json()
    assert any(i["text"] == "Rollback plan documented" for i in listing)


def test_add_checklist_item_rejects_blank_text(client, logged_in):
    logged_in(role="admin", username="cl-admin-2")
    resp = client.post("/checklist-items", json={"text": "   "})
    assert resp.status_code == 400


def test_delete_checklist_item(client, logged_in, db):
    logged_in(role="admin", username="cl-admin-3")
    created = client.post("/checklist-items", json={"text": "Temporary item"}).json()
    resp = client.delete(f"/checklist-items/{created['id']}")
    assert resp.status_code == 200
    assert db.query(models.ChecklistItem).filter(models.ChecklistItem.id == created["id"]).first() is None


def test_cannot_delete_the_last_checklist_item(client, logged_in, db):
    logged_in(role="admin", username="cl-admin-4")
    # Clear out anything else this test file's fixtures may have added,
    # then add exactly one, so deleting it is unambiguously "the last one".
    db.query(models.ChecklistItem).delete()
    db.commit()
    only = client.post("/checklist-items", json={"text": "Only item"}).json()

    resp = client.delete(f"/checklist-items/{only['id']}")
    assert resp.status_code == 400
    assert db.query(models.ChecklistItem).count() == 1


def _texts(client):
    return [i["text"] for i in client.get("/checklist-items").json()]


def _ids(client):
    return [i["id"] for i in client.get("/checklist-items").json()]


def test_admin_can_reorder_and_runs_follow_the_new_order(client, db, logged_in):
    logged_in(role="admin", username="cl-order-1")
    for text in ("Order A", "Order B", "Order C"):
        client.post("/checklist-items", json={"text": text})
    ids = _ids(client)
    moved = [ids[-1]] + ids[:-1]          # last item to the top
    resp = client.put("/checklist-items/order", json={"ids": moved})
    assert resp.status_code == 200
    assert [i["id"] for i in resp.json()] == moved
    assert _ids(client) == moved
    assert _texts(client)[0] == "Order C"
    assert [i.text for i in models.ordered_checklist(db)][0] == "Order C"
    entry = (db.query(models.AuditLog).filter_by(action="checklist_reordered")
             .order_by(models.AuditLog.id.desc()).first())
    assert entry and entry.detail.startswith("New order: Order C")


def test_a_new_item_goes_last_after_a_reorder(client, logged_in):
    logged_in(role="admin", username="cl-order-2")
    ids = _ids(client)
    client.put("/checklist-items/order", json={"ids": list(reversed(ids))})
    client.post("/checklist-items", json={"text": "Order newest"})
    assert _texts(client)[-1] == "Order newest"


def test_reorder_refuses_a_stale_or_partial_list(client, logged_in):
    logged_in(role="admin", username="cl-order-3")
    ids = _ids(client)
    assert client.put("/checklist-items/order", json={"ids": ids[:-1]}).status_code == 409
    assert client.put("/checklist-items/order", json={"ids": ids + [ids[0]]}).status_code == 409
    assert client.put("/checklist-items/order", json={"ids": ids + [999999]}).status_code == 409
    assert _ids(client) == ids


def test_reorder_needs_admin(client, logged_in):
    logged_in(role="lead", username="cl-order-4")
    assert client.put("/checklist-items/order", json={"ids": []}).status_code == 403


def test_items_without_a_position_sort_by_id(db):
    a = models.ChecklistItem(text="Order legacy", position=None)
    db.add(a)
    db.commit()
    order = models.ordered_checklist(db)
    assert a in order
