from typing import List

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import func
from sqlalchemy.orm import Session

from .. import models, schemas, audit
from ..audit import names
from ..db import get_db
from ..auth import get_current_user, require_role

router = APIRouter(prefix="/checklist-items", tags=["checklist"])


@router.get("", response_model=List[schemas.ChecklistItemOut])
def list_checklist_items(db: Session = Depends(get_db), user: models.User = Depends(get_current_user)):
    """Every logged-in user needs this — it drives the checklist step of
    the run wizard, not just the admin-editing UI."""
    return models.ordered_checklist(db)


@router.post("", response_model=schemas.ChecklistItemOut)
def add_checklist_item(payload: schemas.ChecklistItemCreate, db: Session = Depends(get_db),
                        user: models.User = Depends(require_role("admin"))):
    text = payload.text.strip()
    if not text:
        raise HTTPException(400, "text is required")
    # New items go last. Positions only ever need to compare, so a gap
    # left by a removed item is harmless.
    last = db.query(func.max(func.coalesce(models.ChecklistItem.position, models.ChecklistItem.id))).scalar() or 0
    item = models.ChecklistItem(text=text, created_by=user.username, position=last + 1)
    db.add(item)
    db.commit()
    db.refresh(item)
    audit.log(db, actor=user.username, role=user.role, action="checklist_item_added", detail=text)
    return item


@router.put("/order", response_model=List[schemas.ChecklistItemOut])
def reorder_checklist_items(payload: schemas.ChecklistOrder, db: Session = Depends(get_db),
                            user: models.User = Depends(require_role("admin"))):
    """
    Set the order runs show the checklist in. `ids` must name every item
    exactly once, so a list loaded before someone else added or removed
    an item is refused rather than half-applied.
    """
    items = {i.id: i for i in db.query(models.ChecklistItem).all()}
    if len(payload.ids) != len(set(payload.ids)) or set(payload.ids) != set(items):
        raise HTTPException(409, "The checklist changed since it was loaded; reload it and try again")
    before = [i.text for i in models.ordered_checklist(db)]
    for position, item_id in enumerate(payload.ids, start=1):
        items[item_id].position = position
    db.commit()
    after = [items[i].text for i in payload.ids]
    if after != before:
        audit.log(db, actor=user.username, role=user.role, action="checklist_reordered",
                  detail="New order: " + names(after))
    return models.ordered_checklist(db)


@router.delete("/{item_id}")
def delete_checklist_item(item_id: int, db: Session = Depends(get_db),
                           user: models.User = Depends(require_role("admin"))):
    item = db.query(models.ChecklistItem).filter(models.ChecklistItem.id == item_id).first()
    if not item:
        raise HTTPException(404, "Checklist item not found")
    if db.query(models.ChecklistItem).count() <= 1:
        raise HTTPException(400, "Can't remove the last checklist item — a run needs at least one to confirm")
    db.delete(item)
    db.commit()
    audit.log(db, actor=user.username, role=user.role, action="checklist_item_removed", detail=item.text, tone="danger")
    return {"ok": True}
