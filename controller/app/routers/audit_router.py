import csv
import io
from datetime import datetime, timedelta
from typing import Iterator, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session

from .. import audit, models, schemas
from ..db import SessionLocal, get_db
from ..auth import get_current_user

router = APIRouter(prefix="/audit", tags=["audit"])

EXPORT_COLUMNS = ("ts", "actor", "role", "action", "detail", "tone")
EXPORT_BATCH = 1000
TONES = ("success", "danger", "warning", "neutral")

# A spreadsheet treats a cell that starts with one of these as a formula.
# Audit detail carries text other people chose (a username typed at the
# sign-in page, a hostname an agent reported), so an export opened in
# Excel or LibreOffice could otherwise run =HYPERLINK(...) or worse.
# A leading apostrophe makes the cell plain text and shows nothing extra.
_FORMULA_STARTS = ("=", "+", "-", "@", "\t", "\r")


def spreadsheet_safe(value) -> str:
    text = "" if value is None else str(value)
    return "'" + text if text.startswith(_FORMULA_STARTS) else text


@router.get("", response_model=List[schemas.AuditOut])
def list_audit(limit: int = Query(200, ge=1, le=1000), db: Session = Depends(get_db),
               user: models.User = Depends(get_current_user)):
    return db.query(models.AuditLog).order_by(models.AuditLog.id.desc()).limit(limit).all()


@router.get("/export")
def export_audit(days: int = Query(0, ge=0, le=3650, description="0 = everything kept"),
                 tone: Optional[str] = Query(None), db: Session = Depends(get_db),
                 user: models.User = Depends(get_current_user)):
    """
    The whole kept log (or its last `days` days) as CSV, oldest first,
    for audits and incident review. The console list only holds the
    latest 200 events; this reads the database in batches, so a year
    of activity streams without being held in memory.
    """
    if tone is not None and tone not in TONES:
        raise HTTPException(422, f"tone must be one of {', '.join(TONES)}")
    since = datetime.utcnow() - timedelta(days=days) if days else None
    # Fix the end before streaming starts: the export's own audit line
    # (and anything logged while it streams) stays out of this file.
    last = db.query(models.AuditLog.id).order_by(models.AuditLog.id.desc()).limit(1).scalar() or 0

    scope = f"last {days} days" if days else "everything kept"
    audit.log(db, user.username, user.role, "audit_exported",
              f"Exported the activity log ({scope}{', ' + tone if tone else ''})")

    def rows() -> Iterator[str]:
        # Its own session: the request's one may be closed before the
        # last batch is sent.
        session = SessionLocal()
        try:
            query = session.query(models.AuditLog).filter(models.AuditLog.id <= last)
            if since:
                query = query.filter(models.AuditLog.ts >= since)
            if tone:
                query = query.filter(models.AuditLog.tone == tone)
            out = io.StringIO()
            writer = csv.writer(out)
            writer.writerow(EXPORT_COLUMNS)
            after = 0
            while True:
                batch = (query.filter(models.AuditLog.id > after)
                         .order_by(models.AuditLog.id).limit(EXPORT_BATCH).all())
                for e in batch:
                    writer.writerow([e.ts.isoformat() + "Z" if e.ts else ""]
                                    + [spreadsheet_safe(getattr(e, c)) for c in EXPORT_COLUMNS[1:]])
                yield out.getvalue()
                out.seek(0)
                out.truncate()
                if len(batch) < EXPORT_BATCH:
                    return
                after = batch[-1].id
        finally:
            session.close()

    stamp = datetime.utcnow().strftime("%Y-%m-%d")
    return StreamingResponse(rows(), media_type="text/csv; charset=utf-8", headers={
        "Content-Disposition": f'attachment; filename="kite-activity-{stamp}.csv"',
        "Cache-Control": "no-store",
    })
