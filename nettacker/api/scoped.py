"""Report lookups limited to one user's reports (their file names carry their private tag)."""
import json

from nettacker.database.db import create_connection
from nettacker.database.models import Report


def _loads(text):
    try:
        return json.loads(text)
    except Exception:
        return {}


def owned_rows(uid):
    pattern = "%/u" + uid + "%"
    session = create_connection()
    rows = []
    if isinstance(session, tuple):
        connection, cursor = session
        try:
            cursor.execute(
                "SELECT id, date, scan_unique_id, report_path_filename, options FROM reports"
                " WHERE report_path_filename LIKE ? ORDER BY id DESC",
                (pattern,),
            )
            raw = cursor.fetchall()
        finally:
            cursor.close()
            connection.close()
        for r in raw:
            rows.append({"id": r[0], "date": str(r[1]), "scan_id": r[2], "report_path_filename": r[3], "options": _loads(r[4])})
    else:
        try:
            for d in session.query(Report).filter(Report.report_path_filename.like(pattern)).order_by(Report.id.desc()).all():
                rows.append({"id": d.id, "date": str(d.date), "scan_id": d.scan_unique_id,
                             "report_path_filename": d.report_path_filename, "options": _loads(d.options)})
        finally:
            session.close()
    return rows


def list_reports(page, uid):
    page = max(int(page), 1)
    return owned_rows(uid)[(page - 1) * 10 : page * 10]
