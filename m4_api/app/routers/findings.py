"""Betroffene Systeme (Treffer aus M3) und Kennzahlen fuer die Startseite.

Liest von M3 nur die Views m3.findings_current, m3.findings_history und m3.assets_overview.
Inventarfunde (raw_item_id IS NULL) haben ihren Bearbeitungsstatus in m4.item_status.match_id,
Treffer zu einer Meldung teilen sich den Status der Meldung. In den Antworten heisst er work_status,
weil status schon der Zustand des Treffers in M3 ist (open/resolved).
"""
from __future__ import annotations

from typing import Literal

import psycopg
from fastapi import APIRouter, Depends, HTTPException, Query, Request

from .. import audit
from ..db import get_conn
from ..deps import current_user, require_role
from .reports import PROGRESS_QUERY, RISK_LEVELS, ItemStatus, RiskLevel, StatusUpdate

router = APIRouter(prefix="/api", tags=["findings"])

LIST_COLUMNS = """f.match_id, f.risk_assessment_id, f.raw_item_id, f.title, f.url, f.published_at, f.cve_id,
                  f.category, f.trust_label, f.asset_id, f.asset_key, f.asset_name, f.criticality, f.internet_exposed,
                  f.component_id, f.component_name, f.component_vendor, f.component_version, f.dependency_path_names,
                  f.match_method, f.confidence, f.version_status, f.is_direct, f.risk_score, f.risk_level,
                  f.action_code, f.deadline_at, f.assessed_at, f.immediate_notify"""

# Status eines Treffers: eigener Status (Inventarfund) oder der Status seiner Meldung
STATUS_JOIN = """
  LEFT JOIN m4.item_status sm ON sm.match_id = f.match_id
  LEFT JOIN m4.item_status sr ON sr.raw_item_id = f.raw_item_id
"""
STATUS_EXPR = "coalesce(sm.status, sr.status, 'new')"
# "Zu erledigen": noch nicht als erledigt oder nicht relevant markiert. Grundlage der Kennzahlen auf der Startseite.
TODO_EXPR = f"{STATUS_EXPR} IN ('new', 'in_progress')"

ORDER = {
    "risk": "f.risk_score DESC, f.deadline_at ASC NULLS LAST",
    "risk_asc": "f.risk_score ASC, f.deadline_at ASC NULLS LAST",
    "deadline": "f.deadline_at ASC NULLS LAST, f.risk_score DESC",
    "newest": "f.assessed_at DESC",
}


@router.get("/findings")
def list_findings(
    q: str | None = Query(default=None, max_length=200, description="Suche in Titel, CVE, System und Software"),
    min_risk: RiskLevel | None = None,
    risk: list[RiskLevel] | None = Query(default=None, description="Genau diese Stufen, mehrfach moeglich"),
    asset_id: int | None = None,
    origin: Literal["report", "inventory"] | None = Query(default=None, description="Treffer zu Meldung oder Inventarfund"),
    status: ItemStatus | Literal["todo"] | None = Query(
        default=None, description="Bearbeitungsstatus; todo = neu oder in Bearbeitung"),
    overdue: bool = Query(default=False, description="Nur Treffer mit abgelaufener Frist"),
    sort: Literal["risk", "risk_asc", "deadline", "newest"] = "risk",
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    _: dict = Depends(current_user),
    conn: psycopg.Connection = Depends(get_conn),
) -> dict:
    where = ["true"]
    params: dict = {"limit": limit, "offset": offset}
    if q:
        where.append("""(f.title ILIKE %(q)s OR f.cve_id ILIKE %(q)s OR f.asset_name ILIKE %(q)s
                         OR f.asset_key ILIKE %(q)s OR f.component_name ILIKE %(q)s)""")
        params["q"] = f"%{q}%"
    if min_risk:
        where.append("array_position(%(levels)s::text[], f.risk_level) <= %(min_rank)s")
        params["levels"] = list(RISK_LEVELS)
        params["min_rank"] = RISK_LEVELS.index(min_risk) + 1
    if risk:
        where.append("f.risk_level = ANY(%(risk)s)")
        params["risk"] = list(risk)
    if asset_id:
        where.append("f.asset_id = %(asset_id)s")
        params["asset_id"] = asset_id
    if origin == "report":
        where.append("f.raw_item_id IS NOT NULL")
    elif origin == "inventory":
        where.append("f.raw_item_id IS NULL")
    if status == "todo":
        where.append(TODO_EXPR)
    elif status:
        where.append(f"{STATUS_EXPR} = %(status)s")
        params["status"] = status
    if overdue:
        where.append("f.deadline_at < now()")

    rows = conn.execute(
        f"""SELECT {LIST_COLUMNS}, {STATUS_EXPR} AS work_status, count(*) OVER () AS total
              FROM m3.findings_current f {STATUS_JOIN}
             WHERE {" AND ".join(where)}
             ORDER BY {ORDER[sort]}
             LIMIT %(limit)s OFFSET %(offset)s""",
        params,
    ).fetchall()
    total = rows[0]["total"] if rows else 0
    for row in rows:
        del row["total"]
    return {"total": total, "limit": limit, "offset": offset, "items": rows}


@router.get("/findings/{match_id}")
def get_finding(match_id: int, _: dict = Depends(current_user), conn: psycopg.Connection = Depends(get_conn)) -> dict:
    row = conn.execute(
        f"""SELECT f.*, {STATUS_EXPR} AS work_status, coalesce(sm.note, sr.note) AS work_note,
                   coalesce(f.cve_id, 'raw:' || f.raw_item_id) AS match_key
              FROM m3.findings_history f {STATUS_JOIN}
             WHERE f.match_id = %s""",
        (match_id,),
    ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Treffer nicht gefunden")
    return row


@router.put("/findings/{match_id}/status")
def set_finding_status(match_id: int, body: StatusUpdate, request: Request,
                       user: dict = Depends(require_role("analyst")),
                       conn: psycopg.Connection = Depends(get_conn)) -> dict:
    finding = conn.execute("SELECT raw_item_id FROM m3.findings_history WHERE match_id = %s",
                           (match_id,)).fetchone()
    if finding is None:
        raise HTTPException(status_code=404, detail="Treffer nicht gefunden")
    if finding["raw_item_id"] is not None:
        # Status haengt an der Meldung, damit alle Treffer einer Meldung gemeinsam bearbeitet werden
        raise HTTPException(status_code=409, detail="Treffer gehoert zu einer Meldung: Status ueber die Meldung setzen")
    with conn.transaction():
        old = conn.execute("SELECT status, note FROM m4.item_status WHERE match_id = %s FOR UPDATE",
                           (match_id,)).fetchone() or {"status": "new", "note": None}
        row = conn.execute(
            """INSERT INTO m4.item_status (match_id, status, note, updated_by) VALUES (%s, %s, %s, %s)
               ON CONFLICT (match_id) DO UPDATE
                  SET status = EXCLUDED.status, note = EXCLUDED.note, updated_by = EXCLUDED.updated_by
               RETURNING status, note, updated_at""",
            (match_id, body.status, body.note, user["id"]),
        ).fetchone()
        details = audit.diff(old, {"status": body.status, "note": body.note})
        if details:
            audit.write(conn, request, user, "update", "item_status", f"match:{match_id}", details)
    return {**row, "updated_by": user["username"]}


@router.get("/assets")
def list_assets(_: dict = Depends(current_user), conn: psycopg.Connection = Depends(get_conn)) -> list[dict]:
    return conn.execute(
        """SELECT * FROM m3.assets_overview
            ORDER BY is_active DESC, array_position(%s::text[], highest_risk_level) NULLS LAST, criticality DESC, name""",
        (list(RISK_LEVELS),),
    ).fetchall()


@router.get("/dashboard")
def dashboard(_: dict = Depends(current_user), conn: psycopg.Connection = Depends(get_conn)) -> dict:
    # Gezaehlt wird nur, was noch zu erledigen ist: als erledigt oder nicht relevant markierte Treffer fallen
    # heraus, sonst koennten die Zahlen nur steigen und neue Treffer gingen darin unter.
    by_level = {level: 0 for level in RISK_LEVELS}
    for row in conn.execute(f"""SELECT f.risk_level, count(*) AS n FROM m3.findings_current f {STATUS_JOIN}
                                 WHERE {TODO_EXPR} GROUP BY f.risk_level"""):
        by_level[row["risk_level"]] = row["n"]

    findings = conn.execute(
        f"""SELECT count(*) FILTER (WHERE {TODO_EXPR} AND f.deadline_at < now())        AS overdue,
                   count(DISTINCT f.asset_id) FILTER (WHERE {TODO_EXPR})               AS affected_assets,
                   count(*) FILTER (WHERE {TODO_EXPR} AND f.raw_item_id IS NULL)       AS inventory_findings,
                   count(*) FILTER (WHERE NOT {TODO_EXPR})                             AS hidden_done
              FROM m3.findings_current f {STATUS_JOIN}""").fetchone()
    reports = conn.execute(
        """SELECT count(*) FILTER (WHERE coalesce(r.published_at, r.fetched_at) > now() - interval '24 hours') AS last_24h,
                  count(*) FILTER (WHERE coalesce(r.published_at, r.fetched_at) > now() - interval '7 days')   AS last_7d,
                  count(*) FILTER (WHERE ts.trust_label = 'CONTRADICTORY'
                                     AND coalesce(r.published_at, r.fetched_at) > now() - interval '7 days') AS contradictory_7d
             FROM public.raw_items r LEFT JOIN m2.trust_scores ts ON ts.raw_item_id = r.id""").fetchone()
    # Fortschritt der Pipeline: gleiche Zahlen wie /api/reports/progress
    reports.update(conn.execute(PROGRESS_QUERY).fetchone())
    sources = conn.execute(
        """SELECT count(*) FILTER (WHERE s.status = 'active')                         AS active,
                  count(*) FILTER (WHERE s.status = 'active' AND fr.status = 'failed') AS failing
             FROM public.sources s
             LEFT JOIN LATERAL (SELECT status FROM public.fetch_runs f WHERE f.source_id = s.id
                                 ORDER BY f.started_at DESC LIMIT 1) fr ON true""").fetchone()
    top = conn.execute(
        f"""SELECT {LIST_COLUMNS}, {STATUS_EXPR} AS work_status
              FROM m3.findings_current f {STATUS_JOIN}
             WHERE {TODO_EXPR}
             ORDER BY f.risk_score DESC, f.deadline_at ASC NULLS LAST
             LIMIT 8""").fetchall()
    return {"findings_by_level": by_level, "findings": findings, "reports": reports, "sources": sources,
            "top_findings": top}
