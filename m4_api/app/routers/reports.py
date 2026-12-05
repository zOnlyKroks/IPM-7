"""Meldungen: Liste mit Filter und Suche, Detailansicht, Bearbeitungsstatus.

Gelesen werden public.raw_items/sources/cve_facts (M1), m2.* (M2) und von M3 nur die Views
m3.findings_current und m3.findings_history.
"""
from __future__ import annotations

from typing import Literal

import psycopg
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field

from .. import audit
from ..db import get_conn
from ..deps import current_user, require_role

router = APIRouter(prefix="/api/reports", tags=["reports"])

RISK_LEVELS = ("critical", "high", "medium", "low", "info")
RiskLevel = Literal["critical", "high", "medium", "low", "info"]
Category = Literal["VULNERABILITY", "ATTACK", "OUTAGE", "REGULATION", "GEOPOLITICS", "OTHER"]
TrustLabel = Literal["CONFIRMED", "UNCONFIRMED", "CONTRADICTORY"]
ItemStatus = Literal["new", "in_progress", "done", "irrelevant"]

# Schlimmste Risikostufe und Anzahl offener Treffer je Meldung
LIST_QUERY = """
WITH f AS (
    SELECT raw_item_id,
           count(*) AS finding_count,
           min(array_position(%(levels)s::text[], risk_level)) AS risk_rank,
           max(risk_score) AS max_risk_score
      FROM m3.findings_current
     WHERE raw_item_id IS NOT NULL
     GROUP BY raw_item_id
)
SELECT r.id,
       coalesce(r.title_de, r.title)          AS title,
       r.url,
       r.lang,
       coalesce(r.published_at, r.fetched_at) AS published_at,
       r.cve_ids,
       s.id AS source_id, s.name AS source_name, s.source_type,
       sm.category,
       left(sm.summary_text, 400)             AS summary,
       ts.trust_score, ts.trust_label,
       coalesce(f.finding_count, 0)           AS finding_count,
       (%(levels)s::text[])[f.risk_rank]      AS risk_level,
       f.max_risk_score,
       coalesce(st.status, 'new')             AS status,
       count(*) OVER ()                       AS total
  FROM public.raw_items r
  JOIN public.sources s        ON s.id = r.source_id
  LEFT JOIN m2.summaries sm    ON sm.raw_item_id = r.id
  LEFT JOIN m2.trust_scores ts ON ts.raw_item_id = r.id
  LEFT JOIN f                  ON f.raw_item_id = r.id
  LEFT JOIN m4.item_status st  ON st.raw_item_id = r.id
 WHERE {where}
 ORDER BY {order}
 LIMIT %(limit)s OFFSET %(offset)s
"""

ORDER = {
    "newest": "coalesce(r.published_at, r.fetched_at) DESC, r.id DESC",
    "risk": "f.risk_rank ASC NULLS LAST, f.max_risk_score DESC NULLS LAST, coalesce(r.published_at, r.fetched_at) DESC",
    # Niedrigstes Risiko zuerst; Meldungen ohne Treffer ans Ende
    "risk_asc": "f.risk_rank DESC NULLS LAST, f.max_risk_score ASC NULLS LAST, coalesce(r.published_at, r.fetched_at) DESC",
    "trust": "ts.trust_score DESC NULLS LAST, coalesce(r.published_at, r.fetched_at) DESC",
}


class StatusUpdate(BaseModel):
    status: ItemStatus
    note: str | None = Field(default=None, max_length=2000)


@router.get("")
def list_reports(
    q: str | None = Query(default=None, max_length=200, description="Suche in Titel, Zusammenfassung und CVE"),
    category: Category | None = None,
    trust_label: TrustLabel | None = None,
    min_risk: RiskLevel | None = Query(default=None, description="Nur Meldungen mit Treffern ab dieser Stufe"),
    risk: list[RiskLevel | Literal["none"]] | None = Query(
        default=None, description="Genau diese Stufen (schlimmster offener Treffer); none = ohne Treffer. Mehrfach moeglich"),
    affected: bool | None = Query(default=None, description="true = nur Meldungen mit offenen Treffern"),
    analyzed: bool | None = Query(default=None, description="true = nur von M2 analysierte Meldungen, false = nur wartende"),
    status: ItemStatus | None = None,
    source_id: int | None = None,
    sort: Literal["newest", "risk", "risk_asc", "trust"] = "newest",
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    _: dict = Depends(current_user),
    conn: psycopg.Connection = Depends(get_conn),
) -> dict:
    where = ["true"]
    params: dict = {"levels": list(RISK_LEVELS), "limit": limit, "offset": offset}
    if q:
        where.append("""(coalesce(r.title_de, r.title) ILIKE %(q)s OR sm.summary_text ILIKE %(q)s
                         OR %(q_upper)s = ANY (r.cve_ids))""")
        params["q"] = f"%{q}%"
        params["q_upper"] = q.strip().upper()
    if category:
        where.append("sm.category = %(category)s")
        params["category"] = category
    if trust_label:
        where.append("ts.trust_label = %(trust_label)s")
        params["trust_label"] = trust_label
    if min_risk:
        where.append("f.risk_rank <= %(min_rank)s")
        params["min_rank"] = RISK_LEVELS.index(min_risk) + 1
    if risk:
        exact = ["f.risk_rank = ANY(%(ranks)s)"] if any(r != "none" for r in risk) else []
        params["ranks"] = [RISK_LEVELS.index(r) + 1 for r in risk if r != "none"]
        if "none" in risk:
            exact.append("f.raw_item_id IS NULL")
        where.append("(" + " OR ".join(exact) + ")")
    if affected is True:
        where.append("f.raw_item_id IS NOT NULL")
    elif affected is False:
        where.append("f.raw_item_id IS NULL")
    if analyzed is True:
        where.append("sm.raw_item_id IS NOT NULL")
    elif analyzed is False:
        where.append("sm.raw_item_id IS NULL")
    if status:
        where.append("coalesce(st.status, 'new') = %(status)s")
        params["status"] = status
    if source_id:
        where.append("r.source_id = %(source_id)s")
        params["source_id"] = source_id

    rows = conn.execute(LIST_QUERY.format(where=" AND ".join(where), order=ORDER[sort]), params).fetchall()
    total = rows[0]["total"] if rows else 0
    for row in rows:
        del row["total"]
    return {"total": total, "limit": limit, "offset": offset, "items": rows}


# Wo jede Meldung in der Pipeline steht: Uebersetzung (M1) -> KI-Analyse (M2). Jede Meldung zaehlt genau einmal:
# total = analyzed + waiting_analysis + analysis_failed + translation_pending + translation_failed
PROGRESS_QUERY = """
SELECT count(*)                                                                                      AS total,
       count(sm.raw_item_id)                                                                         AS analyzed,
       count(*) FILTER (WHERE sm.raw_item_id IS NULL AND r.translation_status = 'pending')           AS translation_pending,
       count(*) FILTER (WHERE sm.raw_item_id IS NULL AND r.translation_status = 'failed')            AS translation_failed,
       count(*) FILTER (WHERE sm.raw_item_id IS NULL AND r.translation_status IN ('done', 'not_needed')
                          AND pf.raw_item_id IS NOT NULL)                                            AS analysis_failed,
       count(*) FILTER (WHERE sm.raw_item_id IS NULL AND r.translation_status IN ('done', 'not_needed')
                          AND pf.raw_item_id IS NULL)                                                AS waiting_analysis,
       max(sm.analyzed_at)                                                                           AS last_analyzed_at
  FROM public.raw_items r
  LEFT JOIN m2.summaries sm           ON sm.raw_item_id = r.id
  LEFT JOIN m2.processing_failures pf ON pf.raw_item_id = r.id
"""


# Muss vor /{raw_item_id} stehen, sonst wird "progress" als ID gelesen.
@router.get("/progress")
def analysis_progress(_: dict = Depends(current_user), conn: psycopg.Connection = Depends(get_conn)) -> dict:
    """Wie viele Meldungen M1 uebersetzt und M2 analysiert hat."""
    return conn.execute(PROGRESS_QUERY).fetchone()


@router.get("/{raw_item_id}")
def get_report(raw_item_id: int, _: dict = Depends(current_user), conn: psycopg.Connection = Depends(get_conn)) -> dict:
    item = conn.execute(
        """SELECT r.id, r.title, r.title_de, r.body, r.body_de, r.lang, r.url, r.cve_ids,
                  r.published_at, r.fetched_at, r.translation_status,
                  s.id AS source_id, s.name AS source_name, s.source_type, s.is_primary_source
             FROM public.raw_items r JOIN public.sources s ON s.id = r.source_id
            WHERE r.id = %s""",
        (raw_item_id,),
    ).fetchone()
    if item is None:
        raise HTTPException(status_code=404, detail="Meldung nicht gefunden")

    summary = conn.execute(
        """SELECT summary_text, category, key_claims, model_name, analyzed_at
             FROM m2.summaries WHERE raw_item_id = %s""", (raw_item_id,)).fetchone()
    trust = conn.execute(
        """SELECT trust_score, trust_label, source_type_score, corroboration_score, primary_source_score,
                  recency_score, contradiction_score, score_breakdown, reasoning, scoring_version, scored_at
             FROM m2.trust_scores WHERE raw_item_id = %s""", (raw_item_id,)).fetchone()
    entities = conn.execute(
        """SELECT entity_type, name, normalized_name, canonical_id, version_text, confidence
             FROM m2.entities WHERE raw_item_id = %s ORDER BY entity_type, name""", (raw_item_id,)).fetchall()

    # Andere Meldungen zum selben Sachverhalt (Cluster aus M2)
    related = conn.execute(
        """SELECT DISTINCT ON (r.id)
                  r.id, coalesce(r.title_de, r.title) AS title, r.url,
                  coalesce(r.published_at, r.fetched_at) AS published_at,
                  s.name AS source_name, s.source_type, cm.similarity, c.cluster_name
             FROM m2.cluster_members me
             JOIN m2.clusters c         ON c.id = me.cluster_id
             JOIN m2.cluster_members cm ON cm.cluster_id = me.cluster_id AND cm.raw_item_id <> me.raw_item_id
             JOIN public.raw_items r    ON r.id = cm.raw_item_id
             JOIN public.sources s      ON s.id = r.source_id
            WHERE me.raw_item_id = %s
            ORDER BY r.id, cm.similarity DESC NULLS LAST""", (raw_item_id,)).fetchall()
    relations = conn.execute(
        """SELECT relation_type, claim_type,
                  CASE WHEN raw_item_id_1 = %(id)s THEN claim_1 ELSE claim_2 END AS own_claim,
                  CASE WHEN raw_item_id_1 = %(id)s THEN claim_2 ELSE claim_1 END AS other_claim,
                  CASE WHEN raw_item_id_1 = %(id)s THEN raw_item_id_2 ELSE raw_item_id_1 END AS other_raw_item_id,
                  reasoning, confidence
             FROM m2.contradictions
            WHERE %(id)s IN (raw_item_id_1, raw_item_id_2)
            ORDER BY relation_type, claim_type""", {"id": raw_item_id}).fetchall()

    cve_facts = conn.execute(
        """SELECT cve_id, description, cvss_score, cvss_version, cvss_severity, cvss_vector,
                  kev_listed, kev_due_date, kev_required_action, epss_score, epss_percentile
             FROM public.cve_facts WHERE cve_id = ANY (%s) ORDER BY cve_id""", (item["cve_ids"],)).fetchall()

    findings = conn.execute(
        """SELECT * FROM m3.findings_history WHERE raw_item_id = %(id)s
            ORDER BY status, array_position(%(levels)s::text[], risk_level), risk_score DESC""",
        {"id": raw_item_id, "levels": list(RISK_LEVELS)}).fetchall()

    dates = conn.execute(
        """SELECT published_at, cve_published_at, kev_added_at, cluster_first_at, event_start_at,
                  first_known_at, first_known_source
             FROM m4.report_dates WHERE raw_item_id = %s""", (raw_item_id,)).fetchone()

    status = conn.execute(
        """SELECT st.status, st.note, st.updated_at, u.username AS updated_by
             FROM m4.item_status st LEFT JOIN m4.users u ON u.id = st.updated_by
            WHERE st.raw_item_id = %s""", (raw_item_id,)).fetchone()

    return {
        **item,
        "summary": summary,
        "trust": trust,
        "entities": entities,
        "related": related,
        "relations": relations,
        "cve_facts": cve_facts,
        "findings": findings,
        "dates": dates,
        "status": status or {"status": "new", "note": None, "updated_at": None, "updated_by": None},
    }


@router.put("/{raw_item_id}/status")
def set_report_status(raw_item_id: int, body: StatusUpdate, request: Request,
                      user: dict = Depends(require_role("analyst")),
                      conn: psycopg.Connection = Depends(get_conn)) -> dict:
    with conn.transaction():
        if conn.execute("SELECT 1 FROM public.raw_items WHERE id = %s", (raw_item_id,)).fetchone() is None:
            raise HTTPException(status_code=404, detail="Meldung nicht gefunden")
        old = conn.execute("SELECT status, note FROM m4.item_status WHERE raw_item_id = %s FOR UPDATE",
                           (raw_item_id,)).fetchone() or {"status": "new", "note": None}
        row = conn.execute(
            """INSERT INTO m4.item_status (raw_item_id, status, note, updated_by) VALUES (%s, %s, %s, %s)
               ON CONFLICT (raw_item_id) DO UPDATE
                  SET status = EXCLUDED.status, note = EXCLUDED.note, updated_by = EXCLUDED.updated_by
               RETURNING status, note, updated_at""",
            (raw_item_id, body.status, body.note, user["id"]),
        ).fetchone()
        details = audit.diff(old, {"status": body.status, "note": body.note})
        if details:
            audit.write(conn, request, user, "update", "item_status", f"raw:{raw_item_id}", details)
    return {**row, "updated_by": user["username"]}
