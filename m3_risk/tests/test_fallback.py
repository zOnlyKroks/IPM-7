"""Abgleich ohne CVE-Daten: Weg 4 (Produktname) und Weg 5 (Herstellerbezug).

Unit-Tests ohne Datenbank; der Durchlauf nur mit M3_TEST_DATABASE_URL (leert das Schema m3).
"""
from __future__ import annotations

import os
import uuid
from datetime import datetime, timezone
from pathlib import Path

import pytest

from app import config, fallback
from app.risk import RiskInput, load_policy, score, score_vendor

DB_URL = os.getenv("M3_TEST_DATABASE_URL")
POLICY = load_policy(Path(__file__).resolve().parent.parent / "app" / "risk_policy.yaml")
NOW = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)


def inp(**kw):
    base = dict(cvss_score=None, kev_listed=None, kev_due_date=None, epss_score=None, asset_criticality=5,
                internet_exposed=True, trust_score=0.9, match_confidence=0.6, version_status="unknown")
    base.update(kw)
    return RiskInput(**base)


# ---------------------------------------------------------------- Unit

def test_entity_names_normalized_and_generic_filtered():
    products, vendors = fallback.entity_names([
        ["PRODUCT", "FortiOS", None], ["PRODUCT", "Exchange Server", None], ["PRODUCT", "Server", None],
        ["PRODUCT", "os", None], ["VENDOR", "Fortinet, Inc.", None], ["VENDOR", "Microsoft Corporation", None]])
    assert products == {"fortios", "exchange_server"}
    assert vendors == {"fortinet", "microsoft"}


def test_attack_report_counts_as_exploitation():
    plain = score(inp(), POLICY, NOW, "name_only")
    attack = score(inp(attack_reported=True), POLICY, NOW, "name_only")
    assert plain.factor_breakdown["factors"]["exploitation"]["missing"] is True
    assert attack.factor_breakdown["factors"]["exploitation"]["inputs"]["attack_report"] is True
    assert attack.score - plain.score == pytest.approx(25 * 0.9)


def test_name_only_capped_at_high():
    r = score(inp(cvss_score=9.8, kev_listed=True), POLICY, NOW, "name_only")
    assert r.risk_level == "high"
    assert r.factor_breakdown["cap_applied"] == {"rule": "name_only", "from": "critical", "to": "high"}
    assert score(inp(cvss_score=9.8, kev_listed=True), POLICY, NOW, "cpe_product_only").risk_level == "critical"


def test_vendor_score_at_most_medium():
    top = score_vendor(inp(), POLICY, NOW)
    assert top.risk_level == "medium" and top.factor_breakdown["cap_applied"]["from"] in ("critical", "high")
    assert top.action_code == "review_vendor_dependency"
    low = score_vendor(inp(asset_criticality=1, internet_exposed=False, trust_score=0.3), POLICY, NOW)
    assert low.risk_level == "info" and low.deadline_at is None


# ---------------------------------------------------------------- Durchlauf mit Datenbank

db_only = pytest.mark.skipif(not DB_URL, reason="M3_TEST_DATABASE_URL nicht gesetzt")
KEY = "test-key"
H = {"X-API-Key": KEY}
CVE_NODATA = "CVE-2099-5001"   # Exchange, in KEV, aber (noch) keine NVD/OSV-Daten
HEADER = "asset_key,name,asset_type,criticality,internet_exposed,vendor,product,version,component_type\n"
CSV = (HEADER
       + "fw-01,Firewall Zentrale,firewall,5,true,Fortinet,FortiOS,7.2.4,firmware\n"
       + "ms-01,Mailserver,server,4,true,Microsoft,Exchange Server,15.2,application\n"
       + "ms-01,Mailserver,server,4,true,Microsoft,Windows Server,2019,operating_system\n"
       + "web-01,Webserver,web_application,3,false,Apache Software Foundation,Tomcat,9.0.80,application\n")
REPORTS = {
    # key: (Titel, CVEs, Kategorie, Entitaeten)
    "attack": ("Angriffe auf FortiOS-Firewalls", [], "ATTACK",
               [("PRODUCT", "FortiOS"), ("VENDOR", "Fortinet")]),
    "nodata": ("Luecke in Exchange", [CVE_NODATA], "VULNERABILITY",
               [("PRODUCT", "Exchange Server"), ("VENDOR", "Microsoft")]),
    "geo": ("Sanktionen gegen einen Softwarehersteller", [], "GEOPOLITICS", [("VENDOR", "Microsoft")]),
    "generic": ("Luecke in einem Server", [], "VULNERABILITY", [("PRODUCT", "Server")]),
    "othervendor": ("FortiOS eines anderen Herstellers", [], "VULNERABILITY",
                    [("PRODUCT", "FortiOS"), ("VENDOR", "Other Corp")]),
    "outage": ("Ausfall bei Microsoft", [], "OUTAGE", [("VENDOR", "Microsoft")]),
}
TRUNCATE = """TRUNCATE m3.evidence, m3.recommendations, m3.risk_assessments, m3.suppressions,
              m3.matches, m3.processing, m3.sbom_components, m3.assets RESTART IDENTITY CASCADE"""


@pytest.fixture(scope="module")
def env():
    import psycopg
    from psycopg.rows import dict_row
    from fastapi.testclient import TestClient
    conn = psycopg.connect(DB_URL, row_factory=dict_row, autocommit=True)
    conn.execute(TRUNCATE)
    suffix = uuid.uuid4().hex[:8]
    src = conn.execute("""INSERT INTO public.sources (name, url, connector, source_type)
                          VALUES (%s, 'https://example.invalid', 'rss', 'authority') RETURNING id""",
                       (f"m3-fb-test-{suffix}",)).fetchone()["id"]
    ids = {}
    for key, (title, cves, category, ents) in REPORTS.items():
        ids[key] = conn.execute("""
            INSERT INTO public.raw_items (source_id, external_id, url, title, body, title_de, body_de,
                                          translation_status, cve_ids, content_hash)
            VALUES (%s,%s,%s,%s,'',%s,'','not_needed',%s,%s) RETURNING id""",
            (src, f"{key}-{suffix}", f"https://example.invalid/{key}", title, title, cves,
             uuid.uuid4().hex * 2)).fetchone()["id"]
        conn.execute("INSERT INTO m2.summaries (raw_item_id, summary_text, category, model_name) "
                     "VALUES (%s, %s, %s, 'test')", (ids[key], title, category))
        conn.execute("""INSERT INTO m2.trust_scores (raw_item_id, trust_score, trust_label, source_type_score,
                            corroboration_score, primary_source_score, recency_score, contradiction_score,
                            score_breakdown, reasoning, scoring_version)
                        VALUES (%s, 0.9, 'CONFIRMED', 1, 1, 1, 1, 0, '{}', 'test', 'test')""", (ids[key],))
        for etype, name in ents:
            conn.execute("""INSERT INTO m2.entities (raw_item_id, entity_type, name, normalized_name, extraction_method)
                            VALUES (%s, %s, %s, lower(%s), 'LLM')""", (ids[key], etype, name, name))
    conn.execute("""INSERT INTO public.cve_facts (cve_id, cvss_score, cvss_version, kev_listed, epss_score)
                    VALUES (%s, 9.8, '3.1', true, 0.9)""", (CVE_NODATA,))
    config.DATABASE_URL = DB_URL
    config.INTERNAL_API_KEY = KEY
    config.LLM_ENABLED = False
    from app.main import app
    client = TestClient(app)
    assert client.post("/import/assets", headers=H,
                       files={"file": ("i.csv", CSV.encode(), "text/csv")}).status_code == 200
    yield conn, client, ids
    conn.execute(TRUNCATE)
    conn.execute("DELETE FROM public.cve_affected WHERE cve_id = %s", (CVE_NODATA,))
    conn.execute("DELETE FROM public.cve_facts WHERE cve_id = %s", (CVE_NODATA,))
    for table in ("m2.entities", "m2.trust_scores", "m2.summaries"):
        conn.execute(f"DELETE FROM {table} WHERE raw_item_id = ANY(%s)", (list(ids.values()),))
    conn.execute("DELETE FROM public.raw_items WHERE source_id = %s", (src,))
    conn.execute("DELETE FROM public.sources WHERE id = %s", (src,))
    conn.close()


def of_report(conn, raw_item_id):
    return conn.execute("SELECT * FROM m3.findings_current WHERE raw_item_id = %s ORDER BY match_id",
                        (raw_item_id,)).fetchall()


def status(conn, raw_item_id):
    return conn.execute("SELECT status FROM m3.processing WHERE raw_item_id = %s", (raw_item_id,)).fetchone()["status"]


@db_only
def test_attack_without_cve_matches_by_product(env):
    conn, client, ids = env
    assert client.post("/run", headers=H).status_code == 200
    rows = of_report(conn, ids["attack"])
    assert len(rows) == 1
    f = rows[0]
    assert (f["asset_key"], f["cve_id"], f["match_method"], f["version_status"]) == ("fw-01", None, "name_only", "unknown")
    assert f["grouped_components"] is None and f["grouped_component_count"] is None
    conf = conn.execute("SELECT confidence FROM m3.matches WHERE id = %s", (f["match_id"],)).fetchone()["confidence"]
    assert float(conf) == 0.6                                                       # Hersteller passt auch
    assert f["factor_breakdown"]["factors"]["exploitation"]["inputs"]["attack_report"] is True
    assert {c["code"] for c in f["manual_checks"]} == {"version_unknown", "name_only"}
    ev = {e["claim_key"]: e for e in f["evidence"]}
    assert 'Produktname "fortios"' in ev["name_match"]["claim_text"] and ev["name_match"]["source_kind"] == "m2_analysis"
    rec = f["recommendations"]["it_security"]
    assert "Grundlage: Meldung ohne CVE" in rec and "zur Meldung" in rec and "Manuelle Prüfung nötig" in rec


@db_only
def test_cve_without_data_falls_back_then_upgrades(env):
    conn, client, ids = env
    f = of_report(conn, ids["nodata"])
    assert len(f) == 1 and f[0]["cve_id"] == CVE_NODATA and f[0]["match_method"] == "name_only"
    assert f[0]["risk_level"] == "high"                                             # waere critical, gekappt
    assert f[0]["factor_breakdown"]["cap_applied"]["rule"] == "name_only"
    assert "noch keine NVD/OSV-Daten" in next(e["claim_text"] for e in f[0]["evidence"] if e["claim_key"] == "name_match")
    old_match = f[0]["match_id"]

    # M1 liefert die NVD-Daten nach: derselbe Treffer wird zum sicheren Versionstreffer
    conn.execute("""INSERT INTO public.cve_affected (cve_id, data_source, cpe, vendor, product, version_start_including,
                        version_end_excluding)
                    VALUES (%s,'nvd','cpe:2.3:a:microsoft:exchange_server:*:*:*:*:*:*:*:*','microsoft','exchange_server',
                            '15.0','15.3')""", (CVE_NODATA,))
    client.post("/run", headers=H)
    f = of_report(conn, ids["nodata"])
    assert len(f) == 1 and f[0]["match_id"] == old_match
    assert (f[0]["match_method"], f[0]["version_status"], f[0]["risk_level"]) == ("cpe_version", "affected", "critical")


@db_only
def test_vendor_exposure_one_finding_per_asset(env):
    conn, client, ids = env
    rows = of_report(conn, ids["geo"])
    assert len(rows) == 1                                                          # zwei Komponenten, ein Asset
    f = rows[0]
    assert (f["asset_key"], f["match_method"], f["version_status"]) == ("ms-01", "vendor_exposure", "not_applicable")
    assert f["risk_level"] in ("medium", "low", "info")
    detail = conn.execute("SELECT match_details, match_key FROM m3.matches WHERE id = %s", (f["match_id"],)).fetchone()
    assert detail["match_details"]["component_count"] == 2
    assert f["grouped_component_count"] == 2                                       # auch in der View fuer M4
    assert sorted(c["name"] for c in f["grouped_components"]) == ["Exchange Server", "Windows Server"]
    assert all({"id", "name", "version"} <= set(c) for c in f["grouped_components"])
    assert {c["name"] for c in detail["match_details"]["components"]} == {"Exchange Server", "Windows Server"}
    assert detail["match_key"] == f"raw:{ids['geo']}"
    ra = conn.execute("SELECT scoring_branch, action_code FROM m3.risk_assessments WHERE id = %s",
                      (f["risk_assessment_id"],)).fetchone()
    assert (ra["scoring_branch"], ra["action_code"]) == ("vendor_exposure", "review_vendor_dependency")
    assert [c["code"] for c in f["manual_checks"]] == ["vendor_exposure"]
    assert f["recommendations"]["it_security"].startswith("Herstellerabhängigkeit prüfen")
    assert "2 Komponenten" in f["recommendations"]["it_security"]


@db_only
def test_no_match_for_generic_name_other_vendor_and_outage(env):
    conn, _client, ids = env
    assert of_report(conn, ids["generic"]) == [] and status(conn, ids["generic"]) == "no_match"
    assert of_report(conn, ids["othervendor"]) == [] and status(conn, ids["othervendor"]) == "no_match"
    assert status(conn, ids["outage"]) == "skipped"


@db_only
def test_suppression_works_for_report_without_cve(env):
    conn, client, ids = env
    f = of_report(conn, ids["attack"])[0]
    r = client.post("/suppressions", headers=H, json={"component_id": f["component_id"],
                                                      "match_key": f"raw:{ids['attack']}", "reason": "Test",
                                                      "created_by": "test"})
    assert r.status_code in (200, 201) and r.json()["matches_resolved"] == 1
    client.post("/run", headers=H)
    assert of_report(conn, ids["attack"]) == []
