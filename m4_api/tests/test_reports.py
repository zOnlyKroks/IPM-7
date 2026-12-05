"""Meldungen, Treffer und Startseite gegen eine echte Datenbank mit synthetischen Daten.

Legt eigene Daten in M1-, M2- und M3-Tabellen an (CVE-2099-*, example.invalid, m4-test-*) und loescht sie am Ende.
Nur gegen eine Wegwerf-Datenbank laufen lassen. Ohne M4_TEST_DATABASE_URL wird dieser Test uebersprungen.
"""
from __future__ import annotations

import os
import random

import psycopg
import pytest
from fastapi.testclient import TestClient
from psycopg.rows import dict_row

DB_URL = os.getenv("M4_TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(not DB_URL, reason="M4_TEST_DATABASE_URL nicht gesetzt")

N = random.randint(10000, 99999)
CVE_REPORT = f"CVE-2099-{N}1"
CVE_INVENTORY = f"CVE-2099-{N}2"
PASSWORD = "reports-test-password"


@pytest.fixture(scope="module")
def data():
    from app import security
    conn = psycopg.connect(DB_URL, row_factory=dict_row, autocommit=True)
    ids: dict = {}

    def q(sql, *params):
        cur = conn.execute(sql, params)
        return cur.fetchone() if cur.description else None

    for role in ("analyst", "viewer", "admin"):
        q("INSERT INTO m4.users (username, password_hash, role) VALUES (%s, %s, %s)",
          f"m4test-{role}-{N}", security.hash_password(PASSWORD), role)

    src = q("""INSERT INTO public.sources (name, url, connector, source_type, is_primary_source)
               VALUES (%s, 'https://example.invalid', 'rss', 'authority', true) RETURNING id""", f"m4-test-src-{N}")["id"]
    ids["source"] = src
    for key, title, cves in [("hit", f"Kritische Luecke in TestOS {N}", [CVE_REPORT]),
                             ("other", f"Bestaetigung TestOS {N}", [CVE_REPORT]),
                             ("plain", f"Allgemeine Meldung {N}", []),
                             ("waiting", f"Noch nicht analysiert {N}", [])]:
        ids[key] = q("""INSERT INTO public.raw_items (source_id, external_id, url, title, body, title_de, body_de,
                                                      translation_status, cve_ids, content_hash, published_at)
                        VALUES (%s, %s, %s, %s, 'Text', %s, 'Text', 'not_needed', %s, md5(%s) || md5(%s), now())
                        RETURNING id""",
                     src, f"{key}-{N}", f"https://example.invalid/{key}", title, title, cves, key, str(N))["id"]

    q("""INSERT INTO public.cve_facts (cve_id, description, cvss_score, cvss_version, cvss_severity,
                                       kev_listed, kev_due_date, epss_score)
         VALUES (%s, 'Testluecke', 9.8, '3.1', 'CRITICAL', true, current_date + 7, 0.9),
                (%s, 'Inventarluecke', 8.1, '3.1', 'HIGH', false, NULL, 0.1)""", CVE_REPORT, CVE_INVENTORY)

    for key, category, label in [("hit", "VULNERABILITY", "CONFIRMED"), ("other", "VULNERABILITY", "CONFIRMED"),
                                 ("plain", "REGULATION", "UNCONFIRMED")]:
        q("""INSERT INTO m2.summaries (raw_item_id, summary_text, category, model_name)
             VALUES (%s, %s, %s, 'test')""", ids[key], f"Zusammenfassung {key}", category)
        q("""INSERT INTO m2.trust_scores (raw_item_id, trust_score, trust_label, source_type_score, corroboration_score,
                                          primary_source_score, recency_score, contradiction_score, score_breakdown,
                                          reasoning, scoring_version)
             VALUES (%s, 0.85, %s, 1, 0.8, 1, 0.9, 1, '{"source_type": 0.3}', 'Behoerde, bestaetigt', 'test')""",
          ids[key], label)
    cluster = q("INSERT INTO m2.clusters (cluster_name) VALUES (%s) RETURNING id", f"TestOS {N}")["id"]
    ids["cluster"] = cluster
    for key in ("hit", "other"):
        q("INSERT INTO m2.cluster_members (cluster_id, raw_item_id, similarity) VALUES (%s, %s, 0.93)", cluster, ids[key])
    q("""INSERT INTO m2.contradictions (cluster_id, raw_item_id_1, raw_item_id_2, relation_type, claim_type,
                                        claim_1, claim_2, reasoning, model_name, claim_fingerprint)
         VALUES (%s, %s, %s, 'CONFIRMATION', 'active_exploitation', 'wird ausgenutzt', 'aktiv ausgenutzt',
                 'Beide Quellen melden Ausnutzung', 'test', 'x')""", cluster, ids["hit"], ids["other"])

    asset = q("""INSERT INTO m3.assets (asset_key, name, asset_type, criticality, internet_exposed)
                 VALUES (%s, 'Firewall Test', 'firewall', 5, true) RETURNING id""", f"m4-test-fw-{N}")["id"]
    ids["asset"] = asset
    comp = q("""INSERT INTO m3.sbom_components (asset_id, origin, component_type, name, vendor, version,
                                                vendor_norm, product_norm)
                VALUES (%s, 'manual', 'firmware', 'TestOS', 'TestVendor', '7.2.4', 'testvendor', 'testos')
                RETURNING id""", asset)["id"]
    for key, raw, cve, level, score in [("m_report", ids["hit"], CVE_REPORT, "critical", 92),
                                        ("m_inventory", None, CVE_INVENTORY, "high", 70)]:
        ids[key] = q("""INSERT INTO m3.matches (raw_item_id, component_id, cve_id, match_key, match_method, confidence,
                                                version_status, is_direct, dependency_path)
                        VALUES (%s, %s, %s, %s, 'cpe_version', 0.95, 'affected', true, ARRAY[%s::bigint]) RETURNING id""",
                     raw, comp, cve, cve, comp)["id"]
        ra = q("""INSERT INTO m3.risk_assessments (match_id, scoring_branch, score, risk_level, action_code, deadline_at,
                      policy_version, asset_criticality, internet_exposed, match_confidence, category,
                      factor_breakdown, risk_fingerprint)
                  VALUES (%s, 'cve', %s, %s, 'patch_immediately', now() + interval '1 day', 'test', 5, true, 0.95,
                          'VULNERABILITY', '{"severity": 34.3}', 'fp') RETURNING id""", ids[key], score, level)["id"]
        q("""INSERT INTO m3.recommendations (risk_assessment_id, audience, fact_package, text, llm_model,
                                             prompt_version, validation_status)
             VALUES (%s, 'it_security', '{}', 'TestOS sofort aktualisieren.', 'template', 'v1', 'fallback_template')""", ra)
        q("""INSERT INTO m3.evidence (risk_assessment_id, claim_key, claim_text, source_kind, source_url)
             VALUES (%s, 'kev_listed', 'In CISA KEV gelistet', 'cve_fact', 'https://example.invalid/kev')""", ra)

    yield ids

    conn.execute("DELETE FROM m4.recipients WHERE name LIKE %s", (f"% {N}",))
    conn.execute("DELETE FROM m4.item_status WHERE raw_item_id = ANY(%s) OR match_id = ANY(%s)",
                 ([ids["hit"], ids["other"], ids["plain"], ids["waiting"]], [ids["m_report"], ids["m_inventory"]]))
    conn.execute("""DELETE FROM m3.evidence WHERE risk_assessment_id IN
                    (SELECT id FROM m3.risk_assessments WHERE match_id = ANY(%s))""", ([ids["m_report"], ids["m_inventory"]],))
    conn.execute("""DELETE FROM m3.recommendations WHERE risk_assessment_id IN
                    (SELECT id FROM m3.risk_assessments WHERE match_id = ANY(%s))""", ([ids["m_report"], ids["m_inventory"]],))
    conn.execute("DELETE FROM m3.risk_assessments WHERE match_id = ANY(%s)", ([ids["m_report"], ids["m_inventory"]],))
    conn.execute("DELETE FROM m3.matches WHERE id = ANY(%s)", ([ids["m_report"], ids["m_inventory"]],))
    conn.execute("DELETE FROM m3.sbom_components WHERE asset_id = %s", (asset,))
    conn.execute("DELETE FROM m3.assets WHERE id = %s", (asset,))
    conn.execute("DELETE FROM m2.clusters WHERE id = %s", (cluster,))
    raw = [ids["hit"], ids["other"], ids["plain"], ids["waiting"]]
    for table in ("m2.trust_scores", "m2.summaries"):
        conn.execute(f"DELETE FROM {table} WHERE raw_item_id = ANY(%s)", (raw,))
    conn.execute("DELETE FROM public.raw_items WHERE id = ANY(%s)", (raw,))
    conn.execute("DELETE FROM public.cve_facts WHERE cve_id = ANY(%s)", ([CVE_REPORT, CVE_INVENTORY],))
    conn.execute("DELETE FROM public.sources WHERE id = %s", (src,))
    conn.close()


@pytest.fixture(scope="module")
def client(data):
    from app.main import app
    with TestClient(app) as c:
        yield c


def token(client, role):
    r = client.post("/api/auth/login", json={"username": f"m4test-{role}-{N}", "password": PASSWORD})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


@pytest.fixture(scope="module")
def analyst(client):
    return token(client, "analyst")


@pytest.fixture(scope="module")
def viewer(client):
    return token(client, "viewer")


def ids_of(response):
    return [item["id"] for item in response.json()["items"]]


def test_list_shows_analysis_and_risk(client, viewer, data):
    r = client.get("/api/reports", params={"q": str(N)}, headers=viewer)
    assert r.status_code == 200
    items = {i["id"]: i for i in r.json()["items"]}
    hit = items[data["hit"]]
    assert hit["category"] == "VULNERABILITY" and hit["trust_label"] == "CONFIRMED"
    assert hit["risk_level"] == "critical" and hit["finding_count"] == 1 and hit["status"] == "new"
    assert items[data["plain"]]["risk_level"] is None


def test_list_filters(client, viewer, data):
    assert ids_of(client.get("/api/reports", params={"q": str(N), "min_risk": "high"}, headers=viewer)) == [data["hit"]]
    assert data["plain"] in ids_of(client.get("/api/reports", params={"q": str(N), "affected": False}, headers=viewer))
    assert ids_of(client.get("/api/reports", params={"q": str(N), "category": "REGULATION"}, headers=viewer)) == [data["plain"]]
    # Suche nach CVE-ID
    assert set(ids_of(client.get("/api/reports", params={"q": CVE_REPORT.lower()}, headers=viewer))) == {data["hit"], data["other"]}
    # Sortierung nach Risiko: Meldung mit Treffer zuerst
    assert ids_of(client.get("/api/reports", params={"q": str(N), "sort": "risk"}, headers=viewer))[0] == data["hit"]


def test_pagination(client, viewer):
    r = client.get("/api/reports", params={"q": str(N), "limit": 1}, headers=viewer).json()
    assert r["total"] == 4 and len(r["items"]) == 1


def test_analyzed_filter(client, viewer, data):
    done = ids_of(client.get("/api/reports", params={"q": str(N), "analyzed": True}, headers=viewer))
    assert set(done) == {data["hit"], data["other"], data["plain"]}
    waiting = client.get("/api/reports", params={"q": str(N), "analyzed": False}, headers=viewer).json()["items"]
    assert [i["id"] for i in waiting] == [data["waiting"]] and waiting[0]["category"] is None


def test_progress(client, viewer):
    p = client.get("/api/reports/progress", headers=viewer).json()
    assert p["total"] >= 4 and p["analyzed"] >= 3 and p["total"] > p["analyzed"]


def test_detail(client, viewer, data):
    r = client.get(f"/api/reports/{data['hit']}", headers=viewer)
    assert r.status_code == 200
    d = r.json()
    assert d["summary"]["category"] == "VULNERABILITY"
    assert d["trust"]["reasoning"] == "Behoerde, bestaetigt"
    assert [x["id"] for x in d["related"]] == [data["other"]]
    assert d["relations"][0]["relation_type"] == "CONFIRMATION" and d["relations"][0]["other_raw_item_id"] == data["other"]
    assert d["cve_facts"][0]["kev_listed"] is True
    finding = d["findings"][0]
    assert finding["asset_name"] == "Firewall Test" and finding["risk_level"] == "critical"
    assert finding["recommendations"]["it_security"] == "TestOS sofort aktualisieren."
    assert finding["evidence"][0]["claim_key"] == "kev_listed"
    assert d["status"]["status"] == "new"
    # Ohne aeltere Quelle ist die Meldung selbst das frueheste Datum
    assert d["dates"]["first_known_source"] == "report" and d["dates"]["first_known_at"] == d["dates"]["published_at"]


def test_detail_unknown(client, viewer):
    assert client.get("/api/reports/999999999", headers=viewer).status_code == 404


def test_report_status(client, analyst, viewer, data):
    url = f"/api/reports/{data['hit']}/status"
    assert client.put(url, json={"status": "in_progress"}, headers=viewer).status_code == 403
    r = client.put(url, json={"status": "in_progress", "note": "Patch eingeplant"}, headers=analyst)
    assert r.status_code == 200 and r.json()["updated_by"] == f"m4test-analyst-{N}"
    d = client.get(f"/api/reports/{data['hit']}", headers=viewer).json()
    assert d["status"]["status"] == "in_progress" and d["status"]["note"] == "Patch eingeplant"
    # Treffer der Meldung uebernehmen den Status
    f = client.get(f"/api/findings/{data['m_report']}", headers=viewer).json()
    assert f["work_status"] == "in_progress" and f["status"] == "open"
    assert client.put(url, json={"status": "kaputt"}, headers=analyst).status_code == 422


def test_findings_list_and_origin(client, viewer, data):
    r = client.get("/api/findings", params={"q": f"m4-test-fw-{N}"}, headers=viewer).json()
    assert {i["match_id"] for i in r["items"]} == {data["m_report"], data["m_inventory"]}
    assert r["items"][0]["risk_level"] == "critical"          # Sortierung nach Risiko
    inv = client.get("/api/findings", params={"q": f"m4-test-fw-{N}", "origin": "inventory"}, headers=viewer).json()
    assert [i["match_id"] for i in inv["items"]] == [data["m_inventory"]]
    assert inv["items"][0]["title"].startswith("Bekannte Schwachstelle")


def test_inventory_finding_status(client, analyst, viewer, data):
    r = client.put(f"/api/findings/{data['m_inventory']}/status", json={"status": "irrelevant"}, headers=analyst)
    assert r.status_code == 200
    assert client.get(f"/api/findings/{data['m_inventory']}", headers=viewer).json()["work_status"] == "irrelevant"
    # Treffer mit Meldung: Status nur ueber die Meldung
    assert client.put(f"/api/findings/{data['m_report']}/status", json={"status": "done"},
                      headers=analyst).status_code == 409


def test_assets(client, viewer, data):
    assets = {a["asset_id"]: a for a in client.get("/api/assets", headers=viewer).json()}
    fw = assets[data["asset"]]
    assert fw["open_finding_count"] == 2 and fw["highest_risk_level"] == "critical"


def test_dashboard(client, viewer):
    d = client.get("/api/dashboard", headers=viewer).json()
    assert d["findings_by_level"]["critical"] >= 1
    # Der hohe Inventarfund wurde in test_inventory_finding_status als nicht relevant markiert: nicht mitgezaehlt
    assert d["findings"]["hidden_done"] >= 1
    assert d["reports"]["last_24h"] >= 4
    assert d["reports"]["total"] >= 4 and d["reports"]["analyzed"] >= 3
    assert d["reports"]["total"] - d["reports"]["analyzed"] >= 1             # die wartende Meldung
    assert any(f["cve_id"] == CVE_REPORT for f in d["top_findings"])


def test_dashboard_counts_only_open_work(client, analyst, viewer, data):
    """Erledigt oder nicht relevant markierte Treffer verschwinden aus den Kennzahlen und kommen bei Ruecknahme zurueck."""
    def counts():
        d = client.get("/api/dashboard", headers=viewer).json()
        return d["findings_by_level"]["critical"], d["findings"]["hidden_done"], d["top_findings"]

    critical, hidden, _ = counts()
    url = f"/api/reports/{data['hit']}/status"
    assert client.put(url, json={"status": "done"}, headers=analyst).status_code == 200
    critical_after, hidden_after, top = counts()
    assert critical_after == critical - 1 and hidden_after == hidden + 1
    assert all(f["match_id"] != data["m_report"] for f in top)
    todo = client.get("/api/findings", params={"q": f"m4-test-fw-{N}", "status": "todo"}, headers=viewer).json()
    assert data["m_report"] not in [f["match_id"] for f in todo["items"]]

    assert client.put(url, json={"status": "in_progress"}, headers=analyst).status_code == 200
    assert counts()[0] == critical


def test_exact_risk_filter_and_ascending_sort(client, viewer, data):
    q = {"q": str(N)}
    exact = lambda **kw: set(ids_of(client.get("/api/reports", params={**q, **kw}, headers=viewer)))  # noqa: E731
    assert exact(risk="critical") == {data["hit"]}
    assert exact(risk="high") == set()                     # "ab Hoch" wuerde die kritische Meldung enthalten
    assert data["hit"] not in exact(risk="none") and data["plain"] in exact(risk="none")
    assert exact(risk=["critical", "none"]) == {data["hit"], data["other"], data["plain"], data["waiting"]}
    # Niedrigstes Risiko zuerst: Meldungen mit Treffer vor denen ohne, die kritische also zuerst (einzige mit Treffer)
    assert ids_of(client.get("/api/reports", params={**q, "sort": "risk_asc"}, headers=viewer))[0] == data["hit"]
    f = client.get("/api/findings", params={"q": f"m4-test-fw-{N}", "sort": "risk_asc"}, headers=viewer).json()["items"]
    assert [x["risk_level"] for x in f] == sorted([x["risk_level"] for x in f], key=["info", "low", "medium", "high", "critical"].index)
    only_high = client.get("/api/findings", params={"q": f"m4-test-fw-{N}", "risk": "high"}, headers=viewer).json()["items"]
    assert {x["risk_level"] for x in only_high} <= {"high"}


def test_progress_stages_add_up(client, viewer):
    p = client.get("/api/reports/progress", headers=viewer).json()
    stages = ("analyzed", "waiting_analysis", "analysis_failed", "translation_pending", "translation_failed")
    assert sum(p[k] for k in stages) == p["total"] and p["waiting_analysis"] >= 1
    d = client.get("/api/dashboard", headers=viewer).json()["reports"]
    assert all(d[k] == p[k] for k in ("total", *stages))



def test_recipients_by_responsibility(client, data):
    """Wer fuer welches System zustaendig ist: nur die passenden Empfaenger wuerden benachrichtigt."""
    admin = token(client, "admin")
    def add(name, **extra):
        body = {"name": f"{name} {N}", "channel": "email", "address": f"{name.lower()}@example.invalid", "min_risk_level": "low", **extra}
        r = client.post("/api/recipients", headers=admin, json=body)
        assert r.status_code == 201, r.text
        return r.json()
    alle = add("Alle")
    firewall = add("Firewall", scope_asset_types=["firewall"])
    genau = add("Genau", scope_asset_keys=[f"m4-test-fw-{N}", "  "])          # leere Eintraege werden verworfen
    vpn = add("Vpn", scope_asset_keys=["vpn-gibt-es-nicht"], scope_asset_types=["vpn_gateway"])
    team = add("Team", scope_owner_teams=["Netzwerk"])
    nur_kritisch_vpn = add("Vpnkritisch", scope_asset_types=["vpn_gateway"], min_risk_level="critical")
    aus = add("Aus")
    client.patch(f"/api/recipients/{aus['id']}", headers=admin, json={"is_active": False})
    assert genau["scope_asset_keys"] == [f"m4-test-fw-{N}"]

    def names(match_id):
        r = client.get(f"/api/findings/{match_id}/recipients", headers=admin)
        assert r.status_code == 200, r.text
        return {x["name"].rsplit(" ", 1)[0] for x in r.json() if x["name"].endswith(f" {N}")}

    assert names(data["m_report"]) == {"Alle", "Firewall", "Genau"}      # Firewall, kritisch
    assert names(data["m_inventory"]) == {"Alle", "Firewall", "Genau"}   # Firewall, hoch
    # Zustaendigkeit leeren = wieder alle Systeme
    r = client.patch(f"/api/recipients/{vpn['id']}", headers=admin,
                     json={"scope_asset_keys": [], "scope_asset_types": None})
    assert r.status_code == 200 and r.json()["scope_asset_keys"] is None and r.json()["scope_asset_types"] is None
    assert "Vpn" in names(data["m_report"])
    # Ungueltige Systemart
    bad = client.post("/api/recipients", headers=admin, json={"name": f"x {N}", "channel": "email",
                      "address": "x@example.invalid", "scope_asset_types": ["toaster"]})
    assert bad.status_code == 422
    # Nur Admins sehen die Zustaendigkeiten
    assert client.get(f"/api/findings/{data['m_report']}/recipients", headers=token(client, "viewer")).status_code == 403
    assert team["scope_owner_teams"] == ["Netzwerk"] and nur_kritisch_vpn["min_risk_level"] == "critical"
