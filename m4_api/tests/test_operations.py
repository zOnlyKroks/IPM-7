"""Inventar-Upload, Fehlalarme, manueller Lauf und Benachrichtigungs-Einstellungen.

M3 und n8n werden durch einen httpx.MockTransport ersetzt; geprueft wird, was M4 weiterreicht und wie es
auf Antworten reagiert. Braucht die Datenbank (Audit-Log, Treffer, Einstellungen).
Ohne M4_TEST_DATABASE_URL wird dieser Test uebersprungen.
"""
from __future__ import annotations

import json
import os
import random

import httpx
import psycopg
import pytest
from fastapi.testclient import TestClient
from psycopg.rows import dict_row

DB_URL = os.getenv("M4_TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(not DB_URL, reason="M4_TEST_DATABASE_URL nicht gesetzt")

N = random.randint(10000, 99999)
PASSWORD = "operations-test-password"
CVE = f"CVE-2099-{N}9"


class FakeServices:
    """Nimmt Anfragen an M3/n8n entgegen und antwortet mit vorbereiteten Antworten."""

    def __init__(self):
        self.requests: list[httpx.Request] = []
        self.responses: dict[tuple[str, str], httpx.Response] = {}
        self.fail = False

    def handler(self, request: httpx.Request) -> httpx.Response:
        if self.fail:
            raise httpx.ConnectError("Verbindung abgelehnt")
        self.requests.append(request)
        return self.responses.get((request.method, request.url.path), httpx.Response(404, json={"detail": "unbekannt"}))

    @property
    def last(self) -> httpx.Request:
        return self.requests[-1]


@pytest.fixture(scope="module")
def db():
    conn = psycopg.connect(DB_URL, row_factory=dict_row, autocommit=True)
    yield conn
    conn.close()


@pytest.fixture(scope="module")
def data(db):
    from app import security
    for role in ("admin", "analyst", "viewer"):
        db.execute("INSERT INTO m4.users (username, password_hash, role) VALUES (%s, %s, %s)",
                   (f"m4ops-{role}-{N}", security.hash_password(PASSWORD), role))
    asset = db.execute("""INSERT INTO m3.assets (asset_key, name, asset_type, criticality)
                          VALUES (%s, 'Ops-Test', 'server', 3) RETURNING id""", (f"m4-ops-{N}",)).fetchone()["id"]
    comp = db.execute("""INSERT INTO m3.sbom_components (asset_id, origin, component_type, name, vendor_norm, product_norm)
                         VALUES (%s, 'manual', 'application', 'OpsApp', 'opsvendor', 'opsapp') RETURNING id""",
                      (asset,)).fetchone()["id"]
    match = db.execute("""INSERT INTO m3.matches (component_id, cve_id, match_key, match_method, confidence,
                                                  version_status, is_direct, dependency_path)
                          VALUES (%s, %s, %s, 'cpe_version', 0.9, 'affected', true, ARRAY[%s::bigint]) RETURNING id""",
                       (comp, CVE, CVE, comp)).fetchone()["id"]
    yield {"asset": asset, "component": comp, "match": match}
    db.execute("DELETE FROM m3.matches WHERE id = %s", (match,))
    db.execute("DELETE FROM m3.sbom_components WHERE id = %s", (comp,))
    db.execute("DELETE FROM m3.assets WHERE id = %s", (asset,))


@pytest.fixture(scope="module")
def fake():
    from app import services
    fake = FakeServices()
    services.TRANSPORT = httpx.MockTransport(fake.handler)
    yield fake
    services.TRANSPORT = None


@pytest.fixture(scope="module")
def client(data, fake):
    from app.main import app
    with TestClient(app) as c:
        yield c


def headers(client, role):
    r = client.post("/api/auth/login", json={"username": f"m4ops-{role}-{N}", "password": PASSWORD})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


@pytest.fixture(scope="module")
def admin(client):
    return headers(client, "admin")


@pytest.fixture(scope="module")
def analyst(client):
    return headers(client, "analyst")


@pytest.fixture(scope="module")
def viewer(client):
    return headers(client, "viewer")


def last_audit(db, action):
    return db.execute("SELECT * FROM m4.audit_log WHERE action = %s ORDER BY id DESC LIMIT 1", (action,)).fetchone()


CSV = b"asset_key,name,asset_type,criticality,internet_exposed,vendor,product,version\nfw-01,Firewall,firewall,5,true,Fortinet,FortiOS,7.2.4\n"


# ---------------------------------------------------------------- Inventar-Upload

def test_csv_upload_forwarded_to_m3(client, admin, fake, db):
    fake.responses[("POST", "/import/assets")] = httpx.Response(200, json={
        "assets_created": 1, "components_created": 1, "warnings": [{"asset_key": "fw-01", "message": "Hinweis"}]})
    r = client.post("/api/inventory/assets", headers=admin, files={"file": ("inventar.csv", CSV, "text/csv")})
    assert r.status_code == 200, r.text
    assert r.json()["assets_created"] == 1
    sent = fake.last
    assert sent.headers["x-api-key"] == "dev-internal-key"
    assert CSV in sent.content and b'filename="inventar.csv"' in sent.content
    entry = last_audit(db, "import")
    # Nur Zaehler und Dateiname im Audit-Log, keine Inventardaten
    assert entry["details"]["assets_created"] == 1 and entry["details"]["file"] == "inventar.csv"
    assert "fw-01" not in json.dumps(entry["details"]) and "FortiOS" not in json.dumps(entry["details"])


def test_csv_errors_passed_through(client, admin, fake):
    fake.responses[("POST", "/import/assets")] = httpx.Response(422, json={
        "detail": "2 fehlerhafte Zeilen", "errors": [{"row": 2, "field": "criticality", "message": "1 bis 5"}]})
    r = client.post("/api/inventory/assets", headers=admin, files={"file": ("x.csv", CSV, "text/csv")})
    assert r.status_code == 422
    assert r.json()["detail"]["errors"][0]["field"] == "criticality"


def test_upload_only_admin(client, analyst, viewer):
    for h in (analyst, viewer):
        assert client.post("/api/inventory/assets", headers=h, files={"file": ("x.csv", CSV)}).status_code == 403


def test_empty_upload_rejected(client, admin):
    assert client.post("/api/inventory/assets", headers=admin, files={"file": ("x.csv", b"")}).status_code == 422


def test_m3_unreachable(client, admin, fake):
    fake.fail = True
    try:
        r = client.post("/api/inventory/assets", headers=admin, files={"file": ("x.csv", CSV)})
    finally:
        fake.fail = False
    assert r.status_code == 502 and "M3" in r.json()["detail"]


def test_sbom_upload(client, admin, fake, db):
    fake.responses[("POST", "/import/sbom")] = httpx.Response(200, json={"components_created": 120, "duplicate": False})
    r = client.post("/api/inventory/sbom", params={"asset_key": "ctr-01", "image_ref": "n8nio/n8n:1.70.0"},
                    headers=admin, files={"file": ("sbom.json", b'{"bomFormat": "CycloneDX"}', "application/json")})
    assert r.status_code == 200, r.text
    assert fake.last.url.params["asset_key"] == "ctr-01" and fake.last.url.params["image_ref"] == "n8nio/n8n:1.70.0"
    assert last_audit(db, "import")["entity_id"] == "sbom:ctr-01"


# ---------------------------------------------------------------- Fehlalarme

def test_suppression_uses_match_key(client, analyst, viewer, fake, data, db):
    fake.responses[("POST", "/suppressions")] = httpx.Response(200, json={"suppression_id": 7, "created": True,
                                                                          "matches_resolved": 1})
    body = {"match_id": data["match"], "reason": "Funktion nicht aktiv"}
    assert client.post("/api/suppressions", headers=viewer, json=body).status_code == 403
    r = client.post("/api/suppressions", headers=analyst, json=body)
    assert r.status_code == 201, r.text
    sent = json.loads(fake.last.content)
    assert sent == {"component_id": data["component"], "match_key": CVE, "reason": "Funktion nicht aktiv",
                    "created_by": f"m4ops-analyst-{N}"}
    entry = last_audit(db, "suppress")
    assert entry["entity_id"] == str(data["match"]) and entry["details"]["matches_resolved"] == 1


def test_suppression_unknown_match(client, analyst):
    assert client.post("/api/suppressions", headers=analyst, json={"match_id": 999999999, "reason": "egal"}).status_code == 404


def test_lift_suppression(client, analyst, fake, db):
    fake.responses[("DELETE", "/suppressions/7")] = httpx.Response(200, json={"suppression_id": 7, "lifted": True})
    assert client.delete("/api/suppressions/7", headers=analyst).status_code == 200
    assert last_audit(db, "unsuppress")["entity_id"] == "7"
    fake.responses[("DELETE", "/suppressions/8")] = httpx.Response(404, json={"detail": "Aktive Markierung 8 existiert nicht"})
    r = client.delete("/api/suppressions/8", headers=analyst)
    assert r.status_code == 404 and "Markierung 8" in r.json()["detail"]


# ---------------------------------------------------------------- Manueller Lauf

def test_run_now_sends_secret(client, analyst, viewer, fake, db):
    fake.responses[("POST", "/webhook/run-now")] = httpx.Response(202, json={"started_at": "2026-12-03T10:00:00Z"})
    assert client.post("/api/run-now", headers=viewer).status_code == 403
    r = client.post("/api/run-now", headers=analyst)
    assert r.status_code == 202 and r.json()["started"] is True
    assert fake.last.headers["x-webhook-secret"] == "dev-webhook-secret"
    # Alle aktiven Quellen werden mitgeschickt und sofort abgerufen
    sent = json.loads(fake.last.content)["source_ids"]
    active = [row["id"] for row in db.execute("SELECT id FROM public.sources WHERE status = 'active' ORDER BY id")]
    assert sent == active and r.json()["sources"] == len(active)
    assert last_audit(db, "run_now")["username"] == f"m4ops-analyst-{N}"


def test_run_now_rejected_by_n8n(client, analyst, fake):
    fake.responses[("POST", "/webhook/run-now")] = httpx.Response(401, json={"detail": "falsch"})
    r = client.post("/api/run-now", headers=analyst)
    assert r.status_code == 502 and "401" in r.json()["detail"]


# ---------------------------------------------------------------- Empfaenger mit eigener Regel

def test_recipients_admin_only(client, analyst):
    assert client.get("/api/recipients", headers=analyst).status_code == 403


def test_recipient_with_rule(client, admin, db):
    secret_url = "https://discord.example.invalid/api/webhooks/123/streng-geheim"
    r = client.post("/api/recipients", headers=admin, json={
        "name": f"discord {N}", "audience": "it_security", "channel": "webhook", "address": secret_url,
        "webhook_format": "discord", "min_risk_level": "low", "notify_resolved": True})
    assert r.status_code == 201, r.text
    rec = r.json()
    assert rec["address"] == "https://discord.example.invalid/…" and rec["webhook_format"] == "discord"
    assert rec["min_risk_level"] == "low" and rec["timing"] == "immediate" and rec["notify_resolved"] is True
    assert all("streng-geheim" not in json.dumps(x) for x in client.get("/api/recipients", headers=admin).json())
    assert "streng-geheim" not in json.dumps(last_audit(db, "create")["details"])
    row = db.execute("SELECT webhook_url FROM m4.recipients WHERE id = %s", (rec["id"],)).fetchone()
    assert row["webhook_url"] == secret_url                               # gespeichert wird die echte URL

    # Regel aendern
    r = client.patch(f"/api/recipients/{rec['id']}", headers=admin, json={"min_risk_level": "high", "timing": "daily"})
    assert r.json()["min_risk_level"] == "high" and r.json()["timing"] == "daily"
    assert last_audit(db, "update")["details"]["min_risk_level"] == {"old": "low", "new": "high"}

    # Kanal wechseln: nur mit neuer Adresse; danach ist genau die neue Adresse gespeichert
    assert client.patch(f"/api/recipients/{rec['id']}", headers=admin, json={"channel": "email"}).status_code == 422
    r = client.patch(f"/api/recipients/{rec['id']}", headers=admin,
                     json={"channel": "email", "address": "soc@example.invalid"})
    assert r.status_code == 200 and r.json()["channel"] == "email" and r.json()["address"] == "soc@example.invalid"
    row = db.execute("SELECT email, webhook_url FROM m4.recipients WHERE id = %s", (rec["id"],)).fetchone()
    assert row == {"email": "soc@example.invalid", "webhook_url": None}
    details = last_audit(db, "update")["details"]
    assert details["address"] == {"old": "https://discord.example.invalid/…", "new": "soc@example.invalid"}

    # Zielgruppe und Deaktivieren
    r = client.patch(f"/api/recipients/{rec['id']}", headers=admin, json={"audience": "management", "is_active": False})
    assert r.json()["audience"] == "management" and r.json()["is_active"] is False


def test_recipient_validation(client, admin):
    base = {"name": f"x {N}", "audience": "it_security"}
    bad = [
        {"channel": "email", "address": "keine-mail"},
        {"channel": "telegram", "address": "abc"},
        {"channel": "webhook", "address": "http://unsicher.example.invalid/hook"},
        {"channel": "email", "address": "a@example.invalid", "min_risk_level": "egal"},
        {"channel": "fax", "address": "123"},
    ]
    for extra in bad:
        assert client.post("/api/recipients", headers=admin, json={**base, **extra}).status_code == 422, extra
    r = client.post("/api/recipients", headers=admin, json={**base, "channel": "telegram", "address": "-1001234567890"})
    assert r.status_code == 201 and r.json()["address"] == "-1001234567890"


def test_send_test_message(client, admin, fake, db):
    secret = "https://hooks.example.invalid/services/T1/B1/streng-geheim"
    rec = client.post("/api/recipients", headers=admin, json={
        "name": f"slack {N}", "channel": "webhook", "address": secret, "webhook_format": "slack"}).json()
    fake.responses[("POST", "/services/T1/B1/streng-geheim")] = httpx.Response(200, text="ok")
    r = client.post(f"/api/recipients/{rec['id']}/test", headers=admin)
    assert r.status_code == 200 and r.json()["ok"] is True
    sent = json.loads(fake.last.content)
    assert "Testnachricht" in sent["text"] and f"slack {N}" in sent["text"]
    assert last_audit(db, "test_notification")["details"] == {"ok": True}

    fake.responses[("POST", "/services/T1/B1/streng-geheim")] = httpx.Response(404)
    r = client.post(f"/api/recipients/{rec['id']}/test", headers=admin)
    assert r.status_code == 502 and "existiert nicht" in r.json()["detail"] and "geheim" not in r.json()["detail"]
    entry = last_audit(db, "test_notification")
    assert entry["details"]["ok"] is False and "geheim" not in json.dumps(entry["details"])


def test_send_test_admin_only(client, analyst):
    assert client.post("/api/recipients/1/test", headers=analyst).status_code == 403


# ---------------------------------------------------------------- Container-Images

def test_image_create_forwards_password_but_never_audits_it(client, admin, fake, db):
    fake.responses[("POST", "/images")] = httpx.Response(201, json={
        "id": 7, "image_ref": "ghcr.io/team/app:1.4", "has_password": True})
    body = {"asset_key": f"m4-ops-{N}", "image": "team/app:1.4", "registry": "ghcr.io",
            "registry_username": "bot", "registry_password": "pw-geheim-123"}
    r = client.post("/api/images", headers=admin, json=body)
    assert r.status_code == 201, r.text
    sent = json.loads(fake.last.content)
    assert sent["registry_password"] == "pw-geheim-123" and sent["created_by"] == f"m4ops-admin-{N}"
    entry = last_audit(db, "create")
    assert entry["entity"] == "image_source" and entry["details"]["with_credentials"] is True
    assert "pw-geheim-123" not in json.dumps(entry["details"])


def test_image_update_audits_password_change_only_as_flag(client, admin, fake, db):
    fake.responses[("PATCH", "/images/7")] = httpx.Response(200, json={"id": 7, "image_ref": "ghcr.io/team/app:1.4"})
    r = client.patch("/api/images/7", headers=admin, json={"registry_password": "neu-geheim-456"})
    assert r.status_code == 200, r.text
    assert json.loads(fake.last.content) == {"registry_password": "neu-geheim-456"}
    entry = last_audit(db, "update")
    assert entry["details"]["password_changed"] is True and "neu-geheim-456" not in json.dumps(entry["details"])


def test_images_admin_only(client, analyst):
    assert client.get("/api/images", headers=analyst).status_code == 403
    assert client.post("/api/images/7/scan", headers=analyst).status_code == 403


# ---------------------------------------------------------------- Systeme aktivieren und loeschen

def test_import_mode_activate_and_delete(client, admin, analyst, fake, db, data):
    fake.responses[("POST", "/import/assets")] = httpx.Response(
        200, json={"assets_deleted": 1, "deleted_match_ids": [data["match"]], "warnings": []})
    db.execute("INSERT INTO m4.item_status (match_id, status) VALUES (%s, 'in_progress') "
               "ON CONFLICT (match_id) DO NOTHING", (data["match"],))
    csv = {"file": ("i.csv", b"asset_key\n", "text/csv")}
    r = client.post("/api/inventory/assets?mode=delete", headers=admin, files=csv)
    assert r.status_code == 200, r.text
    assert "deleted_match_ids" not in r.json()
    assert fake.last.url.params["mode"] == "delete"
    assert db.execute("SELECT 1 FROM m4.item_status WHERE match_id = %s", (data["match"],)).fetchone() is None
    client.post("/api/inventory/assets", headers=admin, files=csv)
    assert fake.last.url.params["mode"] == "deactivate"
    assert client.post("/api/inventory/assets?mode=x", headers=admin, files=csv).status_code == 422

    for action, audit_action in (("activate", "update"), ("deactivate", "update"), ("delete", "delete")):
        fake.responses[("POST", f"/assets/{action}")] = httpx.Response(200, json={"asset_keys": ["fw-01"]})
        body = {"asset_ids": [1]}
        assert client.post(f"/api/inventory/assets/{action}", headers=analyst, json=body).status_code == 403
        r = client.post(f"/api/inventory/assets/{action}", headers=admin, json=body)
        assert r.status_code == 200, r.text
        assert json.loads(fake.last.content) == body
        row = db.execute("SELECT action, details FROM m4.audit_log WHERE entity = 'asset' ORDER BY id DESC LIMIT 1").fetchone()
        assert row["action"] == audit_action and row["details"]["asset_keys"] == ["fw-01"]
