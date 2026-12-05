"""Durchlauf gegen eine echte Datenbank mit synthetischen Daten (example.invalid).

NUR gegen eine Wegwerf-Datenbank laufen lassen: der Test leert m4.users und m4.audit_log
und legt Quellen mit dem Namen m4-test-* an (werden am Ende wieder geloescht).
Start, wenn `docker compose up -d postgres` laeuft (im Ordner m4_api):

    M4_TEST_DATABASE_URL=postgresql://argos:argos@localhost:5432/argos python -m pytest tests

Ohne M4_TEST_DATABASE_URL wird dieser Test uebersprungen.
"""
from __future__ import annotations

import os
import uuid

import psycopg
import pytest
from fastapi.testclient import TestClient
from psycopg.rows import dict_row

DB_URL = os.getenv("M4_TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(not DB_URL, reason="M4_TEST_DATABASE_URL nicht gesetzt")

ADMIN_PW = "admin-test-password"
SUFFIX = uuid.uuid4().hex[:8]


@pytest.fixture(scope="module")
def db():
    conn = psycopg.connect(DB_URL, row_factory=dict_row, autocommit=True)
    # TRUNCATE loest die Zeilen-Trigger des Audit-Logs nicht aus
    conn.execute("TRUNCATE m4.audit_log, m4.item_status, m4.users RESTART IDENTITY CASCADE")
    yield conn
    conn.execute("DELETE FROM public.sources WHERE name LIKE 'm4-test-%'")
    conn.close()


@pytest.fixture(scope="module")
def client(db):
    from app.main import app
    with TestClient(app) as c:          # startet lifespan -> Start-Admin wird angelegt
        yield c


def login(client, username, password):
    return client.post("/api/auth/login", json={"username": username, "password": password})


def auth(token):
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture(scope="module")
def admin_token(client):
    r = login(client, "admin", ADMIN_PW)
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


def make_user(client, admin_token, username, role, password="viewer-password-123"):
    """Legt den Benutzer mit Startpasswort an und schliesst die erste Anmeldung ab (eigenes Passwort = password)."""
    r = client.post("/api/users", headers=auth(admin_token),
                    json={"username": username, "password": password + "-start", "role": role})
    assert r.status_code == 201, r.text
    assert r.json()["must_change_password"] is True
    start = login(client, username, password + "-start").json()["access_token"]
    done = client.post("/api/auth/setup", headers=auth(start), json={"new_password": password})
    assert done.status_code == 200, done.text
    return r.json()


def last_audit(db, action=None):
    q = "SELECT * FROM m4.audit_log" + (" WHERE action = %s" if action else "") + " ORDER BY id DESC LIMIT 1"
    return db.execute(q, (action,) if action else ()).fetchone()


# ---------------------------------------------------------------- Anmeldung

def test_bootstrap_admin_and_me(client, admin_token, db):
    r = client.get("/api/auth/me", headers=auth(admin_token))
    assert r.json()["role"] == "admin"
    assert db.execute("SELECT count(*) AS n FROM m4.audit_log WHERE details->>'bootstrap' = 'true'").fetchone()["n"] == 1


def test_bootstrap_is_idempotent(client, db):
    from app.main import ensure_admin
    from app import db as appdb
    with appdb.connect() as conn:
        ensure_admin(conn)
    assert db.execute("SELECT count(*) AS n FROM m4.users WHERE role = 'admin'").fetchone()["n"] == 1


def test_password_hash_not_plaintext(db):
    h = db.execute("SELECT password_hash FROM m4.users WHERE username = 'admin'").fetchone()["password_hash"]
    assert h.startswith("$argon2") and ADMIN_PW not in h


def test_requests_without_token_rejected(client):
    assert client.get("/api/sources").status_code == 401
    assert client.get("/api/sources", headers=auth("kein.gueltiges.token")).status_code == 401


def test_unknown_user_same_answer_and_audited(client, db):
    r = login(client, "gibt-es-nicht", "egal-egal-egal")
    assert r.status_code == 401
    entry = last_audit(db, "login_failed")
    assert entry["user_id"] is None and entry["username"] == "gibt-es-nicht"
    assert entry["details"]["reason"] == "unknown_user"


def test_lockout_after_failures(client, admin_token, db):
    make_user(client, admin_token, "lockme", "viewer", "lockme-password-1")
    for _ in range(3):                                   # M4_LOGIN_MAX_FAILURES=3 (conftest)
        assert login(client, "lockme", "falsch").status_code == 401
    # Jetzt gesperrt: auch das richtige Passwort wird abgelehnt
    assert login(client, "lockme", "lockme-password-1").status_code == 401
    assert last_audit(db, "login_failed")["details"]["reason"] == "locked"
    # Admin setzt Passwort zurueck -> Sperre aufgehoben
    uid = db.execute("SELECT id FROM m4.users WHERE username = 'lockme'").fetchone()["id"]
    r = client.patch(f"/api/users/{uid}", headers=auth(admin_token), json={"password": "lockme-password-2"})
    assert r.status_code == 200
    assert login(client, "lockme", "lockme-password-2").status_code == 200


def test_logout_invalidates_token(client, admin_token):
    make_user(client, admin_token, "logoutuser", "viewer")
    token = login(client, "logoutuser", "viewer-password-123").json()["access_token"]
    assert client.post("/api/auth/logout", headers=auth(token)).status_code == 204
    assert client.get("/api/auth/me", headers=auth(token)).status_code == 401


def test_password_change(client, admin_token, db):
    make_user(client, admin_token, "pwuser", "viewer")
    old = login(client, "pwuser", "viewer-password-123").json()["access_token"]
    r = client.post("/api/auth/password", headers=auth(old),
                    json={"current_password": "falsch", "new_password": "neues-passwort-123"})
    assert r.status_code == 400
    r = client.post("/api/auth/password", headers=auth(old),
                    json={"current_password": "viewer-password-123", "new_password": "neues-passwort-123"})
    assert r.status_code == 200
    assert client.get("/api/auth/me", headers=auth(old)).status_code == 401
    assert client.get("/api/auth/me", headers=auth(r.json()["access_token"])).status_code == 200
    entry = last_audit(db, "password_change")
    assert "neues-passwort" not in str(entry["details"])


# ---------------------------------------------------------------- Benutzer

def test_viewer_cannot_manage_users(client, admin_token):
    make_user(client, admin_token, "nurlesen", "viewer")
    token = login(client, "nurlesen", "viewer-password-123").json()["access_token"]
    assert client.get("/api/users", headers=auth(token)).status_code == 403


def test_duplicate_username_case_insensitive(client, admin_token):
    r = client.post("/api/users", headers=auth(admin_token),
                    json={"username": "ADMIN", "password": "irgendwas-langes", "role": "viewer"})
    assert r.status_code == 409


def test_last_admin_protected(client, admin_token, db):
    admin_id = db.execute("SELECT id FROM m4.users WHERE username = 'admin'").fetchone()["id"]
    r = client.patch(f"/api/users/{admin_id}", headers=auth(admin_token), json={"is_active": False})
    assert r.status_code == 409
    r = client.patch(f"/api/users/{admin_id}", headers=auth(admin_token), json={"role": "viewer"})
    assert r.status_code == 409


def test_role_change_logs_user_out(client, admin_token, db):
    user = make_user(client, admin_token, "rollenwechsel", "viewer")
    token = login(client, "rollenwechsel", "viewer-password-123").json()["access_token"]
    r = client.patch(f"/api/users/{user['id']}", headers=auth(admin_token), json={"role": "analyst"})
    assert r.json()["role"] == "analyst"
    assert client.get("/api/auth/me", headers=auth(token)).status_code == 401
    entry = last_audit(db, "update")
    assert entry["details"] == {"role": {"old": "viewer", "new": "analyst"}}


# ---------------------------------------------------------------- Quellen

def new_source(name_part="rss"):
    return {"name": f"m4-test-{name_part}-{SUFFIX}", "url": "https://example.invalid/feed.xml",
            "connector": "rss", "source_type": "authority", "language": "de", "trust_weight": 0.9}


def test_source_create_list_and_audit(client, admin_token, db):
    r = client.post("/api/sources", headers=auth(admin_token), json=new_source("a"))
    assert r.status_code == 201, r.text
    src = r.json()
    assert src["status"] == "active" and src["last_fetch"] is None
    entry = last_audit(db, "create")
    assert entry["entity"] == "source" and entry["entity_id"] == str(src["id"])

    names = [s["name"] for s in client.get("/api/sources", headers=auth(admin_token)).json()]
    assert src["name"] in names


def test_source_last_fetch_status(client, admin_token, db):
    src = client.post("/api/sources", headers=auth(admin_token), json=new_source("fetch")).json()
    db.execute("""INSERT INTO public.fetch_runs (source_id, scope, status, started_at, finished_at, error_message)
                  VALUES (%s, 'regular', 'success', now() - interval '2 hours', now() - interval '2 hours', NULL),
                         (%s, 'regular', 'failed',  now() - interval '5 minutes', now(), 'Timeout')""",
               (src["id"], src["id"]))
    r = client.get(f"/api/sources/{src['id']}", headers=auth(admin_token)).json()
    assert r["last_fetch"]["status"] == "failed" and r["last_fetch"]["error_message"] == "Timeout"
    db.execute("DELETE FROM public.fetch_runs WHERE source_id = %s", (src["id"],))


def test_source_update_block_and_audit_diff(client, admin_token, db):
    src = client.post("/api/sources", headers=auth(admin_token), json=new_source("b")).json()
    r = client.patch(f"/api/sources/{src['id']}", headers=auth(admin_token),
                     json={"status": "blocked", "trust_weight": 0.2})
    assert r.status_code == 200 and r.json()["status"] == "blocked"
    entry = last_audit(db, "update")
    assert entry["details"] == {"status": {"old": "active", "new": "blocked"},
                                "trust_weight": {"old": 0.9, "new": 0.2}}
    # Unveraenderte Werte erzeugen keinen Audit-Eintrag
    before = last_audit(db)["id"]
    client.patch(f"/api/sources/{src['id']}", headers=auth(admin_token), json={"status": "blocked"})
    assert last_audit(db)["id"] == before


def test_source_validation(client, admin_token):
    bad_config = {**new_source("c"), "config": {"headers": {"X-Api-Key": "geheim"}}}
    assert client.post("/api/sources", headers=auth(admin_token), json=bad_config).status_code == 422
    bad_url = {**new_source("d"), "url": "ftp://example.invalid"}
    assert client.post("/api/sources", headers=auth(admin_token), json=bad_url).status_code == 422
    bad_connector = {**new_source("e"), "connector": "twitter"}
    assert client.post("/api/sources", headers=auth(admin_token), json=bad_connector).status_code == 422


def test_source_duplicate_name(client, admin_token):
    body = new_source("dup")
    assert client.post("/api/sources", headers=auth(admin_token), json=body).status_code == 201
    assert client.post("/api/sources", headers=auth(admin_token), json=body).status_code == 409


def test_viewer_can_read_but_not_write_sources(client, admin_token):
    make_user(client, admin_token, "quellenleser", "viewer")
    token = login(client, "quellenleser", "viewer-password-123").json()["access_token"]
    assert client.get("/api/sources", headers=auth(token)).status_code == 200
    assert client.post("/api/sources", headers=auth(token), json=new_source("f")).status_code == 403


def test_audit_log_never_contains_secrets(db):
    rows = db.execute("SELECT details::text AS d FROM m4.audit_log").fetchall()
    for row in rows:
        assert "password-" not in row["d"] and "$argon2" not in row["d"]


# ---------------------------------------------------------------- Erste Anmeldung mit Startpasswort

def test_admin_created_user_must_change_password(client, admin_token):
    r = client.post("/api/users", headers=auth(admin_token),
                    json={"username": "neuling", "password": "startpasswort-123", "role": "viewer"})
    assert r.status_code == 201
    token = login(client, "neuling", "startpasswort-123").json()
    assert token["user"]["must_change_password"] is True and token["user"]["must_change_username"] is False
    h = auth(token["access_token"])
    # Bis zur Aenderung ist alles ausser /api/auth/* gesperrt
    r = client.get("/api/sources", headers=h)
    assert r.status_code == 403 and "aendern" in r.json()["detail"]
    assert client.get("/api/auth/me", headers=h).json()["must_change_password"] is True
    # Startpasswort darf nicht wiederverwendet werden
    assert client.post("/api/auth/setup", headers=h, json={"new_password": "startpasswort-123"}).status_code == 400
    r = client.post("/api/auth/setup", headers=h, json={"new_password": "mein-eigenes-pw-1", "username": "ignoriert"})
    assert r.status_code == 200 and r.json()["user"]["username"] == "neuling"   # Name nur beim Start-Admin aenderbar
    new = auth(r.json()["access_token"])
    assert client.get("/api/sources", headers=new).status_code == 200
    assert client.get("/api/sources", headers=h).status_code == 401              # altes Token ungueltig
    assert client.post("/api/auth/setup", headers=new, json={"new_password": "noch-ein-pw-123"}).status_code == 409


def test_admin_reset_requires_change(client, admin_token, db):
    user = make_user(client, admin_token, "resetme", "viewer")
    client.patch(f"/api/users/{user['id']}", headers=auth(admin_token), json={"password": "vom-admin-gesetzt-1"})
    token = login(client, "resetme", "vom-admin-gesetzt-1").json()
    assert token["user"]["must_change_password"] is True
    # Auch der normale Passwortwechsel beendet die Pflicht
    r = client.post("/api/auth/password", headers=auth(token["access_token"]),
                    json={"current_password": "vom-admin-gesetzt-1", "new_password": "wieder-eigenes-pw-1"})
    assert r.status_code == 200 and r.json()["user"]["must_change_password"] is False


def test_generated_start_admin_must_choose_name_and_password(client, db, monkeypatch, caplog):
    from app import config
    from app import db as appdb
    from app.main import ensure_admin
    active_admins = [r["id"] for r in db.execute("SELECT id FROM m4.users WHERE role = 'admin' AND is_active").fetchall()]
    db.execute("UPDATE m4.users SET is_active = false WHERE id = ANY(%s)", (active_admins,))
    try:
        monkeypatch.setattr(config, "ADMIN_USERNAME", "startadmin")
        monkeypatch.setattr(config, "ADMIN_PASSWORD", "")
        with caplog.at_level("WARNING", logger="m4"), appdb.connect() as conn:
            ensure_admin(conn)
        password = caplog.text.split("Startpasswort fuer 'startadmin': ")[1].split()[0]

        token = login(client, "startadmin", password).json()
        assert token["user"]["must_change_username"] is True and token["user"]["must_change_password"] is True
        h = auth(token["access_token"])
        assert client.get("/api/users", headers=h).status_code == 403
        r = client.post("/api/auth/setup", headers=h, json={"new_password": "admin-eigenes-pw-1"})
        assert r.status_code == 422                                              # Benutzername fehlt
        r = client.post("/api/auth/setup", headers=h, json={"new_password": "admin-eigenes-pw-1", "username": "ADMIN"})
        assert r.status_code == 409                                              # vergeben (inaktiver admin)
        r = client.post("/api/auth/setup", headers=h, json={"new_password": "admin-eigenes-pw-1", "username": "jan.admin"})
        assert r.status_code == 200 and r.json()["user"]["username"] == "jan.admin"
        assert client.get("/api/users", headers=auth(r.json()["access_token"])).status_code == 200
        assert login(client, "jan.admin", "admin-eigenes-pw-1").status_code == 200
        entry = last_audit(db, "password_change")
        assert entry["details"]["username"] == {"old": "startadmin", "new": "jan.admin"}
        assert "admin-eigenes-pw" not in str(entry["details"])
    finally:
        db.execute("UPDATE m4.users SET is_active = true WHERE id = ANY(%s)", (active_admins,))



# ---------------------------------------------------------------- Loeschen

def test_delete_user_without_traces_is_removed(client, admin_token, db):
    r = client.post("/api/users", headers=auth(admin_token), json={"username": "nie-aktiv", "password": "irgendwas-langes-1"})
    uid = r.json()["id"]
    r = client.delete(f"/api/users/{uid}", headers=auth(admin_token))
    assert r.status_code == 200 and r.json() == {"deleted": "removed"}
    assert db.execute("SELECT count(*) AS n FROM m4.users WHERE id = %s", (uid,)).fetchone()["n"] == 0
    assert last_audit(db, "delete")["details"] == {"username": "nie-aktiv", "mode": "removed"}


def test_delete_user_with_traces_is_anonymized(client, admin_token, db):
    user = make_user(client, admin_token, "spurenleger", "analyst")         # Einrichtung schreibt ins Audit-Log
    token = login(client, "spurenleger", "viewer-password-123").json()["access_token"]
    r = client.delete(f"/api/users/{user['id']}", headers=auth(admin_token))
    assert r.json() == {"deleted": "anonymized"}
    row = db.execute("SELECT username, is_active, deleted_at FROM m4.users WHERE id = %s", (user["id"],)).fetchone()
    assert row["username"] == f"geloescht-{user['id']}" and row["is_active"] is False and row["deleted_at"] is not None
    assert client.get("/api/auth/me", headers=auth(token)).status_code == 401          # sofort abgemeldet
    assert login(client, "spurenleger", "viewer-password-123").status_code == 401
    assert "spurenleger" not in [u["username"] for u in client.get("/api/users", headers=auth(admin_token)).json()]
    # Im Audit-Log bleibt der alte Name stehen, der Name ist wieder frei
    assert db.execute("SELECT count(*) AS n FROM m4.audit_log WHERE username = 'spurenleger'").fetchone()["n"] >= 1
    make_user(client, admin_token, "spurenleger", "viewer")
    # Anonymisierte Konten lassen sich nicht wieder aktivieren oder erneut loeschen
    assert client.patch(f"/api/users/{user['id']}", headers=auth(admin_token), json={"is_active": True}).status_code == 404
    assert client.delete(f"/api/users/{user['id']}", headers=auth(admin_token)).status_code == 404


def test_delete_user_protections(client, admin_token, db):
    admin_id = db.execute("SELECT id FROM m4.users WHERE username = 'admin'").fetchone()["id"]
    assert client.delete(f"/api/users/{admin_id}", headers=auth(admin_token)).status_code == 409      # sich selbst
    viewer = make_user(client, admin_token, "darfnicht", "viewer")
    token = login(client, "darfnicht", "viewer-password-123").json()["access_token"]
    assert client.delete(f"/api/users/{admin_id}", headers=auth(token)).status_code == 403            # nur Admin
    assert client.delete(f"/api/users/{viewer['id']}", headers=auth(admin_token)).status_code == 200


def test_delete_recipient_keeps_delivery_log(client, admin_token, db):
    r = client.post("/api/recipients", headers=auth(admin_token), json={
        "name": "Weg damit", "channel": "webhook", "address": "https://hooks.example.invalid/x/geheim", "webhook_format": "slack"})
    rid = r.json()["id"]
    raw = db.execute("SELECT id FROM public.raw_items LIMIT 1").fetchone()
    db.execute("""INSERT INTO m4.notification_log (match_id, risk_assessment_id, risk_level, recipient_id, channel)
                  VALUES (1, 990001, 'high', %s, 'webhook')""", (rid,))
    assert client.delete(f"/api/recipients/{rid}", headers=auth(admin_token)).status_code == 204
    assert client.delete(f"/api/recipients/{rid}", headers=auth(admin_token)).status_code == 404
    log = db.execute("SELECT recipient_id FROM m4.notification_log WHERE risk_assessment_id = 990001").fetchone()
    assert log["recipient_id"] is None                                  # Versandnachweis bleibt
    entry = last_audit(db, "delete")
    assert entry["entity"] == "recipient" and "geheim" not in str(entry["details"])
    db.execute("DELETE FROM m4.notification_log WHERE risk_assessment_id = 990001")
    assert raw is None or raw["id"]
