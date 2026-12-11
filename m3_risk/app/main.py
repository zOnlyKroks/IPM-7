"""M3 Unternehmensabgleich, Lieferkette und Risiko: HTTP-Schnittstelle.

Aufrufer sind nur n8n (/run, /images/scan-due) und M4 (Import, Fehlalarme, Container-Images). Alle Endpunkte ausser /health
brauchen den Header X-API-Key. Details: m3_risk/README.md.
"""
from __future__ import annotations

import hashlib
import hmac
import logging
import os
import threading
from contextlib import contextmanager
from typing import Iterator, Literal

import psycopg
from fastapi import Depends, FastAPI, File, Header, HTTPException, Request, UploadFile
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from psycopg.errors import UniqueViolation
from psycopg.rows import dict_row

from . import config, images, pipeline, registry, secretbox
from .inventory import (CsvValidationError, activate_assets, apply_inventory, deactivate_assets, delete_assets,
                        naming_warnings, parse_csv)
from .sbom import SbomError, apply_sbom, default_image_ref, parse_cyclonedx
from .risk import load_policy

logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"))
log = logging.getLogger("m3")

app = FastAPI(title="M3 Unternehmensabgleich, Lieferkette und Risiko")

POLICY = load_policy(config.RISK_POLICY_PATH)     # ungueltige Regeln -> Start schlaegt sofort fehl
RUN_MUTEX = threading.Lock()

JSON_TYPES = {"application/json", "application/vnd.cyclonedx+json", "text/plain", "application/octet-stream"}
CSV_TYPES = {"text/csv", "application/csv", "application/vnd.ms-excel", "text/plain", "application/octet-stream"}


def authorize(x_api_key: str | None = Header(default=None)) -> None:
    expected = config.INTERNAL_API_KEY
    if not expected or not x_api_key or not hmac.compare_digest(x_api_key.encode(), expected.encode()):
        raise HTTPException(status_code=401, detail="X-API-Key fehlt oder ist falsch")


@contextmanager
def exclusive_db() -> Iterator[psycopg.Connection]:
    """Verbindung mit exklusivem Zugriff fuer /run und Importe (Thread-Lock + PostgreSQL-Advisory-Lock)."""
    if not RUN_MUTEX.acquire(blocking=False):
        raise HTTPException(status_code=409, detail="M3 verarbeitet gerade, bitte spaeter erneut versuchen")
    try:
        with psycopg.connect(config.DATABASE_URL, row_factory=dict_row, autocommit=True) as conn:
            if not conn.execute("SELECT pg_try_advisory_lock(%s) AS ok", (config.ADVISORY_LOCK_ID,)).fetchone()["ok"]:
                raise HTTPException(status_code=409, detail="M3 verarbeitet gerade (Datenbank-Sperre), bitte spaeter erneut versuchen")
            try:
                yield conn
            finally:
                conn.execute("SELECT pg_advisory_unlock(%s)", (config.ADVISORY_LOCK_ID,))
    finally:
        RUN_MUTEX.release()


@app.exception_handler(Exception)
async def unexpected_error(request: Request, exc: Exception) -> JSONResponse:
    # Details nur ins Log, nie Inventardaten in die Antwort
    log.exception("M3: unerwarteter Fehler bei %s %s", request.method, request.url.path)
    return JSONResponse(status_code=500, content={"detail": "Interner Fehler in M3, Details im Log"})


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "module": "m3_risk", "policy_version": POLICY.version}


@app.post("/run", dependencies=[Depends(authorize)])
def run() -> dict:
    with exclusive_db() as conn:
        return pipeline.run(conn, POLICY)


@app.post("/import/assets", dependencies=[Depends(authorize)])
async def import_assets(file: UploadFile = File(...),
                        mode: Literal["merge", "deactivate", "delete"] = "deactivate"):
    name = (file.filename or "").lower()
    if not name.endswith(".csv") and (file.content_type or "").split(";")[0] not in CSV_TYPES:
        raise HTTPException(status_code=415, detail="CSV-Datei erwartet")
    data = await file.read(config.MAX_UPLOAD_BYTES + 1)
    if len(data) > config.MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail=f"Datei groesser als {config.MAX_UPLOAD_BYTES // (1024 * 1024)} MB")
    try:
        inventory = parse_csv(data)
    except CsvValidationError as exc:
        return JSONResponse(status_code=422, content={"detail": exc.message, "errors": exc.errors})
    with exclusive_db() as conn:
        with conn.transaction():
            result = apply_inventory(conn, inventory, mode)
            result["warnings"] = naming_warnings(conn, inventory)
            return result


class AssetIds(BaseModel):
    asset_ids: list[int] = Field(min_length=1, max_length=10000)


@app.post("/assets/activate", dependencies=[Depends(authorize)])
def activate(body: AssetIds) -> dict:
    """Deaktivierte Assets wieder aktivieren. Schon aktive oder unbekannte IDs werden uebergangen."""
    with exclusive_db() as conn:
        with conn.transaction():
            return activate_assets(conn, body.asset_ids)


@app.post("/assets/deactivate", dependencies=[Depends(authorize)])
def deactivate(body: AssetIds) -> dict:
    """Aktive Assets deaktivieren. Schon deaktivierte oder unbekannte IDs werden uebergangen."""
    with exclusive_db() as conn:
        with conn.transaction():
            return deactivate_assets(conn, body.asset_ids)


@app.post("/assets/delete", dependencies=[Depends(authorize)])
def delete(body: AssetIds) -> dict:
    """Deaktivierte Assets endgueltig loeschen. Aktive Assets werden nie geloescht (409)."""
    with exclusive_db() as conn:
        with conn.transaction():
            if conn.execute("SELECT 1 FROM m3.assets WHERE id = ANY(%s) AND is_active LIMIT 1",
                            (body.asset_ids,)).fetchone():
                raise HTTPException(status_code=409, detail="Nur deaktivierte Systeme koennen geloescht werden")
            return delete_assets(conn, body.asset_ids)


@app.post("/import/sbom", dependencies=[Depends(authorize)])
async def import_sbom(asset_key: str, image_ref: str | None = None, file: UploadFile = File(...)):
    name = (file.filename or "").lower()
    ctype = (file.content_type or "").split(";")[0]
    if not name.endswith(".json") and ctype not in JSON_TYPES:
        raise HTTPException(status_code=415, detail="CycloneDX-JSON erwartet")
    data = await file.read(config.MAX_SBOM_BYTES + 1)
    if len(data) > config.MAX_SBOM_BYTES:
        raise HTTPException(status_code=413, detail=f"Datei groesser als {config.MAX_SBOM_BYTES // (1024 * 1024)} MB")
    try:
        parsed = parse_cyclonedx(data)
    except SbomError as exc:
        return JSONResponse(status_code=422, content={"detail": str(exc)})
    ref = (image_ref or default_image_ref(parsed) or "").strip()
    if not ref:
        return JSONResponse(status_code=422, content={"detail": "image_ref fehlt und steht nicht in der SBOM"})
    with exclusive_db() as conn:
        with conn.transaction():
            asset = conn.execute("SELECT id, is_active FROM m3.assets WHERE asset_key = %s", (asset_key,)).fetchone()
            if asset is None:
                raise HTTPException(status_code=404, detail=f"Asset '{asset_key}' existiert nicht")
            if not asset["is_active"]:
                raise HTTPException(status_code=409, detail=f"Asset '{asset_key}' ist deaktiviert")
            return apply_sbom(conn, asset["id"], ref, parsed, hashlib.sha256(data).hexdigest())


class SuppressionIn(BaseModel):
    component_id: int
    match_key: str = Field(min_length=1, max_length=200)
    reason: str = Field(min_length=1, max_length=1000)
    created_by: str = Field(min_length=1, max_length=200)


@app.get("/suppressions", dependencies=[Depends(authorize)])
def list_suppressions() -> list[dict]:
    with psycopg.connect(config.DATABASE_URL, row_factory=dict_row) as conn:
        return conn.execute("""SELECT s.id, s.component_id, c.name AS component_name, a.asset_key, s.match_key,
                                      s.reason, s.created_by, s.created_at
                                 FROM m3.suppressions s
                                 JOIN m3.sbom_components c ON c.id = s.component_id
                                 JOIN m3.assets a ON a.id = c.asset_id
                                WHERE s.is_active ORDER BY s.id""").fetchall()


@app.post("/suppressions", dependencies=[Depends(authorize)])
def create_suppression(body: SuppressionIn) -> dict:
    """Markiert (Komponente, match_key) als Fehlalarm und schliesst offene Treffer sofort."""
    with exclusive_db() as conn:
        with conn.transaction():
            if conn.execute("SELECT 1 FROM m3.sbom_components WHERE id = %s", (body.component_id,)).fetchone() is None:
                raise HTTPException(status_code=404, detail=f"Komponente {body.component_id} existiert nicht")
            existing = conn.execute("SELECT id FROM m3.suppressions WHERE component_id = %s AND match_key = %s "
                                    "AND is_active", (body.component_id, body.match_key)).fetchone()
            if existing:
                sid, created = existing["id"], False
            else:
                sid = conn.execute("INSERT INTO m3.suppressions (component_id, match_key, reason, created_by) "
                                   "VALUES (%s,%s,%s,%s) RETURNING id",
                                   (body.component_id, body.match_key, body.reason, body.created_by)).fetchone()["id"]
                created = True
            closed = conn.execute("""UPDATE m3.matches SET status = 'resolved', resolved_at = now(),
                                            resolved_reason = 'suppressed'
                                      WHERE component_id = %s AND match_key = %s AND status = 'open'""",
                                  (body.component_id, body.match_key)).rowcount
            return {"suppression_id": sid, "created": created, "matches_resolved": closed}


@app.delete("/suppressions/{suppression_id}", dependencies=[Depends(authorize)])
def delete_suppression(suppression_id: int) -> dict:
    """Hebt die Markierung auf (nur deaktiviert). Der naechste /run gleicht wieder ab."""
    with exclusive_db() as conn:
        with conn.transaction():
            n = conn.execute("UPDATE m3.suppressions SET is_active = false WHERE id = %s AND is_active",
                             (suppression_id,)).rowcount
            if n == 0:
                raise HTTPException(status_code=404, detail=f"Aktive Markierung {suppression_id} existiert nicht")
            return {"suppression_id": suppression_id, "lifted": True}


# ---------------------------------------------------------------- Beobachtete Container-Images

SCANNER = images.Scanner(exclusive_db)


class ImageSourceIn(BaseModel):
    asset_key: str = Field(min_length=1, max_length=200)
    image: str = Field(min_length=1, max_length=500)
    registry: str | None = Field(default=None, max_length=255)
    registry_username: str | None = Field(default=None, max_length=255)
    registry_password: str | None = Field(default=None, max_length=4096)
    scan_interval_hours: int = Field(default=24, ge=1, le=720)
    created_by: str = Field(min_length=1, max_length=200)


class ImageSourcePatch(BaseModel):
    is_enabled: bool | None = None
    scan_interval_hours: int | None = Field(default=None, ge=1, le=720)
    registry_username: str | None = Field(default=None, max_length=255)
    registry_password: str | None = Field(default=None, max_length=4096)
    clear_credentials: bool = False


def _encrypt(password: str | None) -> str | None:
    if not password:
        return None
    try:
        return secretbox.encrypt(password)
    except secretbox.CredentialsError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


def _one_source(conn: psycopg.Connection, source_id: int) -> dict:
    rows = images.list_sources(conn, source_id)
    if not rows:
        raise HTTPException(status_code=404, detail=f"Image {source_id} existiert nicht")
    return rows[0]


@app.get("/images", dependencies=[Depends(authorize)])
def list_image_sources() -> dict:
    with psycopg.connect(config.DATABASE_URL, row_factory=dict_row) as conn:
        return {"items": images.list_sources(conn), "credentials_supported": secretbox.available()}


@app.post("/images", status_code=201, dependencies=[Depends(authorize)])
def create_image_source(body: ImageSourceIn) -> dict:
    """Neues Image beobachten. Der erste Scan startet sofort im Hintergrund."""
    try:
        ref = str(registry.parse_image_ref(body.image, body.registry))
    except registry.ImageRefError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    username = (body.registry_username or "").strip() or None
    if body.registry_password and not username:
        raise HTTPException(status_code=422, detail="Passwort ohne Benutzername angegeben")
    encrypted = _encrypt(body.registry_password)
    with psycopg.connect(config.DATABASE_URL, row_factory=dict_row, autocommit=True) as conn:
        asset = conn.execute("SELECT id, is_active FROM m3.assets WHERE asset_key = %s", (body.asset_key,)).fetchone()
        if asset is None:
            raise HTTPException(status_code=404, detail=f"Asset '{body.asset_key}' existiert nicht")
        if not asset["is_active"]:
            raise HTTPException(status_code=409, detail=f"Asset '{body.asset_key}' ist deaktiviert")
        try:
            sid = conn.execute(
                """INSERT INTO m3.image_sources (asset_id, image_ref, registry_username, registry_password_enc,
                                                 scan_interval_hours, scan_requested, created_by)
                   VALUES (%s,%s,%s,%s,%s,true,%s) RETURNING id""",
                (asset["id"], ref, username, encrypted, body.scan_interval_hours, body.created_by)).fetchone()["id"]
        except UniqueViolation:
            raise HTTPException(status_code=409, detail=f"{ref} wird fuer '{body.asset_key}' schon beobachtet")
        created = _one_source(conn, sid)
    SCANNER.kick()
    return created


@app.patch("/images/{source_id}", dependencies=[Depends(authorize)])
def update_image_source(source_id: int, body: ImageSourcePatch) -> dict:
    """Pausieren, Intervall oder Zugangsdaten aendern. Ein leeres Passwort laesst das gespeicherte unveraendert."""
    with psycopg.connect(config.DATABASE_URL, row_factory=dict_row, autocommit=True) as conn:
        current = conn.execute("SELECT registry_username FROM m3.image_sources WHERE id = %s",
                               (source_id,)).fetchone()
        if current is None:
            raise HTTPException(status_code=404, detail=f"Image {source_id} existiert nicht")
        sets: dict[str, object] = {}
        if body.is_enabled is not None:
            sets["is_enabled"] = body.is_enabled
        if body.scan_interval_hours is not None:
            sets["scan_interval_hours"] = body.scan_interval_hours
        if body.clear_credentials:
            sets["registry_username"] = None
            sets["registry_password_enc"] = None
        else:
            username = (body.registry_username or "").strip() or None
            if username:
                sets["registry_username"] = username
            if body.registry_password:
                if not (username or current["registry_username"]):
                    raise HTTPException(status_code=422, detail="Passwort ohne Benutzername angegeben")
                sets["registry_password_enc"] = _encrypt(body.registry_password)
        if "registry_username" in sets or "registry_password_enc" in sets:
            sets["scan_requested"] = True          # neue Zugangsdaten gleich pruefen
        if sets:
            columns = ", ".join(f"{name} = %s" for name in sets)
            conn.execute(f"UPDATE m3.image_sources SET {columns} WHERE id = %s", (*sets.values(), source_id))
        updated = _one_source(conn, source_id)
    if sets.get("scan_requested") and updated["is_enabled"]:
        SCANNER.kick()
    return updated


@app.delete("/images/{source_id}", dependencies=[Depends(authorize)])
def delete_image_source(source_id: int) -> dict:
    """Beobachtung beenden. Die Pakete des Images werden deaktiviert, offene Treffer schliesst der naechste /run."""
    with exclusive_db() as conn:
        with conn.transaction():
            row = conn.execute("DELETE FROM m3.image_sources WHERE id = %s RETURNING asset_id, image_ref",
                               (source_id,)).fetchone()
            if row is None:
                raise HTTPException(status_code=404, detail=f"Image {source_id} existiert nicht")
            n = conn.execute("UPDATE m3.sbom_components SET is_active = false WHERE origin = 'sbom' "
                             "AND asset_id = %s AND image_ref = %s AND is_active",
                             (row["asset_id"], row["image_ref"])).rowcount
            return {"id": source_id, "deleted": True, "components_deactivated": n}


@app.post("/images/{source_id}/scan", status_code=202, dependencies=[Depends(authorize)])
def scan_image_source(source_id: int) -> dict:
    """Scannt das Image beim naechsten Durchgang neu, auch wenn sich der Digest nicht geaendert hat."""
    with psycopg.connect(config.DATABASE_URL, row_factory=dict_row, autocommit=True) as conn:
        row = conn.execute("UPDATE m3.image_sources SET scan_requested = true WHERE id = %s RETURNING is_enabled",
                           (source_id,)).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail=f"Image {source_id} existiert nicht")
        if not row["is_enabled"]:
            raise HTTPException(status_code=409, detail="Das Image ist pausiert")
    return {"id": source_id, "queued": True, "started": SCANNER.kick()}


@app.post("/images/scan-due", status_code=202, dependencies=[Depends(authorize)])
def scan_due_images() -> dict:
    """Von n8n im Takt aufgerufen. Antwortet sofort, gescannt wird im Hintergrund."""
    return {"started": SCANNER.kick()}
