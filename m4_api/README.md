# M4 Zentrale API und Benachrichtigung

REST-API fuer die Weboberflaeche, Konfiguration, Benachrichtigungen, Berichte.

> **Stand:** Anmeldung (JWT), Rollen, Benutzerverwaltung, Audit-Log, Quellenverwaltung, Meldungen (Liste, Detail),
> betroffene Systeme, Inventaruebersicht, Bearbeitungsstatus und Startseite sind umgesetzt, dazu die Weboberflaeche (`web/`).
> Inventar- und SBOM-Upload, Fehlalarme (beides an M3 weitergereicht), Empfaenger, Gruppen und Regeln sowie der
> manuelle Lauf (Webhook an n8n) sind ebenfalls fertig, ebenso der Versand (`/notify`, E-Mail, Telegram, Webhook),
> der Lagebericht fuer das Management und die CPE-Suche fuer das Inventar.

## Endpunkte

Routen fuer die Oberflaeche liegen unter `/api` (nginx reicht `/api/` unveraendert an M4 durch) und brauchen
den Header `Authorization: Bearer <token>`. Interne Routen liegen ohne Praefix.

| Methode | Pfad | Rolle | Zweck |
|---|---|---|---|
| GET | `/health` | - | Lebenszeichen |
| POST | `/api/auth/login` | - | `{"username", "password"}` -> `access_token`, `expires_at`, `user` |
| GET | `/api/auth/me` | viewer | Eigener Benutzer |
| POST | `/api/auth/logout` | viewer | Meldet ab, macht alle Tokens des Benutzers ungueltig |
| POST | `/api/auth/password` | viewer | `{"current_password", "new_password"}` -> neues Token, andere Sitzungen abgemeldet |
| POST | `/api/auth/setup` | viewer | Erste Anmeldung mit Startpasswort: `{"new_password", "username"}` (Name nur beim Start-Admin) |
| GET, POST | `/api/users` | admin | Benutzer auflisten, anlegen |
| PATCH | `/api/users/{id}` | admin | Rolle, `is_active`, Passwort zuruecksetzen |
| DELETE | `/api/users/{id}` | admin | Ohne Spuren endgueltig loeschen, sonst anonymisieren (`geloescht-<id>`, gesperrt, aus der Liste). Nicht sich selbst, nicht den letzten aktiven Admin |
| GET | `/api/sources?status=` | viewer | Quellen mit letztem Abruf (`last_fetch` aus `fetch_runs`) |
| GET | `/api/sources/{id}` | viewer | Eine Quelle |
| POST | `/api/sources` | admin | Quelle anlegen |
| PATCH | `/api/sources/{id}` | admin | Aendern, aktivieren, sperren (`status`). Kein Loeschen |
| GET | `/api/dashboard` | viewer | Kennzahlen fuer die Startseite und die wichtigsten offenen Treffer |
| GET | `/api/reports` | viewer | Alle Meldungen, ob sie uns betreffen oder nicht. Filter: `q` (Titel, Zusammenfassung, CVE), `category`, `trust_label`, `min_risk` (ab Stufe), `risk` (genau diese Stufen, mehrfach, `none` = ohne Treffer), `affected`, `analyzed`, `status`, `source_id`, `created_from`/`created_to` (Tag, an dem Argos die Meldung erfasst hat: `raw_items.fetched_at`, UTC, `created_to` einschliesslich); `sort` = `newest`, `risk`, `risk_asc`, `trust`, `fetched` (zuletzt erfasst); `limit` (bis 500), `offset` |
| GET | `/api/reports/progress` | viewer | Stand der Pipeline, jede Meldung genau einmal: `analyzed`, `waiting_analysis`, `analysis_failed`, `translation_pending`, `translation_failed` (Summe = `total`) |
| GET | `/api/reports/{id}` | viewer | Meldung mit `dates` (erstmals bekannt), Zusammenfassung, Trust-Begruendung, Entitaeten, Cluster, Widerspruechen, CVE-Fakten, Treffern (inkl. Empfehlung und Belegen) und Status |
| PUT | `/api/reports/{id}/status` | analyst | Bearbeitungsstatus `{"status", "note"}` |
| GET | `/api/findings` | viewer | Offene Treffer (`m3.findings_current`). Filter: `q`, `min_risk`, `risk` (genau, mehrfach), `asset_id`, `origin` (`report`/`inventory`), `status` (auch `todo`), `overdue`; `sort` = `risk`, `risk_asc`, `deadline`, `newest`; `limit` bis 500 |
| GET | `/api/findings/{match_id}` | viewer | Ein Treffer, auch erledigte (`m3.findings_history`) |
| PUT | `/api/findings/{match_id}/status` | analyst | Status eines Inventarfunds. Treffer zu einer Meldung: 409, Status ueber die Meldung setzen |
| GET | `/api/assets` | viewer | Inventar (`m3.assets_overview`) |
| POST | `/api/inventory/assets?mode=` | admin | Inventar-CSV (Datei), wird an M3 `/import/assets` weitergereicht. `mode` für Systeme, die in der Datei fehlen: `deactivate` (Standard), `delete`, `merge` (bleiben). 422 mit `{"message", "errors": [{row, field, message}]}` |
| POST | `/api/inventory/assets/activate`, `/deactivate`, `/delete` | admin | `{"asset_ids": [..]}`: Systeme aktivieren, deaktivieren bzw. deaktivierte endgültig löschen (409, wenn eines aktiv ist) |
| POST | `/api/inventory/sbom?asset_key=&image_ref=` | admin | CycloneDX-JSON an M3 `/import/sbom` |
| GET | `/api/suppressions` | analyst | Als Fehlalarm markierte Treffer (von M3) |
| POST | `/api/suppressions` | analyst | `{"match_id", "reason"}`: Treffer als Fehlalarm markieren, M3 schliesst ihn sofort |
| DELETE | `/api/suppressions/{id}` | analyst | Markierung aufheben, der naechste Lauf gleicht wieder ab |
| POST | `/api/run-now` | analyst | Startet sofort einen Lauf in n8n (Webhook `run-now`, siehe unten). Antwort 202 |
| GET, POST | `/api/recipients` | admin | Empfaenger mit eigener Regel: `name`, `audience`, `channel` (`email`, `telegram`, `webhook`), `address`, `webhook_format`, `min_risk_level`, `timing`, `notify_resolved`, Zustaendigkeit `scope_asset_keys`, `scope_asset_types`, `scope_owner_teams` (alle leer = alle Systeme). Webhook-URL nur maskiert in Antworten |
| PATCH | `/api/recipients/{id}` | admin | Aendern; Kanalwechsel nur mit neuer `address`; `is_active` zum voruebergehenden Abschalten |
| DELETE | `/api/recipients/{id}` | admin | Endgueltig loeschen; Versandnachweise bleiben (`notification_log.recipient_id` wird NULL) |
| GET | `/api/findings/{match_id}/recipients` | admin | Wer bei diesem Treffer benachrichtigt wuerde (aktiv, Stufe erreicht, System in der Zustaendigkeit) |
| POST | `/api/recipients/{id}/test` | admin | Testnachricht senden. 502 mit verstaendlicher Meldung (ohne URL oder Token), wenn der Versand scheitert |
| GET, POST | `/api/status-rules` | admin | Automatische Regeln: `applies_to` (`reports` = Meldungen, Standard; `inventory` = Inventarfunde ohne Meldung; `all`), Bedingungen `min_age_amount` + `min_age_unit` (`days`, `weeks`, `months`, `years`) + `age_basis` (`first_known`, `report`), `max_trust`, `trust_labels`, `categories`, `affected`; `from_status` (`new`/`open`), `target_status`, `schedule` |
| PATCH, DELETE | `/api/status-rules/{id}` | admin | Aendern (null leert eine Bedingung, mindestens eine bleibt) oder loeschen |
| POST | `/api/status-rules/preview` | admin | Welche Meldungen eine (ungespeicherte) Regel jetzt aendern wuerde: `count`, `sample` |
| POST | `/api/status-rules/run` | admin | Alle aktiven Regeln sofort anwenden |
| POST | `/notify` | intern | Fuer n8n (`X-API-Key`, alle 5 Minuten, `n8n/workflows/m4_notify.json`): Treffer vormerken, faellige Nachrichten senden. 409, wenn ein Versand laeuft |
| POST | `/api/notify/run` | admin | Wie `/notify`, sofort ("Jetzt senden"). Sammelnachrichten gehen trotzdem erst zu ihrem Termin |
| GET | `/api/notification-log?status=&recipient_id=` | admin | Versandprotokoll mit `counts` je Status. Fehlertexte ohne URL oder Token |
| GET | `/api/management-report?days=7` | viewer | Lagebericht: Kennzahlen des Zeitraums (1-365 Tage), wichtigste Risiken, `assessment`, `memo_markdown` |
| POST | `/api/management-report/send?days=7` | admin | Memo an alle aktiven Empfaenger der Zielgruppen Management und Geschaeftsfuehrung. 409 ohne Empfaenger |
| GET | `/api/cpe/suggest?q=` | viewer | Hersteller/Produkt in NVD-Schreibweise mit `cve_count` und `cpe23`-Vorlage. `ready = false`, solange das Woerterbuch aufgebaut wird |
| POST | `/status-rules/run` | intern | Fuer n8n (`X-API-Key`, alle 15 Minuten, `n8n/workflows/m4_status_rules.json`): nur Regeln, deren Zeitplan faellig ist |

Rollen sind gestuft: `viewer` < `analyst` < `admin`. Eine Route fuer `analyst` erlaubt also auch Admins.

**Bearbeitungsstatus bei Treffern:** In den Antworten von `/api/findings` heisst er `work_status` (und `work_note`),
weil `status` schon der Zustand des Treffers in M3 ist (`open`/`resolved`). Treffer zu einer Meldung teilen sich
den Status der Meldung, Inventarfunde ohne Meldung haben einen eigenen.

**Anmeldung**
- Passwoerter mit argon2, mindestens 10 Zeichen.
- Nach `M4_LOGIN_MAX_FAILURES` (Standard 5) Fehlversuchen ist das Konto `M4_LOGIN_LOCK_MINUTES` (15) gesperrt.
  Unbekannter Benutzer, falsches Passwort, Sperre und deaktiviertes Konto geben dieselbe Antwort.
- Tokens gelten `M4_JWT_TTL_MINUTES` (480). Abmelden, Passwort-, Rollenwechsel oder Deaktivierung erhoehen
  `users.token_version`, alte Tokens sind danach sofort ungueltig.
- Erster Admin aus `ADMIN_USERNAME` und `ADMIN_PASSWORD` (`.env`), nur solange es keinen aktiven Admin gibt.
  Ohne `ADMIN_PASSWORD` steht ein einmaliges Zufallspasswort im Log: `docker compose logs m4 | grep Startpasswort`.
- Der letzte aktive Admin kann nicht herabgestuft oder deaktiviert werden (409).
- **Schema-Aenderungen in bestehenden Datenbanken** nimmt M4 beim Start selbst vor (`SCHEMA_UPGRADES` in `app/main.py`,
  nur im Schema `m4`): Spalten fuer Startpasswoerter, die Umstellung von `notification_rules` auf Regeln je Empfaenger,
  die Audit-Aktionen `notify`/`send_report`, `cpe_products` und `jobs`.
  Alte Regeln werden dabei in die Empfaenger uebernommen, danach wird die Tabelle entfernt.
- **Startpasswoerter:** Wurde der Start-Admin mit Zufallspasswort angelegt, muss er bei der ersten Anmeldung einen eigenen
  Benutzernamen und ein eigenes Passwort waehlen (`users.must_change_username`, `must_change_password`). Vom Admin angelegte
  oder zurueckgesetzte Passwoerter sind ebenfalls Startpasswoerter. Bis zur Aenderung antworten alle Routen ausser
  `/api/auth/*` mit 403.

**Geheimnisse beim Start**

| Wert | fehlt oder Platzhalter aus dem Repo | gesetzt, aber zu kurz |
|---|---|---|
| `JWT_SECRET` (mind. 32 Byte) | Zufallsschluessel fuer diesen Start, Warnung im Log. Anmeldungen gelten nur bis zum Neustart | M4 startet nicht |
| `ADMIN_PASSWORD` (mind. 10 Zeichen) | Einmaliges Zufallspasswort im Log | M4 startet nicht |

Oeffentlich bekannte Werte (z. B. die alten Platzhalter aus `.env.example`) stehen in `app/config.py` und gelten als nicht gesetzt,
damit sich niemand mit ihnen ein Admin-Token bauen kann.
**Audit-Log:** Anmeldungen (auch fehlgeschlagene), Abmeldungen, Passwortwechsel und jede Aenderung an Benutzern
und Quellen. Bei Aenderungen stehen nur die geaenderten Felder mit altem und neuem Wert drin, nie Passwoerter.

**Verbindungen zu anderen Diensten** (nur im internen Docker-Netz):

| Variable | Standard | Zweck |
|---|---|---|
| `M3_URL` | `http://m3:8000` | Import und Fehlalarme, mit Header `X-API-Key: INTERNAL_API_KEY` |
| `N8N_RUN_NOW_URL` | `http://n8n:5678/webhook/run-now` | Manueller Lauf, mit Header `X-Webhook-Secret: WEBHOOK_SECRET` |

Der Workflow `n8n/workflows/m4_run_now.json` prueft das Secret (sonst 401), antwortet sofort mit 202 und ruft dann
M1 `/fetch/due`, M1 `/translate`, M2 `/run` und M3 `/run` nacheinander auf. Ergebnis: n8n-Oberflaeche, Reiter "Executions".
Ins Audit-Log kommen bei Importen nur Dateiname, Groesse und Zaehler, bei Empfaengern nie die Webhook-URL.

**Versand** (`app/senders.py`, genutzt von der Testnachricht, `/notify` und dem Lagebericht):

| Kanal | Einrichtung in der `.env` | Format |
|---|---|---|
| E-Mail | `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `SMTP_FROM`, `SMTP_STARTTLS` | Text-Mail |
| Telegram | `TELEGRAM_BOT_TOKEN` (Bot bei @BotFather anlegen, Bot in den Chat holen) | Textnachricht |
| Webhook | nichts, die URL steht beim Empfaenger | Discord-Embed, Teams Adaptive Card, Slack, Mattermost oder allgemeines JSON |

Fehlermeldungen enthalten nie Webhook-URL oder Bot-Token. Testnachrichten enthalten keine Inventar- oder Meldungsdaten.

**Automatische Regeln:** Alle gesetzten Bedingungen muessen zutreffen. Mit `applies_to = inventory` oder `all` gelten sie
auch fuer Inventarfunde ohne Meldung (Status in `item_status.match_id`): das Alter zaehlt dort ab der Veroeffentlichung
der CVE oder der Aufnahme in CISA KEV (auch bei `age_basis = report`), sie gelten als „Bestaetigt“ (amtliche Quelle: `trust_labels` trifft zu, wenn `CONFIRMED` dabei ist;
`max_trust` trifft nie zu), `affected = false` trifft nie zu. Treffer zu einer Meldung folgen immer dem Status der Meldung. Standardmaessig nur fuer Meldungen mit Status
`new`, damit Handarbeit nie ueberschrieben wird. Jede geaenderte Meldung bekommt eine Notiz mit dem Regelnamen,
jeder Lauf einen Eintrag im Audit-Log (bis zu 100 IDs). Meldungen ohne Trust-Score treffen Bedingungen zur
Glaubwuerdigkeit nicht. Das Alter wird kalendergenau gerechnet (Monate, Jahre), nie ab dem Abruf; Meldungen ohne
bekanntes Datum trifft die Altersbedingung nicht. Bezugsdatum (`age_basis`):
- `report` (Standard): Veroeffentlichung der Meldung laut Quelle (`raw_items.published_at`).
- `first_known`: seit wann der Sachverhalt bekannt ist, frühestes Datum aus der Sicht `m4.report_dates`:
  Veroeffentlichung der Meldung, der CVE (NVD), Aufnahme in CISA KEV, fruehere Meldungen im selben M2-Cluster,
  Beginn des Ereignisses laut M2. Die Herkunft (`first_known_source`) steht in der Vorschau und in der Detailansicht.
  Hinweis: ist ein M2-Cluster zu grob (z. B. mehrere Patchdays in einem Cluster), wirkt eine Meldung aelter, als sie ist.
Zeitplan je Regel (`schedule`): `always` (bei jedem Lauf), `hourly`, `daily`, `weekly`, `monthly`.

**Quellen:** `config` darf keine Zugangsdaten enthalten (Schluessel wie `password`, `token`, `api_key` -> 422),
die gehoeren in die `.env`.

## Datenbank

Schema `m4` in [db/init/m4_initial.sql](../db/init/m4_initial.sql). M4 schreibt nur dort und in `public.sources`.
M3 wird ausschliesslich ueber die Views `m3.findings_current`, `m3.findings_history` und `m3.assets_overview` gelesen.

| Tabelle | Zweck |
|---|---|
| `users` | Anmeldung, Rollen `admin`, `analyst`, `viewer` |
| `recipient_groups` | Die drei festen Zielgruppen der Empfehlungstexte (`it_security`, `management`, `executive`) |
| `recipients` | Empfaenger = ein Kanal mit eigener Regel: ab welcher Risikostufe, sofort/taeglich/woechentlich, Entwarnung, Zustaendigkeit (Systeme, Systemarten, Teams) |
| `status_rules` | Automatische Regeln fuer den Bearbeitungsstatus von Meldungen |
| `report_dates` (Sicht) | Seit wann der Sachverhalt einer Meldung bekannt ist (fruehestes Datum aus Meldung, CVE, KEV, Cluster, Ereignis) |
| `notification_log` | Versandprotokoll und Warteschlange fuer `/notify` |
| `item_status` | Bearbeitungsstatus je Meldung bzw. Inventarfund (im Arbeitspaket `alert_status`) |
| `audit_log` | Aenderungsprotokoll, nur anhaengen |
| `cpe_products` (mat. Sicht) | Hersteller/Produkte aus NVD-CPEs fuer die Inventar-Suche |
| `jobs` | Letzter Lauf von Hintergrundaufgaben (Neuaufbau von `cpe_products`) |

**Genau einmal benachrichtigen:** M3 legt bei jeder Aenderung der Eingangswerte (z. B. neuer EPSS-Wert)
eine neue `risk_assessment_id` an. Gemeldet wird deshalb je Treffer (`match_id`), Empfaenger und Kanal nur
beim ersten Mal und wenn die Risikostufe hoeher ist als die zuletzt gemeldete.

**Rauchtest** (Testdaten werden zurueckgerollt):
```sh
docker compose down -v
docker compose up -d postgres
docker compose exec -T postgres psql -U argos -d argos -v ON_ERROR_STOP=1 < m4_api/tests/m4_schema_smoke.sql
```
Erwartet: `NOTICE:  M4 smoke test OK`.

### Inventarfunde ohne Meldung

M3 liefert auch Funde ohne Meldung (`raw_item_id IS NULL`). `notification_log.raw_item_id` darf deshalb leer sein,
`item_status` haengt dann an `match_id` statt an der Meldung.

**Regel fuer `/notify`:** Gemeldet wird nur, wenn `findings_current.immediate_notify` wahr ist.
Das ist bei Meldungstreffern immer so, bei Inventarfunden nur ab `high` oder bei KEV. Der volle NVD-Bestand kann
in einem Lauf viele alte CVEs liefern; die uebrigen erscheinen nur in Uebersicht und Lagebericht.

### Versand (`/notify`, `app/notify.py`)

Ein Lauf (n8n alle 5 Minuten oder "Jetzt senden") hat drei Schritte:
1. **Vormerken** je aktivem Empfaenger: offene Treffer ab `min_risk_level` auf Systemen in seiner Zustaendigkeit (`scope_*`, leer = alle) mit `immediate_notify`, deren Bearbeitungsstatus
   nicht `done`/`irrelevant` ist und die fuer Empfaenger und Kanal noch nie oder nur mit niedrigerer Stufe gemeldet wurden.
   Mit `notify_resolved` zusaetzlich Entwarnungen fuer gemeldete Treffer, die M3 in den letzten
   `M4_NOTIFY_RESOLVED_MAX_AGE_DAYS` (7) Tagen geschlossen hat. Faellig: sofort, bei `daily` um `M4_DIGEST_HOUR` (7 Uhr),
   bei `weekly` zusaetzlich am `M4_DIGEST_WEEKDAY` (0 = Montag), Zeitzone `M4_NOTIFY_TIMEZONE` (Europe/Berlin).
2. **Aufraeumen** (`skipped` mit Grund): Treffer inzwischen erledigt, Empfaenger deaktiviert oder Kanal geaendert,
   durch neuere Bewertung ersetzt.
3. **Senden**: Sofort-Empfaenger bekommen je Treffer eine Nachricht mit dem Empfehlungstext ihrer Zielgruppe und
   "Risiko gestiegen" bei Eskalation; mehr als `M4_NOTIFY_BUNDLE_OVER` (3) auf einmal (z. B. nach dem ersten Inventar-Import)
   kommen gebuendelt. `daily`/`weekly` bekommen eine Sammelnachricht (`digest_id`). Fehlschlag: `failed`, Wiederholung nach
   5, 10, 20, ... Minuten bis `M4_NOTIFY_MAX_ATTEMPTS` (5). Links zeigen auf `M4_PUBLIC_URL` (http://localhost:8080).

### Lagebericht und CPE-Woerterbuch

Der Lagebericht ist regelbasiert (kein LLM): Gesamtlage (`angespannt`, `erhoeht`, `stabil`, `ruhig`), offene Treffer nach
Stufe, Fristen, im Zeitraum erledigte Treffer, neue Meldungen (nach `fetched_at`), wichtigste Risiken mit dem
Management-Text von M3 und Entscheidungsbedarf. Die Oberflaeche zeigt ihn unter "Lagebericht" (drucken, als Markdown).

`m4.cpe_products` ist eine materialisierte Sicht ueber `public.cve_affected` (nur NVD). Ist sie leer oder aelter als
`M4_CPE_REFRESH_HOURS` (6), baut M4 sie bei der naechsten Suche im Hintergrund neu auf (Zeitpunkt in `m4.jobs`).

### Bestehende Datenbank: m4_initial.sql nachladen

Die Dateien in `db/init/` laufen nur beim allerersten Start auf einem leeren Volume. Wurde die Datenbank vorher
angelegt, fehlt das Schema `m4`. M4 startet dann trotzdem, damit n8n und die anderen Module weiterlaufen:
`/health` meldet `"status": "degraded"`, alle `/api`-Routen antworten mit 503 und diesem Hinweis.

Nachladen, ohne andere Daten zu verlieren (im Hauptordner des Repositorys):
```sh
docker compose exec -T postgres psql -U argos -d argos -v ON_ERROR_STOP=1 < db/init/m4_initial.sql
```
PowerShell:
```powershell
Get-Content -Raw db\init\m4_initial.sql | docker compose exec -T postgres psql -U argos -d argos -v ON_ERROR_STOP=1
```
Ein Neustart von M4 ist nicht noetig, die naechste Anfrage prueft erneut und legt den Start-Admin an.
Voraussetzung sind die Tabellen von M1 und M2 (`m4.report_dates` liest Cluster und Ereignisse von M2). Die Datei laeuft in einer Transaktion: bricht sie ab (z. B. weil Teile des Schemas schon existieren), wird nichts geaendert.
Alternativ alles neu aufsetzen mit `docker compose down -v` (loescht **alle** Daten).

## Tests

Im Ordner `m4_api`, Python 3.12:
```sh
pip install -r requirements-dev.txt
python -m pytest                                   # Unit-Tests, ohne Datenbank
M4_TEST_DATABASE_URL=postgresql://argos:argos@localhost:5432/argos python -m pytest   # zusaetzlich mit DB
```
Ohne lokales Python 3.12 im Container:
```sh
# im Hauptordner des Repositorys (der Test fuer das Nachladen braucht db/init)
docker run --rm --network argos_default -v "$PWD:/repo" -w /repo/m4_api \
  -e M4_TEST_DATABASE_URL=postgresql://argos:argos@postgres:5432/argos \
  python:3.12-slim sh -c "pip install -q -r requirements-dev.txt && python -m pytest"
```
Der Durchlauf mit DB **leert `m4.users` und `m4.audit_log`** und legt kurz eine Wegwerf-Datenbank `m4_empty_*` an:
nur gegen die lokale Entwicklungsdatenbank laufen lassen.
