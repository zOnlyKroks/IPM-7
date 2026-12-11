# M3 Unternehmensabgleich, Lieferkette und Risiko

M3 beantwortet für jede Meldung die Frage: **Betrifft das unser Unternehmen?**
Welche Systeme sind betroffen, wie hoch ist das Risiko und bis wann muss gehandelt werden?

> **Stand:** Datenbankschema, Schnittstelle und Kernlogik sind umgesetzt:
> Inventar-Import (CSV), Abgleich über CVE und NVD-CPE (Wege 1 und 3), Risiko-Score, Belege, `/run`.
> Dazu: Inventarfunde ohne Meldung, SBOM-Import mit Abgleich über purl/OSV (Weg 2), Fehlalarme, Namenshinweise beim Import,
> Handlungsempfehlungen je Zielgruppe (feste Bausteine + Einschätzung vom lokalen LLM, mit Prüfregeln und Mustertext),
> Abgleich ohne CVE-Daten über Produktname (Weg 4) und Hersteller (Weg 5).
> Feedback zur Schnittstelle bitte direkt im PR, vor allem zu den Views für M4 (Abschnitt 5).

---

## 1. Aufgabe und Abgrenzung

| M3 macht | M3 macht nicht |
|---|---|
| Inventar der Beispielfirma verwalten (Assets, Software, SBOM) | Meldungen abrufen oder übersetzen (M1) |
| Meldungen mit dem Inventar abgleichen | Meldungen analysieren oder Glaubwürdigkeit bewerten (M2) |
| Nachrechenbaren Risiko-Score berechnen | Oberfläche, Benachrichtigungen, Benutzer (M4) |
| Maßnahme und Frist regelbasiert ableiten | Automatische Behebung oder Incident Response |
| Handlungsempfehlung je Zielgruppe (lokales LLM formuliert nur) | |
| Jede Aussage mit Quelle belegen | |

**Regeln**
- M3 schreibt nur in das Schema `m3`. Tabellen von M1 (`public`) und M2 (`m2`) werden nur gelesen.
- Einziger Fremdschlüssel nach außen: `public.raw_items(id)`. Kein Verweis auf `cve_affected.id`.
- Interne Inventardaten verlassen das System nie (siehe Abschnitt 10).

## 2. Eingaben

### Von M1 (`public`)
| Tabelle | Genutzte Felder | Zweck |
|---|---|---|
| `raw_items` | `id`, `url`, `title`/`title_de`, `cve_ids`, `published_at` | Meldung und die darin genannten CVEs |
| `cve_facts` | `cvss_score`, `cvss_version`, `kev_listed`, `kev_due_date`, `epss_score`, `updated_at` | Risikofaktoren |
| `cve_affected` | `data_source`, `cpe`, `vendor`, `product`, `ecosystem`, `package_name`, `version_exact`, `version_start/end_including/excluding` | **Hauptgrundlage für den Abgleich** |

Versionen sind Text. Der Versionsvergleich passiert in M3 (Python). Nicht auswertbare Versionen gelten als `unknown`, **nie** als „nicht betroffen“.
Mehrere Zeilen je CVE und Produkt sind Alternativen (z. B. je Versionszweig): eine betroffene Zeile reicht.
Hat eine Zeile sowohl `version_exact` als auch Grenzen und widersprechen sich beide, gilt `unknown` (manuell prüfen).

### Von M2 (`m2`)
| Tabelle | Genutzte Felder | Zweck |
|---|---|---|
| `summaries` | `raw_item_id`, `category` | Zeile vorhanden = M2 fertig = M3 ist dran; Kategorie steuert den Abgleich |
| `trust_scores` | `trust_score` (0-1), `trust_label` | Faktor im Risiko-Score |
| `entities` | `entity_type`, `normalized_name` | Ersatzweg ohne CVE und Herstellerabgleich (Abschnitt 4) |

### Wann ist eine Meldung offen?
Eine Meldung ist für M3 offen, wenn sie in `m2.summaries` steht **und** in `m3.processing`
noch keine Zeile hat **oder** sich ein Fingerabdruck geändert hat (Abschnitt 9).

## 3. Verarbeitung nach Kategorie (aus M2)

**Meldungen mit CVE werden immer über die CVE abgeglichen**, egal welche Kategorie M2 vergeben hat:
die CVE ist ein harter Fakt, die Kategorie eine KI-Einschätzung. Die Kategorie steuert nur Meldungen **ohne** CVE.

| Kategorie (Meldung ohne CVE) | Abgleich in M3 |
|---|---|
| `VULNERABILITY`, `ATTACK` | Über den Produktnamen (Weg 4) |
| `REGULATION`, `GEOPOLITICS` | Über den Hersteller (`vendor_exposure`, Weg 5), z. B. Einschränkungen für einen Anbieter. Keine Version, Risiko höchstens `medium`, immer manuell prüfen |
| `OUTAGE`, `OTHER` | `skipped` (im Prototyp nicht abgeglichen) |

Ob eine Regulierung für das Unternehmen als Ganzes gilt (Branche, Land, z. B. NIS2), gehört ins
Konzept, nicht in den Prototyp.

## 4. Abgleich (Wege nach Priorität)

| Weg | Grundlage | `match_method` | Sicherheit |
|---|---|---|---|
| 1 | CVE der Meldung -> `cve_affected` (NVD-CPE) -> Komponente mit gleichem Hersteller/Produkt -> Versionsvergleich | `cpe_version` | hoch |
| 2 | CVE -> `cve_affected` (OSV-Paket) -> SBOM-Komponente über purl -> Versionsvergleich | `purl_version` | hoch |
| 3 | Produkt passt, Version nicht auswertbar | `cpe_product_only` | mittel, `version_status = unknown` |
| 4 | Keine CVE **oder CVE ohne NVD/OSV-Daten**: Produktname aus M2-Entitäten | `name_only` | 0,6 mit passendem Hersteller, sonst 0,4; manuell prüfen |
| 5 | Regulierung/Geopolitik: Hersteller aus M2-Entitäten | `vendor_exposure` | 0,5; manuell prüfen |

- Treffer über eine Abhängigkeit (z. B. Bibliothek in einem Docker-Image) haben `is_direct = false`
  und einen `dependency_path` vom Image bis zur betroffenen Komponente.
- Kombinationen, die als Fehlalarm markiert sind (`m3.suppressions`), werden übersprungen.
- **Weg 2 (SBOM):** purl-Typ -> OSV-Ökosystem (`npm`, `pypi` -> `PyPI`, `golang` -> `Go`, `maven`, `cargo` -> `crates.io`,
  `gem` -> `RubyGems`, `nuget`, `composer` -> `Packagist`, ...). PyPI-Namen werden nach PEP 503 normalisiert.
  **Betriebssystempakete (deb, apk, rpm) werden gespeichert, aber nicht abgeglichen:** OSV führt sie unter dem Quellpaket
  (z. B. `openssl` statt `libssl3`) mit distributionseigenen Versionen, ein Abgleich wäre im Prototyp nicht verlässlich.
  Von Syft geratene CPEs werden nur gespeichert, nicht abgeglichen (zu viele Fehltreffer).
- **Weg 4 (Produktname):** gilt für Meldungen ohne CVE (`VULNERABILITY`, `ATTACK`) und als Ersatzweg für CVEs, zu denen
  `cve_affected` noch nichts enthält (bis M1 die NVD-Daten liefert; danach wird derselbe Treffer zu `cpe_version`).
  Nur exakte Namen nach derselben Normalisierung wie beim Import; zu allgemeine Namen (`server`, `firewall`, ...) zählen nicht.
  Nennt die Meldung einen Hersteller und die Komponente hat einen, müssen beide passen. Version immer `unknown`
  (M2 füllt `version_text` bisher nicht). Höchste Stufe `high`. Bei `ATTACK` ohne CVE zählt der Angriff als Ausnutzung
  (Wert = Trust-Score der Meldung).
- **Weg 5 (Hersteller):** **ein Treffer je Asset**, auch wenn mehrere Komponenten des Herstellers betroffen sind
  (wie eine Gruppe im Task-Manager). Die Komponenten stehen in den View-Spalten `grouped_components`
  (`[{"id", "name", "version"}]`, höchstens 50) und `grouped_component_count` (Gesamtzahl), damit die Oberfläche
  den Treffer als Gruppe zeigen und aufklappen kann. Eigene Wertung, höchstens `medium`, Maßnahme
  `review_vendor_dependency`.
- Ohne CVE ist `cve_id` leer und `match_key = raw:<raw_item_id>` (auch für Fehlalarme).

### Inventarfunde ohne Meldung
Jeder `/run` gleicht zusätzlich das Inventar direkt gegen `cve_affected` (NVD und OSV) ab, auch wenn keine Meldung die CVE nennt.
Diese Treffer haben `raw_item_id = NULL`, keinen Trust-Score (Faktor fehlt) und die Kategorie `VULNERABILITY`.
Es zählen nur sicher betroffene Versionen. Nennt eine Meldung dieselbe CVE, entsteht dafür ein eigener Treffer, und `findings_current` blendet den Inventarfund aus.
Die Antwort von `/run` enthält `inventory` = Anzahl offener Inventarfunde.

## 5. Ausgabe für M4 (Views, nur lesen)

M4 liest **nur diese Views** und keine internen Tabellen. Intern kann sich M3 ändern,
solange die Spalten der Views gleich bleiben.

### `m3.findings_current`
Offene, bewertete Treffer auf aktiven Assets und Komponenten. Grundlage für Übersicht,
Detailansicht und Benachrichtigung.

### `m3.findings_history`
Gleiche Spalten, aber inklusive erledigter Treffer (`status = resolved`). Für Verlauf und Entwarnungen.

| Spalte | Bedeutung |
|---|---|
| `match_id`, `risk_assessment_id` | IDs des Treffers und der aktuellen Bewertung |
| `status`, `resolved_at`, `resolved_reason` | `open`/`resolved`; Grund z. B. `version_not_affected`, `component_removed`, `asset_deactivated`, `advisory_changed`, `suppressed` |
| `raw_item_id`, `title`, `url`, `published_at` | Meldung |
| `cve_id` | CVE (leer bei Herstellerabgleich) |
| `category`, `trust_score`, `trust_label` | Kategorie und Glaubwürdigkeit aus M2 (Stand der Bewertung) |
| `asset_id`, `asset_key`, `asset_name`, `criticality`, `internet_exposed`, `asset_is_active` | Betroffenes System |
| `component_id`, `component_name`, `component_vendor`, `component_version`, `component_is_active` | Betroffene Software |
| `dependency_path_names` | Pfad als Namen, z. B. `{n8n, axios}` |
| `match_method`, `confidence`, `version_status`, `is_direct` | Wie sicher der Treffer ist |
| `risk_score` (0-100), `risk_level` | `critical`, `high`, `medium`, `low`, `info` |
| `action_code`, `deadline_at` | Maßnahme und Frist (regelbasiert) |
| `manual_checks` | JSON-Liste `[{"code", "text"}]`: was ein Mensch prüfen muss (leer = nichts), siehe Abschnitt 8b |
| `factor_breakdown` | Beitrag jedes Faktors zum Score (JSON), für die Begründung in der UI |
| `assessed_at` | Zeitpunkt der Bewertung |
| `immediate_notify` | `false` bei Inventarfunden unter `high` ohne KEV: nicht sofort benachrichtigen, nur Übersicht/Bericht |
| `grouped_components`, `grouped_component_count` | Nur bei `vendor_exposure` (ein Treffer je Asset): betroffene Komponenten `[{"id", "name", "version"}]` (höchstens 50) und ihre Gesamtzahl, zum Aufklappen. Sonst `NULL` |
| `recommendations` | JSON: `{"it_security": "...", "management": "...", "executive": "..."}` (Abschnitt 8b) |
| `evidence` | JSON-Liste der Belege: `claim_key`, `claim_text`, `source_kind`, `raw_item_id`, `source_url` |

**Benachrichtigung:** Ändern sich Eingangswerte (z. B. CVE neu in CISA KEV, neuer EPSS-Wert), legt M3 eine **neue**
Bewertung mit neuer `risk_assessment_id` an. M4 benachrichtigt je Treffer (`match_id`) beim ersten Mal und wieder,
wenn die Risikostufe steigt (siehe `m4_api/README.md`). Inventarfunde haben `raw_item_id = NULL`.

### `m3.assets_overview`
Für die Verwaltungsseite: Asset-Stammdaten, `active_component_count`, `open_finding_count`,
`highest_risk_level`, `top_level_components` (JSON).

## 6. Endpunkte

Alle Endpunkte außer `GET /health` brauchen den Header `X-API-Key` (Abschnitt 7).
Aufrufer sind nur n8n (`/run`, `/images/scan-due`) und M4 (Import, Fehlalarme, Container-Images). M3 ist von außen nicht erreichbar.

| Methode | Pfad | Aufrufer | Zweck |
|---|---|---|---|
| GET | `/health` | Docker | Lebenszeichen, ohne Key |
| POST | `/run` | n8n | Offene Meldungen abgleichen und bewerten |
| POST | `/import/assets?mode=...` | M4 | Inventar als CSV (`mode`: `deactivate` (Standard), `delete`, `merge`) |
| POST | `/assets/activate` | M4 | Deaktivierte Assets wieder aktivieren, Body `{"asset_ids": [1, 2]}` |
| POST | `/assets/deactivate` | M4 | Aktive Assets deaktivieren, gleicher Body |
| POST | `/assets/delete` | M4 | Deaktivierte Assets endgültig löschen, gleicher Body (409, wenn eines aktiv ist) |
| POST | `/import/sbom?asset_key=...` | M4 | CycloneDX-JSON (Syft) für ein Asset |
| POST | `/suppressions` | M4 | Treffer als Fehlalarm markieren |
| DELETE | `/suppressions/{id}` | M4 | Markierung aufheben (wird nur deaktiviert) |
| GET/POST | `/images` | M4 | Beobachtete Container-Images auflisten / anlegen (Abschnitt 6a) |
| PATCH/DELETE | `/images/{id}` | M4 | Pausieren, Intervall, Zugangsdaten / Beobachtung beenden |
| POST | `/images/{id}/scan` | M4 | Sofort neu scannen (auch bei gleichem Digest) |
| POST | `/images/scan-due` | n8n | Fällige Images im Hintergrund scannen (alle 15 Minuten) |

### `POST /run`
Kein Body. Antwort: `{"processed": 12, "matched": 3, "no_match": 6, "skipped": 2, "failed": 1, "inventory": 4,
"llm_passed": 2, "llm_fallback": 1, "llm_unavailable": 0}` (`llm_*` siehe Abschnitt 8b).
Ein Fehler bei einer Meldung stoppt den Lauf nicht: sie wird `failed`, `attempts + 1`, und beim nächsten Lauf erneut versucht.

### `POST /import/assets` (CSV)
Datei als `multipart/form-data`, UTF-8, Komma als Trennzeichen, Kopfzeile Pflicht.
**Eine Zeile = eine Software auf einem Asset.** Ein Asset darf mehrere Zeilen haben.

| Spalte | Pflicht | Werte |
|---|---|---|
| `asset_key` | ja | eindeutiger Schlüssel, z. B. `fw-01` |
| `name` | ja | Anzeigename |
| `asset_type` | ja | `server`, `firewall`, `vpn_gateway`, `client`, `mail_server`, `database`, `web_application`, `container_host`, `network_device`, `other` |
| `criticality` | ja | 1-5 (5 = geschäftskritisch) |
| `internet_exposed` | ja | `true` / `false` |
| `environment` | nein | `production` (Standard), `staging`, `test` |
| `owner_team` | nein | zuständiges Team |
| `vendor` | nein | Hersteller, z. B. `Fortinet` |
| `product` | ja | Produkt, z. B. `FortiOS`. Darf leer sein, wenn `cpe23` gesetzt ist |
| `version` | nein | z. B. `7.2.4` |
| `component_type` | nein | `application` (Standard), `operating_system`, `firmware`, `library`, `container_image`, `ai_model`, `cloud_service`, `other` |
| `vendor_country` | nein | ISO-Ländercode, z. B. `US`, `DE` (für den Herstellerabgleich) |
| `cpe23` | nein | z. B. `cpe:2.3:o:fortinet:fortios:7.2.4:*:*:*:*:*:*:*`; wenn gesetzt, gelten Hersteller und Produkt aus der CPE |

Hersteller und Produkt werden wie in NVD-CPEs geschrieben (klein, Unterstrich statt Leerzeichen, ohne Rechtsform;
bekannte Abweichungen wie „Apache Software Foundation“ -> `apache` stehen in `app/normalize.py`).
**Am genauesten ist `cpe23`.** Ist sie gesetzt und `product` oder `vendor` leer, kommen Anzeigename und Hersteller aus der CPE. Ohne Produktspalte und ohne gültige CPE ist die Zeile ungültig (422). Die Datei darf auch Semikolon als Trennzeichen haben (deutsches Excel).

Regeln:
1. Zeilen mit gleichem `asset_key` müssen dieselben Asset-Angaben haben (Name, Typ, Kritikalität, ...).
2. Je Asset jedes Produkt nur einmal (eine Version je Produkt).
3. **Fehlendes** (aktive Assets und Software, die nicht in der Datei stehen) je nach `mode`:
   `deactivate` (Standard) deaktiviert beides; `delete` löscht fehlende Assets endgültig samt Software, Treffern,
   Fehlalarm-Markierungen und beobachteten Images (Software auf verbliebenen Assets wird nur deaktiviert);
   `merge` lässt beides unverändert. Früher deaktivierte Assets werden in keinem Modus gelöscht.
   Eine geänderte Version wird an derselben Komponente aktualisiert, dadurch werden bestehende Treffer neu geprüft.
4. Alles oder nichts: bei einem Fehler wird nichts gespeichert, die Antwort listet alle fehlerhaften Zeilen.

Antwort: `{"assets_created", "assets_updated", "assets_deactivated", "components_created", "components_updated", "components_deactivated", "warnings"}`.

`warnings` sind **Hinweise, keine Fehler**: Hersteller/Produkt ohne `cpe23`, die in den NVD-Daten nie vorkommen
(z. B. „FortiGate“ statt `fortios`). Der Import wird trotzdem gespeichert; der Abgleich würde für diese Zeilen aber nichts finden.

### `POST /import/sbom?asset_key=...&image_ref=...`
CycloneDX-JSON von Syft (`syft <image> -o cyclonedx-json`), bis 20 MB. `image_ref` ist optional (sonst Name/Tag aus der SBOM).
- Nur Pakete, keine Einzeldateien (`type = file` wird übersprungen); doppelte Einträge werden zusammengefasst.
- Eltern-Komponente jedes Pakets ist das Image (`container_image`), Pfad also Image -> Paket.
- **Schnappschuss je Asset und Image:** fehlende Pakete werden deaktiviert; neue Paketversion = neue Komponente
  (offene Treffer der alten Version werden beim nächsten `/run` mit `component_removed` geschlossen).
- Dieselbe Datei (gleicher SHA-256) wird nicht erneut verarbeitet (`"unchanged": true`).

Antwort: `{"image_ref", "unchanged", "packages", "packages_matchable", "os_packages_not_matched", "files_skipped", "components_created", "components_updated", "components_deactivated"}`.
Fehler: 404 (Asset unbekannt), 409 (Asset deaktiviert), 413, 415, 422 (keine CycloneDX-Datei, keine Pakete).

### `POST /suppressions`
Body: `{"component_id": 17, "match_key": "CVE-2024-21762", "reason": "Funktion nicht aktiv", "created_by": "analyst@..."}`.
`match_key` steht in jedem Treffer (`cve_id` oder `raw:<raw_item_id>`). Alle offenen Treffer dieser Kombination werden
**sofort** mit `resolved_reason = suppressed` geschlossen und beim erneuten Abgleich übersprungen.
Antwort: `{"suppression_id", "created", "matches_resolved"}` (erneutes Markieren: `created = false`).

`GET /suppressions` listet aktive Markierungen. `DELETE /suppressions/{id}` hebt eine Markierung auf (nur deaktiviert);
der nächste `/run` gleicht wieder ab und öffnet den Treffer mit einer neuen Bewertung.

### 6a. Beobachtete Container-Images (`/images`)
Statt eine SBOM selbst zu erzeugen und hochzuladen, nennt man Image und Registry (Seite „Container-Images“ in der
Oberfläche). M3 erzeugt die SBOM dann selbst mit Syft, das direkt aus der Registry liest (kein Docker-Daemon, kein Docker-Socket).

Body von `POST /images`: `{"asset_key": "host-01", "image": "team/app:1.4", "registry": "ghcr.io", "registry_username": "...",
"registry_password": "...", "scan_interval_hours": 24, "created_by": "admin"}`. `registry` darf fehlen (Docker Hub) oder im
Image stehen (`ghcr.io/team/app:1.4`). Gespeichert wird die vollständige Form (`docker.io/library/nginx:1.27`); sie ist auch
`image_ref` der Pakete. Fehler: 404 (Asset unbekannt), 409 (Asset deaktiviert, Image schon beobachtet), 422 (Image ungültig,
Passwort ohne Benutzername, `M3_CREDENTIALS_KEY` fehlt).

Ablauf je fälligem Image (Intervall abgelaufen, neu angelegt oder „Jetzt scannen“):
1. Digest des Tags per `HEAD /v2/<repo>/manifests/<tag>` abfragen (Docker Hub, GHCR, GitLab, Harbor, ... mit Token- oder Basic-Anmeldung).
2. Gleicher Digest wie beim letzten erfolgreichen Scan: nichts zu tun (`status = unchanged`).
3. Sonst `syft scan registry:<image>@<digest> -o cyclonedx-json` und weiter wie bei `POST /import/sbom`
   (Schnappschuss je Asset und Image, Pakete aus der alten Version werden deaktiviert).

Syft läuft ohne Datenbank-Sperre; nur das Schreiben wartet bis zu `M3_IMAGE_APPLY_WAIT_SECONDS` auf `/run` oder einen Import.
Fehler (Registry nicht erreichbar, Anmeldung abgelehnt, Syft-Fehler) stehen in `status = error` und `last_error`;
der nächste Versuch kommt nach dem Intervall oder mit „Jetzt scannen“. `DELETE` beendet die Beobachtung und deaktiviert die Pakete.

**Zugangsdaten:** Das Passwort (besser: ein Token nur mit Leserecht) wird mit `M3_CREDENTIALS_KEY` verschlüsselt
gespeichert, nie zurückgegeben und nie ins Log oder Audit-Log geschrieben. Syft bekommt es nur als Umgebungsvariable des
einzelnen Aufrufs. Ohne `M3_CREDENTIALS_KEY` lassen sich nur öffentliche Images beobachten.

| Variable | Standard | Zweck |
|---|---|---|
| `M3_CREDENTIALS_KEY` | leer | Schlüssel für Registry-Passwörter, mindestens 32 Zeichen |
| `M3_SYFT_TIMEOUT` | `900` | Sekunden je Syft-Lauf |
| `M3_REGISTRY_TIMEOUT` | `30` | Sekunden je Anfrage an die Registry |
| `M3_IMAGE_APPLY_WAIT_SECONDS` | `300` | Wartezeit auf einen laufenden `/run`, danach neuer Versuch beim nächsten Takt |
| `M3_SYFT_BIN` | `syft` | Pfad zu Syft (im Docker-Image enthalten) |

Nicht unterstützt: Registries nur über HTTP oder mit selbst signiertem Zertifikat.

## 7. Authentifizierung und Fehler

- Header `X-API-Key` muss `INTERNAL_API_KEY` entsprechen (wie bei M2). Ohne `.env` gilt derselbe
  Entwicklungs-Standard wie bei M2 und n8n (`dev-internal-key`); wird der Key ausdrücklich leer gesetzt,
  wird **jede** Anfrage abgelehnt. Vergleich mit `hmac.compare_digest`.
- Fehler immer als JSON `{"detail": "..."}` (FastAPI-Standard, wie bei M2).

| Code | Wann |
|---|---|
| 200 | Erfolg |
| 401 | `X-API-Key` fehlt oder ist falsch |
| 404 | `asset_key` (SBOM) oder `component_id` (Fehlalarm) existiert nicht |
| 409 | Ein `/run`, Import oder eine Fehlalarm-Änderung läuft bereits, oder SBOM für ein deaktiviertes Asset (Thread-Lock und `pg_try_advisory_lock(42003003)`; M2 nutzt 42002002) |
| 413 | Datei zu groß (CSV 5 MB, SBOM 20 MB) |
| 415 | Falscher Dateityp (kein CSV bzw. kein CycloneDX-JSON) |
| 422 | Inhalt ungültig; Import zusätzlich mit `"errors": [{"row": 5, "field": "criticality", "message": "..."}]` |
| 500 | Unerwarteter Fehler: allgemeine Meldung, Details nur im Log, **keine Inventardaten in der Antwort** |

## 8. Risiko-Score

Regeln in `app/risk_policy.yaml` (versioniert, Version steht in jeder Bewertung). Jeder Faktor liefert 0-1:

| Faktor | Punkte | Wert |
|---|---|---|
| Schwere | 35 | CVSS / 10 |
| Ausnutzung | 25 | 1 bei CISA KEV, sonst EPSS |
| Kritikalität | 15 | (Kritikalität - 1) / 4 |
| Erreichbarkeit | 10 | 1, wenn aus dem Internet erreichbar |
| Glaubwürdigkeit | 10 | Trust-Score aus M2 |
| Treffersicherheit | 5 | `confidence` |

Stufen: ab 80 `critical`, ab 60 `high`, ab 40 `medium`, ab 20 `low`, sonst `info`.
Mindeststufe `high`, wenn die CVE in KEV steht, das System aus dem Internet erreichbar ist und die Version sicher betroffen ist.
Höchste Stufe je Weg (`caps`): `name_only` -> `high`, `vendor_exposure` -> `medium`; steht in `factor_breakdown.cap_applied`.
Herstellerbezug (Weg 5) hat eine eigene Wertung: Kritikalität 50, Erreichbarkeit 20, Glaubwürdigkeit 30 Punkte.
Frist je Stufe (24 h / 7 / 30 / 90 Tage), nie später als die KEV-Frist.
Fehlende Werte zählen 0 und stehen in `factor_breakdown.missing`, damit die Oberfläche einen unvollständigen Score kennzeichnen kann.

## 8b. Handlungsempfehlungen

Je Bewertung drei Texte (`it_security`, `management`, `executive`) in `m3.recommendations`, in der View als `recommendations`.
**Alles, was entscheidet, ist regelbasiert; das LLM formuliert nur die Einschätzung.**

| Teil | Herkunft |
|---|---|
| Überschrift | fest je Stufe (`Sofort handeln`, `Dringend patchen`, `Patch einplanen`, ...); bei KEV „Sofort patchen – Schwachstelle wird aktiv ausgenutzt“ |
| Maßnahmen | feste Sätze nach Regeln: Update auf die erste nicht betroffene Version, Image neu bauen (Abhängigkeit), Version prüfen, Internetzugang einschränken, Anzeichen einer Ausnutzung prüfen, ohne Fix: Herstellerhinweise/Workaround |
| Frist, Betroffen, CVSS/EPSS/KEV | aus der Bewertung |
| **Manuelle Prüfung nötig** | feste Sätze, auch als `manual_checks` in der View: Version nicht vergleichbar, Treffer nur über Namen, nur über Abhängigkeit betroffen, Meldung unbestätigt/widersprüchlich, kein CVSS |
| Einschätzung (1-3 Sätze) | lokales LLM (`LLM_MODEL`, Standard `qwen2.5:7b`), sonst Mustertext |

Ablauf: Jede neue Bewertung bekommt sofort Mustertexte (`validation_status = fallback_template`). Am Ende von `/run`
lässt M3 höchstens `M3_LLM_LIMIT` (10) sichtbare Treffer der Stufen `M3_LLM_LEVELS` (`critical,high,medium`) vom LLM
formulieren, höchste Punktzahl zuerst; Timeout `M3_LLM_TIMEOUT` (60 s). Ist Ollama nicht erreichbar, bleiben die
Mustertexte (`validation_errors = ["llm_unavailable"]`) und der nächste `/run` versucht es erneut.
Ausschalten: `M3_LLM_ENABLED=false`.

Das LLM bekommt nur ein festes Faktenpaket (`fact_package`, gespeichert) und **keinen Freitext aus Meldungen**
(Schutz vor Prompt-Injection). Die Antwort wird verworfen (Mustertext, Fehler in `validation_errors`), wenn sie
- kein JSON mit allen drei Texten ist oder zu lang ist,
- eine CVE, Zahl, Version oder ein Datum enthält, das nicht im Faktenpaket steht,
- einen Link enthält,
- aktive Ausnutzung behauptet, obwohl die CVE nicht in KEV steht, oder „kritisch“ schreibt, obwohl die Stufe niedriger ist.
Eine abgelehnte Antwort wird nicht erneut angefragt; eine neue Bewertung startet den Ablauf neu.

## 9. Neubewertung und Lebenszyklus

**Fingerabdrücke statt Zeitstempel.** Für jede Meldung speichert `m3.processing` zwei Hashes über die
tatsächlich genutzten Werte:

| Fingerabdruck | Enthält | Bei Änderung |
|---|---|---|
| `match_fingerprint` | CVEs der Meldung, Werte aus `cve_affected` (NVD und OSV), M2-Entitäten (`normalized_name`, `version_text`), Inventarstand ohne Kritikalität | neu abgleichen und bewerten |
| `risk_fingerprint` | CVSS, KEV, EPSS, Trust-Score und -Label, Kategorie, Kritikalität und Internet-Erreichbarkeit aller aktiven Assets, Policy-Version | nur offene Treffer neu bewerten |

So werden auch Änderungen erkannt, wenn sich nur Werte ändern (z. B. CVE neu in KEV, neuer Trust-Score),
und unnötige Neuberechnungen vermieden, wenn sich nur ein Zeitstempel ändert.
Vor dem Abgleich ist noch nicht bekannt, welches Asset getroffen wird. Deshalb enthält der Risiko-Fingerabdruck
Kritikalität und Internet-Erreichbarkeit **aller aktiven Assets**. Ändert sich nur dieser Fingerabdruck,
bleibt der bestehende Treffer stehen und wird neu bewertet. Ein neues Abgleichsverfahren (SBOM, Name, Hersteller)
muss `MATCH_LOGIC_VERSION` in `app/config.py` erhöhen: OSV-Zeilen und Entitäten stehen schon im Hash,
der neue Code allein stößt keine Neubewertung an.

**Treffer werden nie gelöscht.** Sie werden mit Grund geschlossen (`resolved_reason`). Jede neue Bewertung ist eine
neue Zeile in `risk_assessments`; genau eine ist `is_current`. Alle Eingangswerte werden als Schnappschuss
gespeichert, damit jeder Score später nachrechenbar ist.

Beispiel: Firewall wird von 7.2.4 auf 7.2.7 aktualisiert -> CSV neu importiert -> Version wird an der Komponente
geändert -> neuer Abgleich ergibt „nicht betroffen“ -> Treffer `resolved` mit `version_not_affected`
-> verschwindet aus `findings_current`, bleibt in `findings_history`.

## 10. Datenschutz

- Inventar, Software und SBOMs liegen nur in der lokalen Datenbank.
- M3 ruft **keine externen Dienste** auf. Alle externen Informationen kommen bereits aufbereitet von M1.
- Für Empfehlungstexte (Abschnitt 8b) wird nur das lokale Ollama genutzt, und das Modell erhält nur ein festes
  Faktenpaket. Maßnahme und Frist berechnet M3 regelbasiert, das LLM formuliert nur.
- Fehlermeldungen enthalten keine Inventardaten.

## 11. Datenmodell

```mermaid
flowchart LR
    RI[public.raw_items] --> M[m3.matches]
    A[m3.assets] --> C[m3.sbom_components]
    C -->|parent_component_id| C
    C --> M
    C --> S[m3.suppressions]
    A --> I[m3.image_sources]
    M --> R[m3.risk_assessments]
    R --> E[m3.recommendations]
    R --> V[m3.evidence]
    RI --> P[m3.processing]
    M2S[m2.summaries] -.->|offen + Kategorie| P
```

Wichtige Regeln stehen als Constraints direkt in der Datenbank, u. a.:
`vendor_exposure` höchstens `medium`; `resolved` nur mit Zeitpunkt und Grund; je Treffer genau eine aktuelle
Bewertung; `dependency_path` endet bei der betroffenen Komponente.

## 12. Tests

**Schema** (Constraints und Views, Testdaten werden zurückgerollt):
```sh
docker compose down -v
docker compose up -d postgres
docker compose exec -T postgres psql -U argos -d argos -v ON_ERROR_STOP=1 < m3_risk/tests/m3_schema_smoke.sql
```
PowerShell:
```powershell
Get-Content -Raw m3_risk\tests\m3_schema_smoke.sql | docker compose exec -T postgres psql -U argos -d argos -v ON_ERROR_STOP=1
```
Erwartet: `NOTICE:  M3 smoke test OK`.

**Logik** (im Ordner `m3_risk`, Python 3.12):
```sh
pip install -r requirements-dev.txt
python -m pytest tests                      # Unit-Tests, ohne Datenbank
M3_TEST_DATABASE_URL=postgresql://argos:argos@localhost:5432/argos python -m pytest tests   # zusätzlich Durchlauf mit DB
```
Der Durchlauf mit DB nutzt synthetische Daten (`CVE-2099-*`, `example.invalid`) und **leert alle Tabellen in `m3`**:
nur gegen die lokale Entwicklungsdatenbank laufen lassen. Geprüft werden u. a.: Import und Fehlerliste,
Treffer und Nicht-Treffer nach Version, Neubewertung bei KEV-Änderung (neue `risk_assessment_id`),
Update schließt Treffer (`version_not_affected`), Downgrade öffnet ihn wieder, deaktiviertes Asset, 401 und 409,
Inventarfunde ohne Meldung, Namenshinweise, Fehlalarm markieren und aufheben,
SBOM-Import (`tests/test_sbom_integration.py`): purl/OSV-Treffer mit Pfad, PyPI-Namen, deb nicht abgeglichen, neue SBOM-Version,
Container-Images (`tests/test_images.py`, Registry und Syft simuliert): Image-Namen, Digest mit Token-Anmeldung,
Verschlüsselung, Scan, unveränderter Digest, Fehler, Entfernen deaktiviert Pakete,
Abgleich ohne CVE-Daten (`tests/test_fallback.py`): Angriff ohne CVE über Produktname, CVE ohne NVD-Daten
(gekappt auf `high`, nach Nachladen `cpe_version`), Herstellerbezug ein Treffer je Asset, allgemeiner Name und
fremder Hersteller ohne Treffer, Fehlalarm ohne CVE,
Empfehlungen (`tests/test_recommend.py`, Ollama simuliert): feste Bausteine, manuelle Prüfung, jede Prüfregel,
kein Meldungstext im Faktenpaket, Ollama nicht erreichbar, abgelehnte Antwort -> Mustertext.

## 13. Offene Punkte

| An | Frage / Hinweis |
|---|---|
| M4 | Inventarfunde: geklärt in #8 (`immediate_notify`, `raw_item_id` in M4 nullable). `manual_checks` wird angezeigt. Neu: `grouped_components` beim Herstellerbezug aufklappbar anzeigen. |
| M1 | Erledigt: M1 fragt OSV zusätzlich je purl aus `m3.sbom_components` ab (nur lesend, Connector `osv`), der SBOM-Abgleich (Weg 2) findet damit auch Lücken ohne Meldung. |
| M2 | Hinweis: Ältere Meldungen bekommen kein neues Trust-Score, wenn spätere Quellen sie bestätigen. M3 würde eine Aktualisierung automatisch übernehmen. |
| M2 | Hinweis: `entities.version_text` wird bisher nicht befüllt, daher ist der Ersatzweg ohne CVE nur auf Produktebene möglich. |
| M1 | Ab wann gibt es echte Daten? Bis dahin testet M3 mit synthetischen Daten. |
| Alle | Regulierung/Geopolitik nur über den Hersteller und immer mit manueller Prüfung, okay? |
