# Demo: Argos AI auf einem frischen Rechner

Etwa **eine Stunde vor** der Vorstellung starten. Voraussetzung: Docker Desktop, Internet, mindestens 16 GB RAM.

## 1. Vorbereiten

```powershell
git pull
copy .env.example .env
```
In der `.env` setzen:
- `JWT_SECRET`: Zufallswert (`python -c "import secrets; print(secrets.token_urlsafe(48))"`), sonst sind alle nach einem Neustart abgemeldet
- `ADMIN_PASSWORD`: mindestens 10 Zeichen (Login `admin`)
- optional `NVD_API_KEY` (kostenlos, kommt per Mail): NVD-Import in Minuten statt in etwa einer Stunde
- **Ohne GPU** `M2_BATCH_SIZE=5`, weil das Sprachmodell auf der CPU langsam ist. Mit GPU siehe README (Abschnitt GPU)

## 2. Starten

```powershell
docker compose up -d --build
```
Beim ersten Start laedt der Stack selbst nach: Sprachmodelle (ca. 6 GB, `ollama-pull`), Uebersetzungsmodelle,
alle Quellen, zuerst die CISA-KEV-CVEs und danach den kompletten NVD-Bestand (neueste zuerst).
Die Zeitplaene laufen ueber n8n, man muss nichts anstossen.

Harmlose Meldungen im Log von n8n:
- `Failed to start Python task runner`: unsere Workflows nutzen nur JavaScript.
- `WARNUNG: Import der Ollama-Zugangsdaten fehlgeschlagen` (nur beim allerersten Start): betrifft nur Ollama-Bausteine
  in der n8n-Oberflaeche, nicht die Zeitplaene. Beheben mit `docker compose restart n8n`.

Erste Anmeldung ohne `ADMIN_PASSWORD`: Startpasswort mit `docker compose logs m4 | Select-String Startpasswort`
(nur das Wort nach dem Doppelpunkt), danach verlangt die Oberflaeche einen eigenen Benutzernamen und ein Passwort.

## 3. Beispielunternehmen einspielen (einmal)

http://localhost:8080 → Anmelden (`admin`) → **Inventar** → CSV hochladen: `m3_risk/demo/beispielinventar.csv`
(2 Container-Hosts der fiktiven Muster GmbH: Kundenportal und interne Werkzeuge). Die Hosts selbst haben keine
bekannten Luecken, **Betroffene Systeme** ist danach also leer. Die Funde kommen erst live aus den Images (3a).

## 3a. Live: Container-Image hinzufuegen

**Inventar** → Tab **Container-Images** → **Automatisch scannen** → Image hinzufuegen:
- System: `Kundenportal (Container-Host)`
- Registry: leer lassen, Image: `ghcr.io/christophetd/log4shell-vulnerable-app:latest` (oeffentlich, kein Login)

Argos liest das Image direkt aus der Registry und erzeugt die SBOM mit Syft (wenige Sekunden, Status "gescannt",
rund 100 Pakete, davon etwa 50 abgleichbar). Danach oben **Jetzt ausfuehren**: M1 fragt OSV nach jedem Paket,
M3 gleicht ab. Nach einigen Minuten zeigt **Betroffene Systeme** Funde auf dem Kundenportal, u. a.
**Log4Shell** (CVE-2021-44228, log4j-core 2.14.1) und **Spring4Shell** (CVE-2022-22965, spring-beans 5.3.13),
jeweils mit Pfad Image -> Paket.

Optional ein zweites Image auf `Interne Werkzeuge (Container-Host)`, z. B. `python:3.8-slim`
(wenige, kleinere Funde in pip/setuptools).

## 4. Kurz pruefen

```powershell
docker compose ps
docker compose logs m1 | Select-String "KEV-CVEs vorab|neueste zuerst" | Select-Object -Last 2
```
In der Oberflaeche: Uebersicht zeigt kritische Funde, Meldungen haben Zusammenfassungen (M2 braucht Zeit:
20 Meldungen je 5 Minuten mit GPU).

## Vorschlag fuer den Ablauf

1. **Quellen**: 12 Quellen (Behoerden, Fachpresse, Mastodon), letzter Abruf je Quelle
2. **Meldungen**: Uebersetzung, Zusammenfassung, Trust-Score mit Begruendung
3. **Inventar**: Muster GmbH mit 2 Container-Hosts, noch keine Funde
4. **Inventar → Container-Images**: Image live hinzufuegen (Abschnitt 3a), "Jetzt ausfuehren"
5. **Betroffene Systeme**: Log4Shell im Kundenportal mit Pfad Image -> Paket, Massnahme, Frist,
   Empfehlung je Zielgruppe und Belegen
6. **Lagebericht**: Memo fuer Management und Geschaeftsfuehrung, drucken oder an die Empfaenger senden
7. **Benachrichtigungen**: Empfaenger anlegen (z. B. Discord-Webhook), "Jetzt senden", Versandprotokoll

## Hinweise

- Die kritischen Beispielfunde sind aeltere KEV-CVEs: deren Fristen liegen in der Vergangenheit ("ueberfaellig")
- Das CPE-Woerterbuch (Inventar, "Schreibweise nachschlagen") baut sich bei der ersten Suche im Hintergrund auf und ist
  erst nach dem NVD-Import vollstaendig
