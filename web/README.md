# web

Weboberflaeche (React + Vite) und Reverse-Proxy (nginx). Einziger Dienst, der nach aussen erreichbar ist.
`/api/` reicht nginx unveraendert an M4 weiter, alle anderen Pfade liefern die React-App aus.

## Aufbau

| Datei/Ordner | Inhalt |
|---|---|
| `src/api.js` | Alle Aufrufe an M4, haengt das Anmelde-Token an, meldet bei 401 ab |
| `src/auth.jsx` | Anmeldestatus und Rollenpruefung (`can("analyst")`) |
| `src/labels.js` | Deutsche Bezeichnungen fuer alle Codes aus M2, M3 und M4, Datumsformate |
| `src/components/` | Layout mit Navigation, Badges, Statuswechsel, Seitenwechsel |
| `src/pages/` | Eine Datei je Seite: Uebersicht, Meldungen, Meldungsdetail, Betroffene Systeme, Trefferdetail, Inventar, Quellen, Benutzer, Konto |
| `src/inventoryCsv.js` | Vorpruefung der Inventar-CSV im Browser (Pflichtspalten, Vorschau, welche Systeme neu sind oder deaktiviert werden) |
| `public/vorlagen/` | Downloads auf der Inventarseite: leere Vorlage und Beispielfirma (Kopie von `m3_risk/demo/beispielinventar.csv`, bei Aenderungen dort mitziehen) |
| `src/styles.css` | Ein Stylesheet, Farben nur ueber Variablen in `:root`, heller und dunkler Modus |
| `Dockerfile` | Stufe 1 baut mit Node, Stufe 2 liefert den Build mit nginx aus (kein Node im laufenden Container) |
| `nginx.conf` | Weiterleitung `/api/`, React-Routen, Caching, Sicherheits-Header |

Das Anmelde-Token liegt nur im `sessionStorage`: es gilt fuer den Tab und ist nach dem Schliessen weg.
Die Oberflaeche prueft Rollen nur, um Knoepfe auszublenden. Die eigentliche Pruefung macht immer M4.

## Starten

Mit dem ganzen Stack wie gewohnt: `docker compose up --build`, dann http://localhost:8080

## Entwickeln mit sofortiger Vorschau

Der Stack muss laufen (M4 ist dann unter http://localhost:8004 erreichbar). Im Ordner `web`:

```sh
npm install
npm run dev
```

Dann http://localhost:5173 oeffnen. Aenderungen am Code erscheinen sofort im Browser, `/api` geht direkt an M4.
Ohne lokales Node.js:

```sh
docker run --rm -it -v "$PWD:/app" -w /app -p 5173:5173 -e M4_URL=http://host.docker.internal:8004 \
  node:22-alpine sh -c "npm install && npm run dev -- --host"
```

Neue Abhaengigkeiten mit `npm install <paket>` hinzufuegen und `package-lock.json` mit committen.
