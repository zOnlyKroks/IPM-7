import { useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import { api } from '../api.js'
import { useAuth } from '../auth.jsx'
import { Card, Empty, ErrorBox, Loading, RiskBadge, useApi } from '../components/ui.jsx'
import { ASSET_TYPES, COLUMNS, checkInventory, parseCsv } from '../inventoryCsv.js'
import { formatDate } from '../labels.js'

// Zaehler aus den Antworten von M3 (Inventar- und SBOM-Import)
const RESULT_LABELS = {
  assets_created: 'Systeme neu', assets_updated: 'Systeme geändert', assets_deactivated: 'Systeme deaktiviert',
  components_created: 'Software neu', components_updated: 'Software geändert', components_deactivated: 'Software deaktiviert',
  packages: 'Pakete in der SBOM', packages_matchable: 'davon abgleichbar', os_packages_not_matched: 'Betriebssystempakete (nicht abgeglichen)',
}

function ImportResult({ result }) {
  if (!result) return null
  const counts = Object.entries(RESULT_LABELS).filter(([key]) => result[key] !== undefined)
  return (
    <div className="alert alert-ok">
      {result.unchanged ? 'Diese SBOM wurde schon importiert, es hat sich nichts geändert.' : 'Import abgeschlossen. Der nächste Lauf gleicht das Inventar mit allen Meldungen ab.'}
      <div className="result-grid">
        {counts.map(([key, text]) => <span key={key}><strong>{result[key]}</strong> {text}</span>)}
      </div>
      {result.warnings?.length > 0 && (
        <>
          <div className="small"><strong>Hinweise zur Schreibweise</strong> (Software wird sonst evtl. nicht erkannt):</div>
          <ul className="small">{result.warnings.map((w, i) => <li key={i}>{w.asset_key && `${w.asset_key}: `}{w.message}</li>)}</ul>
        </>
      )}
    </div>
  )
}

// Datei per Ziehen oder Klick waehlen
function FileDrop({ accept, file, onFile, label }) {
  const input = useRef(null)
  const [over, setOver] = useState(false)
  return (
    <div className={`file-drop ${over ? 'over' : ''} ${file ? 'has-file' : ''}`}
         onClick={() => input.current.click()}
         onDragOver={(e) => { e.preventDefault(); setOver(true) }}
         onDragLeave={() => setOver(false)}
         onDrop={(e) => { e.preventDefault(); setOver(false); if (e.dataTransfer.files[0]) onFile(e.dataTransfer.files[0]) }}
         role="button" tabIndex={0} onKeyDown={(e) => e.key === 'Enter' && input.current.click()}>
      <input ref={input} type="file" accept={accept} hidden
             onChange={(e) => { onFile(e.target.files[0] || null); e.target.value = '' }} />
      {file
        ? <><strong>{file.name}</strong><span className="muted small"> · {Math.ceil(file.size / 1024)} KB · andere Datei wählen</span></>
        : <>{label}<span className="muted small"> · hierher ziehen oder klicken</span></>}
    </div>
  )
}

async function upload(path, file, params) {
  const form = new FormData()
  form.append('file', file)
  return api(path, { method: 'POST', body: form, params })
}

// ---------------------------------------------------------------- CSV: Systeme und Software

function ColumnHelp() {
  return (
    <details className="help">
      <summary>Welche Spalten hat die Datei?</summary>
      <table className="table compact">
        <thead><tr><th>Spalte</th><th>Bedeutung</th><th>Beispiel</th></tr></thead>
        <tbody>
          {COLUMNS.map((c) => (
            <tr key={c.name}>
              <td><code>{c.name}</code>{c.required && <div className="small tone-bad">Pflicht</div>}</td>
              <td className="small">{c.text}</td>
              <td className="small"><code>{c.example}</code></td>
            </tr>
          ))}
        </tbody>
      </table>
      <p className="muted small">
        Kopfzeile ist Pflicht, Trennzeichen Komma oder Semikolon (deutsches Excel). Hersteller und Produkt am besten so schreiben
        wie in der NVD, z. B. „Fortinet“ und „FortiOS“. Nach dem Import zeigt Argos Hinweise, wenn eine Schreibweise unbekannt ist.
      </p>
    </details>
  )
}

function CsvImport({ assets, onDone }) {
  const [file, setFile] = useState(null)
  const [check, setCheck] = useState(null)
  const [preview, setPreview] = useState(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState(null)
  const [result, setResult] = useState(null)

  async function choose(f) {
    setFile(f); setResult(null); setError(null); setCheck(null); setPreview(null)
    if (!f) return
    const parsed = parseCsv(await f.text())
    setPreview(parsed)
    setCheck(checkInventory(parsed, assets))
  }

  async function submit() {
    if (check.deactivated.length && !window.confirm(
      `${check.deactivated.length} System(e) stehen nicht in der Datei und werden deaktiviert:\n\n`
      + `${check.deactivated.slice(0, 15).join('\n')}${check.deactivated.length > 15 ? '\n…' : ''}\n\nTrotzdem importieren?`)) return
    setBusy(true); setError(null)
    try {
      setResult(await upload('/api/inventory/assets', file, null))
      setFile(null); setCheck(null); setPreview(null)
      onDone()
    } catch (err) {
      setError(err)
    } finally {
      setBusy(false)
    }
  }

  const shown = ['asset_key', 'name', 'asset_type', 'criticality', 'internet_exposed', 'vendor', 'product', 'version']
  return (
    <div className="stack">
      <p>
        Eine Tabelle mit euren Systemen und der Software darauf, <strong>eine Zeile je Software</strong>. Ein Server mit
        Ubuntu und Tomcat hat also zwei Zeilen mit demselben Kürzel. Erstellen lässt sie sich mit Excel oder einem Texteditor.
      </p>
      <div className="row">
        <a className="btn" href="/vorlagen/inventar-vorlage.csv" download>Leere Vorlage herunterladen</a>
        <a className="btn" href="/vorlagen/beispielinventar.csv" download>Beispielfirma herunterladen</a>
        <span className="muted small">In Excel: Speichern unter → „CSV UTF-8“</span>
      </div>
      <ColumnHelp />
      <div className="alert alert-info small">
        Die Datei ist immer der <strong>vollständige Stand</strong>: Systeme und Software, die darin fehlen, werden deaktiviert
        (nicht gelöscht). Für eine Änderung also die ganze Liste hochladen, nicht nur die neue Zeile.
      </div>

      <FileDrop accept=".csv,text/csv" file={file} onFile={choose} label="CSV-Datei wählen" />

      {check && (
        <div className="csv-check">
          {check.problems.length > 0 ? (
            <div className="alert alert-error">
              <strong>Bitte zuerst korrigieren:</strong>
              <ul className="error-list">{check.problems.map((p, i) => <li key={i}>{p}</li>)}</ul>
            </div>
          ) : (
            <div className="check-summary">
              <span><strong>{check.systemCount}</strong> Systeme mit <strong>{check.softwareCount}</strong> Software-Einträgen</span>
              {check.newSystems.length > 0 && <span className="tone-good">{check.newSystems.length} neu</span>}
              {check.keptSystems > 0 && <span>{check.keptSystems} werden aktualisiert</span>}
              {check.deactivated.length > 0 && (
                <span className="tone-bad" title={check.deactivated.join(', ')}>{check.deactivated.length} werden deaktiviert</span>
              )}
            </div>
          )}
          {preview?.records.length > 0 && (
            <div className="table-wrap preview">
              <table className="table compact">
                <thead><tr><th>Zeile</th>{shown.map((c) => <th key={c}>{c}</th>)}</tr></thead>
                <tbody>
                  {preview.records.slice(0, 6).map((r) => (
                    <tr key={r.line}><td className="muted">{r.line}</td>{shown.map((c) => <td key={c}>{r[c]}</td>)}</tr>
                  ))}
                </tbody>
              </table>
              {preview.records.length > 6 && <p className="muted small">… und {preview.records.length - 6} weitere Zeilen</p>}
            </div>
          )}
          <div className="row">
            <button className="btn btn-primary" onClick={submit} disabled={busy || check.problems.length > 0}>
              {busy ? 'Wird importiert …' : 'Importieren'}
            </button>
            <button className="btn btn-ghost" onClick={() => choose(null)}>Abbrechen</button>
          </div>
        </div>
      )}
      <ErrorBox error={error} />
      <ImportResult result={result} />
    </div>
  )
}

// ---------------------------------------------------------------- SBOM: Container-Images

function SbomImport({ assets, onDone }) {
  const containers = assets.filter((a) => a.is_active)
    .sort((a, b) => (b.asset_type === 'container_host') - (a.asset_type === 'container_host'))
  const [assetKey, setAssetKey] = useState('')
  const [image, setImage] = useState('')
  const [file, setFile] = useState(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState(null)
  const [result, setResult] = useState(null)
  const [copied, setCopied] = useState(false)
  // Syft schreibt die Datei selbst (kein "> sbom.json": PowerShell wuerde sie als UTF-16 speichern, das M3 nicht liest).
  // ${PWD} funktioniert in Bash, WSL und PowerShell.
  const command = `docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v "\${PWD}:/out" anchore/syft:latest ${image.trim() || '<image>'} -o cyclonedx-json=/out/sbom.json`

  async function copy() {
    try { await navigator.clipboard.writeText(command); setCopied(true); setTimeout(() => setCopied(false), 2000) } catch { /* kein Zugriff */ }
  }

  async function submit() {
    setBusy(true); setError(null); setResult(null)
    try {
      setResult(await upload('/api/inventory/sbom', file, { asset_key: assetKey, image_ref: image.trim() || null }))
      setFile(null)
      onDone()
    } catch (err) {
      setError(err)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="stack">
      <p>
        Eine <strong>SBOM</strong> („Software-Stückliste“) listet alles auf, was in einem Docker-Image steckt, oft hunderte
        Bibliotheken. In der CSV steht z. B. nur „n8n 1.70“. Mit der SBOM weiß Argos auch, dass darin{' '}
        <em>axios 1.6.0</em> enthalten ist, und erkennt Lücken in dieser Bibliothek.
      </p>
      <p className="muted small">
        Nur nötig für eigene Container (z. B. n8n, Grafana, PostgreSQL). Für Firewalls, Server-Betriebssysteme und Programme reicht die CSV.
      </p>
      {containers.length === 0 ? (
        <div className="alert alert-info small">Zuerst das Inventar als CSV importieren: Eine SBOM gehört immer zu einem System daraus.</div>
      ) : (
        <ol className="steps">
          <li>
            <strong>Image angeben</strong>, so wie es in <code>docker ps</code> oder in der docker-compose.yml steht:
            <input value={image} onChange={(e) => setImage(e.target.value)} placeholder="z. B. docker.n8n.io/n8nio/n8n:latest" />
          </li>
          <li>
            <strong>SBOM erzeugen</strong> mit dem Werkzeug Syft (läuft selbst als Container, nichts zu installieren).
            Im Terminal (PowerShell, WSL oder Git Bash) ausführen, es entsteht die Datei <code>sbom.json</code> im aktuellen Ordner:
            <div className="command">
              <code>{command}</code>
              <button type="button" className="btn btn-small" onClick={copy}>{copied ? 'Kopiert' : 'Kopieren'}</button>
            </div>
          </li>
          <li>
            <strong>System wählen und Datei hochladen:</strong>
            <select value={assetKey} onChange={(e) => setAssetKey(e.target.value)} aria-label="System">
              <option value="">Zu welchem System gehört das Image?</option>
              {containers.map((a) => (
                <option key={a.asset_id} value={a.asset_key}>{a.name} ({a.asset_key}){a.asset_type === 'container_host' ? ' · Container-Host' : ''}</option>
              ))}
            </select>
            <FileDrop accept=".json,application/json" file={file} onFile={(f) => { setFile(f); setResult(null); setError(null) }}
                      label="sbom.json wählen" />
            <button className="btn btn-primary" onClick={submit} disabled={!file || !assetKey || busy}>
              {busy ? 'Wird importiert …' : 'SBOM importieren'}
            </button>
          </li>
        </ol>
      )}
      <ErrorBox error={error} />
      <ImportResult result={result} />
    </div>
  )
}

// ---------------------------------------------------------------- Fehlalarme

function Suppressions() {
  const { data, error, loading, reload } = useApi('/api/suppressions')
  const [actionError, setActionError] = useState(null)

  async function lift(s) {
    if (!window.confirm(`Markierung für ${s.match_key} auf ${s.asset_key} aufheben? Der nächste Lauf gleicht wieder ab.`)) return
    setActionError(null)
    try {
      await api(`/api/suppressions/${s.id}`, { method: 'DELETE' })
      reload()
    } catch (err) {
      setActionError(err)
    }
  }

  return (
    <Card title="Als Fehlalarm markiert">
      <ErrorBox error={error || actionError} />
      {loading && !data && <Loading />}
      {data && (data.length === 0 ? <Empty>Keine Markierungen.</Empty> : (
        <table className="table">
          <thead><tr><th>Schwachstelle</th><th>System / Software</th><th>Begründung</th><th>Von</th><th /></tr></thead>
          <tbody>
            {data.map((s) => (
              <tr key={s.id}>
                <td>{s.match_key}</td>
                <td>{s.asset_key}<div className="muted small">{s.component_name}</div></td>
                <td>{s.reason}</td>
                <td>{s.created_by}<div className="muted small">{formatDate(s.created_at)}</div></td>
                <td className="actions"><button className="btn btn-small" onClick={() => lift(s)}>Aufheben</button></td>
              </tr>
            ))}
          </tbody>
        </table>
      ))}
    </Card>
  )
}

// ---------------------------------------------------------------- Seite

export default function Assets() {
  const { can } = useAuth()
  const { data, error, loading, reload } = useApi('/api/assets')
  const [tab, setTab] = useState('csv')
  if (loading && !data) return <Loading />
  const assets = data || []
  const active = assets.filter((a) => a.is_active)
  const software = active.reduce((n, a) => n + Number(a.active_component_count || 0), 0)
  const affected = active.filter((a) => a.open_finding_count > 0).length

  return (
    <>
      <header className="page-header">
        <h1>Inventar</h1>
        <p className="muted">
          Welche Systeme und welche Software das Unternehmen hat. Argos gleicht jede Meldung damit ab und zeigt unter
          „Betroffene Systeme“, wo gehandelt werden muss. Die Daten verlassen das System nie.
        </p>
        {active.length > 0 && (
          <div className="check-summary">
            <span><strong>{active.length}</strong> Systeme</span>
            <span><strong>{software}</strong> Software-Einträge</span>
            <span className={affected ? 'tone-bad' : 'tone-good'}><strong>{affected}</strong> mit offenen Treffern</span>
          </div>
        )}
      </header>
      <ErrorBox error={error} />

      {can('admin') && (
        <Card title={active.length ? 'Inventar aktualisieren' : 'Inventar anlegen'}>
          <div className="tabs" role="tablist">
            <button role="tab" aria-selected={tab === 'csv'} className={tab === 'csv' ? 'active' : ''} onClick={() => setTab('csv')}>
              1. Systeme und Software (CSV)
            </button>
            <button role="tab" aria-selected={tab === 'sbom'} className={tab === 'sbom' ? 'active' : ''} onClick={() => setTab('sbom')}>
              2. Container-Images (SBOM, optional)
            </button>
          </div>
          {tab === 'csv' ? <CsvImport assets={assets} onDone={reload} /> : <SbomImport assets={assets} onDone={reload} />}
        </Card>
      )}

      {assets.length === 0 ? (
        <Empty>Noch kein Inventar importiert.{!can('admin') && ' Ein Administrator kann es hier hochladen.'}</Empty>
      ) : (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr><th>System</th><th>Typ</th><th>Kritikalität</th><th>Internet</th><th>Software</th><th>Offene Treffer</th><th>Höchstes Risiko</th></tr>
            </thead>
            <tbody>
              {assets.map((a) => (
                <tr key={a.asset_id} className={a.is_active ? '' : 'row-resolved'}>
                  <td>
                    {a.name}
                    <div className="muted small">{a.asset_key}{a.owner_team && ` · ${a.owner_team}`}{!a.is_active && ' · deaktiviert'}</div>
                  </td>
                  <td>{ASSET_TYPES[a.asset_type] || a.asset_type}<div className="muted small">{a.environment}</div></td>
                  <td><span className={`crit crit-${a.criticality}`}>{a.criticality}</span> / 5</td>
                  <td>{a.internet_exposed ? 'erreichbar' : 'intern'}</td>
                  <td>
                    {a.active_component_count}
                    {a.top_level_components?.length > 0 && (
                      <div className="muted small clamp">
                        {a.top_level_components.filter((c) => c.is_active).slice(0, 3).map((c) => `${c.name} ${c.version || ''}`).join(', ')}
                      </div>
                    )}
                  </td>
                  <td>{a.open_finding_count > 0 ? <Link to={`/findings?q=${encodeURIComponent(a.asset_key)}`}>{a.open_finding_count}</Link> : 0}</td>
                  <td>{a.highest_risk_level ? <RiskBadge level={a.highest_risk_level} /> : <span className="muted">–</span>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {can('analyst') && <div className="spacer"><Suppressions /></div>}
    </>
  )
}
