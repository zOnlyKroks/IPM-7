import { useEffect, useRef, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { api } from '../api.js'
import { useAuth } from '../auth.jsx'
import ContainerImages from '../components/ContainerImages.jsx'
import { Card, Empty, ErrorBox, Loading, RiskBadge, useApi } from '../components/ui.jsx'
import { ASSET_TYPES, COLUMNS, checkInventory, parseCsv } from '../inventoryCsv.js'
import { formatDate } from '../labels.js'

// Zaehler aus den Antworten von M3 (Inventar- und SBOM-Import)
const RESULT_LABELS = {
  assets_created: 'Systeme neu', assets_updated: 'Systeme geändert', assets_deactivated: 'Systeme deaktiviert', assets_deleted: 'Systeme gelöscht',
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

// Was mit dem bisherigen Inventar passiert, das nicht in der Datei steht (m3_risk/README.md, Abschnitt 6)
const IMPORT_MODES = [
  ['merge', 'Ergänzen', 'Alles Bisherige bleibt aktiv. Neues kommt dazu, gleiche Kürzel werden aktualisiert.'],
  ['deactivate', 'Altes deaktivieren', 'Nur die Datei gilt. Was darin fehlt, wird deaktiviert und lässt sich unten wieder aktivieren.'],
  ['delete', 'Altes löschen', 'Nur die Datei gilt. Systeme, die darin fehlen, werden mit allen Treffern endgültig gelöscht.'],
]

function listNames(names) {
  return `${names.slice(0, 15).join('\n')}${names.length > 15 ? '\n…' : ''}`
}

function CsvImport({ assets, onDone, onLookup }) {
  const [mode, setMode] = useState(null)
  const [file, setFile] = useState(null)
  const [check, setCheck] = useState(null)
  const [preview, setPreview] = useState(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState(null)
  const [result, setResult] = useState(null)

  const needsMode = assets.some((a) => a.is_active)

  async function choose(f) {
    setFile(f); setResult(null); setError(null); setCheck(null); setPreview(null); setMode(null)
    if (!f) return
    const parsed = parseCsv(await f.text())
    setPreview(parsed)
    setCheck(checkInventory(parsed, assets))
  }

  async function submit() {
    if (mode === 'delete' && check.missing.length && !window.confirm(
      `${check.missing.length} System(e) werden mit allen Treffern endgültig gelöscht:\n\n`
      + `${listNames(check.missing)}\n\nDas lässt sich nicht rückgängig machen. Fortfahren?`)) return
    setBusy(true); setError(null)
    try {
      setResult(await upload('/api/inventory/assets', file, { mode: needsMode ? mode : 'deactivate' }))
      setFile(null); setCheck(null); setPreview(null); setMode(null)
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
      <p className="small">
        Unsicher, wie Hersteller oder Produkt geschrieben werden? <button type="button" className="link-button" onClick={onLookup}>Schreibweise nachschlagen</button>
        {' '}(Argos erkennt Software nur in der Schreibweise der NVD).
      </p>
      <ColumnHelp />
      <div className="alert alert-info small">
        Gibt es schon ein Inventar, fragt Argos vor dem Import, ob die Datei es <strong>ergänzen</strong> soll oder ob
        alles, was darin fehlt, <strong>deaktiviert</strong> oder <strong>gelöscht</strong> wird.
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
              {check.missing.length > 0 && (
                <span className={mode === 'merge' ? '' : 'tone-bad'} title={check.missing.join(', ')}>
                  {check.missing.length} nicht in der Datei
                  {mode && `, ${{ merge: 'bleiben aktiv', deactivate: 'werden deaktiviert', delete: 'werden gelöscht' }[mode]}`}
                </span>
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
          {needsMode && check.problems.length === 0 && (
            <fieldset className="rule-block">
              <legend>Was soll mit dem bisherigen Inventar passieren?</legend>
              {IMPORT_MODES.map(([value, title, text]) => (
                <label key={value} className="check">
                  <input type="radio" name="import-mode" value={value} checked={mode === value} onChange={() => setMode(value)} />
                  <span><strong>{title}</strong> <span className="muted small">{text}</span></span>
                </label>
              ))}
            </fieldset>
          )}
          <div className="row">
            <button className="btn btn-primary" onClick={submit} disabled={busy || check.problems.length > 0 || (needsMode && !mode)}>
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

// Zwei Wege zur SBOM: Argos scannt das Image selbst und regelmaessig, oder die Datei wird von Hand hochgeladen
function ImagesTab({ assets, onDone }) {
  const [mode, setMode] = useState('auto')
  return (
    <>
      <div className="segmented" role="group" aria-label="Art der Erfassung">
        <button type="button" aria-pressed={mode === 'auto'} className={mode === 'auto' ? 'active' : ''} onClick={() => setMode('auto')}>
          Automatisch scannen
        </button>
        <button type="button" aria-pressed={mode === 'manual'} className={mode === 'manual' ? 'active' : ''} onClick={() => setMode('manual')}>
          SBOM-Datei hochladen
        </button>
      </div>
      {mode === 'auto' ? <ContainerImages assets={assets} onChanged={onDone} /> : <SbomImport assets={assets} onDone={onDone} />}
    </>
  )
}

// ---------------------------------------------------------------- CPE-Woerterbuch

// Schreibweise von Hersteller und Produkt wie in den NVD-CPEs, damit M3 die Software beim Abgleich erkennt
function CpeSearch() {
  const [query, setQuery] = useState('')
  const [state, setState] = useState({ data: null, error: null, loading: false })
  const [copied, setCopied] = useState(null)

  useEffect(() => {
    const q = query.trim()
    if (q.length < 2) {
      setState({ data: null, error: null, loading: false })
      return undefined
    }
    let cancelled = false
    setState((s) => ({ ...s, loading: true }))
    const timer = setTimeout(() => {
      api('/api/cpe/suggest', { params: { q } })
        .then((data) => !cancelled && setState({ data, error: null, loading: false }))
        .catch((error) => !cancelled && setState({ data: null, error, loading: false }))
    }, 250)
    return () => { cancelled = true; clearTimeout(timer) }
  }, [query])

  async function copy(text) {
    try {
      await navigator.clipboard.writeText(text)
      setCopied(text)
      setTimeout(() => setCopied(null), 1500)
    } catch { /* keine Berechtigung fuer die Zwischenablage */ }
  }

  const { data, error, loading } = state
  return (
    <div className="upload">
      <h3>Schreibweise nachschlagen (CPE-Wörterbuch)</h3>
      <p className="muted small">
        Argos erkennt Software nur, wenn Hersteller und Produkt so geschrieben sind wie in den NVD-Daten,
        z. B. <code>fortinet</code> / <code>fortios</code> statt „FortiGate“. Am genauesten ist die Spalte <code>cpe23</code>.
      </p>
      <div className="cpe-search">
        <input type="search" value={query} onChange={(e) => setQuery(e.target.value)} aria-label="Hersteller oder Produkt"
               placeholder="Hersteller oder Produkt, z. B. fortios oder „microsoft exchange“" />
        {loading && <span className="muted small">Suche …</span>}
      </div>
      <ErrorBox error={error} />
      {data && !data.ready && (
        <div className="alert alert-warn">Das Wörterbuch wird gerade aus den NVD-Daten aufgebaut. Bitte in einer Minute erneut suchen.</div>
      )}
      {data?.ready && (data.items.length === 0 ? <Empty>Nichts gefunden. Ohne Treffer hier findet auch der Abgleich nichts.</Empty> : (
        <table className="table">
          <thead><tr><th>Hersteller (vendor)</th><th>Produkt (product)</th><th className="num">CVEs</th><th>cpe23-Vorlage</th><th /></tr></thead>
          <tbody>
            {data.items.map((item) => (
              <tr key={`${item.vendor}:${item.product}`}>
                <td><code>{item.vendor}</code></td>
                <td><code>{item.product}</code></td>
                <td className="num">{item.cve_count}</td>
                <td className="mono">{item.cpe23}</td>
                <td className="actions">
                  <button className="btn btn-small" onClick={() => copy(item.cpe23)}>{copied === item.cpe23 ? 'Kopiert' : 'Kopieren'}</button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      ))}
      {data?.ready && data.refreshed_at && <p className="muted small">Stand des Wörterbuchs: {formatDate(data.refreshed_at)}</p>}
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

// ---------------------------------------------------------------- Deaktivierte Systeme

function InactiveAssets({ assets, onDone }) {
  const { can } = useAuth()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState(null)

  async function act(action, list) {
    if (action === 'delete' && !window.confirm(
      `${list.length} System(e) mit Software, beobachteten Images und allen Treffern endgültig löschen?\n\n`
      + `${listNames(list.map((a) => `${a.name} (${a.asset_key})`))}\n\nDas lässt sich nicht rückgängig machen.`)) return
    setBusy(true); setError(null)
    try {
      await api(`/api/inventory/assets/${action}`, { method: 'POST', body: { asset_ids: list.map((a) => a.asset_id) } })
    } catch (err) {
      setError(err)
    } finally {
      setBusy(false)
      onDone()
    }
  }

  return (
    <Card title={`Deaktivierte Systeme (${assets.length})`}>
      <p className="muted small">
        Diese Systeme werden nicht abgeglichen. Nach dem Aktivieren erscheinen ihre Treffer mit dem nächsten Lauf wieder.
      </p>
      <ErrorBox error={error} />
      {can('admin') && assets.length > 1 && (
        <div className="row">
          <button className="btn btn-small" disabled={busy} onClick={() => act('activate', assets)}>Alle aktivieren</button>
          <button className="btn btn-small btn-danger" disabled={busy} onClick={() => act('delete', assets)}>Alle löschen</button>
        </div>
      )}
      <div className="table-wrap">
        <table className="table">
          <thead><tr><th>System</th><th>Typ</th><th>Software</th>{can('admin') && <th />}</tr></thead>
          <tbody>
            {assets.map((a) => (
              <tr key={a.asset_id}>
                <td>{a.name}<div className="muted small">{a.asset_key}{a.owner_team && ` · ${a.owner_team}`}</div></td>
                <td>{ASSET_TYPES[a.asset_type] || a.asset_type}<div className="muted small">{a.environment}</div></td>
                <td className="muted small">{(a.top_level_components || []).slice(0, 3).map((c) => `${c.name} ${c.version || ''}`).join(', ') || '–'}</td>
                {can('admin') && (
                  <td className="actions">
                    <button className="btn btn-small" disabled={busy} onClick={() => act('activate', [a])}>Aktivieren</button>
                    <button className="btn btn-small btn-danger" disabled={busy} onClick={() => act('delete', [a])}>Löschen</button>
                  </td>
                )}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Card>
  )
}

// ---------------------------------------------------------------- Seite

export default function Assets() {
  const { can } = useAuth()
  const { data, error, loading, reload } = useApi('/api/assets')
  const [params] = useSearchParams()
  const [tab, setTab] = useState(params.get('tab') === 'sbom' ? 'sbom' : 'csv')
  const [deactivating, setDeactivating] = useState(null)
  const [actionError, setActionError] = useState(null)

  async function deactivate(asset) {
    setDeactivating(asset.asset_id); setActionError(null)
    try {
      await api('/api/inventory/assets/deactivate', { method: 'POST', body: { asset_ids: [asset.asset_id] } })
    } catch (err) {
      setActionError(err)
    } finally {
      setDeactivating(null)
      reload()
    }
  }

  if (loading && !data) return <Loading />
  const assets = data || []
  const active = assets.filter((a) => a.is_active)
  const inactive = assets.filter((a) => !a.is_active)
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
              2. Container-Images (optional)
            </button>
            <button role="tab" aria-selected={tab === 'cpe'} className={tab === 'cpe' ? 'active' : ''} onClick={() => setTab('cpe')}>
              Schreibweise nachschlagen (CPE)
            </button>
          </div>
          {tab === 'csv' && <CsvImport assets={assets} onDone={reload} onLookup={() => setTab('cpe')} />}
          {tab === 'sbom' && <ImagesTab assets={assets} onDone={reload} />}
          {tab === 'cpe' && <CpeSearch />}
        </Card>
      )}

      <ErrorBox error={actionError} />
      {assets.length === 0 ? (
        <Empty>Noch kein Inventar importiert.{!can('admin') && ' Ein Administrator kann es hier hochladen.'}</Empty>
      ) : active.length === 0 ? (
        <Empty>Alle Systeme sind deaktiviert.</Empty>
      ) : (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr><th>System</th><th>Typ</th><th>Kritikalität</th><th>Internet</th><th>Software</th><th>Offene Treffer</th><th>Höchstes Risiko</th>{can('admin') && <th />}</tr>
            </thead>
            <tbody>
              {active.map((a) => (
                <tr key={a.asset_id}>
                  <td>
                    {a.name}
                    <div className="muted small">{a.asset_key}{a.owner_team && ` · ${a.owner_team}`}</div>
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
                  {can('admin') && (
                    <td className="actions">
                      <button className="btn btn-small" disabled={deactivating !== null} onClick={() => deactivate(a)}>Deaktivieren</button>
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {inactive.length > 0 && <div className="spacer"><InactiveAssets assets={inactive} onDone={reload} /></div>}

      {can('analyst') && <div className="spacer"><Suppressions /></div>}
    </>
  )
}
