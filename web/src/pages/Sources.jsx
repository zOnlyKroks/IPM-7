import { useEffect, useState } from 'react'
import { api } from '../api.js'
import { useAuth } from '../auth.jsx'
import { Card, Empty, ErrorBox, Loading, useApi } from '../components/ui.jsx'
import { CONNECTOR, SOURCE_STATUS, SOURCE_TYPE, formatDate, label } from '../labels.js'

const EMPTY = {
  name: '', url: '', connector: 'rss', source_type: 'press', language: '', trust_weight: 0.5,
  is_primary_source: false, is_priority: false, fetch_interval_minutes: 30,
}

// Diese Quellen liefern keine Meldungen, sondern Fakten je CVE (cve_facts): CVSS, KEV, EPSS, betroffene Pakete.
// M1 zaehlt bei ihnen geaenderte Werte als "neu".
const FACT_CONNECTORS = new Set(['nvd', 'cisa_kev', 'epss', 'osv'])
const number = new Intl.NumberFormat('de-DE')

function FetchStatus({ run, connector }) {
  if (!run) return <span className="muted">noch nie abgerufen</span>
  const tone = { success: 'good', failed: 'bad', running: 'warn' }[run.status]
  const text = { success: 'erfolgreich', failed: 'fehlgeschlagen', running: 'läuft' }[run.status]
  const facts = FACT_CONNECTORS.has(connector)
  const count = `${number.format(run.items_new)} ${facts ? 'Werte aktualisiert' : (run.items_new === 1 ? 'neue Meldung' : 'neue Meldungen')}`
  return (
    <>
      <span className={`dot dot-${tone}`} /> {text}
      <div className="muted small">{formatDate(run.started_at)}{run.status === 'success' && ` · ${count}`}</div>
      {run.error_message && <div className="small tone-bad clamp" title={run.error_message}>{run.error_message}</div>}
    </>
  )
}

function SourceForm({ initial, onCancel, onSaved }) {
  const [form, setForm] = useState(initial)
  const [error, setError] = useState(null)
  const [busy, setBusy] = useState(false)
  const set = (key) => (e) => setForm({ ...form, [key]: e.target.type === 'checkbox' ? e.target.checked : e.target.value })

  async function submit(event) {
    event.preventDefault()
    setBusy(true)
    setError(null)
    // Nur die Felder des Formulars senden, nicht last_fetch, Zeitstempel usw.
    const body = Object.fromEntries(Object.keys(EMPTY).map((key) => [key, form[key]]))
    body.language = form.language || null
    body.trust_weight = Number(form.trust_weight)
    body.fetch_interval_minutes = Number(form.fetch_interval_minutes)
    try {
      if (initial.id) await api(`/api/sources/${initial.id}`, { method: 'PATCH', body })
      else await api('/api/sources', { method: 'POST', body })
      onSaved()
    } catch (err) {
      setError(err)
    } finally {
      setBusy(false)
    }
  }

  return (
    <form onSubmit={submit} className="form-grid">
      <ErrorBox error={error} />
      <label className="field"><span>Name</span><input value={form.name} onChange={set('name')} required maxLength={200} /></label>
      <label className="field span-2"><span>Adresse (URL)</span>
        <input type="url" value={form.url} onChange={set('url')} required placeholder="https://…" /></label>
      <label className="field"><span>Art des Abrufs</span>
        <select value={form.connector} onChange={set('connector')}>
          {Object.entries(CONNECTOR).map(([k, t]) => <option key={k} value={k}>{t}</option>)}
        </select></label>
      <label className="field"><span>Art der Quelle</span>
        <select value={form.source_type} onChange={set('source_type')}>
          {Object.entries(SOURCE_TYPE).map(([k, t]) => <option key={k} value={k}>{t}</option>)}
        </select></label>
      <label className="field"><span>Sprache</span>
        <input value={form.language || ''} onChange={set('language')} placeholder="z. B. de, en, fr" pattern="[a-z]{2}(-[a-z]{2})?" /></label>
      <label className="field"><span>Grundvertrauen (0 bis 1)</span>
        <input type="number" min="0" max="1" step="0.05" value={form.trust_weight} onChange={set('trust_weight')} /></label>
      <label className="field"><span>Abruf alle … Minuten</span>
        <input type="number" min="1" value={form.fetch_interval_minutes} onChange={set('fetch_interval_minutes')} /></label>
      <label className="check"><input type="checkbox" checked={form.is_primary_source} onChange={set('is_primary_source')} /> Primärquelle (z. B. Behörde, Hersteller)</label>
      <label className="check"><input type="checkbox" checked={form.is_priority} onChange={set('is_priority')} /> Im Eilmeldungs-Lauf abrufen</label>
      <div className="row span-2">
        <button className="btn btn-primary" disabled={busy}>{busy ? 'Speichern …' : 'Speichern'}</button>
        <button type="button" className="btn btn-ghost" onClick={onCancel}>Abbrechen</button>
      </div>
    </form>
  )
}

export default function Sources() {
  const { can } = useAuth()
  const { data, error, loading, reload } = useApi('/api/sources')
  // Abrufe laufen im Hintergrund (n8n): Liste regelmaessig neu laden, damit neue Ergebnisse ohne Neuladen erscheinen
  useEffect(() => {
    const timer = setInterval(reload, 30000)
    return () => clearInterval(timer)
  }, [reload])
  const [editing, setEditing] = useState(null)
  const [actionError, setActionError] = useState(null)
  const isAdmin = can('admin')

  async function setStatus(source, status) {
    setActionError(null)
    try {
      await api(`/api/sources/${source.id}`, { method: 'PATCH', body: { status } })
      reload()
    } catch (err) {
      setActionError(err)
    }
  }

  if (loading && !data) return <Loading />
  return (
    <>
      <header className="page-header">
        <h1>Quellen</h1>
        <p className="muted">
          Woher Argos AI seine Meldungen bezieht und ob der letzte Abruf geklappt hat. Fällige Quellen werden jede Minute
          abgerufen, „Jetzt ausführen“ auf der Übersicht ruft alle sofort ab. Die Liste aktualisiert sich alle 30 Sekunden.
        </p>
      </header>
      <ErrorBox error={error || actionError} />

      {isAdmin && (editing ? (
        <Card title={editing.id ? `Quelle bearbeiten: ${editing.name}` : 'Neue Quelle'}>
          <SourceForm initial={editing} onCancel={() => setEditing(null)} onSaved={() => { setEditing(null); reload() }} />
        </Card>
      ) : (
        <div className="toolbar"><button className="btn btn-primary" onClick={() => setEditing(EMPTY)}>Quelle hinzufügen</button></div>
      ))}

      {data && (data.length === 0 ? <Empty>Noch keine Quellen angelegt.</Empty> : (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr><th>Quelle</th><th>Art</th><th>Vertrauen</th><th>Status</th><th>Letzter Abruf</th>{isAdmin && <th />}</tr>
            </thead>
            <tbody>
              {data.map((s) => (
                <tr key={s.id} className={s.status === 'active' ? '' : 'row-resolved'}>
                  <td>
                    {s.name}
                    <div className="muted small clamp">{s.url}</div>
                  </td>
                  <td>
                    {label(SOURCE_TYPE, s.source_type)}
                    <div className="muted small">{label(CONNECTOR, s.connector)}{s.language && ` · ${s.language}`}{s.is_primary_source && ' · Primärquelle'}</div>
                    {FACT_CONNECTORS.has(s.connector) && (
                      <div className="muted small" title="Liefert Fakten je CVE (z. B. CVSS, aktive Ausnutzung, EPSS) für Bewertung und Abgleich, keine Nachrichten">
                        Faktenquelle, keine Meldungen
                      </div>
                    )}
                  </td>
                  <td>{Math.round(s.trust_weight * 100)} %</td>
                  <td><span className={`badge source-${s.status}`}>{label(SOURCE_STATUS, s.status)}</span></td>
                  <td><FetchStatus run={s.last_fetch} connector={s.connector} /></td>
                  {isAdmin && (
                    <td className="actions">
                      <button className="btn btn-small" onClick={() => setEditing(s)}>Bearbeiten</button>
                      {s.status === 'active'
                        ? <button className="btn btn-small" onClick={() => setStatus(s, 'disabled')}>Deaktivieren</button>
                        : <button className="btn btn-small" onClick={() => setStatus(s, 'active')}>Aktivieren</button>}
                      {s.status !== 'blocked' && (
                        <button className="btn btn-small btn-danger" onClick={() => setStatus(s, 'blocked')}
                                title="Gesperrte Quellen werden nicht mehr abgerufen, z. B. bei Falschmeldungen">Sperren</button>
                      )}
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ))}
    </>
  )
}
