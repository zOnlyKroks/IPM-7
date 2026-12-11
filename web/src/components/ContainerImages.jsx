import { useEffect, useRef, useState } from 'react'
import { api } from '../api.js'
import { Empty, ErrorBox, Loading, useApi } from './ui.jsx'
import { formatDate } from '../labels.js'

const STATUS = {
  pending: ['wartet', 'status-in_progress'],
  scanning: ['wird gescannt …', 'status-in_progress'],
  ok: ['gescannt', 'trust-confirmed'],
  unchanged: ['unverändert', 'status-irrelevant'],
  error: ['Fehler', 'risk-high'],
}

const INTERVALS = [[6, 'alle 6 Stunden'], [24, 'täglich'], [168, 'wöchentlich']]
const EMPTY_FORM = { asset_key: '', registry: '', image: '', registry_username: '', registry_password: '', scan_interval_hours: 24 }

function intervalLabel(hours) {
  return INTERVALS.find(([h]) => h === hours)?.[1] || `alle ${hours} h`
}

function StatusCell({ item }) {
  const busy = item.scan_requested && item.is_enabled && item.status !== 'scanning'
  const [text, cls] = busy ? ['eingeplant', 'status-in_progress'] : (STATUS[item.status] || [item.status, ''])
  return (
    <>
      <span className={`badge ${item.is_enabled ? cls : 'badge-none'}`}>{item.is_enabled ? text : 'pausiert'}</span>
      {item.status === 'error' && item.last_error && <div className="small clamp error-text" title={item.last_error}>{item.last_error}</div>}
      {item.last_checked_at && <div className="muted small">geprüft {formatDate(item.last_checked_at)}</div>}
    </>
  )
}

function AddImage({ assets, credentialsSupported, onDone }) {
  const [form, setForm] = useState(EMPTY_FORM)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState(null)
  const set = (key) => (e) => setForm({ ...form, [key]: e.target.value })

  async function submit(event) {
    event.preventDefault()
    setBusy(true)
    setError(null)
    try {
      await api('/api/images', { method: 'POST', body: { ...form, scan_interval_hours: Number(form.scan_interval_hours) } })
      setForm(EMPTY_FORM)
      onDone()
    } catch (err) {
      setError(err)
    } finally {
      setBusy(false)
    }
  }

  return (
    <form onSubmit={submit}>
      <div className="form-grid">
        <label className="field"><span>System</span>
          <select value={form.asset_key} onChange={set('asset_key')} required disabled={assets.length === 0}>
            <option value="">{assets.length === 0 ? 'Zuerst Inventar als CSV importieren' : 'System wählen …'}</option>
            {assets.map((a) => <option key={a.asset_id} value={a.asset_key}>{a.name} ({a.asset_key})</option>)}
          </select>
        </label>
        <label className="field"><span>Registry (leer = Docker Hub)</span>
          <input value={form.registry} onChange={set('registry')} placeholder="z. B. ghcr.io oder registry.firma.de" />
        </label>
        <label className="field"><span>Image mit Tag</span>
          <input value={form.image} onChange={set('image')} required placeholder="z. B. team/app:1.4 oder nginx:1.27" />
        </label>
        <label className="field"><span>Benutzername (optional)</span>
          <input value={form.registry_username} onChange={set('registry_username')} autoComplete="off"
                 disabled={!credentialsSupported} />
        </label>
        <label className="field"><span>Passwort oder Token (optional)</span>
          <input type="password" value={form.registry_password} onChange={set('registry_password')} autoComplete="new-password"
                 disabled={!credentialsSupported} />
        </label>
        <label className="field"><span>Prüfen</span>
          <select value={form.scan_interval_hours} onChange={set('scan_interval_hours')}>
            {INTERVALS.map(([h, text]) => <option key={h} value={h}>{text}</option>)}
          </select>
        </label>
      </div>
      <div className="form-inline">
        <button className="btn btn-primary" disabled={busy}>{busy ? 'Wird angelegt …' : 'Image hinzufügen'}</button>
        <span className="muted small">Der erste Scan startet sofort. Danach wird nur neu gescannt, wenn sich das Image hinter dem Tag geändert hat.</span>
      </div>
      <ErrorBox error={error} />
    </form>
  )
}

function CredentialsEditor({ item, onDone, onCancel }) {
  const [username, setUsername] = useState(item.registry_username || '')
  const [password, setPassword] = useState('')
  const [error, setError] = useState(null)

  async function save(body) {
    setError(null)
    try {
      await api(`/api/images/${item.id}`, { method: 'PATCH', body })
      onDone()
    } catch (err) {
      setError(err)
    }
  }

  return (
    <div className="form-inline">
      <input value={username} onChange={(e) => setUsername(e.target.value)} placeholder="Benutzername" autoComplete="off" />
      <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="new-password"
             placeholder={item.has_password ? 'Passwort (leer = unverändert)' : 'Passwort oder Token'} />
      <button className="btn btn-small btn-primary" onClick={() => save({ registry_username: username, registry_password: password })}>Speichern</button>
      {(item.registry_username || item.has_password) && (
        <button className="btn btn-small btn-danger" onClick={() => save({ clear_credentials: true })}>Zugangsdaten entfernen</button>
      )}
      <button className="btn btn-small btn-ghost" onClick={onCancel}>Abbrechen</button>
      <ErrorBox error={error} />
    </div>
  )
}

// Automatische SBOM: beobachtete Container-Images (Teil der Seite Inventar).
// onChanged: nach einem fertigen Scan oder einer Aenderung, damit das Inventar neu geladen wird.
export default function ContainerImages({ assets, onChanged }) {
  const { data, error, loading, reload } = useApi('/api/images')
  const [actionError, setActionError] = useState(null)
  const [editing, setEditing] = useState(null)

  const items = data?.items || []
  const active = items.some((i) => i.is_enabled && (i.scan_requested || i.status === 'scanning' || i.status === 'pending'))
  useEffect(() => {
    if (!active) return undefined
    const timer = setInterval(reload, 5000)
    return () => clearInterval(timer)
  }, [active, reload])

  const wasActive = useRef(false)
  useEffect(() => {
    if (wasActive.current && !active) onChanged()
    wasActive.current = active
  }, [active, onChanged])

  async function act(path, options, confirmText) {
    if (confirmText && !window.confirm(confirmText)) return
    setActionError(null)
    try {
      await api(path, options)
      reload()
      onChanged()
    } catch (err) {
      setActionError(err)
    }
  }

  if (loading && !data) return <Loading />
  const activeAssets = assets.filter((a) => a.is_active)

  return (
    <div className="stack">
      <p className="muted small">
        Argos erzeugt für diese Images regelmäßig eine SBOM (mit Syft) und gleicht die enthaltenen Bibliotheken
        mit den Meldungen ab. Die Images werden direkt aus der Registry gelesen, Docker ist dafür nicht nötig.
      </p>
      <ErrorBox error={error} />
      {data && !data.credentials_supported && (
        <div className="alert alert-warn">
          Für private Registries fehlt <code>M3_CREDENTIALS_KEY</code> in der <code>.env</code> (mindestens 32 Zeichen).
          Ohne den Schlüssel lassen sich nur öffentliche Images scannen.
        </div>
      )}
      <AddImage assets={activeAssets} credentialsSupported={!!data?.credentials_supported} onDone={reload} />

      <h3>Beobachtete Images</h3>
      <ErrorBox error={actionError} />
      {items.length === 0 ? <Empty>Noch keine Images.</Empty> : (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr><th>Image</th><th>System</th><th>Status</th><th className="num">Pakete</th><th>Prüfen</th><th>Zugang</th><th /></tr>
            </thead>
            <tbody>
              {items.map((item) => (
                <tr key={item.id} className={item.is_enabled ? '' : 'row-resolved'}>
                  <td>
                    <span className="mono">{item.image_ref}</span>
                    {item.last_digest && <div className="muted small mono" title={item.last_digest}>{item.last_digest.slice(0, 19)}…</div>}
                  </td>
                  <td>{item.asset_name}<div className="muted small">{item.asset_key}{!item.asset_is_active && ' · deaktiviert'}</div></td>
                  <td><StatusCell item={item} /></td>
                  <td className="num">
                    {item.active_packages}
                    {item.last_result && <div className="muted small">{item.last_result.packages_matchable} abgleichbar</div>}
                  </td>
                  <td>
                    <select value={item.scan_interval_hours} aria-label="Intervall"
                            onChange={(e) => act(`/api/images/${item.id}`, { method: 'PATCH', body: { scan_interval_hours: Number(e.target.value) } })}>
                      {!INTERVALS.some(([h]) => h === item.scan_interval_hours) && <option value={item.scan_interval_hours}>{intervalLabel(item.scan_interval_hours)}</option>}
                      {INTERVALS.map(([h, text]) => <option key={h} value={h}>{text}</option>)}
                    </select>
                    {item.last_scanned_at && <div className="muted small">gescannt {formatDate(item.last_scanned_at)}</div>}
                  </td>
                  <td>
                    {editing === item.id ? (
                      <CredentialsEditor item={item} onCancel={() => setEditing(null)} onDone={() => { setEditing(null); reload() }} />
                    ) : (
                      <>
                        {item.registry_username ? <>{item.registry_username}{item.has_password && ' · Passwort gespeichert'}</> : <span className="muted">öffentlich</span>}
                        {data.credentials_supported && <div><button className="btn btn-small btn-ghost" onClick={() => setEditing(item.id)}>Ändern</button></div>}
                      </>
                    )}
                  </td>
                  <td className="actions">
                    <button className="btn btn-small" disabled={!item.is_enabled || item.status === 'scanning'}
                            onClick={() => act(`/api/images/${item.id}/scan`, { method: 'POST' })}>Jetzt scannen</button>
                    <button className="btn btn-small"
                            onClick={() => act(`/api/images/${item.id}`, { method: 'PATCH', body: { is_enabled: !item.is_enabled } })}>
                      {item.is_enabled ? 'Pausieren' : 'Fortsetzen'}
                    </button>
                    <button className="btn btn-small btn-danger"
                            onClick={() => act(`/api/images/${item.id}`, { method: 'DELETE' },
                              `${item.image_ref} nicht mehr beobachten? Die Pakete aus diesem Image werden deaktiviert, offene Treffer darauf schließt der nächste Lauf.`)}>
                      Entfernen
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}
