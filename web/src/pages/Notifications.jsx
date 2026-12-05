import { useState } from 'react'
import { api } from '../api.js'
import { Card, Empty, ErrorBox, Loading, RiskBadge, useApi } from '../components/ui.jsx'
import { ASSET_TYPES } from '../inventoryCsv.js'
import { AUDIENCE, RISK, RISK_LEVELS, label } from '../labels.js'

const TIMING = { immediate: 'sofort', daily: 'täglich gesammelt', weekly: 'wöchentlich gesammelt' }

// Art des Empfaengers = Kanal (+ Format bei Webhooks)
const KINDS = {
  email: { label: 'E-Mail', channel: 'email', field: 'E-Mail-Adresse', placeholder: 'soc@firma.de' },
  telegram: { label: 'Telegram', channel: 'telegram', field: 'Chat-ID', placeholder: '-1001234567890 oder @kanalname' },
  discord: { label: 'Discord', channel: 'webhook', format: 'discord', field: 'Webhook-URL', placeholder: 'https://discord.com/api/webhooks/…' },
  teams: { label: 'Microsoft Teams', channel: 'webhook', format: 'teams', field: 'Webhook-URL', placeholder: 'https://…webhook.office.com/…' },
  slack: { label: 'Slack', channel: 'webhook', format: 'slack', field: 'Webhook-URL', placeholder: 'https://hooks.slack.com/services/…' },
  mattermost: { label: 'Mattermost', channel: 'webhook', format: 'mattermost', field: 'Webhook-URL', placeholder: 'https://…/hooks/…' },
  webhook: { label: 'Webhook (allgemein)', channel: 'webhook', format: 'generic', field: 'Webhook-URL', placeholder: 'https://…' },
}

function kindOf(recipient) {
  if (recipient.channel !== 'webhook') return recipient.channel
  return recipient.webhook_format === 'generic' ? 'webhook' : recipient.webhook_format
}

// "ab Hoch" heisst: Hoch und Kritisch
function receives(recipient, level) {
  return RISK_LEVELS.indexOf(level) <= RISK_LEVELS.indexOf(recipient.min_risk_level)
}

const MIN_LEVEL_TEXT = {
  critical: 'nur Kritisch',
  high: 'ab Hoch',
  medium: 'ab Mittel',
  low: 'ab Niedrig',
  info: 'alles',
}

// ---------------------------------------------------------------- Uebersicht

const ASSET_TYPES_PLURAL = {
  server: 'Server', firewall: 'Firewalls', vpn_gateway: 'VPN-Gateways', client: 'Clients', mail_server: 'Mailserver',
  database: 'Datenbanken', web_application: 'Webanwendungen', container_host: 'Container-Hosts',
  network_device: 'Netzwerkgeräte', other: 'sonstigen Systeme',
}

// "alle Firewalls, VPN-Gateway Homeoffice, Team Netzwerk" bzw. null = alle Systeme
function scopeText(r, assetNames) {
  const parts = [
    ...(r.scope_asset_types || []).map((t) => `alle ${ASSET_TYPES_PLURAL[t] || t}`),
    ...(r.scope_owner_teams || []).map((t) => `Team ${t}`),
    ...(r.scope_asset_keys || []).map((k) => assetNames[k] || k),
  ]
  return parts.length ? parts.join(', ') : null
}

function Overview({ recipients, assetNames }) {
  const active = recipients.filter((r) => r.is_active)
  return (
    <Card title="Wer bekommt was?">
      {active.length === 0 ? (
        <Empty>Noch niemand. Ohne Empfänger wird bei neuen Treffern niemand benachrichtigt.</Empty>
      ) : (
        <dl className="who-gets">
          {RISK_LEVELS.map((level) => {
            const list = active.filter((r) => receives(r, level))
            return (
              <div key={level}>
                <dt><RiskBadge level={level} /></dt>
                <dd>
                  {list.length === 0 ? <span className="muted">niemand</span> : list.map((r) => (
                    <span key={r.id} className="chip">
                      {r.name} <span className="muted">· {KINDS[kindOf(r)].label}{r.timing !== 'immediate' && `, ${TIMING[r.timing]}`}
                        {scopeText(r, assetNames) && `, nur ${scopeText(r, assetNames)}`}</span>
                    </span>
                  ))}
                </dd>
              </div>
            )
          })}
        </dl>
      )}
    </Card>
  )
}

// ---------------------------------------------------------------- Formular

const EMPTY = { name: '', kind: 'email', address: '', audience: 'it_security', min_risk_level: 'high', timing: 'immediate',
                notify_resolved: false, scope_asset_keys: null, scope_asset_types: null, scope_owner_teams: null }

function toggle(list, value) {
  const set = new Set(list || [])
  set.has(value) ? set.delete(value) : set.add(value)
  return set.size ? [...set] : null
}

// Zustaendigkeit: alle Systeme oder bestimmte Systemarten, Teams und einzelne Systeme
function ScopePicker({ form, setForm, assets }) {
  const scoped = form.scoped
  const [search, setSearch] = useState('')
  // Angeboten wird, was im aktuellen Inventar vorkommt. Schon gewaehlte Eintraege bleiben sichtbar, auch wenn sie
  // dort nicht mehr vorkommen, damit man sie wieder abwaehlen kann.
  const active = assets.filter((a) => a.is_active)
  const inInventoryTeams = new Set(active.map((a) => a.owner_team).filter(Boolean))
  const inInventoryTypes = new Set(active.map((a) => a.asset_type))
  const teams = [...new Set([...inInventoryTeams, ...(form.scope_owner_teams || [])])].sort()
  const types = Object.keys(ASSET_TYPES).filter((t) => inInventoryTypes.has(t) || form.scope_asset_types?.includes(t))
  const missingSystems = (form.scope_asset_keys || []).filter((k) => !active.some((a) => a.asset_key === k))
  const shown = [...active, ...missingSystems.map((k) => ({ asset_key: k, name: k, missing: true }))]
    .filter((a) => `${a.name} ${a.asset_key}`.toLowerCase().includes(search.toLowerCase()))
  const gone = <span className="muted small"> (nicht im Inventar)</span>
  return (
    <fieldset className="rule-block span-2 scope-picker">
      <legend>Zuständig für</legend>
      <div className="row">
        <label className="check"><input type="radio" checked={!scoped} onChange={() => setForm({ ...form, scoped: false })} /> alle Systeme</label>
        <label className="check"><input type="radio" checked={scoped} onChange={() => setForm({ ...form, scoped: true })} /> nur bestimmte Bereiche</label>
      </div>
      {scoped && (
        <>
          {active.length === 0 && !missingSystems.length && <p className="muted small">Noch kein Inventar: Bereiche lassen sich wählen, sobald das Inventar importiert ist.</p>}
          {types.length > 0 && (
            <div className="rule-line"><span>Systemarten</span>
              {types.map((t) => (
                <label key={t} className="check chip-check"><input type="checkbox" checked={form.scope_asset_types?.includes(t) || false}
                  onChange={() => setForm({ ...form, scope_asset_types: toggle(form.scope_asset_types, t) })} /> {ASSET_TYPES[t]}
                  {!inInventoryTypes.has(t) && gone}</label>
              ))}
            </div>
          )}
          {teams.length > 0 && (
            <div className="rule-line"><span>Teams (owner_team)</span>
              {teams.map((t) => (
                <label key={t} className="check chip-check"><input type="checkbox" checked={form.scope_owner_teams?.includes(t) || false}
                  onChange={() => setForm({ ...form, scope_owner_teams: toggle(form.scope_owner_teams, t) })} /> {t}
                  {!inInventoryTeams.has(t) && gone}</label>
              ))}
            </div>
          )}
          {shown.length + search.length > 0 && (
            <div className="rule-line"><span>Einzelne Systeme</span>
              <input type="search" placeholder="Systeme suchen" value={search} onChange={(e) => setSearch(e.target.value)} />
              <div className="scope-systems">
                {shown.map((a) => (
                  <label key={a.asset_key} className="check chip-check"><input type="checkbox" checked={form.scope_asset_keys?.includes(a.asset_key) || false}
                    onChange={() => setForm({ ...form, scope_asset_keys: toggle(form.scope_asset_keys, a.asset_key) })} /> {a.name}
                    {a.missing ? gone : <span className="muted small"> {a.asset_key}</span>}</label>
                ))}
              </div>
            </div>
          )}
          <p className="muted small">Benachrichtigt wird bei Treffern auf Systemen, die zu mindestens einem der gewählten Bereiche gehören.
            Eine Systemart oder ein Team gilt auch für Systeme, die später ins Inventar kommen.</p>
        </>
      )}
    </fieldset>
  )
}

function RecipientForm({ initial, assets, onCancel, onSaved }) {
  const editing = Boolean(initial.id)
  const startKind = editing ? kindOf(initial) : EMPTY.kind
  const [form, setForm] = useState(editing
    ? { ...EMPTY, ...initial, kind: startKind, address: initial.channel === 'webhook' ? '' : initial.address,
        scoped: Boolean(initial.scope_asset_keys || initial.scope_asset_types || initial.scope_owner_teams) }
    : { ...EMPTY, scoped: false })
  const [error, setError] = useState(null)
  const set = (key) => (e) => setForm({ ...form, [key]: e.target.type === 'checkbox' ? e.target.checked : e.target.value })
  const kind = KINDS[form.kind]
  // Die gespeicherte Webhook-URL kommt nur gekuerzt zurueck: leer lassen = unveraendert (nur ohne Kanalwechsel)
  const keepsWebhook = editing && initial.channel === 'webhook' && kind.channel === 'webhook'

  async function submit(event) {
    event.preventDefault()
    setError(null)
    const body = {
      name: form.name.trim(), audience: form.audience, min_risk_level: form.min_risk_level,
      timing: form.timing, notify_resolved: form.notify_resolved,
      // "alle Systeme" leert die Zustaendigkeit
      scope_asset_keys: form.scoped ? form.scope_asset_keys : null,
      scope_asset_types: form.scoped ? form.scope_asset_types : null,
      scope_owner_teams: form.scoped ? form.scope_owner_teams : null,
    }
    if (form.scoped && !body.scope_asset_keys && !body.scope_asset_types && !body.scope_owner_teams) {
      setError(new Error('Bitte mindestens einen Bereich wählen oder „alle Systeme“ einstellen.'))
      return
    }
    if (kind.channel === 'webhook') body.webhook_format = kind.format
    const address = form.address.trim()
    if (!editing || address || kind.channel !== initial.channel) {
      body.channel = kind.channel
      body.address = address
    }
    try {
      await api(editing ? `/api/recipients/${initial.id}` : '/api/recipients', { method: editing ? 'PATCH' : 'POST', body })
      onSaved()
    } catch (err) {
      setError(err)
    }
  }

  return (
    <form onSubmit={submit} className="form-grid recipient-form">
      <ErrorBox error={error} />
      <label className="field"><span>Name</span>
        <input value={form.name} onChange={set('name')} required maxLength={200} placeholder="z. B. SOC-Team oder Discord #alarme" /></label>
      <label className="field"><span>Art</span>
        <select value={form.kind} onChange={set('kind')}>
          {Object.entries(KINDS).map(([k, v]) => <option key={k} value={k}>{v.label}</option>)}
        </select></label>
      <label className="field"><span>{kind.field}{keepsWebhook && ` (gesetzt: ${initial.address})`}</span>
        <input value={form.address} onChange={set('address')} required={!keepsWebhook}
               type={kind.channel === 'email' ? 'email' : kind.channel === 'webhook' ? 'url' : 'text'}
               placeholder={keepsWebhook ? 'leer lassen = unverändert' : kind.placeholder} /></label>
      <label className="field"><span>Benachrichtigen</span>
        <select value={form.min_risk_level} onChange={set('min_risk_level')}>
          {RISK_LEVELS.map((l) => <option key={l} value={l}>{MIN_LEVEL_TEXT[l]}</option>)}
        </select></label>
      <label className="field"><span>Wann</span>
        <select value={form.timing} onChange={set('timing')}>
          {Object.entries(TIMING).map(([k, t]) => <option key={k} value={k}>{t}</option>)}
        </select></label>
      <label className="field"><span>Text für</span>
        <select value={form.audience} onChange={set('audience')}>
          {Object.entries(AUDIENCE).map(([k, t]) => <option key={k} value={k}>{t}</option>)}
        </select></label>
      <ScopePicker form={form} setForm={setForm} assets={assets} />
      <label className="check span-2">
        <input type="checkbox" checked={form.notify_resolved} onChange={set('notify_resolved')} />
        Auch Entwarnung senden, wenn ein gemeldeter Treffer erledigt ist
      </label>
      {kind.channel === 'webhook' && (
        <p className="muted small span-2">Webhook-URLs enthalten einen geheimen Schlüssel und werden nach dem Speichern nur gekürzt angezeigt.</p>
      )}
      <div className="row span-2">
        <button className="btn btn-primary">{editing ? 'Speichern' : 'Empfänger anlegen'}</button>
        <button type="button" className="btn btn-ghost" onClick={onCancel}>Abbrechen</button>
      </div>
    </form>
  )
}

// ---------------------------------------------------------------- Seite

export default function Notifications() {
  const { data: recipients, error, loading, reload } = useApi('/api/recipients')
  // Inventar fuer die Auswahl der Zustaendigkeit und fuer Namen statt Kuerzel
  const { data: assetData } = useApi('/api/assets')
  const assets = assetData || []
  const assetNames = Object.fromEntries(assets.map((a) => [a.asset_key, a.name]))
  const [editing, setEditing] = useState(null)
  const [actionError, setActionError] = useState(null)
  const [tests, setTests] = useState({})   // Ergebnis der Testnachricht je Empfaenger

  async function remove(r) {
    if (!window.confirm(`Empfänger „${r.name}“ endgültig löschen?\n\nBereits verschickte Benachrichtigungen bleiben im Versandprotokoll. `
      + 'Wenn er nur vorübergehend nichts bekommen soll, lieber „Deaktivieren“.')) return
    setActionError(null)
    try {
      await api(`/api/recipients/${r.id}`, { method: 'DELETE' })
      reload()
    } catch (err) {
      setActionError(err)
    }
  }

  async function sendTest(r) {
    setTests((t) => ({ ...t, [r.id]: { busy: true } }))
    try {
      const res = await api(`/api/recipients/${r.id}/test`, { method: 'POST' })
      setTests((t) => ({ ...t, [r.id]: { ok: true, text: res.detail } }))
    } catch (err) {
      setTests((t) => ({ ...t, [r.id]: { ok: false, text: err.message } }))
    }
  }

  async function patch(r, body) {
    setActionError(null)
    try {
      await api(`/api/recipients/${r.id}`, { method: 'PATCH', body })
      reload()
    } catch (err) {
      setActionError(err)
    }
  }

  if (loading && !recipients) return <Loading />
  return (
    <>
      <header className="page-header page-header-actions">
        <div>
          <h1>Benachrichtigungen</h1>
          <p className="muted">
            Wer bei neuen Treffern informiert wird. Jeder Treffer wird je Empfänger nur einmal gemeldet,
            erneut nur, wenn das Risiko steigt. Der Versand selbst folgt im nächsten Schritt.
          </p>
        </div>
        {!editing && <button className="btn btn-primary" onClick={() => setEditing(EMPTY)}>Empfänger hinzufügen</button>}
      </header>
      <ErrorBox error={error || actionError} />

      {editing && (
        <Card title={editing.id ? `Empfänger bearbeiten: ${editing.name}` : 'Neuer Empfänger'}>
          <RecipientForm initial={editing} assets={assets} onCancel={() => setEditing(null)} onSaved={() => { setEditing(null); reload() }} />
        </Card>
      )}

      {recipients && <Overview recipients={recipients} assetNames={assetNames} />}

      {recipients && (
        <Card title="Empfänger">
          {recipients.length === 0 ? <Empty>Noch keine Empfänger angelegt.</Empty> : (
            <table className="table">
              <thead>
                <tr><th>Empfänger</th><th>Benachrichtigen</th><th>Wann</th><th>Entwarnung</th><th>Text für</th><th /></tr>
              </thead>
              <tbody>
                {recipients.map((r) => (
                  <tr key={r.id} className={r.is_active ? '' : 'row-resolved'}>
                    <td>
                      <strong>{r.name}</strong>{!r.is_active && <span className="muted small"> (deaktiviert)</span>}
                      <div className="muted small">{KINDS[kindOf(r)].label}: {r.address}</div>
                      <div className="small">Zuständig: {scopeText(r, assetNames) || 'alle Systeme'}</div>
                      {tests[r.id] && !tests[r.id].busy && (
                        <div className={`small ${tests[r.id].ok ? 'tone-good' : 'tone-bad'}`} role="status">
                          {tests[r.id].ok ? '✓ ' : '✗ '}{tests[r.id].text}
                        </div>
                      )}
                    </td>
                    <td>
                      <select value={r.min_risk_level} aria-label="Benachrichtigen ab"
                              onChange={(e) => patch(r, { min_risk_level: e.target.value })}>
                        {RISK_LEVELS.map((l) => <option key={l} value={l}>{MIN_LEVEL_TEXT[l]}</option>)}
                      </select>
                    </td>
                    <td>
                      <select value={r.timing} aria-label="Wann" onChange={(e) => patch(r, { timing: e.target.value })}>
                        {Object.entries(TIMING).map(([k, t]) => <option key={k} value={k}>{t}</option>)}
                      </select>
                    </td>
                    <td>
                      <input type="checkbox" checked={r.notify_resolved} aria-label="Entwarnung senden"
                             onChange={(e) => patch(r, { notify_resolved: e.target.checked })} />
                    </td>
                    <td>{label(AUDIENCE, r.audience)}</td>
                    <td className="actions">
                      <button className="btn btn-small" onClick={() => sendTest(r)} disabled={tests[r.id]?.busy}
                              title="Schickt eine kurze Testnachricht an diesen Empfänger">
                        {tests[r.id]?.busy ? 'Sende …' : 'Test senden'}
                      </button>
                      <button className="btn btn-small" onClick={() => setEditing(r)}>Bearbeiten</button>
                      <button className="btn btn-small" onClick={() => patch(r, { is_active: !r.is_active })}>
                        {r.is_active ? 'Deaktivieren' : 'Aktivieren'}
                      </button>
                      <button className="btn btn-small btn-danger" onClick={() => remove(r)}>Löschen</button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          <p className="muted small spacer">
            „Text für“ bestimmt, welche Fassung der Empfehlung der Empfänger bekommt: technisch für die IT-Sicherheit,
            knapp für das Management oder sehr kurz für die Geschäftsführung.
          </p>
        </Card>
      )}
    </>
  )
}
