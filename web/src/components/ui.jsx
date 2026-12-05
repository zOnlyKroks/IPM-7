import { useCallback, useEffect, useState } from 'react'
import { api } from '../api.js'
import { CATEGORY, RISK, RISK_LEVELS, STATUS, TRUST, label } from '../labels.js'

// Laedt Daten von der API und laedt neu, sobald sich path oder params aendern.
// refreshMs: zusaetzlich regelmaessig im Hintergrund neu laden (die Pipeline laeuft staendig weiter).
// Beim Aktualisieren bleiben die alten Daten stehen, die Seite flackert also nicht.
export function useApi(path, params, { refreshMs } = {}) {
  const key = JSON.stringify(params || {})
  const [state, setState] = useState({ data: null, error: null, loading: true })
  const reload = useCallback(() => {
    if (!path) return
    setState((s) => ({ ...s, loading: true }))
    api(path, { params: JSON.parse(key) })
      .then((data) => setState({ data, error: null, loading: false }))
      .catch((error) => setState((s) => ({ data: s.data, error, loading: false })))
  }, [path, key])
  useEffect(reload, [reload])
  useEffect(() => {
    if (!refreshMs) return undefined
    const timer = setInterval(() => { if (!document.hidden) reload() }, refreshMs)
    return () => clearInterval(timer)
  }, [reload, refreshMs])
  return { ...state, reload }
}

export const REFRESH_MS = 30000

// Risiko-Filter: genau eine Stufe (risk) oder ab einer Stufe (min_risk). withNone: auch "kein Treffer" (Meldungen).
export function RiskSelect({ filters, setFilters, withNone = false }) {
  const value = filters.risk ? `eq:${filters.risk}` : filters.min_risk ? `min:${filters.min_risk}` : ''
  function change(v) {
    const [mode, level] = v.split(':')
    setFilters({ risk: mode === 'eq' ? level : '', min_risk: mode === 'min' ? level : '' })
  }
  return (
    <select value={value} onChange={(e) => change(e.target.value)} aria-label="Risiko">
      <option value="">Alle Risiken</option>
      <optgroup label="Genau diese Stufe">
        {RISK_LEVELS.map((l) => <option key={l} value={`eq:${l}`}>nur {RISK[l]}</option>)}
        {withNone && <option value="eq:none">kein Treffer</option>}
      </optgroup>
      <optgroup label="Diese Stufe und höher">
        {RISK_LEVELS.slice(1, 4).map((l) => <option key={l} value={`min:${l}`}>ab {RISK[l]}</option>)}
      </optgroup>
    </select>
  )
}

// "1–50 von 394 Meldungen" und Auswahl der Seitengroesse
export function ListHead({ total, limit, offset, noun, onLimit, children }) {
  const from = total ? offset + 1 : 0
  const to = Math.min(offset + limit, total)
  return (
    <div className="list-head">
      <span><strong>{total}</strong> {noun}{total > limit && <span className="muted"> · angezeigt {from}–{to}</span>}</span>
      <span className="row">
        {children}
        <label className="muted small">
          pro Seite{' '}
          <select value={limit} onChange={(e) => onLimit(Number(e.target.value))} aria-label="Einträge pro Seite">
            {[25, 50, 100, 200, 500].map((n) => <option key={n} value={n}>{n}</option>)}
          </select>
        </label>
      </span>
    </div>
  )
}

export function RiskBadge({ level }) {
  if (!level) return <span className="badge badge-none">kein Treffer</span>
  return <span className={`badge risk-${level}`}>{label(RISK, level)}</span>
}

export function TrustBadge({ label: trust, score }) {
  if (!trust) return <span className="badge badge-none">nicht bewertet</span>
  const pct = score === null || score === undefined ? '' : ` ${Math.round(score * 100)} %`
  return <span className={`badge trust-${trust.toLowerCase()}`}>{label(TRUST, trust)}{pct}</span>
}

export function CategoryBadge({ category }) {
  if (!category) return <span className="badge badge-none">nicht analysiert</span>
  return <span className="badge badge-category">{label(CATEGORY, category)}</span>
}

export function StatusBadge({ status }) {
  return <span className={`badge status-${status}`}>{label(STATUS, status)}</span>
}

export function ErrorBox({ error }) {
  if (!error) return null
  const hint = error.status === 503 ? ' Die Datenbank ist noch nicht bereit.' : ''
  return (
    <div className="alert alert-error" role="alert">
      {error.message}{hint}
      {error.errors?.length > 0 && (
        <ul className="error-list">
          {error.errors.slice(0, 20).map((e, i) => (
            <li key={i}>{e.row !== undefined && `Zeile ${e.row}`}{e.field && `, ${e.field}`}: {e.message}</li>
          ))}
          {error.errors.length > 20 && <li>… und {error.errors.length - 20} weitere</li>}
        </ul>
      )}
    </div>
  )
}

export function Loading() {
  return <div className="muted loading">Wird geladen …</div>
}

export function Empty({ children }) {
  return <div className="empty">{children}</div>
}

export function Pagination({ total, limit, offset, onChange }) {
  if (!total || total <= limit) return null
  const page = Math.floor(offset / limit) + 1
  const pages = Math.ceil(total / limit)
  return (
    <div className="pagination">
      <button className="btn" disabled={page <= 1} onClick={() => onChange(offset - limit)}>Zurück</button>
      <span className="muted">Seite {page} von {pages} · {total} Einträge</span>
      <button className="btn" disabled={page >= pages} onClick={() => onChange(offset + limit)}>Weiter</button>
    </div>
  )
}

export function Card({ title, actions, children, className = '' }) {
  return (
    <section className={`card ${className}`}>
      {(title || actions) && (
        <header className="card-header">
          {title && <h2>{title}</h2>}
          {actions && <div className="card-actions">{actions}</div>}
        </header>
      )}
      {children}
    </section>
  )
}

// Filterwerte stehen in der URL (?q=...&min_risk=...), damit Links und "Zurück" funktionieren.
export function useUrlFilters(searchParams, setSearchParams, defaults = {}) {
  const values = { ...defaults }
  for (const [key, value] of searchParams.entries()) values[key] = value
  const set = (changes) => {
    const next = new URLSearchParams(searchParams)
    for (const [key, value] of Object.entries(changes)) {
      if (value === '' || value === null || value === undefined) next.delete(key)
      else next.set(key, value)
    }
    if (!('offset' in changes)) next.delete('offset')
    setSearchParams(next)
  }
  return [values, set]
}
