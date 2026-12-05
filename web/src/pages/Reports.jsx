import { useEffect, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import AnalysisProgress from '../components/AnalysisProgress.jsx'
import {
  CategoryBadge, Empty, ErrorBox, ListHead, Loading, Pagination, REFRESH_MS, RiskBadge, RiskSelect, StatusBadge, TrustBadge,
  useApi, useUrlFilters,
} from '../components/ui.jsx'
import { CATEGORY, STATUS, TRUST, formatDate } from '../labels.js'

const DEFAULT_LIMIT = 50

function Select({ value, onChange, options, placeholder }) {
  return (
    <select value={value || ''} onChange={(e) => onChange(e.target.value)}>
      <option value="">{placeholder}</option>
      {Object.entries(options).map(([key, text]) => <option key={key} value={key}>{text}</option>)}
    </select>
  )
}

export function SearchBox({ value, onSearch, placeholder }) {
  const [text, setText] = useState(value || '')
  useEffect(() => setText(value || ''), [value])
  return (
    <form className="search" onSubmit={(e) => { e.preventDefault(); onSearch(text.trim()) }}>
      <input type="search" value={text} placeholder={placeholder} onChange={(e) => setText(e.target.value)} />
      <button className="btn">Suchen</button>
    </form>
  )
}

export default function Reports() {
  const [searchParams, setSearchParams] = useSearchParams()
  const [filters, setFilters] = useUrlFilters(searchParams, setSearchParams, { sort: 'newest', limit: String(DEFAULT_LIMIT) })
  const limit = Number(filters.limit) || DEFAULT_LIMIT
  // Alle Meldungen, egal ob sie uns betreffen; neue kommen laufend dazu, deshalb regelmaessig aktualisieren
  const { data, error, loading } = useApi('/api/reports', { ...filters, limit }, { refreshMs: REFRESH_MS })
  const { data: progress } = useApi('/api/reports/progress', null, { refreshMs: REFRESH_MS })
  const pagination = data && <Pagination total={data.total} limit={limit} offset={data.offset} onChange={(offset) => setFilters({ offset })} />

  return (
    <>
      <header className="page-header">
        <h1>Meldungen</h1>
        <p className="muted">
          Alle gesammelten Meldungen, ob sie uns betreffen oder nicht, mit KI-Analyse, Glaubwürdigkeit und Bezug zum
          eigenen Inventar. Die Liste aktualisiert sich alle 30 Sekunden.
        </p>
        <AnalysisProgress progress={progress} compact />
      </header>

      <div className="toolbar">
        <SearchBox value={filters.q} onSearch={(q) => setFilters({ q })} placeholder="Titel, Inhalt oder CVE-Nummer" />
        <RiskSelect filters={filters} setFilters={setFilters} withNone />
        <Select value={filters.affected} onChange={(v) => setFilters({ affected: v })}
                options={{ true: 'Betrifft uns', false: 'Betrifft uns nicht' }} placeholder="Alle Meldungen" />
        <Select value={filters.analyzed} onChange={(v) => setFilters({ analyzed: v })}
                options={{ true: 'Nur analysierte', false: 'Noch nicht analysiert' }} placeholder="Analysiert und wartend" />
        <Select value={filters.category} onChange={(v) => setFilters({ category: v })} options={CATEGORY} placeholder="Alle Kategorien" />
        <Select value={filters.trust_label} onChange={(v) => setFilters({ trust_label: v })} options={TRUST} placeholder="Jede Glaubwürdigkeit" />
        <Select value={filters.status} onChange={(v) => setFilters({ status: v })} options={STATUS} placeholder="Jeder Status" />
        <select value={filters.sort} onChange={(e) => setFilters({ sort: e.target.value })} aria-label="Sortierung">
          <option value="newest">Neueste zuerst</option>
          <option value="risk">Höchstes Risiko zuerst</option>
          <option value="risk_asc">Niedrigstes Risiko zuerst</option>
          <option value="trust">Glaubwürdigste zuerst</option>
        </select>
      </div>

      <ErrorBox error={error} />
      {loading && !data && <Loading />}
      {data && (
        <ListHead total={data.total} limit={limit} offset={data.offset} noun={data.total === 1 ? 'Meldung' : 'Meldungen'}
                  onLimit={(n) => setFilters({ limit: n })}>
          {pagination}
        </ListHead>
      )}
      {data && (data.items.length === 0 ? (
        <Empty>Keine Meldungen für diese Auswahl.</Empty>
      ) : (
        <div className="report-list">
          {data.items.map((r) => (
            <Link key={r.id} to={`/reports/${r.id}`} className={`report-row ${r.risk_level ? `edge-${r.risk_level}` : ''}`}>
              <div className="report-main">
                <div className="report-title">{r.title}</div>
                {r.summary && <p className="report-summary">{r.summary}</p>}
                <div className="report-meta muted small">
                  {r.source_name} · {formatDate(r.published_at)}
                  {r.cve_ids.length > 0 && <> · {r.cve_ids.slice(0, 3).join(', ')}{r.cve_ids.length > 3 && ' …'}</>}
                </div>
              </div>
              <div className="report-badges">
                <RiskBadge level={r.risk_level} />
                {r.finding_count > 0 && <span className="muted small">{r.finding_count} Treffer</span>}
                <CategoryBadge category={r.category} />
                <TrustBadge label={r.trust_label} score={r.trust_score} />
                {r.status !== 'new' && <StatusBadge status={r.status} />}
              </div>
            </Link>
          ))}
        </div>
      ))}
      {pagination}
    </>
  )
}
