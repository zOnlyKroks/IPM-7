import { Link, useSearchParams } from 'react-router-dom'
import {
  Empty, ErrorBox, ListHead, Loading, Pagination, REFRESH_MS, RiskBadge, RiskSelect, StatusBadge, useApi, useUrlFilters,
} from '../components/ui.jsx'
import { ACTION, STATUS, deadlineText, label } from '../labels.js'
import { SearchBox } from './Reports.jsx'

const DEFAULT_LIMIT = 50

export default function Findings() {
  const [searchParams, setSearchParams] = useSearchParams()
  const [filters, setFilters] = useUrlFilters(searchParams, setSearchParams, { sort: 'risk', limit: String(DEFAULT_LIMIT) })
  const limit = Number(filters.limit) || DEFAULT_LIMIT
  const { data, error, loading } = useApi('/api/findings', { ...filters, limit }, { refreshMs: REFRESH_MS })
  const pagination = data && <Pagination total={data.total} limit={limit} offset={data.offset} onChange={(offset) => setFilters({ offset })} />

  return (
    <>
      <header className="page-header">
        <h1>Betroffene Systeme</h1>
        <p className="muted">
          Offene Treffer: welche Systeme von einer Schwachstelle betroffen sind, wie dringend es ist und was zu tun ist.
        </p>
      </header>

      <div className="toolbar">
        <SearchBox value={filters.q} onSearch={(q) => setFilters({ q })} placeholder="CVE, System oder Software" />
        <RiskSelect filters={filters} setFilters={setFilters} />
        <select value={filters.origin || ''} onChange={(e) => setFilters({ origin: e.target.value })} aria-label="Herkunft">
          <option value="">Meldungen und Inventar</option>
          <option value="report">Nur aus Meldungen</option>
          <option value="inventory">Nur bekannte Lücken im Inventar</option>
        </select>
        <select value={filters.status || ''} onChange={(e) => setFilters({ status: e.target.value })} aria-label="Status">
          <option value="">Jeder Status</option>
          <option value="todo">Zu erledigen (neu oder in Bearbeitung)</option>
          {Object.entries(STATUS).map(([k, t]) => <option key={k} value={k}>{t}</option>)}
        </select>
        <label className="check">
          <input type="checkbox" checked={filters.overdue === 'true'}
                 onChange={(e) => setFilters({ overdue: e.target.checked ? 'true' : '' })} />
          Nur überfällige
        </label>
        <select value={filters.sort} onChange={(e) => setFilters({ sort: e.target.value })} aria-label="Sortierung">
          <option value="risk">Höchstes Risiko zuerst</option>
          <option value="risk_asc">Niedrigstes Risiko zuerst</option>
          <option value="deadline">Früheste Frist zuerst</option>
          <option value="newest">Neueste Bewertung zuerst</option>
        </select>
      </div>

      <ErrorBox error={error} />
      {loading && !data && <Loading />}
      {data && (
        <ListHead total={data.total} limit={limit} offset={data.offset} noun="offene Treffer" onLimit={(n) => setFilters({ limit: n })}>
          {pagination}
        </ListHead>
      )}
      {data && (data.items.length === 0 ? (
        <Empty>Keine offenen Treffer für diese Auswahl.</Empty>
      ) : (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr><th>Risiko</th><th>Schwachstelle</th><th>System</th><th>Software</th><th>Maßnahme</th><th>Frist</th><th>Status</th></tr>
            </thead>
            <tbody>
              {data.items.map((f) => (
                <tr key={f.match_id}>
                  <td><RiskBadge level={f.risk_level} /><div className="muted small">Score {Math.round(f.risk_score)}</div></td>
                  <td>
                    <Link to={`/findings/${f.match_id}`}>{f.cve_id || f.title}</Link>
                    {f.cve_id && <div className="muted small clamp">{f.title}</div>}
                    {!f.raw_item_id && <div className="muted small">aus dem Inventarabgleich</div>}
                  </td>
                  <td>{f.asset_name}<div className="muted small">{f.asset_key}{f.internet_exposed && ' · Internet'}</div></td>
                  <td>{f.component_name} {f.component_version}{!f.is_direct && <div className="muted small">indirekt</div>}</td>
                  <td>{label(ACTION, f.action_code)}</td>
                  <td className={f.deadline_at && new Date(f.deadline_at) < new Date() ? 'tone-bad' : ''}>{deadlineText(f.deadline_at)}</td>
                  <td><StatusBadge status={f.work_status} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ))}
      {pagination}
    </>
  )
}
