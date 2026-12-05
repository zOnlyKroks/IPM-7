import { Link } from 'react-router-dom'
import AnalysisProgress from '../components/AnalysisProgress.jsx'
import RunNow from '../components/RunNow.jsx'
import { Card, Empty, ErrorBox, Loading, REFRESH_MS, RiskBadge, StatusBadge, useApi } from '../components/ui.jsx'
import { ACTION, RISK, RISK_LEVELS, deadlineText, label } from '../labels.js'

function Stat({ value, title, to, tone }) {
  const body = (
    <>
      <span className={`stat-value ${tone ? `tone-${tone}` : ''}`}>{value ?? '–'}</span>
      <span className="stat-title">{title}</span>
    </>
  )
  return to ? <Link to={to} className="stat">{body}</Link> : <div className="stat">{body}</div>
}

export default function Dashboard() {
  // Laufend aktualisieren: neue Meldungen und Analysen kommen im Hintergrund dazu
  const { data, error, loading, reload } = useApi('/api/dashboard', null, { refreshMs: REFRESH_MS })
  if (loading && !data) return <Loading />
  if (error && !data) return <ErrorBox error={error} />

  const levels = data.findings_by_level
  const totalFindings = RISK_LEVELS.reduce((sum, level) => sum + levels[level], 0)

  return (
    <>
      <header className="page-header page-header-actions">
        <div>
          <h1>Übersicht</h1>
          <p className="muted">Was betrifft das Unternehmen gerade, und was ist zuerst zu tun?</p>
        </div>
        <RunNow onStarted={() => setTimeout(reload, 30000)} />
      </header>

      <div className="stats">
        <Stat value={levels.critical + levels.high} title="Kritische und hohe Treffer" to="/findings?min_risk=high&status=todo"
              tone={levels.critical + levels.high > 0 ? 'bad' : 'good'} />
        <Stat value={data.findings.overdue} title="Treffer mit überschrittener Frist" to="/findings?overdue=true&sort=deadline&status=todo"
              tone={data.findings.overdue > 0 ? 'bad' : 'good'} />
        <Stat value={data.findings.affected_assets} title="Betroffene Systeme" to="/assets" />
        <Stat value={data.reports.last_24h} title="Neue Meldungen (24 Std.)" to="/reports" />
        <Stat value={`${data.sources.active - data.sources.failing}/${data.sources.active}`} title="Quellen erreichbar"
              to="/sources" tone={data.sources.failing > 0 ? 'warn' : 'good'} />
      </div>

      <Card title="KI-Analyse der Meldungen">
        <AnalysisProgress progress={data.reports} />
      </Card>

      <Card title="Zu erledigende Treffer nach Risikostufe">
        {totalFindings === 0 ? (
          <Empty>Nichts zu erledigen. Kein System hat einen offenen, unbearbeiteten Treffer.</Empty>
        ) : (
          <>
            <div className="level-bar" role="img"
                 aria-label={RISK_LEVELS.map((l) => `${label(RISK, l)}: ${levels[l]}`).join(', ')}>
              {RISK_LEVELS.filter((l) => levels[l] > 0).map((l) => (
                <span key={l} className={`level-segment risk-${l}`} style={{ flexGrow: levels[l] }} />
              ))}
            </div>
            <div className="level-legend">
              {RISK_LEVELS.map((l) => (
                <Link key={l} to={`/findings?min_risk=${l}&status=todo`} className="legend-item">
                  <span className={`legend-dot risk-${l}`} />
                  {label(RISK, l)} <strong>{levels[l]}</strong>
                </Link>
              ))}
            </div>
          </>
        )}
        {data.findings.hidden_done > 0 && (
          <p className="muted small spacer">
            {data.findings.hidden_done} Treffer als erledigt oder nicht relevant markiert und hier nicht mitgezählt.{' '}
            <Link to="/findings">Alle Treffer anzeigen</Link>
          </p>
        )}
      </Card>

      <Card title="Zuerst bearbeiten" actions={<Link to="/findings?status=todo" className="btn">Alle zu erledigenden</Link>}>
        {data.top_findings.length === 0 ? (
          <Empty>Nichts zu erledigen.</Empty>
        ) : (
          <table className="table">
            <thead>
              <tr><th>Risiko</th><th>Meldung</th><th>System</th><th>Maßnahme</th><th>Frist</th><th>Status</th></tr>
            </thead>
            <tbody>
              {data.top_findings.map((f) => (
                <tr key={f.match_id}>
                  <td><RiskBadge level={f.risk_level} /> <span className="muted small">{Math.round(f.risk_score)}</span></td>
                  <td><Link to={`/findings/${f.match_id}`}>{f.title}</Link>{f.cve_id && <div className="muted small">{f.cve_id}</div>}</td>
                  <td>{f.asset_name}<div className="muted small">{f.component_name} {f.component_version}</div></td>
                  <td>{label(ACTION, f.action_code)}</td>
                  <td className={f.deadline_at && new Date(f.deadline_at) < new Date() ? 'tone-bad' : ''}>{deadlineText(f.deadline_at)}</td>
                  <td><StatusBadge status={f.work_status} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>

      {data.reports.contradictory_7d > 0 && (
        <div className="alert alert-warn">
          {data.reports.contradictory_7d} Meldung(en) der letzten 7 Tage widersprechen anderen Quellen.{' '}
          <Link to="/reports?trust_label=CONTRADICTORY">Ansehen</Link>
        </div>
      )}
    </>
  )
}
