import { useState } from 'react'
import { useAuth } from '../auth.jsx'
import { Link, useParams } from 'react-router-dom'
import FalsePositive from '../components/FalsePositive.jsx'
import StatusEditor from '../components/StatusEditor.jsx'
import { Card, Empty, ErrorBox, Loading, RiskBadge, StatusBadge, TrustBadge, useApi } from '../components/ui.jsx'
import {
  ACTION, AUDIENCE, FACTOR, MATCH_METHOD, RISK, VERSION_STATUS, deadlineText, formatDate, formatPercent, label,
} from '../labels.js'
import { Meter } from './ReportDetail.jsx'

const RESOLVED_REASON = {
  version_not_affected: 'Version nicht mehr betroffen',
  component_removed: 'Software entfernt',
  asset_deactivated: 'System außer Betrieb',
  advisory_changed: 'Meldung geändert',
  suppressed: 'Als Fehlalarm markiert',
}

// Wer bei diesem Treffer benachrichtigt wuerde (Zustaendigkeit und Risikostufe der Empfaenger), nur fuer Admins
function WouldNotify({ matchId }) {
  const { data, error } = useApi(`/api/findings/${matchId}/recipients`)
  if (error) return <ErrorBox error={error} />
  if (!data) return <Loading />
  if (data.length === 0) {
    return <p className="muted small">Niemand: kein aktiver Empfänger ist für dieses System und diese Risikostufe eingetragen.</p>
  }
  return (
    <ul className="small plain-list">
      {data.map((r) => <li key={r.id}><strong>{r.name}</strong> <span className="muted">· {r.channel === 'webhook' ? r.webhook_format : r.channel}</span></li>)}
    </ul>
  )
}

function ScoreBreakdown({ breakdown, score }) {
  // Die Datenbank liefert JSON-Schluessel alphabetisch, angezeigt wird der wichtigste Faktor zuerst.
  const factors = Object.entries(breakdown?.factors || {}).sort(([, a], [, b]) => b.weight - a.weight)
  if (factors.length === 0) return <Empty>Keine Aufschlüsselung vorhanden.</Empty>
  return (
    <>
      <table className="table compact">
        <thead><tr><th>Faktor</th><th>Wert</th><th className="num">Punkte</th></tr></thead>
        <tbody>
          {factors.map(([name, f]) => (
            <tr key={name} className={f.missing ? 'row-missing' : ''}>
              <td>{label(FACTOR, name)}{f.missing && <div className="muted small">Wert fehlt, zählt 0</div>}</td>
              <td><Meter value={f.value} /> {formatPercent(f.value)}</td>
              <td className="num">{Number(f.points).toFixed(1)} / {f.weight}</td>
            </tr>
          ))}
        </tbody>
        <tfoot><tr><td colSpan={2}>Risiko-Score</td><td className="num"><strong>{Math.round(score)}</strong> / 100</td></tr></tfoot>
      </table>
      {breakdown.floor_applied && (
        <p className="small">
          Mindeststufe angewendet: {label(RISK, breakdown.floor_applied.from)} → {label(RISK, breakdown.floor_applied.to)}
          {' '}(aktiv ausgenutzt, aus dem Internet erreichbar, Version sicher betroffen).
        </p>
      )}
      {breakdown.cap_applied && (
        <p className="small">
          Höchststufe begrenzt: {label(RISK, breakdown.cap_applied.from)} → {label(RISK, breakdown.cap_applied.to)}
          {' '}(Treffer ohne gesicherte Versionsangabe).
        </p>
      )}
    </>
  )
}

export default function FindingDetail() {
  const { id } = useParams()
  const { data: f, error, loading, reload } = useApi(`/api/findings/${id}`)
  const { can } = useAuth()
  const [audience, setAudience] = useState('it_security')

  if (loading && !f) return <Loading />
  if (error) return <ErrorBox error={error} />

  const recommendations = f.recommendations || {}
  const audiences = Object.keys(AUDIENCE).filter((key) => recommendations[key])
  const shownAudience = recommendations[audience] ? audience : audiences[0]
  const manualChecks = Array.isArray(f.manual_checks) ? f.manual_checks : []

  return (
    <>
      <nav className="breadcrumb"><Link to="/findings">Betroffene Systeme</Link> / Treffer {f.match_id}</nav>
      <header className="page-header">
        <h1>{f.asset_name}: {f.cve_id || f.title}</h1>
        <div className="badges">
          <RiskBadge level={f.risk_level} />
          <StatusBadge status={f.work_status} />
          {f.status === 'resolved' && (
            <span className="badge badge-none">Erledigt: {label(RESOLVED_REASON, f.resolved_reason)}</span>
          )}
        </div>
        <p className="muted small">
          {f.raw_item_id
            ? <>Aus der Meldung <Link to={`/reports/${f.raw_item_id}`}>„{f.title}“</Link></>
            : <>Bekannte Schwachstelle aus dem Abgleich des Inventars mit der NVD</>}
          {' · '}<a href={f.url} target="_blank" rel="noreferrer noopener">Quelle öffnen ↗</a>
        </p>
      </header>

      <div className="grid-2">
        <div className="stack">
          <Card title="Was ist zu tun?">
            <div className="todo">
              <div>
                <div className="todo-action">{label(ACTION, f.action_code)}</div>
                <div className={f.deadline_at && new Date(f.deadline_at) < new Date() ? 'tone-bad' : 'muted'}>
                  Frist: {f.deadline_at ? `${formatDate(f.deadline_at)} (${deadlineText(f.deadline_at)})` : 'keine'}
                </div>
              </div>
            </div>
            {audiences.length > 0 ? (
              <>
                <div className="tabs" role="tablist">
                  {audiences.map((key) => (
                    <button key={key} role="tab" aria-selected={shownAudience === key}
                            className={shownAudience === key ? 'active' : ''} onClick={() => setAudience(key)}>
                      {label(AUDIENCE, key)}
                    </button>
                  ))}
                </div>
                <p className="recommendation">{recommendations[shownAudience]}</p>
              </>
            ) : <Empty>Noch keine Empfehlung formuliert.</Empty>}
            {manualChecks.length > 0 && (
              <>
                <h3>Bitte manuell prüfen</h3>
                <ul>{manualChecks.map((c, i) => <li key={i}>{typeof c === 'string' ? c : c.text || c.check || JSON.stringify(c)}</li>)}</ul>
              </>
            )}
          </Card>

          <Card title="Belege">
            {f.evidence?.length ? (
              <ul className="evidence">
                {f.evidence.map((e, i) => (
                  <li key={i}>
                    {e.claim_text}
                    {e.source_url && <> · <a href={e.source_url} target="_blank" rel="noreferrer noopener">Quelle ↗</a></>}
                    {e.raw_item_id && <> · <Link to={`/reports/${e.raw_item_id}`}>Meldung</Link></>}
                  </li>
                ))}
              </ul>
            ) : <Empty>Keine Belege gespeichert.</Empty>}
          </Card>

          <Card title="Wie kommt das Risiko zustande?">
            <ScoreBreakdown breakdown={f.factor_breakdown} score={f.risk_score} />
            <p className="muted small">Bewertet am {formatDate(f.assessed_at)}</p>
          </Card>
        </div>

        <div className="stack">
          <Card title="Bearbeitung">
            {f.raw_item_id ? (
              <>
                <StatusBadge status={f.work_status} />
                {f.work_note && <p>{f.work_note}</p>}
                <p className="muted small">
                  Der Status gilt für alle Treffer der Meldung und wird dort geändert:{' '}
                  <Link to={`/reports/${f.raw_item_id}`}>zur Meldung</Link>
                </p>
              </>
            ) : (
              <StatusEditor path={`/api/findings/${f.match_id}/status`}
                            current={{ status: f.work_status, note: f.work_note }} onSaved={reload} />
            )}
            <FalsePositive finding={f} onChanged={reload} />
          </Card>

          {can('admin') && (
            <Card title="Wer wird benachrichtigt?">
              <WouldNotify matchId={f.match_id} />
              <p className="muted small"><Link to="/notifications">Empfänger und Zuständigkeiten bearbeiten</Link></p>
            </Card>
          )}

          <Card title="Betroffenes System">
            <dl className="facts">
              <div><dt>System</dt><dd>{f.asset_name} ({f.asset_key})</dd></div>
              <div><dt>Kritikalität</dt><dd>{f.criticality} von 5</dd></div>
              <div><dt>Internet</dt><dd>{f.internet_exposed ? 'aus dem Internet erreichbar' : 'nur intern'}</dd></div>
              <div><dt>Software</dt><dd>{f.component_vendor} {f.component_name} {f.component_version}</dd></div>
              {f.dependency_path_names?.length > 1 && (
                <div><dt>Abhängigkeit</dt><dd>{f.dependency_path_names.join(' → ')}</dd></div>
              )}
            </dl>
          </Card>

          <Card title="Wie sicher ist der Treffer?">
            <dl className="facts">
              <div><dt>Abgleich über</dt><dd>{label(MATCH_METHOD, f.match_method)}</dd></div>
              <div><dt>Version</dt><dd>{label(VERSION_STATUS, f.version_status)}</dd></div>
              <div><dt>Sicherheit</dt><dd><Meter value={f.confidence} /> {formatPercent(f.confidence)}</dd></div>
              {f.trust_label && <div><dt>Glaubwürdigkeit</dt><dd><TrustBadge label={f.trust_label} score={f.trust_score} /></dd></div>}
            </dl>
          </Card>
        </div>
      </div>
    </>
  )
}
