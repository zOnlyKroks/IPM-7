import { Link } from 'react-router-dom'
import { formatDate } from '../labels.js'

// Wo die Meldungen in der Pipeline stehen: Uebersetzung (M1) -> KI-Analyse (M2). Jede Meldung zaehlt genau einmal.
const STAGES = [
  { key: 'analyzed', label: 'analysiert', className: 'stage-done' },
  { key: 'waiting_analysis', label: 'warten auf die KI-Analyse', className: 'stage-waiting' },
  { key: 'translation_pending', label: 'noch in der Übersetzung', className: 'stage-translating' },
  { key: 'analysis_failed', label: 'KI-Analyse fehlgeschlagen (wird erneut versucht)', className: 'stage-failed' },
  { key: 'translation_failed', label: 'Übersetzung fehlgeschlagen', className: 'stage-failed' },
]

export default function AnalysisProgress({ progress, compact = false }) {
  if (!progress || !progress.total) return null
  const { total, analyzed, last_analyzed_at: last } = progress
  const pct = Math.floor((analyzed / total) * 100)
  const open = total - analyzed
  const stages = STAGES.filter((s) => progress[s.key] > 0)

  return (
    <div className={`progress ${compact ? 'progress-compact' : ''}`}>
      <div className="progress-head">
        <span><strong>{analyzed}</strong> von {total} Meldungen analysiert ({pct} %)</span>
        {open > 0 && <Link to="/reports?analyzed=false" className="small">{open} noch nicht analysiert anzeigen</Link>}
      </div>
      <div className="progress-bar stacked" role="img"
           aria-label={stages.map((s) => `${progress[s.key]} ${s.label}`).join(', ')}>
        {stages.map((s) => (
          <span key={s.key} className={s.className} style={{ width: `${(progress[s.key] / total) * 100}%` }}
                title={`${progress[s.key]} ${s.label}`} />
        ))}
      </div>
      <div className="progress-legend small">
        {stages.map((s) => (
          <span key={s.key}>
            <span className={`legend-dot ${s.className}`} /> <strong>{progress[s.key]}</strong> {s.label}
          </span>
        ))}
        {!compact && last && <span className="muted">· letzte Analyse {formatDate(last)}</span>}
      </div>
    </div>
  )
}
