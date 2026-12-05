import { useState } from 'react'
import { api } from '../api.js'
import { useAuth } from '../auth.jsx'
import { Card, ErrorBox, Loading, useApi } from '../components/ui.jsx'
import { ROLE, formatDate, label } from '../labels.js'

function NewUserForm({ onSaved }) {
  const [form, setForm] = useState({ username: '', password: '', role: 'viewer' })
  const [error, setError] = useState(null)
  const set = (key) => (e) => setForm({ ...form, [key]: e.target.value })

  async function submit(event) {
    event.preventDefault()
    setError(null)
    try {
      await api('/api/users', { method: 'POST', body: form })
      setForm({ username: '', password: '', role: 'viewer' })
      onSaved()
    } catch (err) {
      setError(err)
    }
  }

  return (
    <form onSubmit={submit} className="form-inline">
      <ErrorBox error={error} />
      <input placeholder="Benutzername" value={form.username} onChange={set('username')} required pattern="[A-Za-z0-9._\-]{3,64}"
             title="3 bis 64 Zeichen: Buchstaben, Ziffern, Punkt, Unterstrich, Bindestrich" />
      <input type="password" placeholder="Startpasswort (mind. 10 Zeichen)" value={form.password} onChange={set('password')}
             required minLength={10} autoComplete="new-password" />
      <select value={form.role} onChange={set('role')}>
        {Object.entries(ROLE).map(([k, t]) => <option key={k} value={k}>{t}</option>)}
      </select>
      <button className="btn btn-primary">Anlegen</button>
    </form>
  )
}

export default function Users() {
  const { user: me } = useAuth()
  const { data, error, loading, reload } = useApi('/api/users')
  const [actionError, setActionError] = useState(null)

  async function update(user, body, confirmText) {
    if (confirmText && !window.confirm(confirmText)) return
    setActionError(null)
    try {
      await api(`/api/users/${user.id}`, { method: 'PATCH', body })
      reload()
    } catch (err) {
      setActionError(err)
    }
  }

  const [notice, setNotice] = useState(null)

  async function remove(user) {
    if (!window.confirm(`Benutzer „${user.username}“ löschen?\n\n`
      + 'Hat die Person schon etwas geändert, wird das Konto anonymisiert statt entfernt: Das Änderungsprotokoll '
      + 'bleibt so nachvollziehbar, das Konto ist danach gesperrt und der Name wieder frei.')) return
    setActionError(null)
    setNotice(null)
    try {
      const r = await api(`/api/users/${user.id}`, { method: 'DELETE' })
      setNotice(r.deleted === 'removed'
        ? `${user.username} wurde gelöscht.`
        : `${user.username} wurde anonymisiert und gesperrt. Im Änderungsprotokoll bleibt der Name als Nachweis stehen.`)
      reload()
    } catch (err) {
      setActionError(err)
    }
  }

  function resetPassword(user) {
    const password = window.prompt(`Neues Passwort für ${user.username} (mindestens 10 Zeichen):`)
    if (password) update(user, { password })
  }

  if (loading && !data) return <Loading />
  return (
    <>
      <header className="page-header">
        <h1>Benutzer</h1>
        <p className="muted">
          Betrachter sehen alles, Analysten bearbeiten zusätzlich Meldungen, Administratoren verwalten das System.
          Wer nur vorübergehend nicht zugreifen soll, wird deaktiviert. Beim Löschen werden Konten mit Einträgen im Änderungsprotokoll anonymisiert, damit es nachvollziehbar bleibt.
        </p>
      </header>
      <ErrorBox error={error || actionError} />
      {notice && <div className="alert alert-ok">{notice}</div>}
      <Card title="Neuer Benutzer"><NewUserForm onSaved={reload} /></Card>
      {data && (
        <div className="table-wrap">
          <table className="table">
            <thead><tr><th>Benutzer</th><th>Rolle</th><th>Status</th><th>Letzte Anmeldung</th><th /></tr></thead>
            <tbody>
              {data.map((u) => (
                <tr key={u.id} className={u.is_active ? '' : 'row-resolved'}>
                  <td>{u.username}{u.id === me.id && <span className="muted small"> (Sie)</span>}</td>
                  <td>
                    <select value={u.role} onChange={(e) => update(u, { role: e.target.value },
                      `Rolle von ${u.username} ändern? Die Person wird dabei abgemeldet.`)} aria-label="Rolle">
                      {Object.entries(ROLE).map(([k, t]) => <option key={k} value={k}>{t}</option>)}
                    </select>
                  </td>
                  <td>
                    {u.is_active ? 'aktiv' : 'deaktiviert'}
                    {u.locked_until && new Date(u.locked_until) > new Date() && (
                      <div className="small tone-bad">gesperrt bis {formatDate(u.locked_until)}</div>
                    )}
                  </td>
                  <td>{formatDate(u.last_login_at)}</td>
                  <td className="actions">
                    <button className="btn btn-small" onClick={() => resetPassword(u)}>Passwort zurücksetzen</button>
                    {u.is_active
                      ? <button className="btn btn-small btn-danger" onClick={() => update(u, { is_active: false },
                          `${u.username} deaktivieren? Die Person kann sich danach nicht mehr anmelden.`)}>Deaktivieren</button>
                      : <button className="btn btn-small" onClick={() => update(u, { is_active: true })}>Aktivieren</button>}
                    {u.id !== me.id && <button className="btn btn-small btn-danger" onClick={() => remove(u)}>Löschen</button>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          <p className="muted small">Rolle: {label(ROLE, me.role)}</p>
        </div>
      )}
    </>
  )
}
