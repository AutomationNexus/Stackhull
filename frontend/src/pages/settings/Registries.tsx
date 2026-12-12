import { useState } from 'react'
import { api, ApiError, type Schemas } from '../../api/client'
import { useAction } from '../../api/useAction'
import { useApi } from '../../api/useApi'
import { Setting } from '../../components/settings/Setting'
import { Badge } from '../../components/ui/Badge'
import { Button } from '../../components/ui/Button'
import { PageHeader } from '../../components/ui/PageHeader'
import { Panel } from '../../components/ui/Panel'
import { fieldErrors } from '../../components/updates/digest'

type Entry = Schemas['RegistryOut']

export function Registries() {
  const list = useApi<Entry[]>('/api/registries')
  const [editing, setEditing] = useState<Entry | 'new' | null>(null)
  const [confirm, setConfirm] = useState<string | null>(null)
  const { error, run } = useAction()
  const remove = (host: string) =>
    run(async () => {
      await api(`/api/registries/${encodeURIComponent(host)}`, { method: 'DELETE' })
      setConfirm(null)
      list.reload()
    })
  return (
    <div className="stack nu-page">
      <PageHeader title="Registries" summary="Logins for private image registries. Passwords are write-only: the panel only says whether one is saved."
        actions={editing === null && <Button variant="primary" onClick={() => setEditing('new')}>Add registry</Button>} />
      {(list.error ?? error) && <p role="alert">{list.error ?? error}</p>}
      <Panel title="Registry logins" loading={!list.data && !list.error}>
        <ul className="nu-list" aria-label="Registries">
          {list.data?.map((r) => (
            <li key={r.host} className="nu-row">
              <div className="nu-head">
                <strong className="nu-name">{r.host}</strong>{' '}
                <span className="muted">{`${r.username}, password`}</span>{' '}
                <Badge tone={r.password_set ? 'ok' : 'warn'} dot>{r.password_set ? 'saved' : 'not set'}</Badge>
              </div>
              <div className="actions row">
                <Button size="sm" onClick={() => setEditing(r)}>{`Edit ${r.host}`}</Button>
                <Button size="sm" variant="danger" onClick={() => setConfirm(r.host)}>{`Delete ${r.host}`}</Button>
              </div>
              {confirm === r.host && (
                <div className="nu-confirm" role="alertdialog" aria-label={`Delete ${r.host}?`}>
                  <p>{`Delete ${r.host} and its stored password?`}</p>
                  <div className="actions row">
                    <Button size="sm" variant="danger" onClick={() => void remove(r.host)}>Confirm delete</Button>
                    <Button size="sm" variant="ghost" onClick={() => setConfirm(null)}>Keep</Button>
                  </div>
                </div>
              )}
            </li>
          ))}
        </ul>
        {list.data?.length === 0 && <p className="muted">No registry logins yet.</p>}
      </Panel>
      {editing !== null && (
        <Panel title={editing === 'new' ? 'New registry login' : `Registry ${editing.host}`}>
          <EntryForm key={editing === 'new' ? 'new' : editing.host} entry={editing === 'new' ? null : editing}
            onSaved={() => { setEditing(null); list.reload() }} onCancel={() => setEditing(null)} />
        </Panel>
      )}
    </div>
  )
}

function EntryForm({ entry, onSaved, onCancel }: { entry: Entry | null; onSaved: () => void; onCancel: () => void }) {
  const [host, setHost] = useState(entry?.host ?? '')
  const [username, setUsername] = useState(entry?.username ?? '')
  const [password, setPassword] = useState('')
  const [fields, setFields] = useState<Record<string, string>>({})
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  async function save() {
    const body = { username: username.trim(), password: password || null }
    setPassword('') // write-only: never held after the submit
    setFields({})
    setError(null)
    setBusy(true)
    try {
      await api(`/api/registries/${encodeURIComponent(host.trim())}`, { method: 'PUT', body })
      onSaved()
    } catch (e) {
      const f = fieldErrors(e)
      setFields(f)
      if (!Object.keys(f).length) setError(e instanceof ApiError ? e.message : 'Request failed')
    } finally {
      setBusy(false)
    }
  }
  const bad = (k: string) => fields[k] && <small className="field-error" role="alert">{fields[k]}</small>
  return (
    <form className="nu-form" aria-label={entry ? `Edit ${entry.host}` : 'Add registry'} onSubmit={(e) => { e.preventDefault(); void save() }}>
      <Setting label="Registry host" value={host} disabled={entry !== null} onChange={setHost} />
      {bad('host')}
      <Setting label="Username" value={username} onChange={setUsername} />
      {bad('username')}
      {/* write-only: starts empty, never prefilled, cleared on every submit */}
      <Setting label={entry ? 'Password (leave empty to keep)' : 'Password'} type="password" autoComplete="new-password"
        value={password} required={entry === null} onChange={setPassword} />
      {bad('password')}
      <div className="save-bar">
        {error && <p role="alert">{error}</p>}
        <Button onClick={onCancel}>Cancel</Button>
        <Button type="submit" variant="primary" busy={busy}>Save</Button>
      </div>
    </form>
  )
}
