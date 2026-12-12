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

type Route = Schemas['ExternalRouteOut']
type Auth = Route['auth']

const path = (host: string) => `/api/edge/external-routes/${encodeURIComponent(host)}`

export function ExternalRoutes() {
  const list = useApi<Route[]>('/api/edge/external-routes')
  const [editing, setEditing] = useState<Route | 'new' | null>(null)
  const [confirm, setConfirm] = useState<string | null>(null)
  const { error, run } = useAction()
  const remove = (host: string) =>
    run(async () => {
      await api(path(host), { method: 'DELETE' })
      setConfirm(null)
      list.reload()
    })
  // The re-auth dialog is the client's: an auth-none change answers reauth_required and the call is retried once.
  const toggle = (r: Route) =>
    run(async () => {
      await api(path(r.host), { method: 'PUT', body: { enabled: !r.enabled } })
      list.reload()
    })
  return (
    <div className="stack nu-page">
      <PageHeader title="External routes"
        summary="Serve a host under your domain from a backend that is not a StackHull app. A route without the StackHull login is open to the internet."
        actions={editing === null && <Button variant="primary" onClick={() => setEditing('new')}>Add route</Button>} />
      {(list.error ?? error) && <p role="alert">{list.error ?? error}</p>}
      <Panel title="Routes" loading={!list.data && !list.error}>
        {list.data?.length === 0 && <p className="muted">No external routes yet.</p>}
        {!!list.data?.length && (
          <div className="table-wrap" tabIndex={0} role="region" aria-label="External routes">
            <table className="table">
              <thead>
                <tr><th>Host</th><th>Backend</th><th>TLS verify</th><th>Login</th><th>Enabled</th><th>Source</th><th>Actions</th></tr>
              </thead>
              <tbody>
                {list.data.map((r) => (
                  <tr key={r.host}>
                    <td>
                      <strong>{r.fqdn ?? 'pending: set a domain'}</strong>{' '}
                      {r.conflict && <Badge tone="fail" dot>{`conflict: ${r.conflict}`}</Badge>}
                    </td>
                    <td>{r.backend_url}</td>
                    <td>{r.backend_url.startsWith('https://') ? (r.tls_verify ? 'yes' : 'no') : 'n/a'}</td>
                    <td>{r.auth === 'sso' ? <Badge tone="ok" dot>SSO</Badge> : <Badge tone="warn" dot>no StackHull login</Badge>}</td>
                    <td>
                      <input type="checkbox" aria-label={`Enabled ${r.host}`} checked={r.enabled} onChange={() => void toggle(r)} />
                    </td>
                    <td>{r.source === 'migrate' ? 'imported from v1' : 'operator'}</td>
                    <td>
                      <div className="actions row">
                        <Button size="sm" onClick={() => setEditing(r)}>{`Edit ${r.host}`}</Button>
                        <Button size="sm" variant="danger" onClick={() => setConfirm(r.host)}>{`Delete ${r.host}`}</Button>
                      </div>
                      {confirm === r.host && (
                        <div className="nu-confirm" role="alertdialog" aria-label={`Delete ${r.host}?`}>
                          <p>{`Delete the route ${r.fqdn ?? r.host}? The host stops being served.`}</p>
                          <div className="actions row">
                            <Button size="sm" variant="danger" onClick={() => void remove(r.host)}>Confirm delete</Button>
                            <Button size="sm" variant="ghost" onClick={() => setConfirm(null)}>Keep</Button>
                          </div>
                        </div>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
      {editing !== null && (
        <Panel title={editing === 'new' ? 'New external route' : `Route ${editing.host}`}>
          <RouteForm key={editing === 'new' ? 'new' : editing.host} route={editing === 'new' ? null : editing}
            onSaved={() => { setEditing(null); list.reload() }} onCancel={() => setEditing(null)} />
        </Panel>
      )}
    </div>
  )
}

function RouteForm({ route, onSaved, onCancel }: { route: Route | null; onSaved: () => void; onCancel: () => void }) {
  const [host, setHost] = useState(route?.host ?? '')
  const [backend, setBackend] = useState(route?.backend_url ?? '')
  const [verify, setVerify] = useState(route?.tls_verify ?? true)
  const [auth, setAuth] = useState<Auth>(route?.auth ?? 'sso')
  const [fields, setFields] = useState<Record<string, string>>({})
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  async function save() {
    setFields({})
    setError(null)
    setBusy(true)
    const common = { backend_url: backend.trim(), tls_verify: verify, auth }
    try {
      if (route) await api(path(route.host), { method: 'PUT', body: common })
      else await api('/api/edge/external-routes', { method: 'POST', body: { host: host.trim(), ...common } })
      onSaved()
    } catch (e) {
      const f = fieldErrors(e)
      if (e instanceof ApiError && e.status === 409) f.host = e.message
      setFields(f)
      if (!Object.keys(f).length) setError(e instanceof ApiError ? e.message : 'Request failed')
    } finally {
      setBusy(false)
    }
  }
  const bad = (k: string) => fields[k] && <small className="field-error" role="alert">{fields[k]}</small>
  return (
    <form className="nu-form" aria-label={route ? `Edit ${route.host}` : 'Add route'} onSubmit={(e) => { e.preventDefault(); void save() }}>
      <Setting label="Host label" value={host} disabled={route !== null} required onChange={setHost} />
      {bad('host')}
      <Setting label="Backend URL" value={backend} placeholder="http://192.168.1.20:8080" required onChange={setBackend} />
      {bad('backend_url')}
      {backend.trim().startsWith('https://') && (
        <label className="row">
          <input type="checkbox" checked={verify} onChange={(e) => setVerify(e.target.checked)} /> Verify the backend certificate
        </label>
      )}
      <label className="field">
        Login
        <select value={auth} onChange={(e) => setAuth(e.target.value as Auth)}>
          <option value="sso">SSO (StackHull login)</option>
          <option value="none">None (open to the internet)</option>
        </select>
      </label>
      {bad('auth')}
      {auth === 'none' && <p className="muted" role="note">A route without the StackHull login needs you to confirm your password.</p>}
      <div className="save-bar">
        {error && <p role="alert">{error}</p>}
        <Button onClick={onCancel}>Cancel</Button>
        <Button type="submit" variant="primary" busy={busy}>Save</Button>
      </div>
    </form>
  )
}
