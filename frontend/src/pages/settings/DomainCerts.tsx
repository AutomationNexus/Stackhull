import { useState } from 'react'
import { api, ApiError, post, type Schemas } from '../../api/client'
import { useAction } from '../../api/useAction'
import { useApi } from '../../api/useApi'
import { AppCertsTable } from '../../components/certs/AppCertsTable'
import { CertAddForm } from '../../components/certs/CertAddForm'
import { CertRow } from '../../components/certs/CertRow'
import { DomainCertsForm } from '../../components/certs/DomainCertsForm'
import { RawTcpRoutes } from '../../components/certs/RawTcpRoutes'
import { TraefikDashboard } from '../../components/certs/TraefikDashboard'
import { JobView } from '../../components/JobView'
import { ReauthDialog } from '../../components/ReauthDialog'
import { Button } from '../../components/ui/Button'
import { PageHeader } from '../../components/ui/PageHeader'
import { Panel } from '../../components/ui/Panel'

/**
 * Settings → Domain & certs: `default`'s settings (the shared DomainCertsForm), every named
 * certificate with its actions, an add form and the per-app assignment. Every refusal is the
 * server's own message; removal asks for the password first and the list then comes from a reload.
 */
export function DomainCerts() {
  const list = useApi<Schemas['CertOut'][]>('/api/certs')
  const status = useApi<Schemas['StatusOut']>('/api/certs/status')
  const assigned = useApi<Schemas['AssignmentOut'][]>('/api/certs/assignments')
  const [jobId, setJobId] = useState<number | null>(null)
  const [saved, setSaved] = useState(false)
  const [edgeRev, setEdgeRev] = useState(0) // the dashboard toggle re-reads the domain after a save
  const [running, setRunning] = useState(false)
  const [note, setNote] = useState<string | null>(null)
  const [removing, setRemoving] = useState<string | null>(null)
  const [refused, setRefused] = useState<{ name: string; message: string } | null>(null)
  const { error, run } = useAction()

  const reload = () => {
    list.reload()
    status.reload()
    assigned.reload()
  }
  const start = (id: number) => { setJobId(id); setRunning(true) }
  const issue = () => run(async () => start((await post<Schemas['JobAccepted']>('/api/certs/issue')).job_id))
  const renew = (name: string) =>
    run(async () => {
      setNote(null)
      setRefused(null)
      const r = await post<Schemas['RenewOut']>(`/api/certs/${encodeURIComponent(name)}/renew`)
      if (r.job_id === null) setNote(r.message)
      else start(r.job_id)
    })

  async function remove(name: string) {
    setRefused(null)
    try {
      await api(`/api/certs/${encodeURIComponent(name)}`, { method: 'DELETE' })
    } catch (e) {
      setRefused({ name, message: e instanceof ApiError ? e.message : 'Request failed' })
    }
    reload()
  }

  const end = () => {
    setRunning(false)
    reload()
  }

  return (
    <div className="stack certs">
      <PageHeader
        title="Domain & certs"
        summary="The panel's domain and its default certificate, any named certificates, and which app uses which."
        actions={<Button variant="primary" disabled={running} onClick={() => void issue()}>Issue now</Button>}
      />
      <Panel title="Domain and default certificate">
        <DomainCertsForm submitLabel="Save" onSaved={() => { setSaved(true); setEdgeRev((n) => n + 1); status.reload() }} />
        {saved && <p role="status">Saved.</p>}
      </Panel>
      <Panel title="Traefik dashboard">
        <TraefikDashboard key={edgeRev} />
      </Panel>
      <Panel title="Raw TCP routes">
        <RawTcpRoutes key={edgeRev} />
      </Panel>
      <Panel title="Certificates">
        {list.error && <p role="alert">{list.error}</p>}
        <ul className="cert-list" aria-label="Certificates">
          {list.data?.map((c) => (
            <CertRow key={c.name} cert={c} busy={running}
              check={status.data?.certs.find((s) => s.name === c.name)}
              error={refused?.name === c.name ? refused.message : null}
              onRenew={(n) => void renew(n)} onRemove={setRemoving} />
          ))}
        </ul>
        {list.data?.length === 0 && <p className="muted">No named certificates yet.</p>}
        {error && <p role="alert">{error}</p>}
        {note && <p role="status">{note}</p>}
      </Panel>
      <Panel title="Add a certificate">
        <CertAddForm onAdded={reload} />
      </Panel>
      <Panel title="App certificates">
        {assigned.error && <p role="alert">{assigned.error}</p>}
        <AppCertsTable rows={assigned.data ?? []} certs={list.data?.map((c) => c.name) ?? []} onChanged={reload} />
      </Panel>
      {jobId !== null && <JobView key={jobId} jobId={jobId} onEnd={end} />}
      {removing !== null && (
        <ReauthDialog
          onDone={(ok) => {
            const name = removing
            setRemoving(null)
            if (ok) void remove(name)
          }}
        />
      )}
    </div>
  )
}
