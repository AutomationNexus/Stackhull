/* Apps → App links (formerly System → Connections): every app-to-app link as a
   consumer × provider matrix. Each cell carries a StatusDot
   beside its status word (colour is never the only cue), the capability and the mode; "Sync all" runs the
   existing sync job and the matrix reloads when it ends. Per-link changes live on the app's Connections tab. */
import { useState } from 'react'
import { Link } from 'react-router'
import { post, type Schemas } from '../../api/client'
import { useAction } from '../../api/useAction'
import { useApi } from '../../api/useApi'
import { JobView } from '../../components/JobView'
import { DEFERRED_NOTE, linkStatus } from '../../components/links/linkStatus'
import { StatusDot } from '../../components/ui/Badge'
import { Button } from '../../components/ui/Button'
import { PageHeader } from '../../components/ui/PageHeader'
import { Panel } from '../../components/ui/Panel'

type L = Schemas['LinkOut']

/** Consumers down, providers across; a cell lists the capabilities between the two with status and mode. */
export function Connections() {
  const links = useApi<L[]>('/api/links')
  const { error, run } = useAction()
  const [jobId, setJobId] = useState<number | null>(null)
  const [running, setRunning] = useState(false)

  const syncAll = () =>
    run(async () => {
      setRunning(true)
      try {
        setJobId((await post<Schemas['JobAccepted']>('/api/links/sync-all', {})).job_id)
      } catch (e) {
        setRunning(false)
        throw e
      }
    })
  const data = links.data ?? []
  const consumers = [...new Set(data.map((l) => l.consumer))].sort()
  const providers = [...new Set(data.map((l) => l.provider))].sort()
  return (
    <div className="stack system-ops">
      <PageHeader
        title="App links"
        summary="App-to-app links: which app feeds which, consumers down, providers across."
        actions={<Button disabled={running} onClick={() => void syncAll()}>Sync all</Button>}
      />
      {(error ?? links.error) && <p role="alert">{error ?? links.error}</p>}
      <Panel title="Links" loading={!links.data && !links.error}>
        {links.data && data.length === 0 && <p>No app is connected to another yet.</p>}
        {data.length > 0 && (
          <div className="table-wrap" tabIndex={0} role="region" aria-label="Active connections">
            <table className="table link-matrix">
              <thead>
                <tr><th scope="col">Consumer</th>{providers.map((p) => <th key={p} scope="col">{p}</th>)}</tr>
              </thead>
              <tbody>
                {consumers.map((c) => (
                  <tr key={c}>
                    <th scope="row"><Link to={`/apps/${c}`}>{c}</Link></th>
                    {providers.map((p) => (
                      <td key={p}>
                        {data.filter((l) => l.consumer === c && l.provider === p).map((l) => {
                          const st = linkStatus(l)
                          return (
                            <div key={l.id} className="link-cell" title={st.deferred ? `Deferred ${DEFERRED_NOTE}` : l.last_error ?? undefined}>
                              <StatusDot tone={st.tone} />
                              <span>{l.capability}</span>
                              <span className="link-status">{st.label}</span>
                              <span className="muted">{l.mode}</span>
                            </div>
                          )
                        })}
                      </td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
      {jobId !== null && <JobView key={jobId} jobId={jobId} onEnd={() => { setRunning(false); links.reload() }} />}
    </div>
  )
}
