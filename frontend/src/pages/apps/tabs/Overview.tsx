import { useState } from 'react'
import { ApiError, api, type Schemas } from '../../../api/client'
import { useApi } from '../../../api/useApi'
import { useStopConfirm } from '../../../components/useStopConfirm'
import { Badge, StatusDot, type Tone } from '../../../components/ui/Badge'
import { Button } from '../../../components/ui/Button'
import { KeyValue } from '../../../components/ui/KeyValue'
import { Meter } from '../../../components/ui/Meter'
import { Panel } from '../../../components/ui/Panel'
import { Skeleton } from '../../../components/ui/Skeleton'
import { useAppStats } from '../../../hooks/useAppStats'
import { safeHref } from '../../../lib/safeHref'
import { pct } from '../../dashboard/format'
import { bytes } from '../../system/format'
import { stackLabel } from '../../store/groups'

type Checklist = Schemas['ChecklistOut']
type Stats = Schemas['ContainerStats']

/** The app's status word: the deployment's, or whether it is installed at all. */
const statusOf = (app: Schemas['AppDetail']) =>
  app.installed ? (app.deployment?.status ?? 'installed') : 'not installed'

/** The tone a status word gets; the word itself is always shown beside it (or names the dot). */
function toneOf(status: string): Tone {
  if (['active', 'running', 'healthy', 'ok', 'succeeded'].includes(status)) return 'ok'
  if (['failed', 'error', 'unhealthy', 'dead', 'interrupted'].includes(status)) return 'fail'
  if (['not installed', 'stopped', 'exited', 'paused', 'queued', 'restarting'].includes(status)) return 'warn'
  return 'info'
}

/** The page header's dot: named for assistive tech; the Overview spells the word out beside its badge. */
export function AppStatusDot({ app }: { app: Schemas['AppDetail'] }) {
  const status = statusOf(app)
  return <StatusDot tone={toneOf(status)} label={`Status: ${status}`} />
}

const load = (p: number) => (p >= 90 ? 'fail' : p >= 75 ? 'warn' : undefined)

/** Manual steps the operator still has to do in the app, with ticks kept in activity. */
function ChecklistPanel({ id }: { id: string }) {
  const loaded = useApi<Checklist>(`/api/apps/${id}/checklist`)
  const [latest, setLatest] = useState<Checklist | null>(null)
  const [error, setError] = useState<string | null>(null)
  const items = (latest ?? loaded.data)?.items ?? []

  async function tick(itemId: string, done: boolean) {
    setError(null)
    try {
      setLatest(await api<Checklist>(`/api/apps/${id}/checklist/${itemId}`, { method: 'PUT', body: { done } }))
    } catch (e) {
      setError(e instanceof ApiError ? e.message : 'Request failed')
    }
  }

  if (loaded.error) return <p role="alert">{loaded.error}</p>
  if (items.length === 0 && !error) return null
  return (
    <Panel title="Checklist">
      {error && <p role="alert">{error}</p>}
      <ul className="checks">
        {items.map((i) => {
          const href = safeHref(i.url)
          return (
            <li key={i.id}>
              <label>
                <input type="checkbox" checked={i.done} onChange={(e) => void tick(i.id, e.target.checked)} />
                {` ${i.title}`}
              </label>
              {href && <> <a href={href} target="_blank" rel="noreferrer">Open</a></>}
            </li>
          )
        })}
      </ul>
    </Panel>
  )
}

/** The VPN container was recreated, so this app still points at the old one: restart re-joins it. */
function StaleVpn({ id, name, busy, onJob }: { id: string; name: string; busy: boolean; onJob: (jobId: number) => void }) {
  const [error, setError] = useState<string | null>(null)
  const stop = useStopConfirm({ appId: id, name, onStarted: (jobId) => onJob(jobId), onError: setError })
  return (
    <div role="status" data-tone="warn" className="app-notice">
      <p>The VPN container was recreated. Restart this app to join the new one.</p>
      {error && <p role="alert">{error}</p>}
      <Button variant="primary" disabled={busy || stop.busy} onClick={() => void stop.act('restart')}>Restart</Button>
      {stop.dialog}
    </div>
  )
}

/** One container's CPU and memory, or why there are none: never a zero standing in for "unknown". */
function Figures({ name, row, sampled }: { name: string; row?: Stats; sampled: boolean }) {
  if (!sampled) return <span className="app-figures" aria-busy="true"><Skeleton lines={2} width="160px" /></span>
  if (!row) return <span className="app-figures muted">No figures (not running)</span>
  const cpu = row.cpu_percent
  const mem = row.memory_percent
  const used = bytes(row.memory_used)
  return (
    <span className="app-figures">
      <span className="app-figure">
        <span className="muted">CPU</span>
        {cpu === null
          ? <span className="muted">measuring</span>
          : <Meter label={`CPU of ${name}`} value={cpu} max={Math.max(100, cpu)} tone={load(cpu)} text={pct(cpu)} />}
        {cpu !== null && <span className="num">{pct(cpu)}</span>}
      </span>
      <span className="app-figure">
        <span className="muted">Memory</span>
        {mem !== null && (
          <Meter label={`Memory of ${name}`} value={mem} tone={load(mem)} text={`${used} of ${bytes(row.memory_limit)}`} />
        )}
        <span className="num">{mem === null ? used : `${used} / ${bytes(row.memory_limit)}`}</span>
      </span>
    </span>
  )
}

/** The containers with their live figures from `useAppStats` (the only interval on this page). */
function Containers({ app }: { app: Schemas['AppDetail'] }) {
  const stats = useAppStats(app.id, app.containers.length > 0)
  const age = stats.data?.age_seconds ?? null
  const sampled = age !== null
  const rows = new Map((stats.data?.containers ?? []).map((r) => [r.name, r]))
  // A failed poll with nothing to show says so above, instead of a skeleton that never ends.
  const failed = stats.error !== undefined && stats.data === undefined
  return (
    <Panel title="Containers" actions={sampled ? <span className="muted">{`sampled ${Math.round(age)} s ago`}</span> : undefined}>
      {stats.error && <p className="app-warn"><Badge tone="warn" dot>Live figures unavailable</Badge>{` ${stats.error}`}</p>}
      {app.containers.length === 0 && <p className="muted">No containers.</p>}
      <ul aria-label="Containers" className="app-containers">
        {app.containers.map((c) => (
          <li key={c.name}>
            <span className="app-container-name">{`${c.name}: ${c.state ?? 'unknown'}${c.health ? ` (${c.health})` : ''}`}</span>
            {!failed && <Figures name={c.name} row={rows.get(c.name)} sampled={sampled} />}
          </li>
        ))}
      </ul>
    </Panel>
  )
}

/** `stack` is the stack's title as the page looked it up from `/api/stacks`; without it the group id (or Built in / Custom) shows. */
export function Overview({ app, stack, busy = false, onJob }: {
  app: Schemas['AppDetail']
  stack?: string
  busy?: boolean
  onJob?: (jobId: number) => void
}) {
  const status = statusOf(app)
  const d = app.deployment
  const ports = (app.binds ?? []).map((b) => `${b.host_ip}:${b.host_port} -> ${b.container_port}/${b.proto}`)
  const facts = [
    { term: 'Stack', value: stack ?? stackLabel(app.group) },
    { term: 'Requires', value: app.requires.length ? app.requires.join(', ') : 'nothing' },
    ...(d ? [{ term: 'Revision', value: `${d.rev}${d.created_at ? `, ${d.created_at}` : ''}` }] : []),
    ...(app.last_job ? [{ term: 'Last job', value: `${app.last_job.kind} ${app.last_job.status} (job ${app.last_job.id})` }] : []),
    ...(ports.length ? [{ term: 'Ports', value: ports.join(', ') }] : []),
    ...(app.addresses?.length ? [{ term: 'Addresses', value: app.addresses.map((a) => `${a.address} (${a.network})`).join(', ') }] : []),
  ]
  return (
    <div className="stack app-overview">
      {app.vpn_namespace_stale && onJob && <StaleVpn id={app.id} name={app.name} busy={busy} onJob={onJob} />}
      <Panel title="Details">
        <p className="app-status">Status: <Badge tone={toneOf(status)} dot>{status}</Badge>{app.vpn_applied === false && <> <Badge tone="fail">VPN not applied</Badge></>}</p>
        <KeyValue label="Facts" items={facts} />
      </Panel>
      {app.installed && <Containers app={app} />}
      {app.installed && <ChecklistPanel id={app.id} />}
    </div>
  )
}
