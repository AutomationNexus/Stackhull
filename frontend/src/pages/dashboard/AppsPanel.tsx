/* The apps panel: the same installed apps the counters read, as a grid or a table (the choice
   remembered in `localStorage`), with per-app figures summed from the page's single stats poll and the
   lifecycle verbs the app page already uses. Every verb is a job; the toast names the job it queued. */
import { useState } from 'react'
import { Link } from 'react-router'
import { post, type Schemas } from '../../api/client'
import { useAction } from '../../api/useAction'
import { useStopConfirm } from '../../components/useStopConfirm'
import { AppIcon } from '../../components/AppIcon'
import { Button } from '../../components/ui/Button'
import { Badge, StatusDot } from '../../components/ui/Badge'
import { Panel } from '../../components/ui/Panel'
import { Table, type Column } from '../../components/ui/Table'
import { Toast, Toasts } from '../../components/ui/Toast'
import type { HostStatsState } from '../../hooks/useHostStats'
import { bytes, pct, useByApp, type AppUse } from './format'
import { tileLink, type Tile } from './appLink'
import type { Query } from './query'
import { StackView } from './StackView'
import { STATE_TONE } from './stateTone'
import { readView, writeView, type AppView } from './view'

const canStart = (a: Tile) => a.state === 'stopped' || a.state === 'absent'
const memory = (u: AppUse | undefined) => (u ? bytes(u.memory) : '—')
const cpu = (u: AppUse | undefined) => pct(u?.cpu)

export function AppsPanel({ apps, stats }: { apps: Query<Schemas['AppList']>; stats: HostStatsState }) {
  const [view, setView] = useState<AppView>(readView)
  const [note, setNote] = useState<string | null>(null)
  const [actionError, setActionError] = useState<string | null>(null)
  const { error: startError, run } = useAction()
  const rows = (apps.data?.apps ?? []) as Tile[]
  const use = useByApp(stats.data?.containers)

  const choose = (v: AppView) => {
    setView(v)
    writeView(v)
  }
  const start = (app: Tile) => {
    setActionError(null) // a stale Stop failure must not sit beside a later Start
    void run(async () => {
      const r = await post<Schemas['JobAccepted']>(`/api/apps/${app.id}/start`)
      setNote(`Start of ${app.name} queued (job ${r.job_id}).`)
      apps.reload()
    })
  }
  const queued = (app: Tile, verb: string, jobId: number) => {
    setNote(`${verb[0].toUpperCase()}${verb.slice(1)} of ${app.name} queued (job ${jobId}).`)
    apps.reload()
  }
  const actionFailed = actionError ?? startError

  return (
    <>
      <Panel title="Apps" loading={!apps.data && !apps.error}
        actions={
          <span className="seg" role="group" aria-label="Apps view">
            <button type="button" aria-pressed={view === 'grid'} onClick={() => choose('grid')}>Grid</button>
            <button type="button" aria-pressed={view === 'table'} onClick={() => choose('table')}>Table</button>
            <button type="button" aria-pressed={view === 'stack'} onClick={() => choose('stack')}>By stack</button>
          </span>
        }>
        {apps.error && <p role="alert">{apps.error}</p>}
        {apps.data && rows.length === 0 && <p>Nothing installed yet. <Link to="/store">Open the store</Link>.</p>}
        {rows.length > 0 && view === 'stack' && <StackView />}
        {rows.length > 0 && view === 'grid' && <ul className="tiles">{rows.map((a) => (
          <li key={a.id} className="tile">
            <AppIcon id={a.id} name={a.name} hasIcon={a.has_icon} />
            <Link to={`/apps/${a.id}`}>{a.name}</Link>
            <State app={a} />
            <span className="metrics">{`CPU ${cpu(use[a.id])} · Memory ${memory(use[a.id])}`}</span>
            <Actions app={a} onStart={start} onQueued={queued} onError={setActionError} />
          </li>
        ))}</ul>}
        {rows.length > 0 && view === 'table' && (
          <Table columns={columns(use, start, queued, setActionError)} rows={rows} rowKey={(a) => a.id} caption="Installed apps" />
        )}
      </Panel>
      {actionFailed && <p role="alert">{actionFailed}</p>}
      <Toasts>{note && <Toast tone="ok" onDismiss={() => setNote(null)}>{note}</Toast>}</Toasts>
    </>
  )
}

export function State({ app }: { app: Tile }) {
  // The dot never carries the meaning alone: the state word sits beside it. `absent` on an installed app reads
  // as "missing" (the same word the counters use), since it should be there but no container exists.
  // A pending update that only a manual apply takes (a floating tag's digest move) never reads as an auto update.
  const label = app.state === 'absent' ? 'missing' : app.state
  return (
    <span className="app-state">
      <StatusDot tone={STATE_TONE[app.state] ?? 'info'} />{label}
      {app.update_available && app.update_manual_only && <Badge>manual only</Badge>}
    </span>
  )
}

function Actions({ app, onStart, onQueued, onError }: {
  app: Tile
  onStart: (a: Tile) => void
  onQueued: (a: Tile, verb: string, jobId: number) => void
  onError: (message: string | null) => void
}) {
  const link = tileLink(app)
  const stop = useStopConfirm({
    appId: app.id, name: app.name,
    onStarted: (jobId, verb) => onQueued(app, verb, jobId),
    onError,
  })
  return (
    <div className="actions row">
      {link && <a href={link} target="_blank" rel="noreferrer">{`Open ${app.name}`}</a>}
      <Button size="sm" aria-label={`Restart ${app.name}`} disabled={stop.busy} onClick={() => void stop.act('restart')}>Restart</Button>
      {canStart(app)
        ? <Button size="sm" aria-label={`Start ${app.name}`} onClick={() => onStart(app)}>Start</Button>
        : <Button size="sm" aria-label={`Stop ${app.name}`} disabled={stop.busy} onClick={() => void stop.act('stop')}>Stop</Button>}
      {stop.dialog}
    </div>
  )
}

function columns(use: Record<string, AppUse>, onStart: (a: Tile) => void,
  onQueued: (a: Tile, verb: string, jobId: number) => void, onError: (message: string | null) => void): Column<Tile>[] {
  return [
    {
      key: 'name',
      label: 'App',
      render: (a) => (
        <span className="app-cell"><AppIcon id={a.id} name={a.name} hasIcon={a.has_icon} />
          <Link to={`/apps/${a.id}`}>{a.name}</Link></span>
      ),
    },
    { key: 'state', label: 'State', render: (a) => <State app={a} /> },
    { key: 'cpu', label: 'CPU', num: true, render: (a) => cpu(use[a.id]) },
    { key: 'memory', label: 'Memory', num: true, render: (a) => memory(use[a.id]) },
    { key: 'actions', label: 'Actions', render: (a) => <Actions app={a} onStart={onStart} onQueued={onQueued} onError={onError} /> },
  ]
}
