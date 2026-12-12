import { lazy, Suspense, useState } from 'react'
import { useParams } from 'react-router'
import type { Schemas } from '../../api/client'
import { useApi } from '../../api/useApi'
import { AppIcon } from '../../components/AppIcon'
import { JobView } from '../../components/JobView'
import { PageHeader } from '../../components/ui/PageHeader'
import { Tabs } from '../../components/ui/Tabs'
import { tileLink } from '../dashboard/appLink'
import { stackLabel } from '../store/groups'
import { Actions } from './tabs/Actions'
import { Connections } from './tabs/Connections'
import { Credentials } from './tabs/Credentials'
import { Logs } from './tabs/Logs'
import { AppStatusDot, Overview } from './tabs/Overview'
import { Settings } from './tabs/Settings'
import { SwitchSection } from './SwitchBanner'
import { GenerationUpgrade } from './GenerationUpgrade'

// xterm is large and only needed once a shell is opened, so the tab loads on demand.
const Shell = lazy(() => import('./tabs/Shell').then((m) => ({ default: m.Shell })))
const TABS = ['Overview', 'Settings', 'Connections', 'Credentials', 'Logs', 'Actions'] as const
type Tab = (typeof TABS)[number] | 'Shell'
const OPEN = ['queued', 'running']

/** The API may add a link to an app, as the dashboard's tiles read it: a full `url` or a LAN `lan_port`. */
type Linked = Schemas['AppDetail'] & { url?: string | null; lan_port?: number | null }
const openLink = (app: Linked): string | null => tileLink(app)

export function AppDetail() {
  const { id = '' } = useParams()
  const app = useApi<Schemas['AppDetail']>(`/api/apps/${id}`)
  // Read on every visit (never cached across a toggle); a failed read just leaves the tab out.
  const auth = useApi<Schemas['AuthSettingsResponse']>('/api/settings/auth')
  // The stack's title for the summary and the Overview; a failed read just shows the group id.
  const stacks = useApi<Schemas['StackList']>('/api/stacks')
  const shellOn = auth.data?.values.shell_enabled === true
  const [tab, setTab] = useState<Tab>('Overview')
  const [jobId, setJobId] = useState<number | null>(null)
  const [ended, setEnded] = useState<number | null>(null)

  const a = app.data
  // A job already queued/running at load is followed too, so the buttons re-enable when it ends.
  const open = a?.last_job && OPEN.includes(a.last_job.status) ? a.last_job.id : null
  const watched = jobId ?? open
  const busy = watched !== null && watched !== ended
  const link = a ? openLink(a) : null
  const stack = a ? stackLabel(a.group, stacks.data?.stacks) : ''
  const tabs = [...TABS, ...(shellOn ? (['Shell'] as const) : [])].map((t) => ({ id: t, label: t }))
  return (
    <div className="app-detail">
      <PageHeader
        title={<span className="app-head"><AppIcon id={id} name={a?.name} hasIcon={a?.has_icon} /> {a?.name ?? id}</span>}
        summary={a && <span className="app-summary"><AppStatusDot app={a} />{stack}</span>}
        actions={link ? <a className="btn" href={link} target="_blank" rel="noreferrer">{`Open ${a?.name ?? id}`}</a> : undefined}
      />
      {app.error && <p role="alert">{app.error}</p>}
      {a && (
        <>
          <SwitchSection key={ended} appId={a.id} installed={a.installed} busy={busy} onJob={setJobId} />
          {a.installed && <GenerationUpgrade ended={ended} appId={a.id} busy={busy} onJob={setJobId} />}
          <Tabs label="App sections" tabs={tabs} value={tab} onChange={(t) => setTab(t as Tab)} />
          <div role="tabpanel" aria-label={tab}>
            {tab === 'Overview' && <Overview app={a} stack={stack} busy={busy} onJob={setJobId} />}
            {tab === 'Actions' && <Actions app={a} busy={busy} onJob={setJobId} />}
            {tab === 'Settings' && <Settings app={a} busy={busy} ended={ended} onJob={setJobId} onChanged={app.reload} />}
            {tab === 'Connections' && <Connections key={ended} app={a} busy={busy} onJob={setJobId} />}
            {tab === 'Logs' && <Logs key={a.id} app={a} />}
            {tab === 'Shell' && shellOn && <Suspense fallback={<p>Loading...</p>}><Shell key={a.id} app={a} /></Suspense>}
            {tab === 'Credentials' && <Credentials key={ended} app={a} busy={busy} onJob={setJobId} />}
          </div>
        </>
      )}
      {watched !== null && (
        <JobView key={watched} jobId={watched} onEnd={() => { setEnded(watched); app.reload() }} />
      )}
    </div>
  )
}
